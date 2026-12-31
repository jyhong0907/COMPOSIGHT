"""Run COMPOSIGHT without a browser; emit JSON or SARIF for CI review."""
import argparse
import asyncio
import json
import sys
from pathlib import Path

import httpx
from app import authenticate_github, retrieve_proof
from fastapi import HTTPException
from review import summarize
from verification import Collector, InputError, LockfileParser, RULE, now, setup, verify, InputParser, ScanService


def exit_status(report, check_files=False):
    # Exit 2 means coverage is incomplete; exit 1 means a completed check found a difference.
    incomplete=False
    flagged=False
    for item in report["items"]:
        review=item["review"]
        flagged |= review["flagged"]
        incomplete |= review["incomplete"]
        if check_files:
            incomplete |= item["proof"].get("status") not in ("Verified","Failed")
    return 2 if incomplete else 1 if flagged else 0


def sarif(report, lock_path, code):
    # Preserve exact fields and values alongside actionable SARIF findings.
    results=[]
    for item in report["items"]:
        messages=[]
        for finding in item["review"]["findings"]:
            if finding["status"]=="Different":
                messages.append(("source-difference",finding["check"],finding))
        if item["references"] in ("Conflict","Branch differs","Different repository"):
            messages.append(("reference-difference",item["explanation"],item["pairs"]))
        checks=[item["proof"],*reversed(item.get("previous_proofs",[]))]
        for i in item["review"]["file_failures"]:
            proof=checks[i]
            messages.append(("file-verification-failed",proof["display"]["summary"]+" / "+proof["display"]["digest"],
                             {k:proof.get(k) for k in ("filename","digest","expected","steps","checked_at")}))
        if item["review"]["incomplete"]:
            reasons=list(item["review"]["gaps"])
            reasons.extend(checks[i]["display"]["summary"] for i in item["review"]["file_incomplete"])
            if report.get("check_files"):
                required=[c for c in checks if c.get("batch")] or [item["proof"]]
                reasons.extend(c.get("reason","File verification incomplete") for c in required if c.get("status") not in ("Verified","Failed"))
            messages.append(("incomplete-check"," / ".join(reasons) or item["explanation"],{}))
        for rule,message,details in messages:
            results.append(dict(ruleId=rule,level="note" if rule=="incomplete-check" else "warning",
                message=dict(text=f'{item["name"]} {item["version"]}: {message}'),
                locations=[dict(physicalLocation=dict(artifactLocation=dict(uri=lock_path.resolve().as_uri())))],
                properties=dict(package=item["name"],version=item["version"],fieldPath=item.get("lock_record",{}).get("path",""),evidence=details)))
    return {"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{
        "tool":{"driver":{"name":"COMPOSIGHT","version":RULE}},"results":results,
        "invocations":[{"executionSuccessful":code!=2}],
        "properties":{"exitCode":code,"coverage":report["coverage"],"scope":report["scope"]}}]}


async def scan(args):
    # Use the dashboard's parsers, collectors and verifier, including GITHUB_TOKEN.
    lock=args.lock.read_text(encoding="utf-8-sig")
    manifest=args.manifest.read_text(encoding="utf-8-sig") if args.manifest else ""
    targets=InputParser.parse(lock,manifest)
    if args.no_dev:
        targets=[target for target in targets if target.group!="Development"]
    if not targets:
        raise ValueError("No packages selected.")
    await asyncio.to_thread(setup)
    report=dict(id=0,mode="project",title=args.lock.name,started=now(),rule=RULE,
        check_files=args.check_files,scope="Public metadata agreement does not establish code safety. File checks cover only supported evidence and identities.",items=[])
    async with httpx.AsyncClient(timeout=20,headers={"User-Agent":"Composight-cli/1.0"},event_hooks={"request":[authenticate_github]}) as client:
        collector=Collector(client)
        report["items"]=await ScanService(collector).run(targets)
    if args.check_files:
        for item in report["items"]:
            if item["references"]=="Skipped":
                item["proof"].update(retrieval_status="Skipped",reason=item["explanation"])
                continue
            try:
                item["proof"]=await retrieve_proof(item,{})
            except HTTPException as exc:
                item["proof"].update(retrieval_status="Unsupported",reason=str(exc.detail))
            item["proof"].update(checked_at=now(),batch=True)
    return summarize(report)


def main(argv=None):
    # Keep credentials out of command arguments, reports and diagnostic output.
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock",type=Path,required=True)
    parser.add_argument("--manifest",type=Path)
    parser.add_argument("--no-dev",action="store_true")
    parser.add_argument("--check-files",action="store_true",help="Download supported archives and require verified provenance for a complete result")
    parser.add_argument("--format",choices=("json","sarif"),default="json")
    parser.add_argument("--output",type=Path,help="Defaults to stdout")
    args=parser.parse_args(argv)
    try:
        report=asyncio.run(scan(args))
        code=exit_status(report,args.check_files)
        document=sarif(report,args.lock,code) if args.format=="sarif" else report
        raw=json.dumps(document,ensure_ascii=True,indent=2)+"\n"
        if args.output:
            args.output.write_text(raw,encoding="utf8")
        else:
            sys.stdout.write(raw)
        return code
    except (OSError,ValueError,InputError):
        print("COMPOSIGHT could not complete the scan. Check input files and output permissions.",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
