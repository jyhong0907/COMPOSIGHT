import checksums
from expectations import resolve, bind, options_for
import asyncio
import hashlib
import io
import json
import re
import secrets
import textwrap
import tempfile
import time
import zipfile
import os
from contextlib import closing
import sqlite3
import verification
from pathlib import Path
from email.message import Message
from artifacts import ARTIFACT_LIMIT, zip_entries, member_digest, release_bundles, bundle_subject_matches
from urllib.parse import unquote
from review import summarize
from records import github_repository, COMMIT
from contextlib import asynccontextmanager
from typing import Literal
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, ValidationError
from reportlab.pdfgen import canvas
from starlette.middleware.trustedhost import TrustedHostMiddleware

from verification import (ROOT, RULE, MAX_BYTES, Collector, SourceError, InputError, LockfileParser, Target,
                          now, query, setup, verify, InputParser, ScanService, VerificationEngine)

@asynccontextmanager
async def lifespan(app):
    await asyncio.to_thread(setup)
    yield

app=FastAPI(lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
app.add_middleware(TrustedHostMiddleware,allowed_hosts=["localhost","127.0.0.1","testserver"])
app.mount("/static",StaticFiles(directory=ROOT/"static"),name="static")
templates=Jinja2Templates(directory=ROOT/"templates")

@app.middleware("http")
async def local_only(request, call_next):
    if request.method=="POST" and (request.headers.get("x-composight")!="1" or
        request.headers.get("origin",str(request.base_url).rstrip("/"))!=str(request.base_url).rstrip("/")):
        return Response(status_code=403)
    response=await call_next(request)
    response.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
        "Content-Security-Policy":"default-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        "Referrer-Policy":"no-referrer"})
    return response

@app.get("/")
def home(request:Request):
    return templates.TemplateResponse(request=request,name="index.html",context={"rule":RULE})

class Scan(BaseModel):
    mode: Literal["single","project"]
    name: str=""
    version: str=""
    lock: str=""
    manifest: str=""
    # Retained for older clients; eligible public package lookups no longer use a list.
    lookup_other: bool=False
    check_files: bool=False

# Keep the optional credential only in this local server process.
github_token = os.environ.get("GITHUB_TOKEN","").strip()
archive_directory=tempfile.TemporaryDirectory(prefix="composight-archives-")
uploaded_archives={}

def expire_archives():
    # Remove expired session uploads from the dedicated temporary directory.
    for token,entry in list(uploaded_archives.items()):
        if time.monotonic()-entry["created"]>3600:
            Path(entry["path"]).unlink(missing_ok=True)
            del uploaded_archives[token]

@app.post("/api/archive/{scan_id}/{index}")
async def upload_archive(scan_id:int,index:int,request:Request):
    selected_proof(await asyncio.to_thread(load,scan_id),index,0)
    expire_archives()
    if len(uploaded_archives)>=4:
        raise HTTPException(409,"Four ZIPs are already held in this session. Restart the server or wait for expiry.")
    token=secrets.token_hex(16)
    path=Path(archive_directory.name)/(token+".zip")
    digest=hashlib.sha256()
    size=0
    try:
        with path.open("wb") as output:
            async for chunk in request.stream():
                size+=len(chunk)
                if size>ARTIFACT_LIMIT:
                    raise HTTPException(413,"ZIP exceeds 500 MB.")
                digest.update(chunk)
                output.write(chunk)
        entries=await asyncio.to_thread(zip_entries,path)
        # Bind a ZIP token to the package entry it was submitted for.
        entry=dict(path=str(path),created=time.monotonic(),scan_id=scan_id,index=index,
                   filename=unquote(request.headers.get("x-artifact-name","archive.zip"))[:255],
                   digest=digest.hexdigest(),size=size)
        uploaded_archives[token]=entry
        return dict(token=token,filename=entry["filename"],digest=entry["digest"],entries=entries)
    except (ValueError,zipfile.BadZipFile,OSError) as exc:
        path.unlink(missing_ok=True)
        raise HTTPException(422,"Cannot inspect ZIP: "+str(exc)) from None
    except BaseException:
        path.unlink(missing_ok=True)
        raise

@app.post("/api/archive/{scan_id}/{index}/check")
async def check_archive_member(scan_id:int,index:int,request:Request):
    # Hash only the selected member, preserving its parent archive identity.
    expire_archives()
    try:
        options=json.loads(await limited(request,4096))
        entry=uploaded_archives.get(options.get("token"))
        member=options.get("member")
        if not entry or entry["scan_id"]!=scan_id or entry["index"]!=index:
            raise HTTPException(404,"ZIP session expired. Upload it again.")
        if not isinstance(member,int):
            raise ValueError("Choose a ZIP member.")
        selected=await asyncio.to_thread(member_digest,entry["path"],member)
    except (ValueError,AttributeError,TypeError,zipfile.BadZipFile,RuntimeError,NotImplementedError) as exc:
        raise HTTPException(422,str(exc)) from None
    report=await asyncio.to_thread(load,scan_id)
    repo,commit,identity,issuer=options_for(options)
    item=report["items"][index]
    if item["references"]=="Skipped":
        raise HTTPException(422,item["explanation"])
    result=await discover_uploaded_proof(item,selected["digest"],selected["size"],selected["name"],"",repo,commit,identity,issuer)
    result=await checksums.apply(item,result,authenticate_github)
    result["container"]=dict(filename=entry["filename"],digest=entry["digest"],size=entry["size"],member=selected["name"],origin="User-uploaded ZIP")
    return await asyncio.to_thread(append_proof,scan_id,index,result)

@app.post("/api/github-token")
async def configure_token(request: Request):
    global github_token
    token = (await limited(request, 512)).decode("ascii", errors="replace").strip()
    if token and not re.fullmatch(r"[A-Za-z0-9_]+", token):
        raise HTTPException(422, "Invalid token characters.")
    github_token = token
    return {"configured": bool(token)}

async def authenticate_github(request: httpx.Request):
    # Each outgoing request is scoped independently, including archive redirects.
    if github_token and request.url.scheme == "https" and request.url.host == "api.github.com":
        request.headers["Authorization"] = "Bearer " + github_token

async def limited(request,limit):
    data=bytearray()
    async for b in request.stream():
        if len(b)+len(data)>limit:
            raise HTTPException(413,"File size limit exceeded.")
        data.extend(b)
    return bytes(data)

def save(report):
    # Share derived findings across all report consumers.
    summarize(report)
    query("INSERT INTO scans(scan_id,mode,started_at,report) VALUES(?,?,?,?) ON CONFLICT(scan_id) DO UPDATE SET report=excluded.report",
          (report["id"],report["mode"],report["started"],json.dumps(report)))

def load(scan_id):
    row=query("SELECT report FROM scans WHERE scan_id=?",(scan_id,),True)
    if not row:
        raise HTTPException(404,"Scan not found.")
    return summarize(json.loads(row[0]))

def append_proof(scan_id,index,result):
    # SQLite serialises the whole read-modify-write across threads and processes.
    with closing(sqlite3.connect(verification.DB,timeout=10)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT report FROM scans WHERE scan_id=?",(scan_id,)).fetchone()
        if not row:
            raise HTTPException(404,"Scan not found.")
        report=json.loads(row[0])
        if not 0<=index<len(report["items"]):
            raise HTTPException(404,"Package not found.")
        item=report["items"][index]
        parent=result.get("container")
        if parent and not any(saved.get("digest")==parent["digest"] for saved in [item["proof"],*item.get("previous_proofs",[])]):
            archive=proof_for(None,b"","","","",parent["filename"],digest_value=parent["digest"],file_size=parent["size"])
            archive.update(reason="Only the parent ZIP hash was calculated. Its contents have separate checks.",parent_only=True)
            store_proof(item,archive)
        store_proof(item,result)
        summarize(report)
        db.execute("UPDATE scans SET report=? WHERE scan_id=?",(json.dumps(report),scan_id))
        return report

def event(**kwargs):
    return json.dumps(kwargs)+"\n"

@app.post("/api/preview")
async def preview(request: Request):
    # Reuse scan eligibility rules locally before any package names leave the device.
    try:
        scan_input=Scan.model_validate_json(await limited(request,MAX_BYTES*3))
        targets=LockfileParser.parse(scan_input.lock,scan_input.manifest,scan_input.lookup_other)
        return [target.reason for target in targets]
    except (InputError,ValidationError,UnicodeError,RecursionError) as exc:
        raise HTTPException(422,str(exc) if isinstance(exc,InputError) else "Invalid scan input.") from None

def store_proof(item, result):
    # Retain previous checks including evidence from scans saved before file history.
    previous=item["proof"]
    if previous.get("digest") or previous.get("retrieval_status"):
        item.setdefault("previous_proofs",[]).append(previous)
    result["checked_at"]=now()
    item["proof"]=result

@app.post("/api/scan")
async def scan(request:Request):
    try:
        s=Scan.model_validate_json(await limited(request,MAX_BYTES*3))
        if s.mode=="single":
            targets=[InputParser.from_form(s.name,s.version)]
            title=targets[0].name+" "+targets[0].version
        else:
            targets=InputParser.parse(s.lock,s.manifest,s.lookup_other)
            title="composer.lock"
    except InputError as exc:
        return JSONResponse(dict(field=exc.field,detail=exc.message),422)
    except (ValidationError,UnicodeError,RecursionError):
        raise HTTPException(422,"Invalid input. Check the selected files.") from None

    async def run():
        report=dict(id=secrets.randbits(50),mode=s.mode,started=now(),title=title,rule=RULE,check_files=s.check_files,
                    scope=
                    "Public reference checks do not establish whether code is safe or was executed.",
                    items=[])
        yield event(total=len(targets),done=0)
        async with httpx.AsyncClient(timeout=8,headers={"User-Agent":"Composight-local/1.0"},event_hooks={"request":[authenticate_github]}) as client:
            collector=Collector(client)
            service=ScanService(collector)
            async for results in service.batches(targets):
                report["items"].extend(results)
                yield event(total=len(targets),done=len(report["items"]))
        await asyncio.to_thread(save,report)
        # Save each completed file check so an interrupted batch can be reviewed.
        if s.check_files:
            for index,item in enumerate(report["items"]):
                if await request.is_disconnected():
                    return
                if item["references"]=="Skipped":
                    item["proof"].update(retrieval_status="Skipped",reason=item["explanation"])
                else:
                    try:
                        item["proof"]=await retrieve_proof(item,{})
                    except HTTPException as exc:
                        item["proof"].update(retrieval_status="Unsupported",reason=exc.detail)
                item["proof"]["batch"]=True
                # Merge with checks saved from other tabs while the download was running.
                await asyncio.to_thread(append_proof,report["id"],index,item["proof"])
                yield event(total=len(targets),done=index+1,phase="files")
            report=await asyncio.to_thread(load,report["id"])
        yield event(report=report)
    return StreamingResponse(run(),media_type="application/x-ndjson")

@app.get("/api/history")
def history():
    rows=query("SELECT report FROM scans ORDER BY started_at DESC,rowid DESC LIMIT 100")
    output=[]
    for (raw,) in rows:
        # Preserve old scans while showing current review counts for recorded findings.
        r=summarize(json.loads(raw))
        items=r.pop("items")
        r.update(count=len(items),outcome="Needs review" if r["coverage"]["review"] else "Incomplete" if r["coverage"]["incomplete"] else "No flags")
        output.append(r)
    return output

@app.get("/api/report/{scan_id}")
def report(scan_id:int):
    return load(scan_id)

@app.post("/api/delete/{scan_id}")
def delete(scan_id:int):
    query("DELETE FROM scans WHERE scan_id=?",(scan_id,))
    return {"ok":True}
# Compatibility alias: the verification implementation belongs to the engine.
proof_for=VerificationEngine.verify_artifact

def selected_proof(report,index,check):
    # Match the newest-first file selector, including reports created before evidence storage.
    if not 0<=index<len(report["items"]):
        raise HTTPException(404,"Package not found.")
    item=report["items"][index]
    checks=[item["proof"],*reversed(item.get("previous_proofs",[]))]
    if not 0<=check<len(checks):
        raise HTTPException(404,"File check not found.")
    return checks[check]

@app.get("/api/evidence/{scan_id}/{index}")
def evidence(scan_id:int,index:int,check:int=0,kind:Literal["statement","bundle"]="statement"):
    # Serve the evidence retained with this exact saved file check.
    proof=selected_proof(load(scan_id),index,check)
    if kind not in proof:
        raise HTTPException(404,"Evidence was not retained for this check. Retrieve it again.")
    return Response(json.dumps(proof[kind],indent=2),media_type="application/json",
                    headers={"Content-Disposition":f'inline; filename="attestation-{kind}.json"'})

@app.post("/api/evidence/{scan_id}/{index}")
async def retrieve_saved_evidence(scan_id:int,index:int,request:Request):
    # Recheck a saved digest when older reports lack their original bundle.
    try:
        options=json.loads(await limited(request,1024))
    except (ValueError,UnicodeError):
        raise HTTPException(422,"Invalid JSON evidence options.") from None
    check=options.get("check",0) if isinstance(options,dict) else -1
    if type(check) is not int:
        raise HTTPException(422,"Invalid file check.")
    report=await asyncio.to_thread(load,scan_id)
    proof=selected_proof(report,index,check)
    if report["items"][index]["references"]=="Skipped":
        raise HTTPException(422,"Public lookup excluded.")
    digest=proof.get("digest","")
    if not re.fullmatch("[a-f0-9]{64}",digest):
        raise HTTPException(422,"This check has no file digest.")
    previous=proof.get("conditions",{})
    repo,commit,identity,issuer=options_for(options)
    if previous.get("identity_hash") and (hashlib.sha256(identity.encode()).hexdigest()!=previous["identity_hash"] or issuer!=previous["issuer"]):
        raise HTTPException(422,"Re-enter the original signer and issuer in Advanced verification settings.")
    if not previous and "Exact signer" in proof.get("policy","") and not identity:
        raise HTTPException(422,"Re-enter the exact signer and issuer for this earlier check.")
    result=await discover_uploaded_proof(report["items"][index],digest,proof.get("size",0),proof.get("filename",""),
        proof.get("expected",""),repo or proof.get("expected_repository",""),
        commit or ("" if repo and repo!=proof.get("expected_repository") else proof.get("expected_commit","")),identity,issuer)
    for field in ("artifact_url","container","checksum_discovery","expected_source","reference_at"):
        if field in proof:
            result[field]=proof[field]
    for field,value in (("repository",repo),("commit",commit)):
        if field=="commit" and repo and repo!=proof.get("expected_repository"):
            continue
        if not value and result["conditions"][field] and result["conditions"][field]==proof.get("expected_"+field):
            result["conditions"][field+"_from"]=previous.get(field+"_from","Saved file check")
    bind(result,result["conditions"])
    return await asyncio.to_thread(append_proof,scan_id,index,result)

@app.post("/api/proof-auto/{scan_id}/{index}")
async def automatic_proof(scan_id:int, index:int, request:Request):
    # Retrieve only a recognised GitHub archive, with a bounded redirect and size.
    report = await asyncio.to_thread(load,scan_id)
    if not 0 <= index < len(report["items"]):
        raise HTTPException(404, "Package not found.")
    item = report["items"][index]
    if item["references"]=="Skipped":
        raise HTTPException(422,item["explanation"])
    try:
        options = json.loads(await limited(request, 16384))
        if not isinstance(options, dict):
            raise ValueError()
    except (ValueError, UnicodeError):
        raise HTTPException(422, "Invalid verification options.") from None
    result = await retrieve_proof(item,options)
    return await asyncio.to_thread(append_proof,scan_id,index,result)

async def retrieve_proof(item,options):
    repo_override,commit_override,identity,issuer=options_for(options)
    # Use the same recorded archive and digest lookup for individual and bulk checks.
    record = item.get("lock_record") or item.get("registry_record") or {}
    download = record.get("download", {})
    url = record.get("raw", {}).get("dist", {}).get("url", "")
    repo = download.get("repository")
    if not repo or not url or download.get("kind") not in ("commit", "named ref","tag","branch"):
        raise HTTPException(422, "Automatic retrieval supports recognised GitHub archive URLs only.")
    result = dict(status="Unavailable", digest_status="Unavailable", retrieval_status="Lookup failed",
                  reason="Artifact retrieval did not complete.", artifact_url=url)
    try:
        async with httpx.AsyncClient(timeout=20, follow_redirects=False, headers={"User-Agent":"Composight-local/1.0"},event_hooks={"request":[authenticate_github]}) as client:
            # GitHub archive API redirects to its public archive host.
            async with client.stream("GET", url) as response:
                if response.is_error:
                    response.raise_for_status()
                if response.status_code not in (301,302,303,307,308):
                    raise ValueError("GitHub did not return a supported archive redirect.")
                destination = response.headers.get("location", "")
            parsed = urlsplit(destination)
            if parsed.scheme != "https" or parsed.hostname != "codeload.github.com" or parsed.port not in (None,443) or parsed.username or parsed.password:
                raise ValueError("GitHub returned an unsupported archive destination.")
            # Stream archive bytes through SHA-256 to avoid holding a 500 MB file in memory.
            hasher = hashlib.sha256()
            size = 0
            filename="GitHub archive"
            async with client.stream("GET", destination) as response:
                response.raise_for_status()
                disposition=Message()
                disposition["Content-Disposition"]=response.headers.get("content-disposition","")
                name=disposition.get_filename() or ""
                if re.fullmatch(r"[A-Za-z0-9_.+-]{1,245}[.](?:zip|tar[.]gz)",name,re.I):
                    filename=name
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > 500 * 1024**2:
                        raise ValueError("Artifact exceeds the 500 MB limit.")
                    hasher.update(chunk)
            if not size:
                raise ValueError("The downloaded artifact was empty.")
            # Query attestations for the exact downloaded bytes, scoped to the archive repository.
            digest = hasher.hexdigest()
            result.update(digest=digest, digest_status="Observed only", filename=filename, size=size,
                          retrieval_status="Attestation lookup failed", artifact_url=url,
                          reason="Downloaded the recorded archive. Its digest has been calculated; attestation lookup did not complete.")
            discovered=await discover_uploaded_proof(item,digest,size,filename,"",repo_override,commit_override,identity,issuer)
            result.update(discovered,artifact_url=url)
            result=await checksums.apply(item,result,authenticate_github)
    except (httpx.HTTPError, ValueError, TypeError) as exc:
        result["reason"] += " " + (type(exc).__name__ if isinstance(exc,httpx.HTTPError) else str(exc)[:200])
    # Store observations without claiming that a retrieved statement is verified.
    return result

async def discover_uploaded_proof(item, digest, size, filename, expected, build_repo, build_commit, identity, issuer):
    # Candidate locations are hints; acceptance still requires a verified signing policy.
    source=(item.get("lock_record",{}).get("raw",{}).get("source",{}) or
            item.get("registry_record",{}).get("raw",{}).get("source",{}))
    candidates=[build_repo,github_repository(source.get("url"))]
    for evidence in item.get("evidence",[]):
        candidates.extend([evidence.get("repository"),evidence.get("support_source")])
    candidates.append(item.get("lock_record",{}).get("download",{}).get("repository"))
    candidates.append(item.get("registry_record",{}).get("download",{}).get("repository"))
    candidates=list(dict.fromkeys(r for r in candidates if r))[:6]
    attempts=[]
    async with httpx.AsyncClient(timeout=20,headers={"User-Agent":"Composight-local/1.0"},event_hooks={"request":[authenticate_github]}) as client:
        conditions=await resolve(item,build_repo,build_commit,identity,issuer,Collector(client))
        expected_repo,commit=conditions["repository"],conditions["commit"]
        if conditions["resolution_error"]:
            attempts.append(dict(repository=expected_repo,status="Source commit unresolved",reason=conditions["resolution_error"],location="GitHub reference"))
        candidates=list(dict.fromkeys(filter(None,[expected_repo,*candidates])))
        result=bind(proof_for(None,b"",identity,issuer,expected,filename,expected_repo,commit,digest,size),conditions)
        if not candidates:
            return {**result,"retrieval_status":"Search location needed","reason":"No supported repository identified. Specify an expected repository or upload a bundle."}
        for repo in candidates:
            endpoint=f"https://api.github.com/repos/{repo}/attestations/sha256:{digest}"
            try:
                response=await client.get(endpoint)
                if response.status_code==404:
                    attempts.append(dict(repository=repo,status="Lookup inconclusive",url=endpoint,reason="GitHub returned HTTP 404. No readable attestation record was returned; absence and access restrictions could not be distinguished."))
                    entries=[]
                else:
                    response.raise_for_status()
                    entries=response.json().get("attestations")
                    if not isinstance(entries,list):
                        raise ValueError("Unexpected attestation response.")
                    attempts.append(dict(repository=repo,status="Attestation found" if entries else "No attestation found",url=endpoint))
                # Release attachments are an additional location after a digest lookup is empty.
                if not entries:
                    attachments,release_attempts=await release_bundles(client,repo,item["version"])
                    attempts.extend(release_attempts)
                    if any(a.get("matching_assets",0)>a.get("checked_assets",0) for a in release_attempts):
                        attempts.append(dict(repository=repo,status="Lookup inconclusive",reason="Release attachment limit reached."))
                    entries=[a for a in attachments if bundle_subject_matches(a["bundle"],digest)]
                    if entries:
                        attempts.append(dict(repository=repo,status="Attestation found",location="Matching release attachment"))
                if not entries:
                    continue
                for entry in entries:
                    if not isinstance(entry,dict) or not entry.get("bundle"):
                        continue
                    try:
                        checked=await asyncio.to_thread(proof_for,None,json.dumps(entry["bundle"]).encode(),identity,issuer,expected,filename,expected_repo,commit,digest,size)
                    except HTTPException as exc:
                        attempts.append(dict(repository=repo,status="Unsupported evidence",reason=str(exc.detail),url=endpoint))
                        continue
                    bind(checked,conditions)
                    attempts.append(dict(repository=repo,status=checked["status"],reason=checked.get("reason",""),location=entry.get("location",endpoint)))
                    checked.update(discovery_repository=repo,
                                   evidence_location=entry.get("location",endpoint))
                    if not result.get("bundle") or checked["status"]=="Verified" or (checked.get("signature_status")=="Verified" and not result.get("signature_status")=="Verified"):
                        result=checked
                    if checked["status"]=="Verified":
                        return {**result,"retrieval_status":"Attestation found","searches":attempts}
            except (httpx.HTTPError,ValueError,SourceError,KeyError,AttributeError,TypeError) as exc:
                attempts.append(dict(repository=repo,status="Lookup failed",reason=type(exc).__name__ if isinstance(exc,httpx.HTTPError) else str(exc)[:160],url=endpoint))
    result["searches"]=attempts
    if any(a["status"]=="Attestation found" for a in attempts):
        result["retrieval_status"]="Attestation found"
    elif any(a["status"] in ("Lookup failed","Lookup inconclusive","Attachment skipped","Unsupported attachment format") for a in attempts):
        result["retrieval_status"]="Lookup inconclusive"
    else:
        result["retrieval_status"]="No attestation found"
    # Retain verifier-specific reasons instead of replacing them with a generic search message.
    if result["status"]=="Unavailable" and result.get("reason")=="No signed bundle supplied.":
        if any(a["status"]=="Unsupported evidence" for a in attempts):
            result["reason"]="Evidence was returned, but a bundle could not be parsed or supported. See the individual lookup reasons."
        elif result["retrieval_status"]=="Lookup inconclusive":
            result["reason"]="Some evidence lookups failed or returned an inconclusive response. See the listed locations and reasons; evidence availability remains unresolved."
        elif result["retrieval_status"]=="Attestation found":
            result["reason"]="An attestation was returned, but this check did not establish supported build provenance. See the lookup details."
        else:
            result["reason"]="No matching supported attestation was found for this file digest in the listed GitHub locations. Other services and unsupported attachment formats were outside this search."
    return result

@app.post("/api/proof/{scan_id}/{index}")
async def proof(scan_id:int,index:int,request:Request):
    r=await asyncio.to_thread(load,scan_id)
    if not 0<=index<len(r["items"]) or r["items"][index]["references"]=="Skipped":
        raise HTTPException(404,"No eligible entry.")
    size=int(request.headers.get("x-artifact-size","0")) if request.headers.get("x-artifact-size","").isdigit() else 0
    if not 0<size<=500*1024**2:
        raise HTTPException(422,"Choose an artifact up to 500 MB.")
    # Hash the artifact as it arrives; retain only the small attached bundle.
    hasher=hashlib.sha256()
    bundle=bytearray()
    received=0
    async for chunk in request.stream():
        artifact_bytes=min(len(chunk),max(size-received,0))
        hasher.update(chunk[:artifact_bytes])
        bundle.extend(chunk[artifact_bytes:])
        received+=len(chunk)
        if len(bundle)>2*1024**2:
            raise HTTPException(413,"Bundle exceeds 2 MB.")
    if received<size:
        raise HTTPException(422,"Artifact upload was incomplete.")
    expected=request.headers.get("x-expected","").lower()
    if expected and not re.fullmatch("[0-9a-f]{64}",expected):
        raise HTTPException(422,"Expected SHA-256 must be 64 hexadecimal characters.")
    build_repo,commit,identity,issuer=options_for({key:request.headers.get("x-"+key.replace("_","-"),"")
        for key in ("identity","issuer","build_repo","build_commit")})
    filename=unquote(request.headers.get("x-artifact-name","")).replace("\\","/").split("/")[-1][:255]
    if request.headers.get("x-discover")=="1" and not bundle:
        result=await discover_uploaded_proof(r["items"][index],hasher.hexdigest(),size,filename,expected,build_repo,commit,identity,issuer)
    else:
        async with httpx.AsyncClient(timeout=20,event_hooks={"request":[authenticate_github]}) as client:
            conditions=await resolve(r["items"][index],build_repo,commit,identity,issuer,Collector(client) if bundle else None)
        result=bind(await asyncio.to_thread(proof_for,None,bytes(bundle),identity,issuer,expected,filename,
            conditions["repository"],conditions["commit"],hasher.hexdigest(),size),conditions)
        if expected:
            result["reference_at"]=now()
    # Discover exact-file publisher checksums when no manual comparison value was supplied.
    if not expected:
        result=await checksums.apply(r["items"][index],result,authenticate_github)
    return await asyncio.to_thread(append_proof,scan_id,index,result)

def lines(r):
    yield "# Composight / "+r["title"]
    yield f'{r["started"]}   |   Rules {r["rule"]}   |   {len(r["items"])} packages'
    yield r["scope"]
    yield "## Verification coverage"
    yield "Package counts include comparisons with differences. Files are counted by SHA-256 within each package."
    for name,value in r["coverage"].items():
        yield "- "+name.replace("_"," ").capitalize()+"  "+str(value)
    for i in r["items"]:
        yield ""
        yield f'## {i["name"]} {i["version"]} / {i["group"]} / {i["relation"]}'
        review=i["review"]
        yield "Needs review  "+("Yes" if review["needs_review"] else "No")
        yield "References  "+review["source"]+" / "+review["scope"]
        yield "Distribution  "+review["download"]+" / Files  "+review["artifact"]
        for finding in review["findings"]:
            yield f'- {finding["rule"]} {finding["check"]} / {finding["status"]} / {finding["reason"]}'
            yield "  "+str(finding["left"] or "Missing")+" vs "+str(finding["right"] or "Missing")
        for gap in review["gaps"]:
            yield "- R7  "+gap
        yield "Normalized release  "+i["normalized"]
        # Include both original values and normalized outcomes in text and PDF exports.
        for field in ("lock_record","registry_record","checks"):
            if i.get(field): yield field+"  "+json.dumps(i[field],ensure_ascii=True)
        if i.get("project_context"):
            yield "Project configuration and download  "+i["project_context"]

        for p in i["pairs"]:
            yield f'- {p["rule"]} {p["pair"]}   {p["outcome"]}   {p.get("kind", "")}   {p["reason"]}'
        for e in i["evidence"]:
            yield "### "+e["source"]+"  "+e.get("tag","")+"  "+e.get("repository","")
            yield "Raw  "+e["raw"]+"   Commit  "+e["commit"]
            if e.get("repository_id") is not None:
                yield "Repository identity  "+str(e["repository_id"])+"  "+e.get("repository_identity_url","")+"  "+e.get("repository_identity_checked","")
            if e.get("repository_identity_reason"):
                yield "Repository identity lookup  "+e["repository_identity_reason"]
            yield "Checked  "+e["checked"]+"  "+e.get("cache","")+"  "+e.get("fetched","")
            if e["url"]: yield e["url"]
            if e["reason"]: yield e["reason"]
            for c in e.get("chain",[]): yield "Tag object  "+c["url"]+"  "+c["checked"]+"  "+c["cache"]
        if i.get("relationship"):
            yield "GitHub relationship  "+json.dumps(i["relationship"])
        for saved in [i["proof"],*reversed(i.get("previous_proofs",[]))]:
            if not saved.get("digest") and not saved.get("retrieval_status"):
                continue
            yield "### "+saved.get("filename","Archive attempt")+" / "+saved["display"]["summary"]
            yield "Needs review  "+("Yes" if saved["needs_review"] else "No")
            yield "SHA-256  "+saved["display"]["digest"]+" / Signature  "+saved["display"]["signature"]+" / Build provenance  "+saved["display"]["provenance"]
            for k in ("checked_at","artifact_url","container","digest","expected","expected_source","reference_at",
                      "checksum_discovery","conditions","retrieval_status","reason","searches","evidence_location"):
                if saved.get(k):
                    yield "- "+k.replace("_"," ").capitalize()+"  "+str(saved[k])
            for step in saved.get("steps",{}).values():
                yield f'- {step["label"]} / {step["status"]} / Expected {step["expected"] or "-"} / Observed {step["observed"] or "-"}'

def pdf(r):
    output=io.BytesIO()
    c=canvas.Canvas(output,pagesize=(595,842))
    c.setTitle("Composight verification report")
    y=0
    for line in lines(r):
        heading=line.startswith("#")
        sz=15 if line.startswith("# ") else 12 if heading else 9
        for part in textwrap.wrap(line.lstrip("# ").replace("—","-"),width=88 if not heading else 61) or [""]:
            if y<54:
                if y: c.showPage()
                c.setFillColorRGB(.18,.33,.88)
                c.setFont("Helvetica-Bold",10)
                c.drawString(44,800,"COMPOSIGHT    /    VERIFICATION REPORT")
                c.drawRightString(550,800,str(c.getPageNumber()))
                y=770
            c.setFillColorRGB(.09,.15,.28)
            c.setFont("Helvetica-Bold" if heading else "Courier",sz)
            c.drawString(44,y,part)
            y-=sz+6
    c.save()
    return output.getvalue()

@app.get("/api/export/{scan_id}/{fmt}")
def export(scan_id:int,fmt:Literal["json","md","pdf"],entry:int|None=None):
    r=load(scan_id)
    if entry is not None:
        if not 0<=entry<len(r["items"]):
            raise HTTPException(404,"Missing entry.")
        r["items"]=[r["items"][entry]]
    summarize(r)
    if fmt=="pdf": content=pdf(r)
    elif fmt=="md": content="  \n".join(lines(r))
    else: content=json.dumps(r,indent=2,ensure_ascii=False)
    return Response(content,media_type={"json":"application/json","md":"text/markdown","pdf":"application/pdf"}[fmt],
                    headers={"Content-Disposition":f'attachment; filename="Composight-{scan_id}.{fmt}"'})

@app.post("/api/cache/clear")
def clear_cache():
    query("DELETE FROM response_cache")
    return {"ok": True}
