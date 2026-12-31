"""Classify investigation observations and produce shared report summaries."""
from itertools import combinations
from records import COMMIT, compare, findings as record_findings

class ResultClassifier:
    """Keep reference decisions, file labels and coverage interpretation together."""

    @staticmethod
    def classify(t, evidence):
        # Resolve format helpers lazily to avoid a module import cycle.
        from verification import branch_name, version, VERSION
        from records import findings, github_repository
        registry = next((e["record"] for e in evidence if "record" in e),{})
        # Repository identity qualifies a commit comparison. Never infer identity
        # from identical hashes, or treat a fork relationship as identity.
        for obs in evidence:
            repo = obs.get("repository", "")
            if not repo and obs["source"] == "Lockfile" and obs.get("reference_field")!="dist.reference":
                repo = t.lock_record.get("source_repository") or t.repo
            if not repo and obs["source"] == "Packagist" and obs.get("reference_field")!="dist.reference":
                repo = registry.get("source_repository", "")
            obs["repository"] = github_repository("https://github.com/"+repo) if repo else ""
        pairs = []
        for a,b in combinations(evidence,2):
            left,right=a.get("repository"),b.get("repository")
            aid,bid=a.get("repository_id"),b.get("repository_id")
            known_ids=aid is not None and bid is not None
            same = aid==bid if known_ids else bool(left and left==right)
            if not left or not right:
                outcome,kind,reason="Unable to compare","insufficient_evidence","Repository identity is missing; commits cannot be compared in context."
            elif not same:
                outcome,kind="Different repository","different_repository"
                reason="GitHub repository IDs differ." if known_ids else "Recorded repository names differ; common identity was not confirmed."
                reason+=" Cross-repository commit differences are not classified as release conflicts."
            elif not a.get("commit") or not b.get("commit"):
                outcome,kind="Unable to compare","insufficient_evidence"
                reason=" ".join(o["source"]+" — "+(o.get("reason") or "Commit reference unavailable.") for o in (a,b) if not o.get("commit"))
            elif a["commit"].lower()==b["commit"].lower():
                outcome,kind,reason="Match","reference_match","Same repository and commit reference."
            elif branch_name(t.version):
                outcome,kind="Branch differs","development_branch_difference"
                reason="Same repository, different development references at observation time. Branch history and cause were not checked."
            elif VERSION.fullmatch(t.version):
                outcome,kind="Conflict","stable_release_mismatch"
                reason="Same repository and stable-release selection, different commit references. Cause unknown; this does not establish tag movement."
            else:
                outcome,kind,reason="Unable to compare","insufficient_evidence","Unsupported version context."
            pairs.append(dict(pair=a["source"]+" / "+b["source"],outcome=outcome,kind=kind,reason=reason,
                left_repository=left,right_repository=right,left_commit=a.get("commit", ""),right_commit=b.get("commit", ""),
                identity_basis="GitHub repository IDs" if known_ids else "Recorded repository names"))
        states = {p["outcome"] for p in pairs}
        status = "Skipped" if t.reason else next((s for s in ("Conflict","Different repository","Branch differs","Match") if s in states),"Unable to compare")
        explanation = t.reason or {"Match":"Comparable references point to the same commit.",
                      "Conflict":"Commit references differ within the same repository for a stable-release selection. Cause unknown.",
                      "Different repository":"Records select different repositories. Review repository context and the per-pair comparisons; this is not an attack verdict.",
                      "Branch differs":"Development references differ within the same repository. Branch history was not checked.",
                      "Unable to compare":"There are too few comparable commit references."}.get(status,"")
        if "Unable to compare" in states and "Match" in states:
            explanation+=" Some comparisons are unavailable."
        # Attach evidence and comparisons even when a remote lookup was skipped.
        kind = "branch" if branch_name(t.version) else "release" if VERSION.fullmatch(t.version) else "unsupported"
        return dict(version_kind=kind,lock_record=t.lock_record,registry_record=registry,checks=findings(t.lock_record,registry),name=t.name,version=t.version,normalized=version(t.version),group=t.group,relation=t.relation,
                    references=status,explanation=explanation,project_context=t.project_context,evidence=evidence,pairs=pairs,
                    proof=dict(status="Unavailable",digest_status="Unavailable",reason="Not checked. Upload an artifact or use automatic retrieval."))

    @staticmethod
    def file_labels(proof):
        # Describe completed work without treating found evidence or a calculated hash as verification.
        status=proof.get("status","Unavailable")
        retrieval=proof.get("retrieval_status","")
        digest=proof.get("digest_status","")
        signature=proof.get("signature_status") or ("Verified" if status in ("Verified","Signature verified") else "Not verified" if status=="Failed" else "Not checked")
        provenance="Not checked"
        summary="Not checked"
        if status=="Verified":
            provenance="Verified"
            summary="Provenance verified"
        elif status=="Signature verified":
            provenance="No build statement supplied"
            summary="Signature verified only"
        elif status=="Failed":
            provenance="Conditions not met" if signature=="Verified" else "Not verified"
            summary="Verification failed"
        elif status=="Indeterminate":
            provenance=summary="Check incomplete"
        elif retrieval=="Attestation found" or proof.get("bundle"):
            provenance=summary="Evidence found; not verified"
        elif retrieval=="No attestation found":
            provenance=summary="No match in searched locations"
        elif retrieval:
            provenance=summary={"Lookup inconclusive":"Search incomplete","Lookup failed":"Search failed",
                "Unsupported":"Download not supported","Skipped":"File check skipped",
                "Search location needed":"Search location needed"}.get(retrieval,retrieval)
        elif proof.get("digest"):
            summary="Hash calculated; no reference supplied"
        # An explicit digest mismatch must remain prominent even if signed evidence passed separately.
        if digest=="Digest mismatch":
            summary="Verification failed"
        elif digest=="Digest match" and status=="Unavailable" and not retrieval and not proof.get("bundle"):
            summary="Hash matches supplied reference"
        discovery=proof.get("checksum_discovery",{})
        if proof.get("parent_only"):
            summary="Calculated only"
        if discovery.get("status")=="Conflicting references":
            summary="Conflicting references"
        elif discovery.get("status")=="Lookup incomplete" and not retrieval and not proof.get("bundle"):
            summary="Checksum search incomplete"
        elif proof.get("expected_source") and summary=="Hash matches supplied reference":
            summary="Digest match"
        elif discovery and summary=="Hash calculated; no reference supplied":
            summary="Calculated only"
        return dict(signature=signature,provenance=provenance,summary=summary,
            digest="Not calculated" if not proof.get("digest") else "Calculated only" if digest=="Observed only" else digest)

    @staticmethod
    def summarize(report):
        # Recompute from recorded observations, including older reports and updated artifacts.
        coverage = dict(packages=len(report["items"]), review=0, source_compared=0,
                        download_compared=0, artifact_supplied=0, digest_compared=0, provenance_verified=0, files_checked=0, files_review=0, incomplete=0)
        for item in report["items"]:
            checks = item.get("checks", {})
            lock = item.get("lock_record", {})
            registry = item.get("registry_record", {})
            findings = []

            # Bind each comparison to the submitted and registry values it used.
            def add(label, status, left, right):
                rule=("R1" if "source.url" in label else "R4" if "dist.url" in label or "archive repository" in label
                      else "R5" if "archive commit" in label or "URL resolved" in label and "source.reference" in label else "R6")
                absent=[name for name,value in zip(label.split(" / "),(left,right)) if not value]
                reason=("Missing "+", ".join(absent) if absent else
                        "Repository or address format could not be compared." if status not in ("Match","Different") else
                        "Compared GitHub repository IDs." if rule=="R1" and lid is not None and rid is not None else
                        "Compared normalized repository names." if rule=="R1" else
                        "Compared repository, archive format and revision selector." if "dist.url" in label else
                        "Compared source and archive repositories." if rule=="R4" else "Compared recorded values.")
                findings.append(dict(rule=rule,check=label,status=status,left=left,right=right,reason=reason))


            raw = lock.get("raw", {})
            public = registry.get("raw", {})
            # Refresh optional checksum comparison for both new and historical reports.
            checks.update(record_findings(lock,registry))
            # Different URL spellings/renamed slugs can identify the same repository.
            lock_obs=next((e for e in item.get("evidence",[]) if e["source"]=="Lockfile"),{})
            registry_obs=next((e for e in item.get("evidence",[]) if e["source"]=="Packagist"),{})
            lid,rid=lock_obs.get("repository_id"),registry_obs.get("repository_id")
            # A dist-only observation cannot confirm an absent source URL.
            if not lock.get("source_repository") or lock_obs.get("reference_field")=="dist.reference":
                lid=None
            if not registry.get("source_repository") or registry_obs.get("reference_field")=="dist.reference":
                rid=None
            if lid is not None and rid is not None:
                checks["source_repository"]="Match" if lid==rid else "Different"
            a,b=lock.get("download",{}),registry.get("download",{})
            if lid is not None and a.get("repository_id") is not None:
                checks["lock_download_repository"]=compare(lid,a["repository_id"])
            if a.get("repository_id") is not None and b.get("repository_id") is not None:
                checks["distribution_target"]=compare(*[tuple(d.get(k) for k in ("repository_id","archive","kind","selector")) for d in (a,b)])
            for key, label, left, right in (
                ("source_repository","Lock source.url / Packagist source.url",raw.get("source",{}).get("url"), public.get("source",{}).get("url")),
                ("distribution_target","Lock dist.url / Packagist dist.url",raw.get("dist",{}).get("url"), public.get("dist",{}).get("url")),
                ("distribution_reference","Lock dist.reference / Packagist dist.reference",raw.get("dist",{}).get("reference"),public.get("dist",{}).get("reference")),
                ("lock_download_repository","Lock source repository / archive repository",lock.get("source_repository"),lock.get("download",{}).get("repository"))):
                add(label, checks.get(key,"Unavailable"), left, right)
            if "distribution_shasum" in checks:
                add("Lock dist.shasum / Packagist dist.shasum (metadata only)",checks["distribution_shasum"],
                    raw.get("dist",{}).get("shasum"),public.get("dist",{}).get("shasum"))

            # Include lock source vs archive selector even if all registry references match.
            if not lock and item.get("group")=="Single":
                findings.clear()
            # Compare distribution revisions only within a confirmed repository context.
            for label,rec in (("Lock",lock),("Packagist",registry)):
                if label=="Lock" and not lock and item.get("group")=="Single":
                    continue
                d=rec.get("download",{})
                if label=="Packagist":
                    comparison=compare(rid,d["repository_id"]) if rid is not None and d.get("repository_id") is not None else compare(rec.get("source_repository"),d.get("repository"))
                    add("Packagist source repository / archive repository",comparison,rec.get("source_repository"),d.get("repository"))
                resolution=d.get("resolution",{})
                revision=resolution.get("commit") or (d.get("selector") if d.get("kind")=="commit" else None)
                fields=rec.get("raw",{})
                src=fields.get("source",{})
                dist=fields.get("dist",{})
                same=bool(d.get("repository") and d.get("repository")==rec.get("source_repository"))
                source_id=lid if label=="Lock" else rid
                if d.get("repository_id") is not None and source_id is not None:
                    same=d["repository_id"]==source_id
                for field,value in (("source.reference",src.get("reference")),("dist.reference",dist.get("reference"))):
                    # dist.reference belongs to the download even on distribution-only packages.
                    comparable=same or (field=="dist.reference" and not rec.get("source_repository") and d.get("repository"))
                    status=compare(revision,value) if comparable and isinstance(value,str) and COMMIT.fullmatch(value) else "Unable to compare"
                    add(label+" URL resolved commit / "+field,status,revision,value)
                    if not comparable and rec.get("source_repository") and d.get("repository"):
                        reason="Repository identities differ. No cross-repository commit comparison."
                    elif not value:
                        reason=f"{label} {field} is missing."
                    elif status=="Unable to compare":
                        reason=resolution.get("reason") or d.get("reason") or "A supported repository and full commit IDs are required."
                    else:
                        reason="Compared the archive selector with "+label+" "+field+"."
                    findings[-1]["reason"]=reason
                    findings[-1]["resolution"]=resolution
                if same and isinstance(src.get("reference"),str) and COMMIT.fullmatch(src["reference"]) and isinstance(dist.get("reference"),str) and COMMIT.fullmatch(dist["reference"]):
                    add(label+" source.reference / dist.reference",compare(src["reference"],dist["reference"]),src["reference"],dist["reference"])

            for pair in item.get("pairs",[]):
                pair["rule"]=("R7" if pair["outcome"]=="Unable to compare" else "R1" if pair["outcome"]=="Different repository"
                              else "R3" if item.get("version_kind")=="branch" else "R2")
            # Separate an unsuccessful lookup from a completed lookup with no record.
            evidence_states = []
            for obs in item.get("evidence",[]):
                reason = obs.get("reason","")
                if obs.get("commit"):
                    state = "Available"
                elif "not found" in reason.lower() or "no matching" in reason.lower():
                    state = "Record not found"
                elif any(term in reason.lower() for term in ("unavailable","timed out","rate limit","denied","connection")):
                    state = "Lookup failed"
                else:
                    state = "Insufficient evidence"
                obs["availability"] = state
                evidence_states.append(state)

            # Keep missing checks visible when only some comparisons could be performed.
            downloads=[row for row in findings if row["rule"]!="R1"]
            statuses = [row["status"] for row in downloads]
            distribution = "Different" if "Different" in statuses else "Match" if statuses and all(s=="Match" for s in statuses) else "Partial" if "Match" in statuses else "Unavailable"
            source = item["references"]
            # Explain coverage even when two matching records mask a missing third.
            observations = item.get("evidence",[])
            gaps = [e["source"]+" · "+(e.get("reason") or "Full commit unavailable") for e in observations if not e.get("commit")]
            gaps.extend(e["source"]+" · repository identity lookup: "+e["repository_identity_reason"]
                        for e in observations if e.get("repository_identity_reason"))
            agreement=list(dict.fromkeys(e["source"] for e in observations if e.get("commit")))
            scope=" and ".join(agreement)+" agree on the commit" if source=="Match" else item.get("explanation","")
            if source=="Match" and gaps:
                source="Partial match"
                scope+=". "+". ".join(gaps)
            if source=="Skipped":
                gaps.append(item["explanation"])
                distribution="Skipped"
            if source!="Skipped":
                gaps.extend(f["check"]+" - "+f["reason"] for f in findings if f["status"] not in ("Match","Different"))
            if checks.get("source_repository")=="Different" and source not in ("Conflict","Skipped"):
                source = "Different repository"
                if item["references"]=="Match":
                    scope+=". The recorded source repositories differ."

            proof = item["proof"]
            # Checks are individual observations. Count distinct file bytes once per package.
            saved=[proof,*reversed(item.get("previous_proofs",[]))]
            files=set()
            attention=set()
            failures=[]
            incomplete_checks=[]
            for index,check in enumerate(saved):
                check["display"]=file_labels(check)
                digest=check.get("digest")
                if digest:
                    files.add(digest)
                discovery=check.get("checksum_discovery",{})
                failed=(check.get("status")=="Failed" or check.get("digest_status")=="Digest mismatch"
                        or discovery.get("status")=="Conflicting references")
                incomplete=(check.get("status")=="Indeterminate" or discovery.get("status")=="Lookup incomplete"
                            or discovery.get("partial") or check.get("retrieval_status") in
                            ("Lookup failed","Lookup inconclusive","Attestation lookup failed","Unsupported","Search location needed")
                            or (check.get("retrieval_status")=="Attestation found" or check.get("bundle")) and check.get("status")=="Unavailable")
                if failed:
                    failures.append(index)
                if incomplete:
                    incomplete_checks.append(index)
                check["needs_review"]=bool(failed or incomplete)
                if digest and check["needs_review"]:
                    attention.add(digest)
            first_review=next(iter(failures+incomplete_checks),0)
            artifact=saved[first_review]["display"]["summary"]
            if len(files)>1 or len(saved)>1 and files:
                artifact=f"{len(files)} file{'s' if len(files)!=1 else ''} checked, {len(attention)} to review"
                if any(not c.get("digest") and c["needs_review"] for c in saved):
                    artifact+=" + failed retrieval"
            flags=source in ("Conflict","Different repository","Branch differs") or distribution=="Different" or bool(failures)
            required=[c for c in saved if c.get("batch")] or [proof]
            incomplete=bool(gaps or incomplete_checks or source in ("Skipped","Unable to compare") or
                            report.get("check_files") and any(c.get("status") not in ("Verified","Failed") for c in required))
            review=bool(flags or incomplete_checks or any(s in ("Lookup failed","Record not found") for s in evidence_states)
                        or any(e.get("repository_identity_reason") for e in observations))
            item["review"]=dict(source=source,scope=scope,download=distribution,artifact=artifact,
                    needs_review=review,findings=findings,gaps=list(dict.fromkeys(gaps)),incomplete=incomplete,
                    files_checked=len(files),files_review=len(attention),first_review=first_review,
                    file_failures=failures,file_incomplete=incomplete_checks,flagged=flags)
            coverage["review"]+=int(review)
            coverage["incomplete"]+=int(incomplete)
            coverage["source_compared"]+=int(any(p["outcome"] in ("Match","Conflict","Branch differs") for p in item["pairs"]))
            coverage["download_compared"]+=int(source!="Skipped" and any(s in ("Different","Match") for s in statuses))
            coverage["artifact_supplied"]+=int(bool(files))
            coverage["digest_compared"]+=int(any(c.get("digest") and c.get("expected") and c.get("digest_status") in ("Digest match","Digest mismatch") for c in saved))
            coverage["provenance_verified"]+=int(any(c.get("status")=="Verified" for c in saved))
            coverage["files_checked"]+=len(files)
            coverage["files_review"]+=len(attention)
        report["coverage"] = coverage
        return report

# Compatibility functions keep current API and report consumers unchanged.
def file_labels(proof):
    return ResultClassifier.file_labels(proof)

def summarize(report):
    return ResultClassifier.summarize(report)
