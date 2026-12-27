"""Classify investigation observations and produce shared report summaries."""
from itertools import combinations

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
        return dict(signature=signature,provenance=provenance,summary=summary,
            digest="Not calculated" if not proof.get("digest") else "Calculated only" if digest=="Observed only" else digest)

    @staticmethod
    def summarize(report):
        # Recompute from recorded observations, including older reports and updated artifacts.
        coverage = dict(packages=len(report["items"]), review=0, source_compared=0,
                        download_compared=0, artifact_supplied=0)
        for item in report["items"]:
            checks = item.get("checks", {})
            lock = item.get("lock_record", {})
            registry = item.get("registry_record", {})
            findings = []

            # Bind each comparison to the submitted and registry values it used.
            def add(label, status, left, right):
                findings.append(dict(check=label, status=status, left=left, right=right))

            raw = lock.get("raw", {})
            public = registry.get("raw", {})
            # Refresh optional checksum comparison for both new and historical reports.
            from records import findings as record_findings
            checks.update(record_findings(lock,registry))
            # Different URL spellings/renamed slugs can identify the same repository.
            lock_obs=next((e for e in item.get("evidence",[]) if e["source"]=="Lockfile"),{})
            registry_obs=next((e for e in item.get("evidence",[]) if e["source"]=="Packagist"),{})
            lid,rid=lock_obs.get("repository_id"),registry_obs.get("repository_id")
            if lid is not None and rid is not None:
                checks["source_repository"]="Match" if lid==rid else "Different"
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
            download = lock.get("download",{})
            source_ref = raw.get("source",{}).get("reference")
            if download.get("kind")=="commit" and isinstance(source_ref,str) and len(source_ref)==40:
                add("Lock source.reference / archive commit",
                    "Match" if source_ref.lower()==download["selector"] else "Different",source_ref,download["selector"])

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
            statuses = [row["status"] for row in findings[1:]]
            distribution = "Different" if "Different" in statuses else "Match" if all(s=="Match" for s in statuses) else "Partial" if "Match" in statuses else "Unavailable"
            source = item["references"]
            # Explain coverage even when two matching records mask a missing third.
            observations = item.get("evidence",[])
            commits = [e["commit"] for e in observations if e.get("commit")]
            gaps = [e["source"]+" · "+e.get("reason","") for e in observations if not e.get("commit")]
            gaps.extend(e["source"]+" · repository identity lookup: "+e["repository_identity_reason"]
                        for e in observations if e.get("repository_identity_reason"))
            if source=="Match" and gaps:
                missing = ", ".join(dict.fromkeys(e["source"] for e in observations if not e.get("commit")))
                source=f"{len(commits)} agree · {missing} incomplete"
            if source=="Skipped":
                gaps.append(item["explanation"])
            if distribution in ("Partial","Unavailable") and source!="Skipped":
                gaps.extend(f["check"]+" · missing value or unsupported address" for f in findings[1:] if f["status"] not in ("Match","Different"))
            if checks.get("source_repository")=="Different" and source!="Conflict":
                source = "Different repository"
            proof = item["proof"]
            # Apply the same wording to the latest check, saved file checks and exported reports.
            for saved in [proof,*item.get("previous_proofs",[])]:
                saved["display"]=file_labels(saved)
            artifact = proof["display"]["summary"]

            # Count each package once for review, irrespective of how many findings it has.
            previous = item.get("previous_proofs",[])
            review = (source in ("Conflict","Different repository","Branch differs") or distribution=="Different"
                      or artifact in ("Verification failed","Check incomplete")
                      or any(s in ("Lookup failed","Record not found") for s in evidence_states))
            item["review"] = dict(source=source, download=distribution, artifact=artifact,
                                  needs_review=review, findings=findings, gaps=gaps)
            coverage["review"] += int(review)
            coverage["source_compared"] += int(any(p["outcome"] in ("Match","Conflict","Branch differs") for p in item["pairs"]) or checks.get("source_repository") in ("Different","Match"))
            coverage["download_compared"] += int(any(s in ("Different","Match") for s in statuses))
            coverage["artifact_supplied"] += int(any(p.get("digest") for p in [proof,*previous]))
        report["coverage"] = coverage
        return report

# Compatibility functions keep current API and report consumers unchanged.
def file_labels(proof):
    return ResultClassifier.file_labels(proof)

def summarize(report):
    return ResultClassifier.summarize(report)
