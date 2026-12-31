"""Resolve the comparison baseline once, independently of bundle discovery."""
import hashlib
from fastapi import HTTPException
from records import COMMIT, github_repository
from verification import SourceError, now

ISSUER="https://token.actions.githubusercontent.com"

def options_for(options):
    fields=["build_repo","build_commit","identity","issuer"]
    if any(not isinstance(options.get(k,""),str) for k in fields):
        raise HTTPException(422,"Verification conditions must be text.")
    raw,commit,identity,issuer=(options.get(k,"").strip() for k in fields)
    repo=github_repository(raw) or github_repository("https://github.com/"+raw)
    if raw and not repo:
        raise HTTPException(422,"Enter a GitHub repository URL or owner/repository.")
    if commit and not COMMIT.fullmatch(commit):
        raise HTTPException(422,"Enter a full commit ID.")
    if bool(identity)!=bool(issuer):
        raise HTTPException(422,"Provide both signer identity and issuer, or leave both empty.")
    return repo,commit.lower(),identity,issuer

def source_records(item):
    for key,label in (("lock_record","Lockfile"),("registry_record","Packagist")):
        source=item.get(key,{}).get("raw",{}).get("source",{})
        repo=github_repository(source.get("url"))
        if repo:
            yield repo,source.get("reference"),label

async def resolve(item,repo,commit,identity,issuer,collector):
    records=list(source_records(item))
    repo_from="User input" if repo else "Missing"
    commit_from="User input" if commit else "Missing"
    if not repo and records:
        repo,_,repo_from=records[0]
    # Only this specific publisher mapping is supported for distribution-only records.
    if not repo and item.get("name")=="phpstan/phpstan" and any(
            o.get("source")=="Packagist" and o.get("support_source")=="phpstan/phpstan-src"
            for o in item.get("evidence",[])):
        repo,repo_from="phpstan/phpstan-src","PHPStan mapping confirmed by Packagist support.source"
    if not commit:
        for candidate,ref,label in records:
            if repo==candidate and isinstance(ref,str) and COMMIT.fullmatch(ref):
                commit,commit_from=ref.lower(),label+" source.reference"
                break
    error=""
    if repo and not commit and collector:
        try:
            observation=await collector.github(repo,item["version"])
            ref=observation.get("commit") or ""
            if not COMMIT.fullmatch(ref):
                raise SourceError("No full commit returned.")
            commit,commit_from=ref.lower(),"GitHub reference for "+item["version"]+" in "+repo
        except (SourceError,ValueError,KeyError,TypeError,AttributeError) as exc:
            error=str(exc) or "Source lookup incomplete"
    return dict(repository=repo,repository_from=repo_from,commit=commit,commit_from=commit_from,
                signer="Exact identity (redacted)" if identity else "GitHub Actions in "+repo if repo else "",
                signer_from="User input" if identity else "Repository default" if repo else "Missing",
                identity_hash=hashlib.sha256(identity.encode()).hexdigest() if identity else "",
                issuer=issuer or ISSUER,issuer_from="User input" if issuer else "GitHub Actions default",
                resolved_at=now(),resolution_error=error)

def bind(proof,conditions):
    proof.update(conditions=conditions,expectation_basis=conditions["repository_from"]+" / "+conditions["commit_from"],
                 expected_repository=conditions["repository"],expected_commit=conditions["commit"])
    return proof
