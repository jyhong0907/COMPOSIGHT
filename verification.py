"""Normalise Composer targets, collect public records and explain each comparison."""
import asyncio
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from itertools import combinations
from pathlib import Path

from records import github_repository as repository, record, findings, EvidenceNormalizer
from review import ResultClassifier
from fastapi import HTTPException

import httpx
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent
DB = ROOT / "composight.sqlite3"
NAME = re.compile(r"[a-z0-9]+(?:[_.-]+[a-z0-9]+)*/[a-z0-9]+(?:[_.-]+[a-z0-9]+)*")
# Recognise exact Composer release labels, including short stability suffixes and build metadata.
VERSION = re.compile(r"v?\d+(?:\.\d+){1,3}(?:-?(?:alpha|beta|rc|patch|pl|a|b|p)\.?\d*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?", re.I)
SHA = re.compile(r"[a-fA-F0-9]{40}")
RULE = "1.3"
MAX_BYTES = 5 * 1024**2

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def query(sql, args=(), one=False):
    with closing(sqlite3.connect(DB, timeout=10)) as db, db:
        result = db.execute(sql, args)
        return result.fetchone() if one else result.fetchall()

def setup():
    # Allow cached readers while a report update is being committed.
    query("PRAGMA journal_mode=WAL")
    query("CREATE TABLE IF NOT EXISTS scans(scan_id INTEGER PRIMARY KEY, mode TEXT, started_at TEXT, report TEXT)")
    query("CREATE TABLE IF NOT EXISTS response_cache(cache_key TEXT PRIMARY KEY, body TEXT, etag TEXT, fetched_at TEXT, checked_at TEXT)")

def version(v):
    return v.lower().removeprefix("v")

def branch_name(value):
    # Composer prefixes named branches and suffixes numeric development versions.
    if re.fullmatch(r"dev-[A-Za-z0-9_][A-Za-z0-9_./-]*", value) and ".." not in value:
        return value[4:]
    if re.fullmatch(r"\d+(?:\.(?:\d+|x))*-dev", value):
        return value[:-4]
    return ""

class InputError(ValueError):
    def __init__(self, field, message):
        self.field, self.message = field, message
        super().__init__(message)

def document(raw, field):
    if len(raw.encode()) > MAX_BYTES:
        raise InputError(field, "This file exceeds the 5 MB limit.")
    try:
        data = json.loads(raw.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        raise InputError(field, "Invalid JSON. Choose a readable Composer file.") from None
    if not isinstance(data, dict):
        raise InputError(field, "Expected a Composer JSON object.")
    return data

class Target(BaseModel):
    name: str
    version: str
    group: str = "Single"
    relation: str = "—"
    repo: str = ""
    locked: str = ""
    reason: str = ""
    project_context: str = ""
    lock_record: dict = {}

    @classmethod
    def single(cls, name, release):
        name, release = name.strip().lower(), release.strip()
        if len(name)>180 or not NAME.fullmatch(name):
            raise InputError("name","Enter a public package in vendor/package format.")
        # Accept explicit versions and branch selections, excluding dependency ranges.
        if len(release)>128 or not (VERSION.fullmatch(release) or branch_name(release)):
            raise InputError("version","Enter an exact version or development branch.")
        return cls(name=name,version=release)

class InputParser:
    @staticmethod
    def from_form(name,release):
        # Keep the existing exact-version and branch validation.
        return Target.single(name,release)

    @staticmethod
    def parse(raw, manifest="", lookup_other=False):
        data = document(raw,"lock")
        if "packages" not in data or not all(isinstance(data.get(k,[]),list) for k in ("packages","packages-dev")):
            raise InputError("lock","Choose a composer.lock with a packages array.")
        req = set()
        declared = {}
        if manifest:
            meta = document(manifest,"manifest")
            if "packages" in meta or "packages-dev" in meta:
                raise InputError("manifest","Choose the project composer.json, not another lockfile.")
            repositories = meta.get("repositories", [])
            if not isinstance(repositories, (list,dict)):
                raise InputError("manifest","repositories must be an array or an object.")
            # Composer supports both named and ordered repositories, including inline package definitions.
            entries = repositories.items() if isinstance(repositories,dict) else enumerate(repositories)
            for key,item in entries:
                location = f"repositories[{json.dumps(key)}]"
                if item is False or isinstance(item, dict) and False in item.values() and "type" not in item:
                    continue
                if not isinstance(item, dict):
                    raise InputError("manifest","Every repository entry needs a repository definition.")
                if item.get("type") in ("vcs","git","github"):
                    declared[repository(item.get("url"))] = location+".url"
                if item.get("type") == "package":
                    packages = item.get("package", [])
                    for offset,package in enumerate(packages if isinstance(packages,list) else [packages]):
                        if isinstance(package,dict) and isinstance(package.get("source"),dict):
                            suffix = f"[{offset}]" if isinstance(packages,list) else ""
                            declared[repository(package["source"].get("url"))] = location+".package"+suffix+".source.url"
            for k in ("require","require-dev"):
                group = meta.get(k,{})
                if not isinstance(group,dict):
                    raise InputError("manifest","Dependency declarations must be JSON objects.")
                req.update(str(s).lower() for s in group if "/" in s)
        entries = [(e,g) for k,g in (("packages","Production"),("packages-dev","Development")) for e in data.get(k,[])]
        if len(entries)>3000:
            raise InputError("lock","This local build supports up to 3,000 entries.")
        if any(not isinstance(e,dict) or not isinstance(e.get("name"),str) or not isinstance(e.get("version"),str) for e,_ in entries):
            raise InputError("lock","Every package needs a name and a version.")
        targets = []
        for i,(e,g) in enumerate(entries):
            # Keep the index within the submitted production or development list.
            field = "packages" if g=="Production" else "packages-dev"
            pos = i if g=="Production" else i-len(data["packages"])
            n,v = e["name"].lower(),e["version"]
            src = e.get("source") if isinstance(e.get("source"),dict) else {}
            repo = repository(src.get("url"))
            # Registry lookup does not require a source field or a local allowlist.
            public = bool(NAME.fullmatch(n) and not e.get("private"))
            valid = len(v)<=128 and (VERSION.fullmatch(v) or branch_name(v))
            distribution = e.get("dist") if isinstance(e.get("dist"),dict) else {}
            ref = str(src.get("reference") or distribution.get("reference") or "")
            relation = ("Direct" if n in req else "Not directly named") if manifest else "Unknown"
            context = "No composer.json supplied."
            if manifest:
                context = "No matching explicit GitHub VCS entry found in composer.json."
                if repo and repo in declared:
                    context = f"The project configuration (composer.json) explicitly lists github.com/{repo} as a dependency source. This provides configuration context for the repository selection; it does not establish approval or code safety."
                elif not repo:
                    context = "Source repository unavailable or unsupported for configuration comparison."
            dist = e.get("dist")
            url = dist.get("url") if isinstance(dist, dict) else None
            # Reuse the same ZIP/tar archive parser used by the comparison rules.
            archive = record(src,distribution,"Project context")["download"]
            if repo and archive.get("repository"):
                same_repository = repo == archive["repository"]
                context += (" Archive address names the same repository." if same_repository else
                            " Review the archive address: it names a different repository from the lockfile source.")
                if SHA.fullmatch(ref) and archive.get("kind")=="commit":
                    context += (" Archive address selects the locked commit." if ref.lower() == archive["selector"]
                                else " Archive address selects a different commit.")
            else:
                context += " Download origin could not be compared."
            # Preserve local identifiers for skipped targets and explain why collection stopped.
            targets.append(Target(name=n,version=v,
                lock_record=record(src,dist if isinstance(dist,dict) else {},f"{field}[{pos}]"),
                group=g,relation=relation,project_context=context,repo=repo if public else "",
                locked=ref if public and SHA.fullmatch(ref) else "",
                reason=("Public lookup skipped: this entry has an application-specific private marker." if e.get("private") else "Public lookup skipped: package name does not match the supported vendor/package format." if not NAME.fullmatch(n)
                        else "Public lookup excluded.") if not public else
                    f"Public lookup skipped: version {v!r} is not supported by COMPOSIGHT. Use a supported exact version or development branch; version ranges are not investigation targets." if not valid else ""))
        return targets

# Preserve the old parser import while exposing the paper-aligned service name.
LockfileParser=InputParser

def expand(body, name, wanted):
    records = body.get("packages",{}).get(name,[])
    current, matches = {}, []
    for item in records:
        if body.get("minified") != "composer/2.0":
            current = {}
        for k,v in item.items():
            if v=="__unset":
                current.pop(k,None)
            else:
                current[k]=v
        if (current.get("version")==wanted if branch_name(wanted) else version(current.get("version",""))==version(wanted)):
            matches.append(current.copy())
    if len(matches)!=1:
        raise ValueError("Multiple releases match this version." if matches else "Exact release not found on Packagist.")
    return matches[0]

class SourceError(Exception):
    pass

class Collector:
    def __init__(self, client):
        self.client = client
        self.limited = set()
        self.pool = asyncio.Semaphore(4)

    async def get(self, url):
        # Source collectors share one cache, request pool and rate-limit state.
        if getattr(self,"_transport",None) is not None:
            return await self._transport.get(url)
        domain = url.split("/")[2]
        if domain in self.limited:
            raise SourceError("Rate limit reached. Try again later.")
        previous = await asyncio.to_thread(query,"SELECT body,etag,fetched_at FROM response_cache WHERE cache_key=?",(url,),True)
        headers = {"If-None-Match":previous[1]} if previous and previous[1] else {}
        try:
            async with self.pool:
                response = await self.client.get(url,headers=headers)
            if response.status_code==429 or (response.status_code==403 and
                (response.headers.get("x-ratelimit-remaining")=="0" or response.headers.get("retry-after"))):
                self.limited.add(domain)
                raise SourceError("Rate limit reached. Try again later.")
            if response.status_code==403:
                raise SourceError("Access denied for this record.")
            if response.status_code==404:
                raise SourceError("Record not found.")
            checked = now()
            if response.status_code==304 and previous:
                await asyncio.to_thread(query,"UPDATE response_cache SET checked_at=? WHERE cache_key=?",(checked,url))
                return json.loads(previous[0]),dict(cache="Revalidated",fetched=previous[2],checked=checked)
            response.raise_for_status()
            body = response.json()
            if not isinstance(body,dict):
                raise SourceError("Unexpected response format.")
            await asyncio.to_thread(query,"INSERT OR REPLACE INTO response_cache VALUES(?,?,?,?,?)",
                  (url,response.text,response.headers.get("etag"),checked,checked))
            return body,dict(cache="Fresh",fetched=checked,checked=checked)
        except httpx.TimeoutException:
            raise SourceError("The request timed out.") from None
        except (httpx.HTTPError,ValueError):
            raise SourceError("Public source unavailable. Check the connection.") from None

    async def github(self, repo, release):
        # Preserve the previous transport interface for existing integrations.
        return await GitHubCollector(self).collect(repo,release)

def observation(source,url="",raw="",reason="",commit=None,**info):
    value = raw if commit is None else commit
    return dict(source=source,url=url,raw=raw if SHA.fullmatch(raw) else "",
                commit=value.lower() if SHA.fullmatch(value) else "",reason=reason or ("" if SHA.fullmatch(value) else "No complete commit reference."),
                checked=info.pop("checked",now()),**info)

# Compatibility entry point for existing tests and integrations.
def classify(t,evidence):
    return ResultClassifier.classify(t,evidence)


class PackagistCollector(Collector):
    """Collect version metadata using the shared public-request transport."""
    def __init__(self,transport):
        # Reuse authentication, caching and concurrency rather than creating a second client.
        self._transport=transport

    async def collect(self,t,sample=False):
        # Return the same registry observation and context used by the original workflow.
        collector=self
        evidence=[]
        # Packagist publishes development records separately from stable releases.
        suffix = "~dev" if branch_name(t.version) else ""
        url = f"https://repo.packagist.org/p2/{t.name}{suffix}.json"
        repo = ""
        release_version = t.version
        distribution = {}
        try:
            if sample:
                release=json.loads((ROOT/"samples/psr-log.json").read_text())
                url="https://packagist.org/packages/psr/log.json"
                info={"cache":"Saved sample"}
            else:
                data,info=await collector.get(url)
                release=expand(data,t.name,t.version)
            src=release.get("source") or {}
            repo=repository(src.get("url"))
            release_version = release["version"]
            # Keep the registry's own repository and distribution even when the lock uses a fork.
            distribution = release.get("dist") or {}
            reference = str(src.get("reference") or distribution.get("reference") or "")
            reference_repo=repo if src.get("reference") else EvidenceNormalizer.record({},distribution,"Registry download")["download"].get("repository")
            evidence.append(observation("Packagist",url,reference,reference_field="source.reference" if src.get("reference") else "dist.reference",tag=release["version"],repository=reference_repo,
                support_source=repository((release.get("support") or {}).get("source")),
                record=record(src,distribution,"Packagist "+t.name+" "+t.version),
                dist={k:distribution.get(k) for k in ("type","url","reference","shasum")}, **info))
        except (SourceError,ValueError) as exc:
            evidence.append(observation("Packagist",url,reason=str(exc)))
        except (AttributeError,KeyError,TypeError):
            repo=""
            evidence.append(observation("Packagist",url,reason="Unexpected registry record."))
        return evidence[0],repo,release_version,distribution

class GitHubCollector(Collector):
    """Resolve GitHub tags and branches using the shared transport."""
    def __init__(self,transport):
        # Delegate requests so all repository candidates share rate-limit state.
        self._transport=transport

    async def resolve_download(self, download):
        from urllib.parse import quote
        repo,selector=download["repository"],download["selector"]
        kind=download["kind"]
        base=f"https://api.github.com/repos/{repo}/"
        if kind=="commit":
            return dict(commit=selector,url="",checked=now(),basis="Full commit in URL; existence not queried.")
        # Exact selector: no package-version aliases are substituted here.
        routes=(["git/ref/tags/"] if kind=="tag" else ["git/ref/heads/"] if kind=="branch" else ["git/ref/tags/","git/ref/heads/"])
        matches=[]
        for route in routes:
            url=base+route+quote(selector,safe="/")
            try:
                data,info=await self.get(url)
            except SourceError as exc:
                if str(exc)=="Record not found.":
                    continue
                raise
            obj=data["object"]
            chain=[]
            for _ in range(6):
                if not SHA.fullmatch(obj["sha"]):
                    raise SourceError("Invalid Git object identifier.")
                if obj["type"]=="commit":
                    matches.append(dict(commit=obj["sha"].lower(),url=url,checked=info.get("checked",now()),chain=chain,basis="Exact distribution selector resolved through GitHub."))
                    break
                if obj["type"]!="tag":
                    raise SourceError("Selector does not resolve to a commit.")
                tag_url=base+"git/tags/"+obj["sha"]
                data,tag_info=await self.get(tag_url)
                chain.append(dict(url=tag_url,**tag_info))
                obj=data["object"]
            else:
                raise SourceError("Tag resolution depth exceeded.")
        if len(matches)>1:
            raise SourceError("Ambiguous selector: both a tag and branch exist.")
        if not matches:
            raise SourceError("Distribution selector not found.")
        return matches[0]

    async def collect(self, repo, release):
        # Query a development branch directly; its current head can differ from the lock.
        branch = branch_name(release)
        if branch:
            url = f"https://api.github.com/repos/{repo}/git/ref/heads/{branch}"
            record, info = await self.get(url)
            return observation("GitHub", url, record["object"]["sha"], repository=repo,branch=branch, **info)
        base = f"https://api.github.com/repos/{repo}/git/"
        for label in dict.fromkeys((release,version(release),"v"+version(release))):
            url = base+"ref/tags/"+label
            try:
                data,info = await self.get(url)
            except SourceError as exc:
                if str(exc)=="Record not found.":
                    continue
                raise
            obj = data["object"]
            original = obj["sha"]
            chain = []
            for _ in range(6):
                if not SHA.fullmatch(obj["sha"]):
                    raise SourceError("Invalid Git object identifier.")
                if obj["type"]=="commit":
                    return observation("GitHub",url,original,commit=obj["sha"],tag=label,chain=chain,**info)
                if obj["type"]!="tag":
                    break
                tag_url = base+"tags/"+obj["sha"]
                data,tag_info = await self.get(tag_url)
                chain.append(dict(url=tag_url,sha=obj["sha"],**tag_info))
                obj = data["object"]
            raise SourceError("Tag does not resolve to a supported commit.")
        raise SourceError("No matching release tag found.")


class VerificationEngine:
    """Coordinate metadata rules and supported artifact verification."""
    def __init__(self,normalizer=None,classifier=None):
        # Inject processing services while keeping existing rules and result schemas.
        self.normalizer=normalizer or EvidenceNormalizer()
        self.classifier=classifier or ResultClassifier()

    async def verify(self,t, collector, sample=False):
        if t.reason:
            return self.classifier.classify(t,[])
        evidence = []
        if t.group!="Single":
            reference_field = "source.reference" if t.lock_record.get("raw",{}).get("source",{}).get("reference") else "dist.reference"
            evidence.append(observation("Lockfile",raw=t.locked,cache="Local",reference_field=reference_field,
                repository=(t.lock_record.get("source_repository") or t.repo) if reference_field=="source.reference" else t.lock_record.get("download",{}).get("repository")))
        # Delegate registry-specific collection without changing its evidence fields.
        registry_observation,repo,release_version,distribution=await PackagistCollector(collector).collect(t,sample)
        evidence.append(registry_observation)
        if not sample:
            # Collect each distinct upstream independently so one unavailable fork cannot hide the other.
            registry_download = self.normalizer.record({},distribution,"Registry download").get("download",{})
            locked_download = t.lock_record.get("download",{})
            repositories = (repo,t.repo,locked_download.get("repository"),registry_download.get("repository"))
            github_repositories=list(dict.fromkeys(filter(None,repositories)))
            for github_repo in github_repositories:
                # Qualify observations when more than one repository is investigated.
                source_label="GitHub" if len(github_repositories)==1 else f"GitHub ({github_repo})"
                try:
                    item = await collector.github(github_repo,release_version if github_repo==repo else t.version)
                    item["repository"] = github_repo
                    item["source"] = source_label
                    evidence.append(item)
                except (SourceError,KeyError,TypeError,AttributeError) as exc:
                    evidence.append(observation(source_label,f"https://github.com/{github_repo}/tags",repository=github_repo,
                        reason=str(exc) if isinstance(exc,SourceError) else "Unexpected tag record."))
            if not any(repositories):
                evidence.append(observation("GitHub",reason="No supported GitHub repository was identified in the available source or download fields."))
        # Look up distinct repository identities before classifying references.
        # Same slug needs no extra request; IDs can establish rename/redirect identity.
        identities = {}
        identity_errors = {}
        if not sample and len(github_repositories)>1:
            async def identify(slug):
                try:
                    data,info=await collector.get(f"https://api.github.com/repos/{slug}")
                    if not isinstance(data,dict) or not isinstance(data.get("id"),int) or isinstance(data.get("id"),bool):
                        raise SourceError("Repository ID unavailable.")
                    identities[slug]=(data,info)
                except (SourceError,AttributeError,KeyError,TypeError) as exc:
                    identity_errors[slug]=str(exc)
            await asyncio.gather(*(identify(slug) for slug in github_repositories))
        for obs in evidence:
            slug=obs.get("repository")
            if slug in identities:
                data,info=identities[slug]
                obs.update(repository_id=data["id"],repository_identity_url=f"https://api.github.com/repos/{slug}",
                    repository_identity_checked=info.get("checked",now()),canonical_repository=data.get("full_name",""))
            elif slug in identity_errors:
                obs["repository_identity_reason"]=identity_errors[slug]
        distribution_records=[t.lock_record,registry_observation.get("record",{})]
        resolved={}
        for rec in distribution_records:
            download=rec.get("download",{})
            if not download.get("repository"):
                continue
            key=(download["repository"],download["kind"],download["selector"])
            if key not in resolved:
                try:
                    if sample and download["kind"]!="commit":
                        raise SourceError("Saved sample: selector lookup not performed.")
                    resolved[key]=await GitHubCollector(collector).resolve_download(download)
                except (SourceError,KeyError,TypeError,AttributeError) as exc:
                    resolved[key]=dict(reason=str(exc),checked=now())
            download["resolution"]=resolved[key]
            download["repository_id"]=identities.get(download["repository"],({},))[0].get("id")
        for obs in evidence:
            if obs.get("repository_id") is not None:
                obs["repository_identity_basis"]="GitHub repository ID"
            elif obs.get("repository_identity_reason"):
                obs["repository_identity_basis"]="Repository ID lookup failed; recorded name used where comparable."
            else:
                obs["repository_identity_basis"]="Normalized repository name; no additional ID request needed."
        result = self.classifier.classify(t,evidence)
        # Only compare public relationships for distinct sources allowed by this scan.
        if not sample and repo and t.repo and repo != t.repo:
            try:
                if repo not in identities or t.repo not in identities:
                    raise SourceError("Repository identity lookup incomplete. "+" ".join(identity_errors.values()))
                public_record,local_record=identities[repo],identities[t.repo]
                upstream, alternative = public_record[0], local_record[0]
                if upstream.get("id") and alternative.get("parent",{}).get("id")==upstream["id"]:
                    relation = "GitHub lists the locked repository as a direct fork of the Packagist repository."
                elif upstream.get("id") and upstream["id"]==alternative.get("id"):
                    relation = "Both names resolve to the same GitHub repository ID."
                else:
                    relation = "GitHub metadata did not confirm a direct fork of the Packagist repository."
                result["relationship"] = dict(reason=relation, checked=now(), upstream=repo, selected=t.repo,
                    parent=alternative.get("parent",{}).get("full_name"), registry_id=upstream.get("id"), selected_id=alternative.get("id"))
            except (SourceError,AttributeError) as exc:
                result["relationship"] = dict(reason="Relationship lookup incomplete. "+str(exc),checked=now(),upstream=repo,selected=t.repo)
        # A branch tip mismatch alone gives no evidence of a moved release tag.
        if branch_name(t.version) and result["references"]=="Branch differs":
            result.update(references="Branch differs", explanation="Development references differ at the recorded times. Branch history was not checked.")
        return result

    @staticmethod
    def verify_artifact(data, raw, identity, issuer, expected, filename="", build_repo="", build_commit="", digest_value="", file_size=None):
        # Git hexadecimal identifiers are case-insensitive in supported records.
        build_commit=(build_commit or "").strip().lower()
        # Accept a streaming SHA-256 for large files while retaining byte-based callers.
        digest=digest_value or hashlib.sha256(data).hexdigest()
        proof=dict(digest=digest,digest_status=("Digest match" if expected==digest else "Digest mismatch") if expected else "Observed only",
                   expected=expected,status="Unavailable",reason="No signed bundle supplied.")
        # Bind every outcome to the locally submitted bytes and the caller's expectations.
        proof.update(filename=filename,artifact_type=filename.rpartition(".")[2].lower() if "." in filename else "unknown",
                     size=file_size if file_size is not None else len(data),expected_repository=build_repo,expected_commit=build_commit)
        steps=proof["steps"]={}
        def step(key,label,expected):
            steps[key]=dict(label=label,status="Not evaluated",expected=expected,observed="")
        def mark(key,passed,observed):
            steps[key].update(status="Verified" if passed else "Failed",observed=observed)
        step("signature","Signature and signer policy","Exact identity and issuer" if identity else "GitHub Actions for "+build_repo if build_repo else "")
        step("subject","Signed SHA-256",digest)
        step("profile","Build statement","in-toto v1 / SLSA v1 / GitHub Actions workflow v1")
        step("repository","Source repository",build_repo)
        step("commit","Source commit",build_commit)
        if expected:
            proof["expected_source"]="User input"
        if not raw:
            return proof
        from sigstore.models import Bundle
        from sigstore.verify import Verifier, policy
        from sigstore.errors import VerificationError
        try:
            bundle_document=json.loads(raw)
            bundle=Bundle.from_json(raw)
            dsse="dsseEnvelope" in bundle_document
        except Exception:
            raise HTTPException(422,"Invalid or unsupported Sigstore bundle.") from None
        proof["policy"]="Exact signer and issuer supplied locally. Identity redacted." if identity else "GitHub Actions signer repository and issuer compared with the recorded source; no workflow approval asserted."
        proof["bundle"]=bundle_document
        try:
            verifier=Verifier.production(offline=True)
            if identity:
                rules=policy.Identity(identity=identity,issuer=issuer)
            elif build_repo:
                # The recorded source is an expectation, not independent team approval.
                rules=policy.AllOf([policy.GitHubWorkflowRepository(build_repo), policy.OIDCIssuer("https://token.actions.githubusercontent.com")])
            else:
                return {**proof,"reason":"An expected signer or GitHub source repository is required."}
            if dsse:
                typ,payload=verifier.verify_dsse(bundle,rules)
                # Preserve signature success when a later artifact/source condition cannot pass.
                proof["signature_status"]="Verified"
                mark("signature",True,"Signed statement and identity accepted")
                if typ!="application/vnd.in-toto+json":
                    return {**proof,"reason":"Unsupported signed statement type."}
                statement=json.loads(payload)
                proof["statement"]=statement
                subjects=[s.get("digest",{}).get("sha256","").lower() for s in statement["subject"]]
                if not subjects or not any(subjects):
                    return {**proof,"status":"Indeterminate","reason":"No SHA-256 subject in the signed statement."}
                mark("subject",digest in subjects,", ".join(filter(None,subjects)))
                if digest not in subjects:
                    return {**proof,"status":"Failed","reason":"The statement signature passed, but its SHA-256 does not match the selected file."}
                definition=statement.get("predicate",{}).get("buildDefinition",{})
                profile=[statement.get("_type"),statement.get("predicateType"),definition.get("buildType")]
                supported=profile==["https://in-toto.io/Statement/v1","https://slsa.dev/provenance/v1","https://actions.github.io/buildtypes/workflow/v1"]
                steps["profile"].update(status="Verified" if supported else "Unsupported",observed=" / ".join(str(v or "Missing") for v in profile))
                if not supported:
                    return {**proof,"reason":"Signature verified. Unsupported provenance statement or build profile."}
                workflow=definition["externalParameters"]["workflow"]
                actual=repository(workflow["repository"])
                steps["repository"]["observed"]=workflow["repository"]
                if not build_repo:
                    return {**proof,"status":"Indeterminate","reason":"No expected source repository."}
                mark("repository",actual==build_repo,actual or workflow["repository"])
                if actual!=build_repo:
                    return {**proof,"status":"Failed","reason":"The signed repository differs from the expected source."}
                uri="git+"+workflow["repository"]+"@"+workflow["ref"]
                commits=[d.get("digest",{}).get("gitCommit","").lower() for d in definition.get("resolvedDependencies",[]) if d.get("uri")==uri]
                steps["commit"]["observed"]=", ".join(commits)
                if not SHA.fullmatch(build_commit) or len(commits)!=1 or not SHA.fullmatch(commits[0]):
                    return {**proof,"status":"Indeterminate","reason":"A complete expected commit and one signed workflow source commit are required."}
                mark("commit",commits==[build_commit],commits[0])
                if commits!=[build_commit]:
                    return {**proof,"status":"Failed","reason":"The signed source commit differs from the expected commit."}
            else:
                if data is None:
                    from sigstore.verify.verifier import Hashed
                    from sigstore_models.common.v1 import HashAlgorithm
                    data=Hashed(algorithm=HashAlgorithm.SHA2_256,digest=bytes.fromhex(digest))
                verifier.verify_artifact(data,bundle,rules)
                mark("signature",True,"Direct file signature and identity accepted")
                return {**proof,"status":"Signature verified","signature_status":"Verified","reason":"Artifact signature and identity verified. Build provenance was not supplied."}
            proof.update(status="Verified",reason="The signed statement matches this file, the expected source repository and the commit.")
            entries=json.loads(raw).get("verificationMaterial",{}).get("tlogEntries",[])
            if entries and str(entries[0].get("logIndex","")).isdigit():
                proof["log"]="https://search.sigstore.dev/?logIndex="+str(entries[0]["logIndex"])
        except VerificationError as exc:
            if "Ed25519 signatures can only be verified" in str(exc):
                proof.update(status="Indeterminate",reason="This signature requires the full file bytes. Streaming verification does not support this signature type.")
            else:
                mark("signature",False,"Sigstore rejected this signature or identity policy")
                proof.update(signature_status="Failed",status="Failed",reason="The signature, certificate, log proof, identity or artifact did not pass verification.")
        except Exception:
            proof.update(status="Indeterminate",reason="The verifier could not complete this check. Inspect the bundle and local trust data.")
        return proof


class ScanService:
    """Process targets in the same bounded batches for dashboard and CLI."""
    def __init__(self,collector,engine=None):
        # Share the request transport across every target in one scan.
        self.collector=collector
        self.engine=engine or VerificationEngine()

    async def batches(self,targets):
        # Preserve four-target concurrency and original target ordering.
        for offset in range(0,len(targets),4):
            yield await asyncio.gather(*(self.check_target(t) for t in targets[offset:offset+4]))

    async def check_target(self,target):
        # Route each target through the same verification engine.
        return await self.engine.verify(target,self.collector)

    async def run(self,targets):
        # The CLI consumes the same batches without requiring streaming HTTP.
        results=[]
        async for batch in self.batches(targets):
            results.extend(batch)
        return results


async def verify(t,collector,sample=False):
    # Retain the previous public callable for tests and third-party callers.
    return await VerificationEngine().verify(t,collector,sample)
