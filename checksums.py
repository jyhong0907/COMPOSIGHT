"""Retrieve exact-file SHA-256 references from explicit publisher locations."""
import re
from verification import now
from expectations import source_records
from urllib.parse import quote, urlsplit
import httpx

async def discover(item,filename,digest,authenticate):
    # Only publisher-specific endpoints and matching release-asset names define candidates.
    searches=[]
    started=now()
    references=[]
    async with httpx.AsyncClient(timeout=15,event_hooks={'request':[authenticate]}) as client:
        async def fetch(url,depth=0,original=None):
            original=original or url
            if depth>3:
                searches.append(dict(url=original,outcome='Lookup incomplete',reason='Redirect limit'))
                return b''
            # Bound untrusted response sizes and do not follow arbitrary redirects.
            try:
                async with client.stream('GET',url,headers={'Accept':'application/octet-stream'} if '/releases/assets/' in url else {}) as response:
                    if response.status_code==404:
                        searches.append(dict(url=original,outcome='No record'))
                        return b''
                    if response.status_code in (301,302,303,307,308):
                        target=response.headers.get('location','')
                        parsed=urlsplit(target)
                        if parsed.scheme=='https' and parsed.hostname in ('release-assets.githubusercontent.com','objects.githubusercontent.com') and not parsed.username and not parsed.password and parsed.port in (None,443):
                            return await fetch(target,depth+1,original)
                        raise ValueError('Unsupported checksum redirect')
                    response.raise_for_status()
                    raw=bytearray()
                    async for chunk in response.aiter_bytes():
                        raw.extend(chunk)
                        if len(raw)>1024*1024:
                            raise ValueError('Checksum response exceeds 1 MB')
                searches.append(dict(url=original,outcome='Retrieved'))
                return bytes(raw)
            except (httpx.HTTPError,ValueError) as exc:
                searches.append(dict(url=original,outcome='Lookup incomplete',reason=type(exc).__name__ if isinstance(exc,httpx.HTTPError) else str(exc)[:160]))
                return b''
        # Composer publishes a version-specific PHAR checksum independently of the uploaded bytes.
        version=item['version'].removeprefix('v')
        if item['name']=='composer/composer' and filename in ('composer.phar','composer-'+version+'.phar') and re.fullmatch(r'\d+\.\d+\.\d+',version):
            url=f'https://getcomposer.org/download/{version}/composer.phar.sha256sum'
            text=(await fetch(url)).decode('utf8',errors='replace').strip()
            match=re.fullmatch(r'([a-fA-F0-9]{64})(?:\s+\*?composer\.phar)?',text)
            if match:
                references.append(dict(value=match[1].lower(),url=url,basis='Publisher version-specific checksum',filename=filename))
        # GitHub publishes release-asset digests. Require an exact asset filename and release.
        repos=list(dict.fromkeys(r for r,_,_ in source_records(item)))
        if item.get("name")=="phpstan/phpstan":
            repos.extend(["phpstan/phpstan","phpstan/phpstan-src"])
        if "/" in filename or chr(92) in filename or filename in ("","GitHub archive"):
            return dict(searches=searches,references=references,status="No applicable reference found",
                        checked_at=started,reason="A generated source archive has no named release asset to match.")
        for repo in dict.fromkeys(repos):
            for tag in dict.fromkeys((item['version'],version,'v'+version)):
                import json
                url=f'https://api.github.com/repos/{repo}/releases/tags/{quote(tag,safe="")}'
                raw=await fetch(url)
                if not raw:
                    continue
                try:
                    release=json.loads(raw)
                    # Read named checksum manifests only for an exact release asset in this release.
                    assets=release.get('assets',[])
                    exact=any(a.get('name')==filename for a in assets)
                    checksum_assets=[a for a in assets if a.get('name') in (filename+'.sha256',filename+'.sha256sum','SHA256SUMS','SHA256SUMS.txt','checksums.txt','sha256sums.txt')]
                    if exact and len(checksum_assets)>6:
                        searches.append(dict(url=url,outcome="Lookup incomplete",reason="Attachment limit reached"))
                    for checksum in checksum_assets[:6] if exact else []:
                        asset_id=checksum.get('id')
                        if type(asset_id) is not int or checksum.get('size',1048577)>1048576:
                            searches.append(dict(url=url,outcome='Lookup incomplete',reason='Checksum attachment unavailable or too large'))
                            continue
                        location=f'https://api.github.com/repos/{repo}/releases/assets/{asset_id}'
                        content=(await fetch(location)).decode('utf8',errors='replace')
                        for line in content.splitlines():
                            match=re.fullmatch(r'([a-fA-F0-9]{64})\s+\*?(.+)',line.strip())
                            single=re.fullmatch(r'[a-fA-F0-9]{64}',line.strip())
                            value=match[1] if match and match[2]==filename else single[0] if single and checksum.get('name') in (filename+'.sha256',filename+'.sha256sum') else None
                            if value:
                                references.append(dict(value=value.lower(),url=location,basis='Release checksum attachment',filename=filename,repository=repo))
                    for asset in assets:
                        value=asset.get('digest') or ''
                        if asset.get('name')==filename and re.fullmatch('sha256:[a-fA-F0-9]{64}',value):
                            references.append(dict(value=value[7:].lower(),url=url,basis='GitHub release asset digest',filename=filename,repository=repo))
                except (ValueError,AttributeError,TypeError):
                    searches.append(dict(url=url,outcome='Unsupported response'))
                break
    values={ref['value'] for ref in references}
    incomplete=any(s["outcome"] in ("Lookup incomplete","Unsupported response") for s in searches)
    status='Reference found'  if len(values)==1 else 'Conflicting references' if values else 'Lookup incomplete' if incomplete else 'No applicable reference found'
    return dict(searches=searches,references=references,status=status,partial=incomplete,checked_at=now())

async def apply(item,proof,authenticate):
    # Retain the provenance of comparisons and never replace an explicitly supplied reference.
    if proof.get("expected"):
        proof.setdefault("expected_source","User input")
        proof.setdefault("reference_at",now())
        return proof
    filename=proof.get("filename","").split("/")[-1]
    found=await discover(item,filename,proof["digest"],authenticate)
    proof["checksum_discovery"]=found
    found.setdefault("checked_at",now())
    refs=found["references"]
    for ref in refs:
        ref.setdefault("checked_at",found["checked_at"])
    values={ref["value"] for ref in refs}
    if len(values)>1:
        found["status"]="Conflicting references"
    elif len(values)==1:
        baseline=proof.get("expected_repository") or next((repo for repo,_,_ in source_records(item)),"")
        if baseline and not any(not r.get("repository") or r["repository"]==baseline or
                        (item["name"]=="phpstan/phpstan" and baseline=="phpstan/phpstan-src" and r["repository"]=="phpstan/phpstan")
                        for r in refs):
            found.update(status="Reference from another repository",reason="No reference from the expected repository. No comparison performed.",partial=True)
            return proof
        proof["expected"]=next(iter(values))
        proof["digest_status"]="Digest match" if proof["digest"]==proof["expected"] else "Digest mismatch"
        proof["expected_source"]=" + ".join(dict.fromkeys(r["basis"] for r in refs))
        proof["reference_at"]=found["checked_at"]
    return proof
