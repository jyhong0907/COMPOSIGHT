"""Retrieve exact-file SHA-256 references from explicit publisher locations."""
import re
from urllib.parse import quote, urlsplit
import httpx

async def discover(item,filename,digest,authenticate):
    # Only publisher-specific endpoints and matching release-asset names define candidates.
    searches=[]
    references=[]
    async with httpx.AsyncClient(timeout=15,event_hooks={'request':[authenticate]}) as client:
        async def fetch(url,depth=0):
            if depth>3:
                searches.append(dict(url=url,outcome='Lookup incomplete',reason='Redirect limit'))
                return b''
            # Bound untrusted response sizes and do not follow arbitrary redirects.
            try:
                async with client.stream('GET',url,headers={'Accept':'application/octet-stream'} if '/releases/assets/' in url else {}) as response:
                    if response.status_code==404:
                        searches.append(dict(url=url,outcome='No record'))
                        return b''
                    if response.status_code in (301,302,303,307,308):
                        target=response.headers.get('location','')
                        parsed=urlsplit(target)
                        if parsed.scheme=='https' and parsed.hostname in ('release-assets.githubusercontent.com','objects.githubusercontent.com') and not parsed.username and not parsed.password and parsed.port in (None,443):
                            return await fetch(target,depth+1)
                        raise ValueError('Unsupported checksum redirect')
                    response.raise_for_status()
                    raw=bytearray()
                    async for chunk in response.aiter_bytes():
                        raw.extend(chunk)
                        if len(raw)>1024*1024:
                            raise ValueError('Checksum response exceeds 1 MB')
                searches.append(dict(url=url,outcome='Retrieved'))
                return bytes(raw)
            except (httpx.HTTPError,ValueError) as exc:
                searches.append(dict(url=url,outcome='Lookup incomplete',reason=str(exc)[:160]))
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
        repos=[]
        for record in (item.get('lock_record',{}),item.get('registry_record',{})):
            repos.extend([record.get('source_repository'),record.get('download',{}).get('repository')])
        for observation in item.get('evidence',[]):
            repos.extend([observation.get('repository'),observation.get('support_source')])
        if '/' in filename or '\\' in filename or filename in ('','GitHub archive'):
            return dict(searches=searches,references=references,status='No applicable reference found')
        for repo in list(dict.fromkeys(r for r in repos if r))[:6]:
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
                    for checksum in checksum_assets[:6] if exact else []:
                        asset_id=checksum.get('id')
                        if type(asset_id) is not int or checksum.get('size',1048577)>1048576:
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
    status='Reference found' if len(values)==1 else 'Conflicting references' if values else 'Lookup incomplete' if any(s['outcome']=='Lookup incomplete' for s in searches) else 'No applicable reference found'
    return dict(searches=searches,references=references,status=status)

async def apply(item,proof,authenticate):
    # Retain the provenance of comparisons and never replace an explicitly supplied reference.
    found=await discover(item,proof.get('filename',''),proof['digest'],authenticate)
    proof['checksum_discovery']=found
    values={ref['value'] for ref in found['references']}
    if not proof.get('expected') and len(values)==1:
        proof['expected']=next(iter(values))
        proof['digest_status']='Digest match' if proof['digest']==proof['expected'] else 'Digest mismatch'
        proof['expected_source']='Automatically retrieved publisher reference'
    return proof
