"""Inspect ZIP members and retrieve bounded Sigstore release attachments."""
import hashlib
import base64
import json
import zipfile
from urllib.parse import quote, urlsplit

import httpx

ARTIFACT_LIMIT = 500 * 1024**2
BUNDLE_LIMIT = 2 * 1024**2

def bundle_subject_matches(bundle,digest):
    # This is only a discovery filter; cryptographic verification is still required.
    try:
        if "dsseEnvelope" in bundle:
            statement=json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"],validate=True))
            return any(s.get("digest",{}).get("sha256")==digest for s in statement.get("subject",[]))
        value=bundle["messageSignature"]["messageDigest"]
        return value.get("algorithm")=="SHA2_256" and base64.b64decode(value["digest"],validate=True).hex()==digest
    except (KeyError,ValueError,TypeError,AttributeError):
        return False

def zip_entries(path):
    # Read the directory only; selected members are streamed without extracting paths.
    with zipfile.ZipFile(path) as archive:
        entries=archive.infolist()
        if len(entries)>10000:
            raise ValueError("ZIP has more than 10,000 entries.")
        return [dict(index=i,name=e.filename,size=e.file_size,compressed_size=e.compress_size,
                     selectable=not e.is_dir() and not e.flag_bits&1 and e.file_size<=ARTIFACT_LIMIT)
                for i,e in enumerate(entries)]

def member_digest(path,index):
    # Reading to EOF also checks the selected ZIP member's CRC.
    with zipfile.ZipFile(path) as archive:
        entries=archive.infolist()
        if not 0<=index<len(entries):
            raise ValueError("ZIP member not found.")
        entry=entries[index]
        if entry.is_dir() or entry.flag_bits&1 or entry.file_size>ARTIFACT_LIMIT:
            raise ValueError("Choose an unencrypted file up to 500 MB.")
        hasher=hashlib.sha256()
        size=0
        with archive.open(entry) as member:
            while chunk:=member.read(1024*1024):
                size+=len(chunk)
                if size>ARTIFACT_LIMIT:
                    raise ValueError("Uncompressed file exceeds 500 MB.")
                hasher.update(chunk)
        return dict(name=entry.filename,size=size,digest=hasher.hexdigest())

async def release_bundles(client,repo,version):
    # Search exact release tags only. Report partial coverage when attachment limits apply.
    attempts=[]
    bundles=[]
    release=None
    for tag in dict.fromkeys((version,version.removeprefix("v"),"v"+version.removeprefix("v"))):
        endpoint=f"https://api.github.com/repos/{repo}/releases/tags/{quote(tag,safe='')}"
        response=await client.get(endpoint)
        if response.status_code==404:
            continue
        response.raise_for_status()
        release=response.json()
        break
    if release is None:
        return [],[dict(repository=repo,status="No matching release found",location="Release attachments")]
    assets=release.get("assets",[])
    matches=[a for a in assets if str(a.get("name","")).lower().endswith(
        (".sigstore.json",".sigstore.jsonl",".sigstore","intoto.jsonl"))]
    attempts.append(dict(repository=repo,status="Release attachments searched",location=release.get("html_url",""),
                         matching_assets=len(matches),checked_assets=min(len(matches),10)))
    for asset in matches[:10]:
        # Construct the API URL from the selected repository and numeric asset ID.
        asset_id=asset.get("id")
        if not isinstance(asset_id,int) or asset.get("size",BUNDLE_LIMIT+1)>BUNDLE_LIMIT:
            attempts.append(dict(repository=repo,status="Attachment skipped",reason="Invalid identifier or bundle exceeds 2 MB."))
            continue
        url=f"https://api.github.com/repos/{repo}/releases/assets/{asset_id}"
        raw=bytearray()
        for redirect in range(4):
            async with client.stream("GET",url,headers={"Accept":"application/octet-stream"}) as response:
                if response.status_code in (301,302,303,307,308):
                    target=response.headers.get("location","")
                    parsed=urlsplit(target)
                    if parsed.scheme!="https" or parsed.hostname not in (
                        "release-assets.githubusercontent.com","objects.githubusercontent.com","github.com") or parsed.username or parsed.password or parsed.port not in (None,443):
                        raise ValueError("Unsupported release attachment redirect.")
                    url=target
                    continue
                response.raise_for_status()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw)>BUNDLE_LIMIT:
                        raise ValueError("Bundle exceeds 2 MB.")
                break
        if not raw:
            continue
        # Support a single bundle or JSONL with individual bundle/wrapper records.
        try:
            document=json.loads(raw)
            documents=[document]
        except ValueError:
            try:
                documents=[json.loads(line) for line in raw.splitlines() if line.strip()]
            except ValueError:
                attempts.append(dict(repository=repo,status="Unsupported attachment format",location=asset.get("name")))
                continue
        for document in documents[:30]:
            if not isinstance(document,dict):
                continue
            bundle=document.get("bundle",document)
            if isinstance(bundle,dict) and "verificationMaterial" in bundle:
                bundles.append(dict(bundle=bundle,location=asset.get("browser_download_url",""),asset_name=asset.get("name")))
    return bundles,attempts
