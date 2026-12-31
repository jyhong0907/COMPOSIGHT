"""Normalise recorded GitHub identities without contacting uploaded URLs."""
import re
from urllib.parse import urlsplit, unquote

COMMIT = re.compile(r"[0-9a-fA-F]{40}")
SLUG = r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"

class EvidenceNormalizer:
    """Prepare comparable identities and distribution components without network access."""

    @staticmethod
    def github_repository(value):
        # Accept common clone spellings and reject traversal segments.
        match = re.fullmatch(r"(?:https?://github\.com/|git@github\.com:|ssh://git@github\.com/)("+SLUG+r")/?", str(value), re.I)
        if match:
            slug = match[1].lower().removesuffix(".git")
            if all(part not in ("", ".", "..") for part in slug.split("/")):
                return slug
        return ""

    @staticmethod
    def record(source, dist, path):
        # Retain only fields used by rules, alongside the input location.
        raw = {"source": {k:source.get(k) for k in ("url","reference","type")},
               "dist": {k:dist.get(k) for k in ("url","reference","type","shasum")}}
        download = {"host":None,"repository":None,"selector":None,"kind":"unknown"}
        try:
            url = urlsplit(dist.get("url") or "")
            download["host"] = url.hostname
            # Interpret only known HTTPS archive endpoints without ambiguous overrides.
            if url.scheme == "https" and url.netloc.lower()=="api.github.com" and not url.query and not url.fragment:
                match = re.fullmatch(r"/repos/("+SLUG+r")/(zipball|tarball)/([\w.-]+)",url.path)
                if match and github_repository("https://github.com/"+match[1]):
                    selector = match[3]
                    commit = bool(COMMIT.fullmatch(selector))
                    download.update(repository=match[1].lower(),selector=selector.lower() if commit else selector,
                                    kind="commit" if commit else "named ref",archive=match[2])
            if url.scheme == "https" and url.netloc.lower()=="github.com" and not url.query and not url.fragment:
                match = re.fullmatch(r"/("+SLUG+r")/archive/(.+?)(\.tar\.gz|\.zip)",url.path)
                if match and github_repository("https://github.com/"+match[1]):
                    selector=unquote(match[2])
                    kind="named ref"
                    for prefix,label in (("refs/tags/","tag"),("refs/heads/","branch")):
                        if selector.startswith(prefix):
                            selector=selector[len(prefix):]
                            kind=label
                            break
                    if selector and all(x not in ("", ".", "..") for x in selector.split("/")):
                        if COMMIT.fullmatch(selector):
                            selector,kind=selector.lower(),"commit"
                        download.update(repository=match[1].lower(),selector=selector,kind=kind,
                                        archive="zipball" if match[3]==".zip" else "tarball")
            download["reason"] = "" if download.get("repository") else ("Distribution URL missing." if not dist.get("url") else "Unsupported or ambiguous distribution URL.")
        except (ValueError,TypeError,AttributeError):
            pass  # Keep malformed or unsupported download addresses as unknown evidence.
        return dict(path=path,raw=raw,source_repository=github_repository(source.get("url")),download=download)

    @staticmethod
    def compare(left,right):
        # Missing values cannot establish agreement.
        if not left or not right:
            return "Unable to compare"
        # Hexadecimal commit/checksum spelling does not change its identity.
        if isinstance(left,str) and isinstance(right,str) and COMMIT.fullmatch(left) and COMMIT.fullmatch(right):
            left,right=left.lower(),right.lower()
        return "Match" if left==right else "Different"

    @staticmethod
    def findings(lock, registry):
        # Compare the recorded source, the distribution destination, and the lock's internal consistency.
        a,b = lock.get("download",{}),registry.get("download",{})
        destination = ["repository","archive","kind","selector"]
        def target(item):
            # Unknown URL formats do not participate in destination comparison.
            return tuple(item.get(key) for key in destination) if item.get("repository") else None
        result = dict(source_repository=compare(lock.get("source_repository"),registry.get("source_repository")),
                    distribution_target=compare(target(a),target(b)),
                    distribution_reference=compare(*(x.get("raw",{}).get("dist",{}).get("reference") for x in (lock,registry))),
                    lock_download_repository=compare(lock.get("source_repository"),a.get("repository")))
        # This compares published metadata; it does not verify a downloaded file's bytes.
        checksums=[x.get("raw",{}).get("dist",{}).get("shasum") for x in (lock,registry)]
        if any(checksums):
            result["distribution_shasum"]=compare(*checksums)
        return result

# Compatibility functions preserve callers and saved-report interpretation.
def github_repository(value):
    return EvidenceNormalizer.github_repository(value)

def record(source,dist,path):
    return EvidenceNormalizer.record(source,dist,path)

def compare(left,right):
    return EvidenceNormalizer.compare(left,right)

def findings(lock,registry):
    return EvidenceNormalizer.findings(lock,registry)
