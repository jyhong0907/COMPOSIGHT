"""Controlled distribution scenarios; all requests use a local fake transport."""
import unittest
from records import record
from verification import GitHubCollector, SourceError

class Transport:
    def __init__(self, objects): self.objects=objects; self.urls=[]
    async def get(self,url):
        self.urls.append(url)
        if url not in self.objects: raise SourceError("Record not found.")
        return self.objects[url], {"checked":"2026-01-01T00:00:00Z"}

class DistributionTests(unittest.IsolatedAsyncioTestCase):
    def test_archive_formats(self):
        for suffix,kind,selector in (("refs/tags/release/v1.zip","tag","release/v1"),("refs/heads/feature/test.tar.gz","branch","feature/test"),("a"*40+".zip","commit","a"*40)):
            d=record({}, {"url":"https://github.com/test/repo/archive/"+suffix},"test")["download"]
            self.assertEqual((d["repository"],d["kind"],d["selector"]),("test/repo",kind,selector))
    def test_unsupported(self):
        for url in ("https://unknown.test/a.zip","https://github.com/test/repo/archive/v1.zip?override=x"):
            self.assertIsNone(record({}, {"url":url},"test")["download"]["repository"])
    async def test_exact_selector_annotated_tag(self):
        base="https://api.github.com/repos/test/repo/"
        t=Transport({base+"git/ref/tags/other-version":{"object":{"type":"tag","sha":"b"*40}},base+"git/tags/"+"b"*40:{"object":{"type":"commit","sha":"c"*40}}})
        result=await GitHubCollector(t).resolve_download({"repository":"test/repo","selector":"other-version","kind":"tag"})
        self.assertEqual(result["commit"],"c"*40)
        self.assertIn("other-version",t.urls[0])
    async def test_ambiguous_selector(self):
        base="https://api.github.com/repos/test/repo/git/ref/"
        t=Transport({base+x+"main":{"object":{"type":"commit","sha":"a"*40}} for x in ("tags/","heads/")})
        with self.assertRaisesRegex(SourceError,"Ambiguous"):
            await GitHubCollector(t).resolve_download({"repository":"test/repo","selector":"main","kind":"named ref"})
    def test_summary_download_conflict_and_repository_boundary(self):
        from verification import Target, classify, observation
        from review import summarize
        for destination,expected in (("test/repo","Different"),("test/fork","Unable to compare")):
            lock=record({"url":"https://github.com/test/repo","reference":"a"*40},{"url":"https://github.com/"+destination+"/archive/refs/tags/other.zip","reference":"a"*40},"packages[0]")
            lock["download"]["resolution"]={"commit":"b"*40,"url":"https://api.github.com/example","checked":"2026-01-01"}
            t=Target(name="test/package",version="1.0.0",group="Production",repo="test/repo",locked="a"*40,lock_record=lock)
            evidence=[observation("Lockfile",raw="a"*40,repository="test/repo"),observation("Packagist",raw="a"*40,repository="test/repo",record=lock)]
            item=classify(t,evidence)
            report=summarize({"items":[item]})
            finding=next(x for x in report["items"][0]["review"]["findings"] if x["check"]=="Lock URL resolved commit / source.reference")
            self.assertEqual(finding["status"],expected)
            if expected=="Different": self.assertEqual(item["review"]["download"],"Different")

    async def test_missing(self):
        with self.assertRaisesRegex(SourceError,"not found"):
            await GitHubCollector(Transport({})).resolve_download({"repository":"test/repo","selector":"gone","kind":"tag"})

if __name__=="__main__": unittest.main()
