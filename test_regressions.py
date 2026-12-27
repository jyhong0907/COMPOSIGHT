"""Regression checks: run with python -m unittest discover -s Composight."""
import asyncio
import hashlib
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
import app
import cli
import verification as v
from records import findings, record
from review import summarize, file_labels


class RegressionTests(unittest.TestCase):
    def setUp(self):
        # Isolate cache and report mutations from the user's real scan history.
        self.temp=tempfile.TemporaryDirectory()
        self.old_db=v.DB
        v.DB=Path(self.temp.name)/"test.sqlite3"
        v.setup()

    def tearDown(self):
        v.DB=self.old_db
        self.temp.cleanup()

    def report(self):
        item=v.classify(v.Target.single("test/package","1.0.0"),[])
        return dict(id=123,mode="single",title="Test",started=v.now(),check_files=False,scope="test",items=[item])

    def test_invalid_evidence_json(self):
        # Malformed input must fail before report lookup, with a client error.
        with TestClient(app.app) as client:
            for raw in (b"{",b"\xff",b'{"check":true}'):
                response=client.post("/api/evidence/123/0",content=raw,headers={"x-composight":"1"})
                self.assertEqual(response.status_code,422,response.text)

    def test_uploaded_file_hash_comparison(self):
        # Exercise the upload endpoint with absent, matching and mismatching references.
        app.save(self.report())
        data=b"example uploaded archive bytes"
        digest=hashlib.sha256(data).hexdigest()
        with TestClient(app.app) as client:
            for expected,status in (("","Observed only"),(digest,"Digest match"),("0"*64,"Digest mismatch")):
                headers={"x-composight":"1","x-artifact-size":str(len(data)),"x-artifact-name":"sample.zip","x-expected":expected}
                response=client.post("/api/proof/123/0",headers=headers,content=data)
                self.assertEqual(response.status_code,200,response.text)
                proof=response.json()["items"][0]["proof"]
                self.assertEqual(proof["digest"],digest)
                self.assertEqual(proof["digest_status"],status)

    def test_concurrent_checks_preserve_history(self):
        # Twenty racing updates must retain twenty distinct checked files.
        app.save(self.report())
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda n:app.append_proof(123,0,dict(status="Unavailable",digest=str(n),digest_status="Observed only")),range(20)))
        item=app.load(123)["items"][0]
        self.assertEqual(len(item["previous_proofs"]),19)
        self.assertEqual(len({p["digest"] for p in [item["proof"],*item["previous_proofs"]]}),20)

    def test_versions_tarball_and_checksums(self):
        # Valid exact releases and tarball context share backend normalisation.
        for version in ("1.2.3-a1","1.2.3-b1","1.2.3-pl1","v1.2.3+build.7"):
            v.Target.single("test/package",version)
        source=dict(url="https://github.com/test/package",reference="A"*40)
        dist=dict(url="https://api.github.com/repos/test/package/tarball/"+"a"*40,reference="a"*40,shasum="a"*40)
        raw=json.dumps(dict(packages=[dict(name="test/package",version="1.2.3",source=source,dist=dist)]))
        target=v.LockfileParser.parse(raw)[0]
        self.assertIn("Archive address selects the locked commit",target.project_context)
        left=record(source,dist,"lock")
        right=record(source,{**dist,"shasum":"b"*40},"registry")
        self.assertEqual(findings(left,right)["distribution_shasum"],"Different")
        self.assertEqual(findings(left,right)["distribution_reference"],"Match")
        self.assertNotIn("distribution_shasum",findings(record({}, {},"a"),record({}, {},"b")))

    def test_file_evidence_labels(self):
        # Discovery, signature checking and build verification must remain distinct.
        cases=[
            ({},"Not checked"),
            ({"digest":"a","digest_status":"Observed only"},"Hash calculated; no reference supplied"),
            ({"digest":"a","digest_status":"Digest match"},"Hash matches supplied reference"),
            ({"retrieval_status":"Attestation found"},"Evidence found; not verified"),
            ({"retrieval_status":"No attestation found"},"No match in searched locations"),
            ({"retrieval_status":"Lookup inconclusive"},"Search incomplete"),
            ({"status":"Signature verified"},"Signature verified only"),
            ({"status":"Verified"},"Provenance verified"),
            ({"status":"Verified","digest_status":"Digest mismatch"},"Verification failed")]
        for proof,summary in cases:
            with self.subTest(proof=proof):
                self.assertEqual(file_labels(proof)["summary"],summary)
        result=file_labels(dict(status="Failed",signature_status="Verified"))
        self.assertEqual(result["signature"],"Verified")
        self.assertEqual(result["provenance"],"Conditions not met")

    def test_preview_explains_skips(self):
        # Eligibility is a local plan; it must not require finding an online source first.
        raw=json.dumps(dict(packages=[
            dict(name="company/payroll",version="1.0.0",private=True),
            dict(name="bad name",version="1.0.0"),
            dict(name="test/package",version="^1.0"),
            dict(name="phpstan/phpstan",version="1.12.33")]))
        entries=v.LockfileParser.parse(raw)
        self.assertIn("application-specific private marker",entries[0].reason)
        self.assertIn("vendor/package",entries[1].reason)
        self.assertIn("'^1.0'",entries[2].reason)
        self.assertEqual(entries[3].reason,"")

    def test_processing_services_keep_existing_contracts(self):
        # Both service entry points must preserve input ordering and bounded batches.
        class Engine:
            async def verify(self,target,collector):
                return target.name
        targets=[v.InputParser.from_form(f"test/package{i}","1.0.0") for i in range(5)]
        service=v.ScanService(object(),Engine())
        async def collect_batches():
            return [batch async for batch in service.batches(targets)]
        batches=asyncio.run(collect_batches())
        self.assertEqual([len(batch) for batch in batches],[4,1])
        self.assertEqual(asyncio.run(service.run(targets)),[t.name for t in targets])
        self.assertIs(v.LockfileParser,v.InputParser)
        self.assertIs(app.proof_for,v.VerificationEngine.verify_artifact)

    def test_streaming_endpoint_uses_refactored_services(self):
        # Exercise the real dashboard route, keeping public responses deterministic.
        real_client=httpx.AsyncClient
        commit="a"*40
        def respond(request):
            if request.url.host=="repo.packagist.org":
                return httpx.Response(200,json={"packages":{"test/package":[{"version":"1.0.0",
                    "source":{"url":"https://github.com/test/package","reference":commit},
                    "dist":{"url":"https://api.github.com/repos/test/package/zipball/"+commit,"reference":commit}}]}})
            return httpx.Response(200,json={"object":{"type":"commit","sha":commit}})
        with TestClient(app.app) as client,patch.object(app.httpx,"AsyncClient",side_effect=lambda **kw:real_client(transport=httpx.MockTransport(respond),**kw)):
            response=client.post("/api/scan",headers={"x-composight":"1"},json={"mode":"single","name":"test/package","version":"1.0.0"})
        self.assertEqual(response.status_code,200,response.text)
        report=json.loads(response.text.splitlines()[-1])["report"]
        self.assertEqual(report["items"][0]["references"],"Match")
        self.assertEqual(app.load(report["id"])["items"],report["items"])

    def test_repository_labels_and_failed_lookup(self):
        # Matching upstreams must not conceal a named alternative lookup failure.
        class Collector:
            async def get(self,url):
                return {"packages":{"test/package":[{"version":"1.0.0","source":{"url":"https://github.com/test/upstream","reference":"a"*40}}]}},{}
            async def github(self,repo,version):
                if repo=="test/fork":
                    raise v.SourceError("The request timed out.")
                return v.observation("GitHub",raw="a"*40)
        target=v.Target(name="test/package",version="1.0.0",group="Production",locked="a"*40,
            lock_record=record({},dict(url="https://api.github.com/repos/test/fork/zipball/"+"a"*40),"packages[0]"))
        item=asyncio.run(v.verify(target,Collector()))
        report=self.report();report["items"]=[item];summarize(report)
        self.assertEqual(item["review"]["source"],"Different repository")
        self.assertTrue(any("test/fork" in gap for gap in item["review"]["gaps"]))
        self.assertEqual(len({o["source"] for o in item["evidence"]}),len(item["evidence"]))
        self.assertTrue(any("GitHub (test/upstream) / GitHub (test/fork)"==p["pair"] for p in item["pairs"]))

    def test_cli_exit_codes_and_sarif(self):
        # A clean result, a difference and missing coverage have different pipeline outcomes.
        target=v.Target.single("test/package","1.0.0")
        item=v.classify(target,[v.observation("Packagist",raw="a"*40,repository="test/package"),v.observation("GitHub",raw="a"*40,repository="test/package")])
        source=dict(url="https://github.com/test/package",reference="a"*40)
        dist=dict(url="https://api.github.com/repos/test/package/zipball/"+"a"*40,reference="a"*40)
        item["lock_record"]=record(source,dist,"packages[0]");item["registry_record"]=record(source,dist,"public")
        report=self.report();report["items"]=[item];summarize(report)
        self.assertEqual(cli.exit_status(report),0)
        item["registry_record"]["raw"]["dist"]["reference"]="b"*40;summarize(report)
        self.assertEqual(cli.exit_status(report),1)
        document=cli.sarif(report,Path("test.lock"),1)
        self.assertEqual(document["version"],"2.1.0")
        self.assertEqual(document["runs"][0]["results"][0]["ruleId"],"source-difference")
        item["references"]="Unable to compare";summarize(report)
        self.assertEqual(cli.exit_status(report),2)

    def test_attestation_found_but_commit_unresolved(self):
        # A failed tag query must not be relabelled as a failed attestation lookup.
        real_client=httpx.AsyncClient
        def response(request):
            if "/attestations/" in request.url.path:
                return httpx.Response(200,json={"attestations":[{"bundle":{"dummy":True}}]})
            return httpx.Response(404)
        item=self.report()["items"][0]
        with patch.object(app.httpx,"AsyncClient",side_effect=lambda **kw:real_client(transport=httpx.MockTransport(response),**kw)),patch.object(app,"proof_for",return_value={"status":"Unavailable"}):
            result=asyncio.run(app.discover_uploaded_proof(item,"a"*64,1,"file","","test/package","","",""))
        self.assertEqual(result["retrieval_status"],"Attestation found")
        self.assertIn("Source commit unresolved",[s["status"] for s in result["searches"]])
        self.assertNotIn("Lookup failed",[s["status"] for s in result["searches"]])

    def test_real_bundle_uppercase_commit(self):
        # Verify a previously collected genuine bundle without changing its signed content.
        folder=v.ROOT.parent/"tmp/fyp-validation"
        if not (folder/"phpstan-2.3.6.sigstore.json").exists():
            self.skipTest("Local genuine PHPStan fixture not supplied")
        data=(folder/"phpstan-2.3.6.phar").read_bytes()
        raw=(folder/"phpstan-2.3.6.sigstore.json").read_bytes()
        result=app.proof_for(data,raw,"","","","phpstan.phar","phpstan/phpstan-src","02480D8496B96916602FB7769B219A83E9F2499B")
        self.assertEqual(result["status"],"Verified",result.get("reason"))


if __name__=="__main__":
    unittest.main()
