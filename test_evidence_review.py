"""Offline regression tests for saved decisions, trust boundaries and report parity."""
import asyncio
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, AsyncMock
import zipfile
import httpx
from fastapi.testclient import TestClient

import app
import checksums
import cli
import verification as v
from records import record
from review import summarize
from expectations import resolve

SHA="a"*40
PHPSTAN="02480d8496b96916602fb7769b219a83e9f2499b"
FIXTURES=v.ROOT.parent/"tmp/fyp-validation"

def sample():
    repo="test/project"
    src=dict(url="https://github.com/"+repo,reference=SHA)
    dist=dict(url="https://api.github.com/repos/"+repo+"/zipball/"+SHA,reference=SHA)
    rec=record(src,dist,"packages[0]")
    t=v.Target(name=repo,version="1.0.0",group="Production",repo=repo,locked=SHA,lock_record=rec)
    item=v.classify(t,[v.observation("Lockfile",raw=SHA,repository=repo),
                       v.observation("Packagist",raw=SHA,repository=repo,record=rec),
                       v.observation("GitHub",raw=SHA,repository=repo)])
    return dict(id=456,title="Evidence",mode="project",scope="Fixture",started=v.now(),rule=v.RULE,check_files=False,items=[item])

def transport(handler):
    real=httpx.AsyncClient
    return patch.object(httpx,"AsyncClient",side_effect=lambda **kw:real(transport=httpx.MockTransport(handler),**kw))

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db=patch.object(v,"DB",Path(tmp.name)/"test.db")
        db.start()
        self.addCleanup(db.stop)
        v.setup()
        self.report=sample()
        self.item=self.report["items"][0]

    def test_policy_not_selected_by_first_repository_with_evidence(self):
        self.item["evidence"][1]["support_source"]="another/project"
        def respond(request):
            if "/attestations/" in request.url.path:
                entries=[{"bundle":{"dummy":1}}] if "/another/" in request.url.path else []
                return httpx.Response(200,json={"attestations":entries})
            return httpx.Response(404)
        with transport(respond),patch.object(app,"proof_for",wraps=app.proof_for) as verify:
            out=asyncio.run(app.discover_uploaded_proof(self.item,"b"*64,22,"demo.zip","","","","",""))
        self.assertEqual(out["conditions"]["repository_from"],"Lockfile")
        self.assertEqual(verify.call_args.args[6:8],("test/project",SHA))
        self.assertEqual(out["retrieval_status"],"Attestation found")
        self.assertNotEqual(out["status"],"Verified")
        self.assertTrue(any(a["repository"]=="another/project" for a in out["searches"]))

    def test_override_never_inherits_unrelated_commit(self):
        collector=AsyncMock()
        collector.github.return_value={"commit":"b"*40}
        rules=asyncio.run(resolve(self.item,"other/repo","","identity","issuer",collector))
        self.assertEqual(rules["commit"],"b"*40)
        self.assertEqual(rules["signer_from"],"User input")
        self.assertIn("other/repo",rules["commit_from"])
        self.assertNotIn('"identity"',json.dumps(rules))

    def test_missing_policy_does_not_trust_download_location(self):
        item={"name":"unknown/name","registry_record":record({},{"url":"https://api.github.com/repos/test/proj/zipball/"+SHA},"dist")}
        rules=asyncio.run(resolve(item,"","","","",None))
        self.assertEqual(rules["repository"],"")

    def test_zip_member_passes_all_overrides_and_retains_parent(self):
        app.save(self.report)
        data=io.BytesIO()
        with zipfile.ZipFile(data,"w") as archive:
            archive.writestr("path/file.phar",b"member")
        headers={"x-composight":"1","x-artifact-name":"outer.zip"}
        proof=app.proof_for(b"member",b"","","","","path/file.phar")
        with TestClient(app.app) as client,patch.object(app,"discover_uploaded_proof",return_value=proof) as search,transport(lambda r:httpx.Response(404)):
            token=client.post("/api/archive/456/0",headers=headers,content=data.getvalue()).json()["token"]
            options=dict(token=token,member=0,identity="only-this",issuer="trusted",build_repo="owner/repo",build_commit="B"*40)
            response=client.post("/api/archive/456/0/check",headers=headers,json=options)
            self.assertEqual(response.status_code,200,response.text)
            self.assertEqual(search.call_args.args[-4:],("owner/repo","b"*40,"only-this","trusted"))
            item=response.json()["items"][0]
            self.assertEqual(item["review"]["files_checked"],2)
            self.assertEqual(item["proof"]["container"]["digest"],item["previous_proofs"][0]["digest"])
            self.assertEqual(item["previous_proofs"][0]["filename"],"outer.zip")
            options["issuer"]=""
            self.assertEqual(client.post("/api/archive/456/0/check",headers=headers,json=options).status_code,422)

    def test_automatic_archive_named_reference_and_policy(self):
        data=b"fixture archive"
        digest=hashlib.sha256(data).hexdigest()
        def respond(request):
            if "/zipball/" in request.url.path:
                return httpx.Response(302,headers={"location":"https://codeload.github.com/test/project/x"})
            if request.url.host=="codeload.github.com":
                return httpx.Response(200,content=data,headers={"Content-Disposition":"attachment; filename=demo.zip"})
            if "/attestations/" in request.url.path:
                return httpx.Response(200,json={"attestations":[]})
            return httpx.Response(200,json={"assets":[dict(name="demo.zip",digest="sha256:"+digest)]})
        with transport(respond):
            result=asyncio.run(app.retrieve_proof(self.item,{"identity":"user","issuer":"example"}))
        self.assertEqual(result["conditions"]["signer_from"],"User input")
        self.assertEqual(result["conditions"]["commit_from"],"Lockfile source.reference")
        self.assertEqual(result["digest_status"],"Digest match")
        self.assertEqual(result["retrieval_status"],"No attestation found")
        app.store_proof(self.item,result)
        app.save(self.report)
        with TestClient(app.app) as client:
            self.assertEqual(client.post("/api/evidence/456/0",headers={"x-composight":"1"},json={"check":0}).status_code,422)

    def test_distribution_only_does_not_invent_source_agreement(self):
        dist=self.item["registry_record"]["raw"]["dist"]
        rec=record({},dist,"Packagist")
        obs=v.observation("Packagist",raw=SHA,repository="test/project",record=rec,reference_field="dist.reference")
        item=v.classify(v.Target.single("test/project","1.0.0"),[obs,v.observation("GitHub",raw=SHA,repository="test/project")])
        summarize({"items":[item]})
        self.assertEqual(item["review"]["download"],"Partial")
        findings=item["review"]["findings"]
        self.assertFalse(any("Lock" in f["check"] for f in findings))
        self.assertTrue(any(f["check"].endswith("dist.reference") and f["status"]=="Match" for f in findings))
        self.assertTrue(any(f["check"].endswith("source.reference") and f["status"]=="Unable to compare" for f in findings))

    def test_real_signature_and_wrong_file_or_source(self):
        bundle=FIXTURES/"phpstan-2.3.6.sigstore.json"
        if not bundle.exists() or not (FIXTURES/"phpstan-2.3.6.phar").exists():
            self.skipTest("PHPStan fixtures not supplied")
        raw=bundle.read_bytes()
        data=(FIXTURES/"phpstan-2.3.6.phar").read_bytes()
        def check(data,commit=PHPSTAN,repo="phpstan/phpstan-src"):
            return app.proof_for(data,raw,"","","","phpstan.phar",repo,commit)
        self.assertTrue(all(step["status"]=="Verified" for step in check(data)["steps"].values()))
        other=check(data+b"!")
        self.assertEqual(other["signature_status"],"Verified")
        self.assertEqual(other["steps"]["subject"]["status"],"Failed")
        self.assertEqual(other["steps"]["commit"]["status"],"Not evaluated")
        self.assertEqual(check(data,SHA)["steps"]["commit"]["status"],"Failed")
        self.assertEqual(check(data,repo="another/project")["status"],"Failed")

    def test_exact_checksum_and_conflicts(self):
        def run(assets,filename="example.zip"):
            proof=app.proof_for(b"demo",b"","","","",filename)
            with transport(lambda req:httpx.Response(200,json={"assets":assets}) if "/tags/" in req.url.path
                           else httpx.Response(200,text="0"*64+"  example.zip")):
                return asyncio.run(checksums.apply(self.item,proof,app.authenticate_github))
        asset={"name":"example.zip","digest":"sha256:"+hashlib.sha256(b"demo").hexdigest()}
        good=run([asset])
        self.assertEqual(good["digest_status"],"Digest match")
        self.assertEqual(good["expected_source"],"GitHub release asset digest")
        self.assertTrue(good["reference_at"])
        self.assertFalse(run([asset],"composer.phar")["expected"])
        bad=run([asset,dict(id=73,name="SHA256SUMS",size=200)])
        self.assertEqual(bad["checksum_discovery"]["status"],"Conflicting references")
        self.assertFalse(bad["expected"])
        app.store_proof(self.item,bad)
        self.assertEqual(summarize(self.report)["coverage"]["review"],1)

    def test_publisher_hash_does_not_apply_to_source_zip(self):
        item={"name":"composer/composer","version":"2.11.4"}
        def run(name):
            proof=app.proof_for(b"phar",b"","","","",name)
            with transport(lambda r:httpx.Response(200,text=proof["digest"])):
                return asyncio.run(checksums.apply(item,proof,app.authenticate_github))
        self.assertEqual(run("composer.phar")["digest_status"],"Digest match")
        self.assertFalse(run("composer.zip")["expected"])

    def test_timeout_and_partial_match(self):
        self.item["evidence"][-1].update(commit="",reason="GitHub timed out")
        item=summarize(self.report)["items"][0]
        self.assertEqual(item["review"]["source"],"Partial match")
        self.assertIn("Lockfile and Packagist agree",item["review"]["scope"])
        self.assertIn("timed out",item["review"]["scope"])
        self.assertEqual(cli.exit_status(self.report),2)
        with transport(lambda r:httpx.Response(503)):
            result=asyncio.run(checksums.apply(item,app.proof_for(b"x",b"","","","","a.zip"),app.authenticate_github))
        self.assertEqual(result["checksum_discovery"]["status"],"Lookup incomplete")
        self.assertFalse(result["expected"])

    def test_earlier_failure_survives_every_report(self):
        app.store_proof(self.item,app.proof_for(b"one",b"","","","0"*64,"outer.zip"))
        good=app.proof_for(b"two",b"","","","","inner.phar")
        good.update(status="Verified")
        app.store_proof(self.item,good)
        app.store_proof(self.item,good.copy())
        app.save(self.report)
        saved=app.load(456)
        c=saved["coverage"]
        self.assertEqual([c[k] for k in ("review","files_checked","files_review","digest_compared","provenance_verified")],[1,2,1,1,1])
        self.assertEqual(saved["items"][0]["review"]["first_review"],2)
        self.assertEqual(cli.exit_status(saved),1)
        run=cli.sarif(saved,Path("composer.lock"),1)["runs"][0]
        self.assertEqual(run["properties"]["coverage"],c)
        self.assertTrue(any(r["ruleId"]=="file-verification-failed" for r in run["results"]))
        self.assertEqual(app.history()[0]["coverage"],c)
        self.assertEqual(json.loads(app.export(456,"json").body)["coverage"],c)
        self.assertIn(b"Review  1",app.export(456,"md").body)
        with patch.object(app.canvas.Canvas,"drawString",autospec=True) as draw:
            self.assertTrue(app.export(456,"pdf").body.startswith(b"%PDF"))
            self.assertTrue(any("Review  1" in call.args[-1] for call in draw.call_args_list))

