"""Deterministic reference-context tests; no public API calls or package execution."""
import asyncio
import unittest
import json
from pathlib import Path
import verification as v
from records import record
from review import summarize


class ReferenceContextTests(unittest.TestCase):
    def observation(self, source, sha="a", repo="test/upstream", identity=None):
        obs=v.observation(source,raw=sha*40 if sha else "",repository=repo)
        if identity is not None:
            obs["repository_id"]=identity
        return obs

    def classify(self, *observations, version="1.0.0"):
        return v.classify(v.Target.single("test/package",version),list(observations))

    def test_stable_match(self):
        item=self.classify(self.observation("Packagist"),self.observation("GitHub"))
        self.assertEqual(item["references"],"Match")
        self.assertEqual(item["pairs"][0]["kind"],"reference_match")

    def test_stable_mismatch(self):
        item=self.classify(self.observation("Packagist"),self.observation("GitHub","b"))
        self.assertEqual(item["references"],"Conflict")
        self.assertEqual(item["pairs"][0]["kind"],"stable_release_mismatch")
        self.assertIn("Cause unknown",item["pairs"][0]["reason"])

    def test_development_difference(self):
        for version in ("dev-main","3.x-dev"):
            with self.subTest(version=version):
                item=self.classify(self.observation("Packagist"),self.observation("GitHub","b"),version=version)
                self.assertEqual(item["references"],"Branch differs")
                self.assertEqual(item["pairs"][0]["kind"],"development_branch_difference")

    def test_development_match(self):
        self.assertEqual(self.classify(self.observation("Packagist"),self.observation("GitHub"),version="dev-main")["references"],"Match")

    def test_different_repositories_even_with_identical_hash(self):
        for sha in ("a","b"):
            item=self.classify(self.observation("Packagist"),self.observation("GitHub",sha,"test/fork"))
            self.assertEqual(item["references"],"Different repository")
            self.assertNotEqual(item["pairs"][0]["kind"],"stable_release_mismatch")

    def test_fork_has_two_internally_matching_groups(self):
        item=self.classify(self.observation("Lockfile","b","test/fork",2),self.observation("GitHub fork","b","test/fork",2),
            self.observation("Packagist",identity=1),self.observation("GitHub upstream",identity=1))
        self.assertEqual(item["references"],"Different repository")
        self.assertEqual(sum(p["outcome"]=="Match" for p in item["pairs"]),2)
        self.assertNotIn("Conflict",{p["outcome"] for p in item["pairs"]})

    def test_renamed_repository_same_id(self):
        item=self.classify(self.observation("Packagist",identity=1),self.observation("GitHub",repo="new/name",identity=1))
        self.assertEqual(item["references"],"Match")
        item=self.classify(self.observation("Packagist",identity=1),self.observation("GitHub","b","new/name",1))
        self.assertEqual(item["references"],"Conflict")

    def test_different_ids_same_recorded_slug(self):
        item=self.classify(self.observation("Packagist",identity=1),self.observation("GitHub",identity=2))
        self.assertEqual(item["references"],"Different repository")

    def test_missing_repository_not_assumed_equal(self):
        item=self.classify(self.observation("Packagist",repo=""),self.observation("GitHub",repo=""))
        self.assertEqual(item["references"],"Unable to compare")

    def test_missing_commit_same_repository(self):
        self.assertEqual(self.classify(self.observation("Packagist"),self.observation("GitHub",sha=""))["references"],"Unable to compare")

    def test_partial_evidence_keeps_gap(self):
        item=self.classify(self.observation("Lockfile"),self.observation("Packagist"),self.observation("GitHub",sha=""))
        self.assertEqual(item["references"],"Match")
        self.assertIn("unavailable",item["explanation"])

    def test_url_normalisation_and_hash_case(self):
        source=dict(url="git@github.com:TEST/Upstream.git",reference="A"*40)
        target=v.Target(name="test/package",version="1.0.0",group="Production",locked="A"*40,lock_record=record(source,{},"lock"))
        item=v.classify(target,[self.observation("Lockfile","A",repo=""),self.observation("GitHub")])
        self.assertEqual(item["references"],"Match")

    def engine(self, renamed=False, fail_identity=False, branch=False, bad_fork=False):
        fork="test/fork";upstream="test/upstream"
        class Transport:
            async def get(self,url):
                if 'repo.packagist.org' in url:
                    return {"packages":{"test/package":[{"version":"dev-main" if branch else "1.0.0",
                        "source":{"url":"https://github.com/"+upstream,"reference":"a"*40}}]}},{}
                if fail_identity:
                    raise v.SourceError("The request timed out.")
                return ({"id":1,"full_name":upstream} if url.endswith(upstream) else
                    {"id":1 if renamed else 2,"full_name":fork,"parent":{"id":1,"full_name":upstream}}),{}
            async def github(self,repo,version):
                sha="a" if renamed or repo==upstream else "c" if bad_fork else "b"
                return v.observation("GitHub",raw=sha*40,repository=repo)
        source=dict(url="https://github.com/"+fork,reference=("a" if renamed else "b")*40)
        target=v.Target(name="test/package",version="dev-main" if branch else "1.0.0",group="Production",repo=fork,
            locked=source["reference"],lock_record=record(source,{},"lock"))
        item=asyncio.run(v.verify(target,Transport()))
        report=dict(items=[item]);summarize(report)
        return item

    def test_engine_direct_fork(self):
        item=self.engine()
        self.assertIn("direct fork",item["relationship"]["reason"])
        self.assertEqual(item["references"],"Different repository")
        self.assertNotIn("Conflict",{p["outcome"] for p in item["pairs"]})
        self.assertTrue(all(e.get("repository_id") for e in item["evidence"]))

    def test_engine_rename_summary(self):
        item=self.engine(renamed=True)
        self.assertEqual(item["references"],"Match")
        self.assertEqual(item["review"]["source"],"Match")
        self.assertEqual(item["checks"]["source_repository"],"Match")

    def test_engine_identity_failure_explained(self):
        item=self.engine(fail_identity=True)
        self.assertEqual(item["references"],"Different repository")
        self.assertIn("incomplete",item["relationship"]["reason"])
        self.assertTrue(any(e.get("repository_identity_reason") for e in item["evidence"]))

    def test_engine_stable_conflict_within_fork_not_hidden(self):
        item=self.engine(bad_fork=True)
        self.assertEqual(item["references"],"Conflict")
        self.assertEqual(item["review"]["source"],"Conflict")

    def test_engine_branch_cross_repository_not_branch_conflict(self):
        item=self.engine(branch=True)
        self.assertEqual(item["references"],"Different repository")
        self.assertNotIn("Branch differs",{p["outcome"] for p in item["pairs"]})

    def test_github_lightweight_and_annotated_tags(self):
        for annotated in (False,True):
            class Transport:
                async def get(self,url):
                    if url.endswith("tags/"+"c"*40):
                        return {"object":{"type":"commit","sha":"a"*40}},{}
                    return {"object":{"type":"tag" if annotated else "commit","sha":("c" if annotated else "a")*40}},{}
            obs=asyncio.run(v.GitHubCollector(Transport()).collect("test/upstream","1.0.0"))
            obs["repository"]="test/upstream"
            item=self.classify(self.observation("Packagist"),obs)
            self.assertEqual(item["references"],"Match")
            self.assertEqual(len(obs["chain"]),int(annotated))

    def test_saved_grav_lockfile_repository_context(self):
        # Real input; remote observations below are controlled, not a live claim.
        root=Path(__file__).parent/"evaluation/real/getgrav--grav"
        targets=v.InputParser.parse((root/"composer.lock").read_text(encoding="utf-8"),
                                   (root/"composer.json").read_text(encoding="utf-8"))
        target=next(t for t in targets if t.name=="twig/twig")
        self.assertEqual(target.repo,"getgrav/twig")
        observations=[self.observation("Lockfile",repo=target.repo),
                      self.observation("GitHub fork",repo=target.repo),
                      self.observation("Packagist","b","twigphp/twig"),
                      self.observation("GitHub upstream","b","twigphp/twig")]
        item=v.classify(target,observations)
        self.assertEqual(item["references"],"Different repository")
        self.assertNotIn("Branch differs",{p["outcome"] for p in item["pairs"]})

    def test_report_and_cli_preserve_classification(self):
        import app,cli
        item=self.engine()
        report=dict(id=1,title="Context test",started=v.now(),scope="Controlled observations",rule=v.RULE,
                    check_files=False,items=[item])
        summarize(report)
        # This fixture deliberately has no distribution metadata: incomplete coverage
        # takes exit-code precedence even though repository differences are reported.
        self.assertEqual(cli.exit_status(report),2)
        sarif=cli.sarif(report,Path("sample.lock"),1)
        self.assertTrue(any(r["ruleId"]=="reference-difference" for r in sarif["runs"][0]["results"]))
        text="\n".join(app.lines(report))
        self.assertIn("different_repository",text)
        self.assertIn("Repository identity",text)
        self.assertIn("https://api.github.com/repos/test/fork",text)
        self.assertIn("different_repository",json.dumps(report))


if __name__ == "__main__":
    unittest.main()
