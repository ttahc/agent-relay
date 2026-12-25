"""CLI-level regression tests; no model, network or production Relay DB."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

import arena

ROOT=Path(__file__).resolve().parent
FIX=ROOT/"fixtures"
CLI=ROOT/"arena.py"

class AsyncResultsTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.db=self.root/"task.db"
        self.sha=self.call("init",ROOT/"contract.json")["contract_sha"]

    def call(self,*args,ok=True):
        p=subprocess.run([sys.executable,str(CLI),"--db",str(self.db),*map(str,args)],
                         capture_output=True,text=True,timeout=15)
        self.assertEqual(p.returncode,0 if ok else 2,p.stdout+p.stderr)
        return json.loads(p.stdout if ok else p.stderr)

    def submit(self,cid,file,actor="executor-a",parent=None,scope=None,sha=None,ok=True):
        extras=[] if parent is None else ["--parent",parent,"--scope",scope]
        return self.call("submit",cid,"--actor",actor,"--artifact",file,"--contract-sha",
                         sha or self.sha,*extras,ok=ok)

    def baseline(self):
        self.submit("base",FIX/"01-baseline.json")
        self.assertEqual(self.call("evaluate","base")["status"],"PASS")
        self.assertEqual(self.call("select")["winner"],"base")

    def test_submission_is_not_evaluation(self):
        self.submit("c1",FIX/"01-baseline.json")
        self.assertIsNone(self.call("status")["candidates"][0]["evaluation"])
        self.assertEqual(self.call("select")["status"],"NO_ELIGIBLE_CANDIDATE")

    def test_three_async_candidates(self):
        # Separate CLI processes, different labels, arbitrary arrival order.
        self.submit("missing",FIX/"02-missing.json","worker-2")
        self.submit("valid",FIX/"01-baseline.json","worker-1")
        self.submit("regression",FIX/"03-regression.json","worker-3")
        self.assertEqual(self.call("evaluate","regression")["status"],"FAIL")
        self.assertEqual(self.call("evaluate","valid")["cost"],37)
        self.assertEqual(self.call("evaluate","missing")["status"],"FAIL")
        result=self.call("select")
        self.assertEqual((result["winner"],result["cost"]),("valid",37))
        self.assertNotIn("actor",json.dumps(self.call("status")))

    def test_challenge_preserves_other_accepted_item(self):
        self.baseline()
        self.submit("improve",FIX/"04-challenge.json","worker-2","base","bolt")
        self.assertEqual(self.call("evaluate","improve")["status"],"PASS")
        self.assertEqual(self.call("select"),{"status":"SELECTED","winner":"improve","cost":22})
        audit=self.call("audit")["events"]
        selections=[e["payload"] for e in audit if e["kind"]=="selected"]
        self.assertEqual([x["winner"] for x in selections],["base","improve"])

    def test_cheaper_out_of_scope_rejected(self):
        self.baseline()
        self.submit("bad_scope",FIX/"05-scope-change.json","worker-2","base","bolt")
        g=self.call("evaluate","bad_scope")
        self.assertEqual(g["status"],"FAIL")
        self.assertIn("out-of-scope modification",g["findings"])
        self.assertEqual(self.call("select")["winner"],"base")

    def test_stale_challenge_cannot_promote(self):
        self.baseline()
        self.submit("late",FIX/"06-stale-candidate.json","worker-3","base","washer")
        self.assertEqual(self.call("evaluate","late")["status"],"PASS")
        self.submit("improve",FIX/"04-challenge.json","worker-2","base","bolt")
        self.assertEqual(self.call("evaluate","improve")["status"],"PASS")
        self.assertEqual(self.call("select")["winner"],"improve")
        late=next(x for x in self.call("status")["candidates"] if x["id"]=="late")
        self.assertFalse(late["eligible"])
        self.assertEqual(self.call("select")["winner"],"improve")
        self.assertEqual(self.submit("stale",FIX/"06-stale-candidate.json","worker-3","base","washer",ok=False)["status"],"REJECTED")

    def test_stale_before_evaluation(self):
        self.baseline()
        self.submit("late",FIX/"06-stale-candidate.json","worker-3","base","washer")
        self.submit("improve",FIX/"04-challenge.json","worker-2","base","bolt")
        self.call("evaluate","improve");self.call("select")
        self.assertEqual(self.call("evaluate","late")["status"],"STALE")

    def test_idempotent_and_conflicting_submission(self):
        self.submit("same",FIX/"01-baseline.json")
        self.assertEqual(self.submit("same",FIX/"01-baseline.json")["status"],"ALREADY_SUBMITTED")
        self.submit("same",FIX/"02-missing.json",ok=False)
        count=sum(x["kind"]=="submitted" for x in self.call("audit")["events"])
        self.assertEqual(count,1)

    def test_wrong_revision_rejected(self):
        self.submit("wrong",FIX/"01-baseline.json",sha="0"*64,ok=False)
        self.assertFalse(self.call("status")["candidates"])

    def test_repeated_evaluation_and_selection(self):
        self.baseline()
        self.assertEqual(self.call("evaluate","base")["status"],"PASS")
        self.assertEqual(self.call("select")["status"],"UNCHANGED")
        kinds=[e["kind"] for e in self.call("audit")["events"]]
        self.assertEqual(kinds.count("evaluated"),1)
        self.assertEqual(kinds.count("selected"),1)

    def test_artifact_not_reopened_from_untrusted_source_path(self):
        copy=self.root/"copy.json";copy.write_bytes((FIX/"01-baseline.json").read_bytes())
        self.submit("c",copy)
        copy.write_bytes((FIX/"02-missing.json").read_bytes())
        self.assertEqual(self.call("evaluate","c")["cost"],37)

    def test_integrity_mismatch_rejected(self):
        self.submit("tamper",FIX/"01-baseline.json")
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE candidate SET artifact=? WHERE id='tamper'",(b"{}",))
        self.assertEqual(self.call("evaluate","tamper",ok=False)["status"],"REJECTED")

    def test_stored_score_tampering_cannot_promote(self):
        self.submit("bad",FIX/"02-missing.json")
        self.call("evaluate","bad")
        fake={"status":"PASS","findings":[],"cost":1,"items":{}}
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE candidate SET grade=? WHERE id='bad'",(json.dumps(fake),))
        self.assertEqual(self.call("select",ok=False)["status"],"REJECTED")
        self.assertIsNone(self.call("status")["winner"])

    def test_contract_tampering_rejected(self):
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE task SET contract=? WHERE id=1",(b"{}",))
        self.assertEqual(self.call("status",ok=False)["status"],"REJECTED")

    def test_malformed_or_duplicate_keys_rejected_by_evaluator(self):
        f=self.root/"dup.json"
        f.write_text('{"picks":{"bolt":{"bolt_fast":5},"bolt":{"bolt_economy":5},"washer":{"washer_fast":4}}}')
        self.submit("dup",f)
        self.assertEqual(self.call("evaluate","dup")["status"],"FAIL")

    def test_overdraw_wrong_item_and_boolean_fail(self):
        cases=[
            {"bolt":{"bolt_fast":6},"washer":{"washer_fast":4}},
            {"bolt":{"washer_fast":5},"washer":{"washer_fast":4}},
            {"bolt":{"bolt_fast":True},"washer":{"washer_fast":4}}
        ]
        for i,picks in enumerate(cases):
            f=self.root/f"bad{i}.json";f.write_text(json.dumps({"picks":picks}))
            self.submit(f"bad{i}",f)
            self.assertEqual(self.call("evaluate",f"bad{i}")["status"],"FAIL")

    def test_challenge_no_improvement_fails(self):
        self.baseline()
        self.submit("same",FIX/"01-baseline.json","worker-2","base","bolt")
        self.assertEqual(self.call("evaluate","same")["status"],"FAIL")

    def test_no_overwrite_existing_db(self):
        before=self.call("status")
        self.call("init",ROOT/"contract.json",ok=False)
        self.assertEqual(self.call("status"),before)

    def test_concurrent_duplicate_submits_single_effect(self):
        args=[sys.executable,str(CLI),"--db",str(self.db),"submit","parallel","--actor","same",
              "--artifact",str(FIX/"01-baseline.json"),"--contract-sha",self.sha]
        procs=[subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(2)]
        results=[]
        for p in procs:
            out,err=p.communicate(timeout=15)
            self.assertEqual(p.returncode,0,out+err)
            results.append(json.loads(out)["status"])
        self.assertCountEqual(results,["SUBMITTED","ALREADY_SUBMITTED"])
        self.assertEqual(sum(x["kind"]=="submitted" for x in self.call("audit")["events"]),1)

if __name__=="__main__":
    unittest.main(verbosity=2)
