"""CLI regression for externally supplied evidence and decisions."""
import base64
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONTRACT = (ROOT / "contract.json").read_bytes()
A = (ROOT / "fixtures/01-baseline.json").read_bytes()
B = (ROOT / "fixtures/05-scope-change.json").read_bytes()
F = (ROOT / "fixtures/03-regression.json").read_bytes()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

class ExchangeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="exchange-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "exchange.db"
        self.c = self.root / "contract.json"; self.c.write_bytes(CONTRACT)
        self.initial = self.init()
        self.task = self.initial["task_sha"]

    def call(self, *args, fail=False, db=None):
        proc = subprocess.run([sys.executable, "-B", str(ROOT / "exchange.py"),
                               "--db", str(db or self.db), *map(str,args)], capture_output=True,
                              text=True, timeout=20)
        self.assertEqual(proc.returncode, 2 if fail else 0, proc.stderr)
        return json.loads(proc.stderr if fail else proc.stdout)

    def init(self, db=None):
        return self.call("init", self.c, "--evaluator", "eval-a", "--evaluator", "eval-b",
                         "--decider", "owner", db=db)

    def submit(self, cid, raw, actor="worker", task=None, fail=False, db=None):
        path = self.root / "upload"; path.write_bytes(raw)
        return self.call("submit", cid, "--actor", actor, "--artifact", path,
                         "--task-sha", task or self.task, fail=fail, db=db)

    def report(self, cid="A", raw=A, rid="r1", evaluator="eval-a", evidence=None, **overrides):
        return {"report_id": rid, "evaluator": evaluator, "task_sha": self.task,
                "candidate": cid, "artifact_sha": sha(raw),
                "evidence": evidence if evidence is not None else {"verdict":"PASS","cost":37}, **overrides}

    def send(self, kind, envelope, actor, fail=False, db=None):
        raw = envelope if isinstance(envelope,bytes) else json.dumps(envelope, ensure_ascii=True, indent=2).encode()
        path = self.root / "envelope"; path.write_bytes(raw)
        return self.call(kind, "--actor", actor, path, fail=fail, db=db), raw

    def accepted(self, cid="A", raw=A, rid="r1", report_sha=None, did="d1", expected=None, **overrides):
        return {"decision_id":did,"decider":"owner","task_sha":self.task,"candidate":cid,
                "artifact_sha":sha(raw),"reports":[{"id":rid,"sha256":report_sha}],
                "decision":"ACCEPT","expected_current":expected,"note":"synthetic external decision",**overrides}

    def setup_a(self):
        self.submit("A", A)
        r, raw = self.send("report", self.report(), "eval-a")
        return r["report_sha"], raw

    def test_receipt_and_report_do_not_accept_and_no_select_command(self):
        self.setup_a()
        s = self.call("status")
        self.assertIsNone(s["current_external_decision"])
        self.assertEqual(s["deliveries"][0]["state"],"RECEIVED")
        self.assertNotIn("winner",s)
        proc = subprocess.run([sys.executable, "-B", str(ROOT/"exchange.py"),
                               "--db", str(self.db), "select"],capture_output=True,text=True)
        self.assertNotEqual(proc.returncode,0)

    def test_external_decider_not_cost_ranking(self):
        a_sha,_=self.setup_a()
        self.submit("B",B)
        self.send("report",self.report("B",B,"r2",evidence={"verdict":"PASS","cost":14}),"eval-a")
        self.send("decision", self.accepted(report_sha=a_sha), "owner")
        self.assertEqual(self.call("status")["current_external_decision"]["candidate"],"A")

    def test_conflicting_reports_retained_and_not_interpreted(self):
        a_sha,_=self.setup_a()
        r,_=self.send("report",self.report("A",A,"r2","eval-b",{"verdict":"FAIL","note":"different external opinion"}),"eval-b")
        d=self.accepted(report_sha=a_sha)
        d["reports"].append({"id":"r2","sha256":r["report_sha"]})
        self.send("decision",d,"owner")
        s=self.call("status")
        self.assertEqual([r["external_report"]["evidence"]["verdict"] for r in s["reports"]],["PASS","FAIL"])
        self.assertEqual(s["current_external_decision"]["decision"],"ACCEPT")

    def test_wrong_actor_and_submission_self_evaluation_rejected(self):
        self.submit("A",A,actor="eval-a")
        self.send("report",self.report(),"eval-a",fail=True)
        self.send("report",self.report(evaluator="unknown"),"unknown",fail=True)
        self.send("report",self.report(evaluator="eval-b"),"eval-a",fail=True)
        self.assertEqual(self.call("status")["reports"],[])

    def test_report_bound_to_exact_task_and_artifact(self):
        self.submit("A",A)
        self.send("report",self.report(artifact_sha=sha(B)),"eval-a",fail=True)
        self.send("report",self.report(task_sha="0"*64),"eval-a",fail=True)

    def test_cross_instance_replay_rejected(self):
        self.submit("A",A)
        second=self.root/"other.db"; init=self.init(second)
        self.assertNotEqual(init["task_sha"],self.task)
        self.submit("A",A,task=init["task_sha"],db=second)
        self.send("report",self.report(),"eval-a",fail=True,db=second)

    def test_decision_needs_authority_exact_report_and_current_version(self):
        a_sha,_=self.setup_a()
        self.submit("B",B)
        b,_=self.send("report",self.report("B",B,"r2"),"eval-a")
        self.send("decision",self.accepted(report_sha=a_sha),"eval-a",fail=True)
        self.send("decision",self.accepted(report_sha=b["report_sha"],rid="r2"),"owner",fail=True)
        self.send("decision",self.accepted(report_sha="0"*64),"owner",fail=True)
        self.send("decision",self.accepted(report_sha=a_sha),"owner")
        self.send("decision",self.accepted("B",B,"r2",b["report_sha"],"d2"),"owner",fail=True)
        self.send("decision",self.accepted("B",B,"r2",b["report_sha"],"d2","d1"),"owner")
        self.assertEqual(self.call("status")["current_external_decision"]["candidate"],"B")

    def test_idempotency_conflicts_and_no_reopen_source(self):
        self.submit("A",A)
        self.assertEqual(self.submit("A",A)["status"],"ALREADY_RECEIVED")
        self.submit("A",B,fail=True)
        r,raw=self.send("report",self.report(),"eval-a")
        self.assertEqual(self.send("report",raw,"eval-a")[0]["status"],"ALREADY_RECORDED")
        self.send("report",self.report(evidence={"verdict":"changed"}),"eval-a",fail=True)
        d=self.accepted(report_sha=r["report_sha"])
        _,raw_d=self.send("decision",d,"owner")
        self.assertEqual(self.send("decision",raw_d,"owner")[0]["status"],"ALREADY_RECORDED")
        # Later local staging writes did not overwrite original durable byte copies.
        got=self.call("retrieve","A")
        self.assertEqual(base64.b64decode(got["artifact_base64"]),A)
        self.assertEqual(got["artifact_sha"],sha(A))
        event=[x["kind"] for x in self.call("audit")["events"]]
        self.assertEqual(event.count("delivery_received"),1)
        self.assertEqual(event.count("external_report_recorded"),1)
        self.assertEqual(event.count("external_decision_recorded"),1)

    def test_byte_retrieval_contract_report_decision(self):
        rsha,raw_r=self.setup_a()
        d=self.accepted(report_sha=rsha)
        _,raw_d=self.send("decision",d,"owner")
        c=self.call("retrieve-contract")
        self.assertEqual(base64.b64decode(c["contract_base64"]),CONTRACT)
        self.assertEqual(c["contract_sha"],sha(CONTRACT))
        for kind,i,raw in (("retrieve-report","r1",raw_r),("retrieve-decision","d1",raw_d)):
            res=self.call(kind,i)
            self.assertEqual(base64.b64decode(res["raw_base64"]),raw)
            self.assertEqual(res["sha256"],sha(raw))

    def test_invalid_numbers_unicode_duplicate_fields_rejected_before_store(self):
        self.submit("A",A)
        r=self.report(evidence={"metric":"PLACEHOLDER"})
        raw=json.dumps(r).encode()
        for literal in (b"1e999",b"NaN",b'"\\ud800"',b'{"same":1,"same":2}'):
            self.send("report",raw.replace(b'"PLACEHOLDER"',literal),"eval-a",fail=True)
        self.assertEqual(self.call("status")["reports"],[])

    def test_tampered_report_cannot_be_retrieved_or_decided(self):
        a_sha,_=self.setup_a()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE report SET raw=? WHERE id='r1'",(b'{}',))
        self.call("retrieve-report","r1",fail=True)
        self.send("decision",self.accepted(report_sha=a_sha),"owner",fail=True)

    def test_decline_does_not_change_current(self):
        a_sha,_=self.setup_a()
        self.send("decision",self.accepted(report_sha=a_sha,decision="DECLINE"),"owner")
        s=self.call("status")
        self.assertIsNone(s["current_external_decision"])
        self.assertEqual(s["decisions"][0]["external_decision"]["decision"],"DECLINE")

if __name__ == "__main__":
    unittest.main()
