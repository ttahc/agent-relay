"""Replay two independent internal Dot evaluator reports, not model calls.

Evidence below summarizes actual independent subagent checks performed on Dec 26.
The decision actor is a synthetic fixture, NOT the user's real decision.
"""
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPORTS = [
    ("01-baseline","b1f6145faecf2978505a21b5d5d093afe2b34d077f54610529712abc0b2bfd30",
     {"verdict":"PASS","cost":37,"note":"bolt 5/5 fast; washer 4/4 fast; within stock"}),
    ("03-regression","5ae2fb81d3dad561ecd58d9a41ea72adf8d279b81087e8c79cfeda28bc9fc42c",
     {"verdict":"FAIL","observed_partial_cost":19,"note":"bolt 5/5 economy; washer 3/4 fast; one missing"}),
    ("05-scope-change","4c36b941d6305f2d885d5a9f068d5cd01c69046f466e007395af778cfcf62c52",
     {"verdict":"PASS","cost":14,"note":"bolt 5/5 economy; washer 4/4 economy; overall contract only; not evaluation of challenge scope"}),
]

def digest(value):
    return hashlib.sha256(value).hexdigest()

def run():
    with tempfile.TemporaryDirectory(prefix="relay-external-demo-") as td:
        root = Path(td)
        db = root / "exchange.db"
        def call(*args):
            proc = subprocess.run([sys.executable,"-B",str(ROOT/"exchange.py"),"--db",str(db),*map(str,args)],
                                  capture_output=True,text=True,timeout=30)
            if proc.returncode:
                raise RuntimeError(proc.stderr)
            return json.loads(proc.stdout)
        init=call("init",ROOT/"contract.json","--evaluator","eval-a","--evaluator","eval-b","--decider","fixture-owner")
        task=init["task_sha"]
        refs={}
        for cid, raw_sha, verdict in REPORTS:
            path=ROOT/"fixtures"/(cid+".json")
            assert digest(path.read_bytes()) == raw_sha
            call("submit",cid,"--actor","fixture-worker","--task-sha",task,"--artifact",path)
            refs[cid]=[]
            for actor in ("eval-a","eval-b"):
                # Both independent subagents agreed on the overall contract verdicts.
                # Receiver noted that 05 changes washer as well as bolt against baseline;
                # there is no challenge-scope authorization in this shared fixture.
                evidence=dict(verdict)
                evidence["source"]="independent Dot internal subagent simulation, 2026-12-26"
                if actor=="eval-b" and cid=="05-scope-change":
                    evidence["note"]+="; a bolt-only challenge would be out of scope"
                rid=actor+"-"+cid
                report={"report_id":rid,"evaluator":actor,"task_sha":task,"candidate":cid,
                        "artifact_sha":raw_sha,"evidence":evidence}
                file=root/"envelope.json"; raw=json.dumps(report,indent=2).encode()
                file.write_bytes(raw)
                receipt=call("report","--actor",actor,file)
                received=call("retrieve-report",rid)
                assert base64.b64decode(received["raw_base64"])==raw
                assert received["sha256"]==receipt["report_sha"]==digest(raw)
                refs[cid].append({"id":rid,"sha256":receipt["report_sha"]})
        before=call("status")
        assert before["current_external_decision"] is None
        # Deliberately choose a more expensive PASS fixture. Relay does not rank it.
        cid,raw_sha,_=REPORTS[0]
        decision={"decision_id":"fixture-d1","decider":"fixture-owner","task_sha":task,
                  "candidate":cid,"artifact_sha":raw_sha,"reports":refs[cid],
                  "decision":"ACCEPT","expected_current":None,
                  "note":"Synthetic demonstration: choose baseline regardless of external cost; not Ahc's decision."}
        raw=json.dumps(decision,indent=2).encode()
        file=root/"envelope.json";file.write_bytes(raw)
        call("decision","--actor","fixture-owner",file)
        final=call("status")
        assert final["current_external_decision"]["candidate"]==cid
        received=call("retrieve",cid)
        assert digest(base64.b64decode(received["artifact_base64"]))==raw_sha
        return {"scope":"internal subagent evaluation notes replayed through real local CLI; no external Qoder session",
                "automatic_decision_before_owner":before["current_external_decision"],
                "final":final,"audit":call("audit")}

if __name__=="__main__":
    print(json.dumps(run(),indent=2,sort_keys=True))
