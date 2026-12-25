"""Reproduce one asynchronous comparison + challenge using prepared artifacts."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parent

def run_demo():
    with tempfile.TemporaryDirectory(prefix="relay-async-demo-") as temp:
        db=Path(temp)/"demo.db"
        def call(*args):
            p=subprocess.run([sys.executable,str(ROOT/"arena.py"),"--db",str(db),*map(str,args)],
                             capture_output=True,text=True,check=True,timeout=15)
            return json.loads(p.stdout)
        contract=call("init",ROOT/"contract.json")
        sha=contract["contract_sha"]
        def submit(cid,fixture,actor,parent=None,scope=None):
            options=[] if parent is None else ["--parent",parent,"--scope",scope]
            return call("submit",cid,"--actor",actor,"--artifact",ROOT/"fixtures"/fixture,
                        "--contract-sha",sha,*options)
        # Distinct actors do not run together or communicate. The scorer uses no actor name.
        submit("b","02-missing.json","platform-2")
        submit("a","01-baseline.json","platform-1")
        submit("c","03-regression.json","platform-3")
        first=[call("evaluate",i) for i in ("c","b","a")]
        picked=call("select")
        submit("old","06-stale-candidate.json","platform-3","a","washer")
        submit("scope_violation","05-scope-change.json","platform-2","a","bolt")
        submit("challenge","04-challenge.json","platform-4","a","bolt")
        later=[call("evaluate",i) for i in ("scope_violation","old","challenge")]
        chosen=call("select")
        final=call("status")
        unchanged=call("select")
        assert [x["status"] for x in first]==["FAIL","FAIL","PASS"]
        assert picked=={"status":"SELECTED","winner":"a","cost":37}
        assert [x["status"] for x in later]==["FAIL","PASS","PASS"]
        assert chosen=={"status":"SELECTED","winner":"challenge","cost":22}
        assert unchanged=={"status":"UNCHANGED","winner":"challenge","cost":22}
        assert not next(x for x in final["candidates"] if x["id"]=="old")["eligible"]
        return {"scope":"prebuilt synthetic inventory artifacts; no models, real platform or production ledger",
                "python":sys.version.split()[0],"contract":contract,"first_evaluations":first,
                "baseline_selection":picked,"challenge_evaluations":later,"new_selection":chosen,
                "final":final,"repeat_selection":unchanged,"audit":call("audit")["events"]}

if __name__=="__main__":
    print(json.dumps(run_demo(),ensure_ascii=False,indent=2))
