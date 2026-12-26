#!/usr/bin/env python3
"""Cold handoff research fixture; transport/evidence only, never business grading.
Run python -B cold_handoff.py demo. No network, no production DB, no candidate code.
"""
import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MAX = 2 * 1024 * 1024
A = "01-baseline"
B = "03-regression"
REPORTS = ("eval-a-01-baseline", "eval-b-01-baseline", "eval-a-03-regression")
FILES = {"source.bundle", "contract.json", "artifact.json", "decision.json",
         *("reports/" + rid + ".json" for rid in REPORTS)}
GOAL = "Prepare a follow-up alternative without changing the accepted artifact; obtain a new external review."
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
def read_json(raw):
    def pairs(items):
        d = {}
        for k, v in items:
            if k in d:
                raise ValueError("duplicate JSON key")
            d[k] = v
        return d
    return json.loads(raw, object_pairs_hook=pairs)
def run(args, cwd, commands, checked=True):
    args = [str(x) for x in args]
    env = dict(os.environ)
    for key in list(env):
        if key.startswith("GIT_"):
            del env[key]
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    p = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
    commands.append({"command": args[0].split("/")[-1] + " " + " ".join(args[1:3]),
                     "exit": p.returncode})
    if checked and p.returncode:
        raise RuntimeError(p.stderr.strip())
    return p
def git(repo, commands, *args, checked=True):
    return run(["git", "-c", "core.hooksPath=/dev/null", *args], repo, commands, checked)
def pack(path, manifest, blobs):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, raw in sorted({"manifest.json": encode(manifest), **blobs}.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 26, 0, 0, 0))
            z.writestr(info, raw, compress_type=zipfile.ZIP_DEFLATED)
    return sha(encode(manifest))
def produce(work, out):
    work.mkdir(); out.mkdir()
    commands = []
    repo = work / "repo"; repo.mkdir()
    git(repo, commands, "init", "-q", "-b", "work")
    git(repo, commands, "config", "user.name", "Synthetic Producer")
    git(repo, commands, "config", "user.email", "fixture@example.invalid")
    contract = (ROOT / "contract.json").read_bytes()
    (repo / "contract.json").write_bytes(contract)
    git(repo, commands, "add", "contract.json")
    git(repo, commands, "commit", "-qm", "frozen input")
    base = git(repo, commands, "rev-parse", "HEAD").stdout.strip()
    (repo / "goal.txt").write_text(GOAL + "\n")
    git(repo, commands, "add", "goal.txt")
    git(repo, commands, "commit", "-qm", "handoff goal")
    revision = git(repo, commands, "rev-parse", "HEAD").stdout.strip()
    full = work / "full.bundle"; thin = work / "thin.bundle"; base_bundle = work / "base.bundle"
    git(repo, commands, "bundle", "create", full, "refs/heads/work")
    git(repo, commands, "bundle", "create", thin, "refs/heads/work", "^" + base)
    git(repo, commands, "branch", "base", base)
    git(repo, commands, "bundle", "create", base_bundle, "refs/heads/base")
    (out / "base.bundle").write_bytes(base_bundle.read_bytes())
    producer_commands = len(commands)
    db = work / "exchange.db"
    def exchange(*args):
        return json.loads(run([sys.executable, "-B", ROOT/"exchange.py", "--db", db, *args], work, commands).stdout)
    path = work / "contract.json"; path.write_bytes(contract)
    init = exchange("init", path, "--evaluator", "eval-a", "--evaluator", "eval-b", "--decider", "fixture-owner")
    task_sha = init["task_sha"]
    artifact = (ROOT / "fixtures" / (A+".json")).read_bytes()
    bad = (ROOT / "fixtures" / (B+".json")).read_bytes()
    ordinary = {"source.bundle": full.read_bytes(), "contract.json": contract, "artifact.json": artifact}
    for cid, raw in ((A, artifact), (B, bad)):
        f = work/"artifact.json"; f.write_bytes(raw)
        exchange("submit", cid, "--actor", "fixture-worker", "--task-sha", task_sha, "--artifact", f)
    refs = []
    for rid in REPORTS:
        cid = A if rid.endswith(A) else B
        report = {"report_id": rid, "evaluator": rid[:6], "task_sha": task_sha,
                  "candidate": cid, "artifact_sha": sha(artifact if cid == A else bad),
                  "evidence": {"verdict": "PASS" if cid == A else "FAIL",
                               "source": "replay of previous independent synthetic inventory checks"}}
        raw = encode(report); name = "reports/"+rid+".json"
        ordinary[name] = raw
        f = work/"envelope.json"; f.write_bytes(raw)
        receipt = exchange("report", "--actor", report["evaluator"], f)
        assert receipt["report_sha"] == sha(raw)
        if cid == A:
            refs.append({"id": rid, "sha256": sha(raw)})
    decision = {"decision_id": "fixture-d1", "decider": "fixture-owner", "task_sha": task_sha,
                "candidate": A, "artifact_sha": sha(artifact), "reports": refs,
                "decision": "ACCEPT", "expected_current": None, "note": "Synthetic owner decision, not Ahc."}
    ordinary["decision.json"] = encode(decision)
    f = work/"decision.json"; f.write_bytes(ordinary["decision.json"])
    exchange("decision", "--actor", "fixture-owner", f)
    status = exchange("status")
    audit = exchange("audit")
    assert status["current_external_decision"] == decision
    # The cutoff pointer is pinned independently by the simulated trusted sender.
    manifest = {"version": 1, "base": base, "revision": revision, "task_sha": task_sha,
                "policy": init["policy"], "candidate": A, "submitter": "fixture-worker", "artifact_sha": sha(artifact),
                "selected": {"id": "fixture-d1", "sha256": sha(ordinary["decision.json"])},
                "cutoff_event": audit["events"][-1]["seq"], "remaining_goal": GOAL,
                "files": {name: sha(raw) for name, raw in ordinary.items()}}
    # Ordinary baseline is the original file set plus the same frozen manifest and Git bundle.
    anchors = {"ordinary": pack(out/"ordinary.zip", manifest, ordinary)}
    export_start=len(commands)
    relay = {"source.bundle": full.read_bytes()}
    c=exchange("retrieve-contract")
    relay["contract.json"]=base64.b64decode(c["contract_base64"], validate=True)
    d=exchange("retrieve", A)
    relay["artifact.json"]=base64.b64decode(d["artifact_base64"], validate=True)
    dec=exchange("retrieve-decision", "fixture-d1")
    relay["decision.json"]=base64.b64decode(dec["raw_base64"], validate=True)
    for rid in REPORTS:
        r=exchange("retrieve-report", rid)
        relay["reports/"+rid+".json"]=base64.b64decode(r["raw_base64"], validate=True)
    export_processes=len(commands)-export_start
    assert relay == ordinary
    anchors["relay"] = pack(out/"relay.zip", manifest, relay)
    assert (out/"ordinary.zip").read_bytes() == (out/"relay.zip").read_bytes()
    # Negative controls: honest missing payload, thin prerequisite, wrong evidence, partial archive.
    path_manifest={**manifest,"producer_path_hint":str(work/"artifact.json")}
    anchors["local-path-only"] = pack(out/"local-path-only.zip", path_manifest, {})
    # Same manifest, no access to producer's original location; README reports it is gone.
    thin_files = {**relay, "source.bundle": thin.read_bytes()}
    thin_manifest = {**manifest, "files": {k:sha(v) for k,v in thin_files.items()}}
    anchors["thin"] = pack(out/"thin.zip", thin_manifest, thin_files)
    corrupt={**relay,"artifact.json": bad}
    anchors["corrupt-artifact"] = pack(out/"corrupt-artifact.zip", manifest, corrupt)
    for case, rid in (("unrelated-missing", REPORTS[2]), ("cited-missing", REPORTS[0])):
        blobs = dict(relay); del blobs["reports/"+rid+".json"]
        anchors[case] = pack(out/(case+".zip"), manifest, blobs)
    # Even internally consistent byte hashes are insufficient if an external report is about another artifact.
    for case, override in (("wrong-artifact", {"artifact_sha":sha(bad)}),
                           ("wrong-evaluator", {"evaluator":"not-authorized"})):
        blobs=dict(relay); n="reports/"+REPORTS[0]+".json"
        r=read_json(blobs[n]); r.update(override); blobs[n]=encode(r)
        dec=read_json(blobs["decision.json"]); dec["reports"][0]["sha256"]=sha(blobs[n])
        blobs["decision.json"]=encode(dec)
        m={**manifest,"selected":{"id":"fixture-d1","sha256":sha(blobs["decision.json"])},
           "files":{k:sha(v) for k,v in blobs.items()}}
        anchors[case]=pack(out/(case+".zip"),m,blobs)
    (out/"anchors.json").write_bytes(encode(anchors))
    return {"base":base,"revision":revision,"task_sha":task_sha,"artifact_sha":sha(artifact),
            "cutoff_event":manifest["cutoff_event"],"ordinary_and_relay_identical_zip":True,
            "manifest_sha":anchors["ordinary"],"producer_git_processes":producer_commands,
            "relay_export_cli_processes":export_processes,
            "producer_processes":len(commands),
            "source_location":"synthetic producer directory (removed before receiver starts)"}
def receive(package, anchor, clean, prerequisite=None):
    clean.mkdir()
    commands=[]
    started=time.perf_counter()
    result={"archive_complete":False,"source":"UNAVAILABLE","artifact":"UNAVAILABLE",
            "external_acceptance":"UNVERIFIED","continuation":"BLOCKED","diagnostics":[]}
    try:
        with zipfile.ZipFile(package) as z:
            names=z.namelist()
            if len(names)!=len(set(names)) or set(names)-({"manifest.json"}|FILES):
                raise ValueError("unexpected/duplicate archive path")
            if any(i.file_size>MAX for i in z.infolist()) or sum(i.file_size for i in z.infolist())>MAX:
                raise ValueError("archive size limit")
            mraw=z.read("manifest.json")
            if sha(mraw)!=anchor:
                raise ValueError("cutoff manifest digest mismatch")
            m=read_json(mraw)
            if m["version"] != 1 or set(m["files"])!=FILES or m["cutoff_event"]<1:
                raise ValueError("incomplete cutoff manifest shape")
            blobs={}
            for n,want in m["files"].items():
                if n not in names:
                    result["diagnostics"].append("missing:"+n)
                else:
                    raw=z.read(n)
                    if sha(raw)!=want:
                        result["diagnostics"].append("bad-hash:"+n)
                    else:
                        blobs[n]=raw
            result["archive_complete"]=set(blobs)==FILES
            if "producer_path_hint" in m:
                result["diagnostics"].append("producer-local path hint is not retrievable payload; never dereferenced")
        # Separate physical acquisition from proof of prior acceptance.
        if "artifact.json" in blobs and sha(blobs["artifact.json"])==m["artifact_sha"]:
            (clean/"artifact.json").write_bytes(blobs["artifact.json"])
            result["artifact"]="ACQUIRED"
            result["artifact_sha"]=sha((clean/"artifact.json").read_bytes())
        if "source.bundle" in blobs:
            repo=clean/"repo"; repo.mkdir()
            bundle=clean/"source.bundle"; bundle.write_bytes(blobs["source.bundle"])
            git(repo, commands, "init", "-q")
            if prerequisite:
                git(repo, commands, "fetch", prerequisite, "refs/heads/base:refs/heads/base")
            verify=git(repo, commands, "bundle", "verify", bundle, checked=False)
            if verify.returncode:
                result["source"]="PREREQUISITE_MISSING_OR_INVALID"
                result["diagnostics"].append(verify.stderr.strip().splitlines()[-1])
            else:
                git(repo, commands, "fetch", bundle, "refs/heads/work:refs/heads/work")
                rev=git(repo, commands, "rev-parse", "refs/heads/work").stdout.strip()
                ancestry=git(repo, commands, "merge-base", "--is-ancestor", m["base"], rev, checked=False)
                contract_at_rev=git(repo,commands,"show",rev+":contract.json",checked=False)
                goal_at_rev=git(repo,commands,"show",rev+":goal.txt",checked=False)
                if (rev==m["revision"] and ancestry.returncode==0 and contract_at_rev.returncode==0
                  and sha(contract_at_rev.stdout.encode())==m["policy"]["contract_sha"]
                  and goal_at_rev.returncode==0 and goal_at_rev.stdout==m["remaining_goal"]+"\n"):
                    result["source"]="VERIFIED"
                    result["revision"]=rev
                else:
                    result["source"]="VERSION_OR_CONTRACT_MISMATCH"
        # Verify only selected evidence for a scoped historical decision; never rank.
        if result["artifact"]=="ACQUIRED":
            try:
                policy=m["policy"]
                if sha(encode(policy))!=m["task_sha"] or sha(blobs["contract.json"])!=policy["contract_sha"]:
                    raise ValueError("task/contract mismatch")
                raw=blobs["decision.json"]; d=read_json(raw)
                if (sha(raw)!=m["selected"]["sha256"] or d["decision_id"]!=m["selected"]["id"]
                  or d["decider"]!=policy["decider"] or d["task_sha"]!=m["task_sha"]
                  or d["candidate"]!=m["candidate"] or d["artifact_sha"]!=m["artifact_sha"]
                  or d["decision"]!="ACCEPT" or not d["reports"]):
                    raise ValueError("selected decision binding mismatch")
                seen=set()
                for ref in d["reports"]:
                    rid=ref["id"]
                    if rid in seen:
                        raise ValueError("duplicate decision reference")
                    seen.add(rid)
                    raw=blobs["reports/"+rid+".json"]; r=read_json(raw)
                    if (sha(raw)!=ref["sha256"] or r["report_id"]!=rid or r["task_sha"]!=m["task_sha"]
                      or r["candidate"]!=m["candidate"] or r["artifact_sha"]!=m["artifact_sha"]
                      or r["evaluator"] not in policy["evaluators"] or r["evaluator"]==m["submitter"]):
                        raise ValueError("referenced report binding mismatch")
                result["external_acceptance"]="VERIFIED_AT_SNAPSHOT"
                result["decision_id"]=d["decision_id"]
                result["cutoff_event"]=m["cutoff_event"]
            except (KeyError,TypeError,ValueError) as e:
                result["diagnostics"].append("selected-evidence:"+str(e))
        if result["source"]=="VERIFIED" and result["external_acceptance"]=="VERIFIED_AT_SNAPSHOT":
            result["continuation"]="READY_AT_SNAPSHOT"
            result["remaining_goal"]=m["remaining_goal"]
    except (ValueError,KeyError,TypeError,OSError,zipfile.BadZipFile,RuntimeError) as e:
        result["diagnostics"].append(str(e))
    result["git_processes"]=len(commands)
    result["git_commands"]=commands
    result["elapsed_ms"]=round((time.perf_counter()-started)*1000,3)
    return result
def demo():
    with tempfile.TemporaryDirectory(prefix="relay-cold-") as td:
        root=Path(td); work=root/"offline-producer"; out=root/"handoff"; clean=root/"receivers"; clean.mkdir()
        p=run([sys.executable,"-B",Path(__file__).resolve(),"produce",work,out],root,[])
        producer=json.loads(p.stdout)
        anchors=read_json((out/"anchors.json").read_bytes())
        shutil.rmtree(work)
        assert not work.exists()
        receiver_tools=root/"receiver-tools"; receiver_tools.mkdir()
        receiver=receiver_tools/"cold_handoff.py"; shutil.copyfile(Path(__file__).resolve(),receiver)
        assert not (receiver_tools/"fixtures").exists()
        observations={}
        for name in [*anchors,"thin-with-base","bad-cutoff"]:
            bundle="thin" if name=="thin-with-base" else "relay" if name=="bad-cutoff" else name
            arg=[sys.executable,"-B",receiver,"receive",out/(bundle+".zip"),
                 ("0"*64 if name=="bad-cutoff" else anchors[bundle]),clean/name]
            if name=="thin-with-base":arg.extend(["--prerequisite",out/"base.bundle"])
            p=run(arg,root,[])
            observations[name]=json.loads(p.stdout)
        expect={
            "ordinary":(True,"VERIFIED","ACQUIRED","VERIFIED_AT_SNAPSHOT","READY_AT_SNAPSHOT"),
            "relay":(True,"VERIFIED","ACQUIRED","VERIFIED_AT_SNAPSHOT","READY_AT_SNAPSHOT"),
            "local-path-only":(False,"UNAVAILABLE","UNAVAILABLE","UNVERIFIED","BLOCKED"),
            "thin":(True,"PREREQUISITE_MISSING_OR_INVALID","ACQUIRED","VERIFIED_AT_SNAPSHOT","BLOCKED"),
            "thin-with-base":(True,"VERIFIED","ACQUIRED","VERIFIED_AT_SNAPSHOT","READY_AT_SNAPSHOT"),
            "corrupt-artifact":(False,"VERIFIED","UNAVAILABLE","UNVERIFIED","BLOCKED"),
            "unrelated-missing":(False,"VERIFIED","ACQUIRED","VERIFIED_AT_SNAPSHOT","READY_AT_SNAPSHOT"),
            "cited-missing":(False,"VERIFIED","ACQUIRED","UNVERIFIED","BLOCKED"),
            "wrong-artifact":(True,"VERIFIED","ACQUIRED","UNVERIFIED","BLOCKED"),
            "wrong-evaluator":(True,"VERIFIED","ACQUIRED","UNVERIFIED","BLOCKED"),
            "bad-cutoff":(False,"UNAVAILABLE","UNAVAILABLE","UNVERIFIED","BLOCKED")}
        fields=("archive_complete","source","artifact","external_acceptance","continuation")
        tests={name:tuple(observations[name][k] for k in fields)==values for name,values in expect.items()}
        return {"producer":producer,"producer_deleted_before_receive":not work.exists(),
                "observations":observations,"checks":tests,"passed":sum(tests.values()),"total":len(tests)}
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="cmd",required=True)
    p=sub.add_parser("produce"); p.add_argument("work",type=Path);p.add_argument("out",type=Path)
    p=sub.add_parser("receive");p.add_argument("package",type=Path);p.add_argument("anchor");p.add_argument("clean",type=Path)
    p.add_argument("--prerequisite",type=Path)
    sub.add_parser("demo")
    a=parser.parse_args()
    result=produce(a.work,a.out) if a.cmd=="produce" else receive(a.package,a.anchor,a.clean,a.prerequisite) if a.cmd=="receive" else demo()
    print(json.dumps(result,indent=2,sort_keys=True))
    raise SystemExit(0 if a.cmd!="demo" or all(result["checks"].values()) else 1)
