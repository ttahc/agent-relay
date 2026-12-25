#!/usr/bin/env python3
"""Scoped asynchronous result-evaluation prototype (not the Relay server).
Only trusted local operators run this CLI. Candidate JSON is data, never code.
Each task has its own local SQLite database; no production ledger is opened.
"""
import argparse
import hashlib
import json
import re
import sqlite3
import sys
from contextlib import contextmanager
from pathlib import Path

PROTOCOL = "relay-async-results/v1"
MAX_BYTES = 262144
ID = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")

class Rejected(ValueError):
    pass

def strict_pairs(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise Rejected("duplicate JSON key: " + k)
        result[k] = v
    return result

def parse(raw):
    if len(raw) > MAX_BYTES:
        raise Rejected("input exceeds size limit")
    def bad_constant(value):
        raise Rejected("non-finite number: " + value)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=strict_pairs,
                          parse_constant=bad_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise Rejected("invalid JSON: " + str(exc)) from exc

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",",":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def read_file(path):
    with Path(path).open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise Rejected("input exceeds size limit")
    return data

def ident(x):
    if not isinstance(x,str) or not ID.fullmatch(x):
        raise Rejected("invalid identifier")
    return x

def exact(obj, keys, label):
    if not isinstance(obj,dict) or set(obj)!=set(keys):
        raise Rejected(label + ": unexpected/missing fields")

def positive(x, label):
    if type(x) is not int or not 0 < x <= 1_000_000:
        raise Rejected(label + ": expected positive bounded integer")
    return x

def contract_from(raw):
    c = parse(raw)
    exact(c, ("protocol","task_id","demand","bins"), "contract")
    if c["protocol"] != PROTOCOL:
        raise Rejected("unsupported protocol")
    ident(c["task_id"])
    if not isinstance(c["demand"],dict) or not c["demand"] or not isinstance(c["bins"],dict) or not c["bins"]:
        raise Rejected("invalid demand or bins")
    for item,n in c["demand"].items():
        ident(item);positive(n, "demand")
    for name,b in c["bins"].items():
        ident(name);exact(b,("item","stock","unit_cost"),"bin")
        if not isinstance(b["item"],str) or b["item"] not in c["demand"]:
            raise Rejected("unknown bin item")
        positive(b["stock"],"stock");positive(b["unit_cost"],"cost")
    return c

def grade(c, raw):
    """Fixture-specific trusted evaluator. No self-reported metrics are used."""
    try:
        a = parse(raw)
        exact(a,("picks",),"artifact")
        picks = a["picks"]
        if not isinstance(picks,dict):
            raise Rejected("picks must be an object")
        exact(picks,c["demand"],"picks items")
        findings=[]; cost=0; item_checks={}
        for item, expected in c["demand"].items():
            line = picks[item]
            if not isinstance(line,dict):
                raise Rejected("item picks must be an object")
            total=0
            for name,qty in line.items():
                if name not in c["bins"] or c["bins"][name]["item"] != item:
                    raise Rejected("unknown or mismatched bin: "+name)
                positive(qty,"pick")
                b = c["bins"][name]
                if qty > b["stock"]:
                    findings.append(item+": stock exceeded")
                total+=qty;cost+=qty*b["unit_cost"]
            if total != expected:
                findings.append(item+": demand not met")
            item_checks[item]={"expected":expected,"observed":total}
        return {"status":"FAIL" if findings else "PASS","findings":findings,
                "cost":cost,"items":item_checks}
    except Rejected as exc:
        return {"status":"FAIL","findings":[str(exc)],"cost":None,"items":{}}

SCHEMA = """
CREATE TABLE task (id INTEGER PRIMARY KEY CHECK(id=1), contract BLOB NOT NULL,
                   contract_sha TEXT NOT NULL, winner TEXT);
CREATE TABLE candidate (id TEXT PRIMARY KEY, actor TEXT NOT NULL, artifact BLOB NOT NULL,
    sha TEXT NOT NULL, contract_sha TEXT NOT NULL, parent TEXT, scope TEXT, grade TEXT);
CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
    payload TEXT NOT NULL);
"""

def emit(db, kind, payload):
    db.execute("INSERT INTO events(kind,payload) VALUES(?,?)",
               (kind,canonical(payload).decode()))

@contextmanager
def open_db(path):
    path = Path(path).resolve()
    if not path.is_file():
        raise Rejected("research database not initialized")
    db=sqlite3.connect(path, timeout=10)
    db.row_factory=sqlite3.Row
    try:
        db.execute("BEGIN IMMEDIATE")
        # Refuse unrelated DBs or version mismatches.
        if db.execute("PRAGMA application_id").fetchone()[0] != 0x41524531 or db.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise Rejected("not a v1 research database")
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()

def init(path, raw):
    c=contract_from(raw)
    data=canonical(c)
    path=Path(path)
    # Never overwrite even an empty existing file.
    with path.open("xb"):
        pass
    db=sqlite3.connect(path)
    try:
        db.executescript("BEGIN IMMEDIATE; PRAGMA application_id=1095910705; PRAGMA user_version=1;"+SCHEMA)
        db.execute("INSERT INTO task(id,contract,contract_sha,winner) VALUES(1,?,?,NULL)",(data,digest(data)))
        emit(db,"task_initialized",{"task_id":c["task_id"],"contract_sha":digest(data)})
        db.commit()
    finally:
        db.close()
    return {"status":"INITIALIZED","contract_sha":digest(data)}

def task(db):
    t=db.execute("SELECT * FROM task WHERE id=1").fetchone()
    if t is None or digest(t["contract"])!=t["contract_sha"]:
        raise Rejected("contract integrity failure")
    return t,contract_from(t["contract"])

def get(db, cid):
    row=db.execute("SELECT * FROM candidate WHERE id=?",(cid,)).fetchone()
    if row is None:
        raise Rejected("unknown candidate")
    return row

def check_integrity(row,t):
    if digest(row["artifact"])!=row["sha"] or row["contract_sha"]!=t["contract_sha"]:
        raise Rejected("candidate integrity/version failure: "+row["id"])

def submit(db, cid, actor, raw, contract_sha, parent=None, scope=None):
    ident(cid);ident(actor)
    if len(raw)>MAX_BYTES:
        raise Rejected("input exceeds size limit")
    t,c=task(db)
    if contract_sha!=t["contract_sha"]:
        raise Rejected("contract revision mismatch")
    if (parent is None)!=(scope is None):
        raise Rejected("challenge requires parent and scope")
    if parent is not None:
        ident(parent);ident(scope)
        if scope not in c["demand"]:
            raise Rejected("unknown challenge scope")
    data_sha=digest(raw)
    previous=db.execute("SELECT * FROM candidate WHERE id=?",(cid,)).fetchone()
    if previous is not None:
        check_integrity(previous,t)
        if (previous["actor"],previous["artifact"],previous["parent"],previous["scope"]) != (actor,raw,parent,scope):
            raise Rejected("candidate ID already bound to different submission")
        return {"status":"ALREADY_SUBMITTED","id":cid,"sha256":data_sha}
    if parent is not None:
        base=get(db,parent);check_integrity(base,t)
        if t["winner"]!=parent or base["grade"] is None or json.loads(base["grade"])["status"]!="PASS":
            raise Rejected("challenge must start from current accepted baseline")
    db.execute("INSERT INTO candidate VALUES(?,?,?,?,?,?,?,NULL)",
               (cid,actor,raw,data_sha,contract_sha,parent,scope))
    emit(db,"submitted",{"id":cid,"sha256":data_sha,"contract_sha":contract_sha,
                         "actor_label":actor,"parent":parent,"scope":scope})
    return {"status":"SUBMITTED","id":cid,"sha256":data_sha}

def evaluate(db,cid):
    t,c=task(db);row=get(db,cid);check_integrity(row,t)
    if row["grade"] is not None:
        return {"id":cid,**json.loads(row["grade"])}
    result=grade(c,row["artifact"])
    if row["parent"] is not None:
        base=get(db,row["parent"]);check_integrity(base,t)
        if t["winner"]!=row["parent"]:
            result={"status":"STALE","findings":["baseline superseded"],"cost":None,"items":{}}
        elif result["status"]=="PASS":
            original=parse(base["artifact"])["picks"];new=parse(row["artifact"])["picks"]
            if any(new[item]!=original[item] for item in c["demand"] if item!=row["scope"]):
                result["status"]="FAIL";result["findings"].append("out-of-scope modification")
            elif result["cost"]>=json.loads(base["grade"])["cost"]:
                result["status"]="FAIL";result["findings"].append("no strict cost improvement")
    db.execute("UPDATE candidate SET grade=? WHERE id=?",(canonical(result).decode(),cid))
    emit(db,"evaluated",{"id":cid,"sha256":row["sha"],"result":result})
    return {"id":cid,**result}

def verify_pass(db,row,t,c,stored):
    """Recompute the trusted fixture grade before promotion; never trust a score alone."""
    actual=grade(c,row["artifact"])
    if actual != stored or actual["status"]!="PASS":
        raise Rejected("stored PASS does not match current verifier: "+row["id"])
    if row["parent"] is not None:
        base=get(db,row["parent"]);check_integrity(base,t)
        base_grade=grade(c,base["artifact"])
        if base_grade["status"]!="PASS":
            raise Rejected("challenge parent is no longer a valid fixture")
        prior=parse(base["artifact"])["picks"];new=parse(row["artifact"])["picks"]
        if any(new[item]!=prior[item] for item in c["demand"] if item!=row["scope"]) or actual["cost"]>=base_grade["cost"]:
            raise Rejected("stored PASS violates challenge scope/improvement")
    return actual

def eligible(db,t,c):
    for row in db.execute("SELECT * FROM candidate WHERE grade IS NOT NULL"):
        check_integrity(row,t)
        g=json.loads(row["grade"])
        if g["status"]=="PASS" and (row["parent"] is None or row["parent"]==t["winner"] or row["id"]==t["winner"]):
            yield row,verify_pass(db,row,t,c,g)

def select(db):
    t,c=task(db)
    options=sorted(eligible(db,t,c),key=lambda pair:(pair[1]["cost"],pair[0]["sha"],pair[0]["id"]))
    if not options:
        return {"status":"NO_ELIGIBLE_CANDIDATE","winner":t["winner"]}
    best,g=options[0]
    if t["winner"] is not None:
        old=get(db,t["winner"]);check_integrity(old,t)
        oldg=json.loads(old["grade"])
        if g["cost"]>=oldg["cost"]:
            return {"status":"UNCHANGED","winner":old["id"],"cost":oldg["cost"]}
    db.execute("UPDATE task SET winner=? WHERE id=1",(best["id"],))
    emit(db,"selected",{"old":t["winner"],"winner":best["id"],"sha256":best["sha"],"cost":g["cost"]})
    return {"status":"SELECTED","winner":best["id"],"cost":g["cost"]}

def status(db):
    t,c=task(db)
    rows=[]
    for x in db.execute("SELECT * FROM candidate ORDER BY id"):
        check_integrity(x,t)
        # Participant identity is excluded from ordinary evaluation view.
        g=json.loads(x["grade"]) if x["grade"] else None
        rows.append({"id":x["id"],"sha256":x["sha"],"parent":x["parent"],"scope":x["scope"],
                     "evaluation":g,"eligible":bool(g and g["status"]=="PASS" and (
                         x["parent"] is None or x["parent"]==t["winner"] or x["id"]==t["winner"]))})
    return {"task_id":c["task_id"],"contract_sha":t["contract_sha"],"winner":t["winner"],"candidates":rows}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db",required=True)
    sub=p.add_subparsers(dest="cmd",required=True)
    q=sub.add_parser("init");q.add_argument("contract")
    q=sub.add_parser("submit");q.add_argument("id");q.add_argument("--actor",required=True)
    q.add_argument("--artifact",required=True);q.add_argument("--contract-sha",required=True)
    q.add_argument("--parent");q.add_argument("--scope")
    q=sub.add_parser("evaluate");q.add_argument("id")
    sub.add_parser("select");sub.add_parser("status");sub.add_parser("audit")
    a=p.parse_args()
    try:
        if a.cmd=="init":
            result=init(a.db,read_file(a.contract))
        else:
            with open_db(a.db) as db:
                if a.cmd=="submit":
                    result=submit(db,a.id,a.actor,read_file(a.artifact),a.contract_sha,a.parent,a.scope)
                elif a.cmd=="evaluate":result=evaluate(db,a.id)
                elif a.cmd=="select":result=select(db)
                elif a.cmd=="status":result=status(db)
                else:result={"events":[{"seq":r["seq"],"kind":r["kind"],"payload":json.loads(r["payload"])} for r in db.execute("SELECT * FROM events ORDER BY seq")]}
        print(json.dumps(result,ensure_ascii=False,sort_keys=True))
        return 0
    except (Rejected,OSError,sqlite3.Error) as exc:
        print(json.dumps({"status":"REJECTED","reason":str(exc)},ensure_ascii=False),file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
