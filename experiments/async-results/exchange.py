#!/usr/bin/env python3
"""Research-only delivery/evidence exchange. No evaluator or ranking in Relay.

Trusted local operator supplies externally verified actor labels; they are NOT
authentication. Each experiment gets a disposable SQLite DB, never production.
"""
import argparse
import base64
import hashlib
import json
import math
import re
import sqlite3
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path

MAX = 262144
APP_ID = 0x52455831
ID = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")


class Rejected(ValueError):
    pass


def ident(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise Rejected("invalid identifier")
    return value


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def bounded(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX + 1)
    if len(raw) > MAX:
        raise Rejected("size limit")
    return raw


def pairs(items):
    obj = {}
    for k, v in items:
        if k in obj:
            raise Rejected("duplicate key")
        obj[k] = v
    return obj


def parse(raw):
    if len(raw) > MAX:
        raise Rejected("size limit")
    def constant(_):
        raise Rejected("nonfinite number")
    def finite(value):
        number = float(value)
        if not math.isfinite(number):
            raise Rejected("nonfinite number")
        return number
    try:
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                            parse_constant=constant, parse_float=finite)
        stack = [result]
        while stack:
            value = stack.pop()
            if isinstance(value, str):
                value.encode("utf-8")  # Reject lone surrogate escapes.
            elif isinstance(value, dict):
                stack.extend(value.keys()); stack.extend(value.values())
            elif isinstance(value, list):
                stack.extend(value)
        return result
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise Rejected("invalid JSON") from exc


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def exact(obj, fields):
    if not isinstance(obj, dict) or set(obj) != set(fields):
        raise Rejected("unexpected/missing envelope fields")


SCHEMA = """
CREATE TABLE task (id INTEGER PRIMARY KEY CHECK(id=1), policy BLOB NOT NULL,
    policy_sha TEXT NOT NULL, contract BLOB NOT NULL, current TEXT);
CREATE TABLE delivery (id TEXT PRIMARY KEY, actor TEXT NOT NULL,
    artifact BLOB NOT NULL, artifact_sha TEXT NOT NULL, task_sha TEXT NOT NULL);
CREATE TABLE report (id TEXT PRIMARY KEY, candidate TEXT NOT NULL,
    raw BLOB NOT NULL, sha TEXT NOT NULL);
CREATE TABLE decision (id TEXT PRIMARY KEY, raw BLOB NOT NULL, sha TEXT NOT NULL);
CREATE TABLE event (seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, data BLOB NOT NULL);
"""


def emit(db, kind, data):
    db.execute("INSERT INTO event(kind,data) VALUES (?,?)", (kind, encode(data)))


@contextmanager
def opened(path):
    if not Path(path).is_file():
        raise Rejected("exchange not initialized")
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("PRAGMA application_id").fetchone()[0] != APP_ID:
            raise Rejected("not an exchange DB")
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def init(path, contract, evaluators, decider):
    # Contract is opaque bytes. Relay never interprets engineering requirements.
    roles = sorted(set(ident(x) for x in evaluators))
    decider = ident(decider)
    if not roles:
        raise Rejected("at least one declared evaluator is required for this lane")
    policy = encode({"exchange_id": uuid.uuid4().hex, "contract_sha": digest(contract),
                     "evaluators": roles, "decider": decider})
    with Path(path).open("xb"):
        pass
    db = sqlite3.connect(path)
    try:
        db.executescript(f"BEGIN IMMEDIATE; PRAGMA application_id={APP_ID};" + SCHEMA)
        db.execute("INSERT INTO task VALUES (1,?,?,?,NULL)", (policy, digest(policy), contract))
        emit(db, "initialized", {"task_sha": digest(policy)})
        db.commit()
    finally:
        db.close()
    return {"status": "INITIALIZED", "task_sha": digest(policy), "policy": parse(policy)}


def task(db):
    row = db.execute("SELECT * FROM task WHERE id=1").fetchone()
    if not row or digest(row["policy"]) != row["policy_sha"]:
        raise Rejected("task policy integrity failure")
    p = parse(row["policy"])
    if digest(row["contract"]) != p["contract_sha"]:
        raise Rejected("contract bytes integrity failure")
    return row, p


def delivery(db, cid):
    row = db.execute("SELECT * FROM delivery WHERE id=?", (ident(cid),)).fetchone()
    t, _ = task(db)
    if not row:
        raise Rejected("unknown delivery")
    if digest(row["artifact"]) != row["artifact_sha"] or row["task_sha"] != t["policy_sha"]:
        raise Rejected("delivery integrity / task binding failure")
    return row


def submit(db, cid, actor, raw, task_sha):
    ident(cid); ident(actor)
    t, _ = task(db)
    if task_sha != t["policy_sha"]:
        raise Rejected("task version mismatch")
    if len(raw) > MAX:
        raise Rejected("size limit")
    sha = digest(raw)
    previous = db.execute("SELECT 1 FROM delivery WHERE id=?", (cid,)).fetchone()
    if previous:
        old = delivery(db, cid)
        if old["actor"] != actor or old["artifact"] != raw:
            raise Rejected("delivery ID conflict")
        return {"status": "ALREADY_RECEIVED", "id": cid, "artifact_sha": sha}
    db.execute("INSERT INTO delivery VALUES (?,?,?,?,?)", (cid, actor, raw, sha, task_sha))
    emit(db, "delivery_received", {"id": cid, "actor": actor, "artifact_sha": sha, "task_sha": task_sha})
    return {"status": "RECEIVED", "id": cid, "artifact_sha": sha}


def read_report(db, rid):
    row = db.execute("SELECT * FROM report WHERE id=?", (ident(rid),)).fetchone()
    if not row or digest(row["raw"]) != row["sha"]:
        raise Rejected("external report unavailable / integrity failure")
    report = parse(row["raw"])
    t, p = task(db)
    d = delivery(db, report["candidate"])
    if (report["report_id"] != rid or report["candidate"] != row["candidate"]
            or report["task_sha"] != t["policy_sha"]
            or report["artifact_sha"] != d["artifact_sha"]
            or report["evaluator"] not in p["evaluators"]
            or report["evaluator"] == d["actor"]):
        raise Rejected("external report binding/disjoint evaluator failure")
    return row, report


def record_report(db, actor, raw):
    r = parse(raw)
    exact(r, ("report_id", "evaluator", "task_sha", "candidate", "artifact_sha", "evidence"))
    ident(actor); ident(r["report_id"])
    t, p = task(db)
    d = delivery(db, r["candidate"])
    if actor != r["evaluator"] or actor not in p["evaluators"] or actor == d["actor"]:
        raise Rejected("actor is not a declared independent evaluator")
    if r["task_sha"] != t["policy_sha"] or r["artifact_sha"] != d["artifact_sha"]:
        raise Rejected("report does not identify this task and delivery bytes")
    # Opaque evidence: preserve all values, no assessment, no ranking.
    if not isinstance(r["evidence"], dict):
        raise Rejected("external evidence must be a JSON object")
    sha = digest(raw)
    old = db.execute("SELECT 1 FROM report WHERE id=?", (r["report_id"],)).fetchone()
    if old:
        old, _ = read_report(db, r["report_id"])
        if old["raw"] != raw:
            raise Rejected("report ID conflict")
        return {"status": "ALREADY_RECORDED", "report_sha": sha}
    db.execute("INSERT INTO report VALUES (?,?,?,?)", (r["report_id"], r["candidate"], raw, sha))
    emit(db, "external_report_recorded", {"report_id": r["report_id"], "report_sha": sha, "candidate": r["candidate"]})
    return {"status": "REPORT_RECORDED", "report_sha": sha}


def checked_decision(db, did):
    row = db.execute("SELECT * FROM decision WHERE id=?", (ident(did),)).fetchone()
    if not row or digest(row["raw"]) != row["sha"]:
        raise Rejected("decision unavailable / integrity failure")
    d = parse(row["raw"])
    t, p = task(db)
    candidate = delivery(db, d["candidate"])
    if (d["decision_id"] != did or d["decider"] != p["decider"]
            or d["task_sha"] != t["policy_sha"] or d["artifact_sha"] != candidate["artifact_sha"]):
        raise Rejected("decision binding failure")
    for ref in d["reports"]:
        report, _ = read_report(db, ref["id"])
        if report["sha"] != ref["sha256"] or report["candidate"] != d["candidate"]:
            raise Rejected("decision report binding failure")
    return row, d


def record_decision(db, actor, raw):
    d = parse(raw)
    exact(d, ("decision_id", "decider", "task_sha", "candidate", "artifact_sha",
              "reports", "decision", "expected_current", "note"))
    t, p = task(db)
    ident(actor); ident(d["decision_id"])
    if actor != d["decider"] or actor != p["decider"]:
        raise Rejected("actor is not the declared decision owner")
    candidate = delivery(db, d["candidate"])
    if d["task_sha"] != t["policy_sha"] or d["artifact_sha"] != candidate["artifact_sha"]:
        raise Rejected("decision delivery binding failure")
    if d["decision"] not in ("ACCEPT", "DECLINE") or not isinstance(d["note"], str) or not d["note"].strip():
        raise Rejected("explicit external decision and note required")
    if not isinstance(d["reports"], list) or not d["reports"]:
        raise Rejected("this evaluation lane requires referenced external evidence")
    seen = set()
    for ref in d["reports"]:
        exact(ref, ("id", "sha256"))
        rid = ident(ref["id"])
        if rid in seen:
            raise Rejected("duplicate report reference")
        seen.add(rid)
        report, _ = read_report(db, rid)
        if report["sha"] != ref["sha256"] or report["candidate"] != d["candidate"]:
            raise Rejected("report reference belongs to different artifact or bytes")
    old = db.execute("SELECT 1 FROM decision WHERE id=?", (d["decision_id"],)).fetchone()
    if old:
        row, _ = checked_decision(db, d["decision_id"])
        if row["raw"] != raw:
            raise Rejected("decision ID conflict")
        return {"status": "ALREADY_RECORDED", "current_decision": t["current"]}
    if t["current"] is not None:
        checked_decision(db, t["current"])
    if d["expected_current"] != t["current"]:
        raise Rejected("stale decision: current accepted decision changed")
    sha = digest(raw)
    db.execute("INSERT INTO decision VALUES (?,?,?)", (d["decision_id"], raw, sha))
    if d["decision"] == "ACCEPT":
        db.execute("UPDATE task SET current=? WHERE id=1", (d["decision_id"],))
    # The provided verdict is not inspected: the explicit owner decision is recorded
    # separately. Conflicting evidence remains visible; ACCEPT is not a PASS claim.
    emit(db, "external_decision_recorded", {"decision_id": d["decision_id"], "decision_sha": sha,
                                           "candidate": d["candidate"], "decision": d["decision"]})
    return {"status": "DECISION_RECORDED", "current_decision": d["decision_id"] if d["decision"] == "ACCEPT" else t["current"]}


def status(db):
    t, p = task(db)
    deliveries = []
    for cid, in db.execute("SELECT id FROM delivery ORDER BY id"):
        row = delivery(db, cid)
        deliveries.append({"id": cid, "artifact_sha": row["artifact_sha"], "state": "RECEIVED"})
    reports = []
    for rid, in db.execute("SELECT id FROM report ORDER BY id"):
        row, r = read_report(db, rid)
        reports.append({"id": rid, "sha256": row["sha"], "external_report": r})
    decisions = []
    for did, in db.execute("SELECT id FROM decision ORDER BY id"):
        row, d = checked_decision(db, did)
        decisions.append({"id": did, "sha256": row["sha"], "external_decision": d})
    current = None if t["current"] is None else checked_decision(db, t["current"])[1]
    return {"task_sha": t["policy_sha"], "policy": p, "deliveries": deliveries,
            "reports": reports, "decisions": decisions, "current_external_decision": current}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)
    q = sub.add_parser("init"); q.add_argument("contract")
    q.add_argument("--evaluator", action="append", required=True); q.add_argument("--decider", required=True)
    q = sub.add_parser("submit"); q.add_argument("id"); q.add_argument("--actor", required=True)
    q.add_argument("--artifact", required=True); q.add_argument("--task-sha", required=True)
    for name in ("report", "decision"):
        q = sub.add_parser(name); q.add_argument("--actor", required=True); q.add_argument("envelope")
    q = sub.add_parser("retrieve"); q.add_argument("id")
    for name in ("retrieve-report", "retrieve-decision"):
        q = sub.add_parser(name); q.add_argument("id")
    sub.add_parser("retrieve-contract")
    sub.add_parser("status"); sub.add_parser("audit")
    a = p.parse_args()
    try:
        if a.cmd == "init":
            result = init(a.db, bounded(a.contract), a.evaluator, a.decider)
        else:
            with opened(a.db) as db:
                if a.cmd == "submit":
                    result = submit(db, a.id, a.actor, bounded(a.artifact), a.task_sha)
                elif a.cmd == "report":
                    result = record_report(db, a.actor, bounded(a.envelope))
                elif a.cmd == "decision":
                    result = record_decision(db, a.actor, bounded(a.envelope))
                elif a.cmd == "retrieve":
                    d = delivery(db, a.id)
                    result = {"id": a.id, "artifact_sha": d["artifact_sha"],
                              "artifact_base64": base64.b64encode(d["artifact"]).decode()}
                elif a.cmd in ("retrieve-report", "retrieve-decision"):
                    row, _ = (read_report(db, a.id) if a.cmd == "retrieve-report"
                              else checked_decision(db, a.id))
                    result = {"id": a.id, "sha256": row["sha"],
                              "raw_base64": base64.b64encode(row["raw"]).decode()}
                elif a.cmd == "retrieve-contract":
                    t, p = task(db)
                    result = {"task_sha": t["policy_sha"], "contract_sha": p["contract_sha"],
                              "contract_base64": base64.b64encode(t["contract"]).decode()}
                elif a.cmd == "status":
                    result = status(db)
                else:
                    result = {"events": [{"seq": r["seq"], "kind": r["kind"], "data": parse(r["data"])}
                                         for r in db.execute("SELECT * FROM event ORDER BY seq")]}
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False))
        return 0
    except (Rejected, OSError, sqlite3.Error) as exc:
        print(json.dumps({"status": "REJECTED", "reason": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
