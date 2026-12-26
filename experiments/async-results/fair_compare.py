#!/usr/bin/env python3
"""Same-evaluator, same-policy comparison: local Git objects/refs vs Relay arena.

All repositories and databases are disposable. Inputs are JSON data only.
No model, network, production service, or human timing is involved.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import arena

ROOT = Path(__file__).resolve().parent
FILES = sorted((ROOT / "fixtures").glob("*.json"))
CONTRACT = arena.contract_from((ROOT / "contract.json").read_bytes())
CANON = arena.canonical(CONTRACT)
REV = arena.digest(CANON)
CHECKER_SHA = arena.digest((ROOT / "arena.py").read_bytes())
ZERO = "0" * 40
ACCEPTED = "refs/accepted/result"


def check(condition, message):
    if not condition:
        raise AssertionError(message)


class Git:
    """Trusted local Git baseline; immutable objects and compare-and-swap refs."""

    def __init__(self, root):
        self.root = root
        root.mkdir()
        self.repo = root / "repo.git"
        self.commands = 0
        self.grades = {}
        self.env = {
            "PATH": os.environ["PATH"], "HOME": str(root),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        }
        self.run("init", "--bare", "--object-format=sha1", str(self.repo), standalone=True)
        self.base = self.commit({"contract.json": CANON,
                                 "verifier.sha256": CHECKER_SHA.encode()}, None)

    def run(self, *args, data=None, allow_failure=False, standalone=False):
        self.commands += 1
        proc = subprocess.run(
            ["git", *([] if standalone else ["--git-dir", str(self.repo)]), *args],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=self.env, timeout=30)
        if not allow_failure and proc.returncode:
            raise RuntimeError(f"Git {args}: {proc.stderr.decode(errors='replace')}")
        return proc

    def out(self, *args, data=None):
        return self.run(*args, data=data).stdout

    def commit(self, files, parent):
        rows = []
        for name, content in sorted(files.items()):
            blob = self.out("hash-object", "-w", "--stdin", data=content).strip().decode()
            rows.append(f"100644 blob {blob}\t{name}\n")
        tree = self.out("mktree", data="".join(rows).encode()).strip().decode()
        return self.out("commit-tree", tree, *([] if parent is None else ["-p", parent]),
                        "-m", "frozen fixture").strip().decode()

    def ref(self, ref):
        p = self.run("rev-parse", "--verify", ref, allow_failure=True)
        return p.stdout.strip().decode() if p.returncode == 0 else None

    def update(self, ref, new, old):
        return self.run("update-ref", ref, new, old or ZERO, allow_failure=True).returncode == 0

    def snapshot(self):
        data = self.out("for-each-ref", "--format=%(refname:strip=2) %(objectname)",
                        "refs/candidates").decode()
        return dict(line.split() for line in data.splitlines())

    def load(self, cid, commit):
        parents = self.out("rev-list", "--parents", "-n", "1", commit).decode().split()
        check(parents == [commit, self.base], "candidate does not descend directly from frozen input")
        manifest = json.loads(self.out("show", f"{commit}:submission.json"))
        raw = self.out("show", f"{commit}:artifact.json")
        check(manifest["id"] == cid and manifest["contract_sha"] == REV
              and manifest["sha256"] == arena.digest(raw), "invalid pinned artifact/contract")
        return manifest, raw

    def winner(self):
        commit = self.ref(ACCEPTED)
        if commit is None:
            return None, None
        metadata = json.loads(self.out("show", f"{commit}:submission.json"))
        return metadata["id"], commit

    def submit(self, cid, raw, parent=None, scope=None, rev=REV):
        arena.ident(cid)
        if rev != REV:
            raise arena.Rejected("contract revision mismatch")
        if len(raw) > arena.MAX_BYTES or (parent is None) != (scope is None):
            raise arena.Rejected("invalid input or scope")
        manifest = {"id": cid, "contract_sha": rev, "sha256": arena.digest(raw),
                    "parent": parent, "scope": scope, "actor": "fixture"}
        ref = f"refs/candidates/{cid}"
        existing = self.ref(ref)
        if existing is not None:
            old, old_raw = self.load(cid, existing)
            if old != manifest or old_raw != raw:
                raise arena.Rejected("candidate ID already bound")
            return "ALREADY_SUBMITTED"
        if parent is not None:
            win, _ = self.winner()
            if win != parent or scope not in CONTRACT["demand"]:
                raise arena.Rejected("invalid challenge baseline/scope")
        obj = self.commit({"artifact.json": raw, "submission.json": arena.canonical(manifest)}, self.base)
        check(self.update(ref, obj, None), "candidate ref CAS failed")
        return "SUBMITTED"

    def evaluate(self, cid):
        pinned = self.snapshot()
        manifest, raw = self.load(cid, pinned[cid])
        if cid in self.grades:
            return self.grades[cid]
        g = arena.grade(CONTRACT, raw)
        parent, scope = manifest["parent"], manifest["scope"]
        if parent is not None:
            win, _ = self.winner()
            if win != parent:
                g = {"status": "STALE", "cost": None, "findings": ["baseline superseded"], "items": {}}
            elif g["status"] == "PASS":
                _, base = self.load(parent, pinned[parent])
                g = self.scoped_grade(raw, base, scope)
        self.grades[cid] = g
        return g

    @staticmethod
    def scoped_grade(raw, base, scope):
        g = arena.grade(CONTRACT, raw)
        if g["status"] != "PASS":
            return g
        old = arena.parse(base)["picks"]
        new = arena.parse(raw)["picks"]
        if any(new[k] != old[k] for k in CONTRACT["demand"] if k != scope):
            g["status"] = "FAIL"
            g["findings"].append("out-of-scope modification")
        elif g["cost"] >= arena.grade(CONTRACT, base)["cost"]:
            g["status"] = "FAIL"
            g["findings"].append("no strict cost improvement")
        return g

    def select(self):
        # A close is orchestrator policy applied to a pinned snapshot, not a push event.
        win, old = self.winner()
        snapshot = self.snapshot()
        rows = []
        for cid, commit in snapshot.items():
            if self.grades.get(cid, {}).get("status") != "PASS":
                continue
            meta, raw = self.load(cid, commit)
            if meta["parent"] not in (None, win) and cid != win:
                continue
            actual = arena.grade(CONTRACT, raw)
            if meta["parent"] is not None:
                _, base = self.load(meta["parent"], snapshot[meta["parent"]])
                actual = self.scoped_grade(raw, base, meta["scope"])
            check(actual == self.grades[cid], "stored grade did not match verifier")
            rows.append((actual["cost"], meta["sha256"], cid, commit))
        if not rows:
            return {"status": "NO_ELIGIBLE_CANDIDATE", "winner": win}
        cost, _, cid, commit = min(rows)
        if win is not None and cost >= self.grades[win]["cost"]:
            return {"status": "UNCHANGED", "winner": win, "cost": self.grades[win]["cost"]}
        check(self.update(ACCEPTED, commit, old), "accepted ref CAS failed")
        return {"status": "SELECTED", "winner": cid, "cost": cost}


class Relay:
    def __init__(self, root):
        root.mkdir()
        self.root = root
        self.db = root / "arena.db"
        self.commands = 0
        result = self.call("init", ROOT / "contract.json")
        check(result["contract_sha"] == REV, "contract mismatch")

    def call(self, *args):
        self.commands += 1
        proc = subprocess.run([sys.executable, "-B", str(ROOT / "arena.py"),
                               "--db", str(self.db), *map(str, args)],
                              capture_output=True, text=True, timeout=30)
        if proc.returncode == 2:
            raise arena.Rejected(json.loads(proc.stderr)["reason"])
        check(proc.returncode == 0, f"arena failed: {proc.stderr}")
        return json.loads(proc.stdout)

    def submit(self, cid, raw, parent=None, scope=None, rev=REV):
        path = self.root / "staged.json"
        path.write_bytes(raw)
        args = [] if parent is None else ["--parent", parent, "--scope", scope]
        return self.call("submit", cid, "--actor", "fixture", "--artifact", path,
                         "--contract-sha", rev, *args)["status"]

    def evaluate(self, cid):
        g = self.call("evaluate", cid)
        g.pop("id")
        return g

    def select(self):
        return self.call("select")


def proof_rejected(fn):
    try:
        fn()
    except arena.Rejected:
        return True
    return False


def scenario(root, implementation, kind):
    start = time.perf_counter()
    backend = implementation(root)
    data = {p.stem: p.read_bytes() for p in FILES}
    a, missing, regress, bolt, optimum, stale = data
    # Same semantic artifact with different raw bytes; independent of arrival order.
    variants = {optimum: data[optimum], "tie-variant": data[optimum].rstrip() + b"  \n"}
    low, high = sorted(variants, key=lambda cid: (arena.digest(variants[cid]), cid))
    data.update(variants)
    receipt, grades, selections = [], {}, []

    def submit(cid, parent=None, scope=None, raw=None):
        value = data[cid] if raw is None else raw
        receipt.append((cid, backend.submit(cid, value, parent, scope)))
        grades[cid] = backend.evaluate(cid)

    def select():
        result = backend.select()
        selections.append(result)
        return result

    tests = {}
    if kind == "single-close":
        for cid in (a, missing, regress, bolt, optimum, stale, "tie-variant"):
            submit(cid)
        check(select()["winner"] == low, "deterministic one-shot tie rule")
        check(select()["status"] == "UNCHANGED", "retry must be unchanged")
        tests["receipt_retry"] = backend.submit(a, data[a]) == "ALREADY_SUBMITTED"
        tests["conflicting_ID_rejected"] = proof_rejected(lambda: backend.submit(a, data[bolt]))
        tests["wrong_contract_rejected"] = proof_rejected(lambda: backend.submit("wrong", data[a], rev="0"*64))
    elif kind == "rolling":
        submit(a); check(select()["cost"] == 37, "baseline")
        submit(missing); submit(regress); check(select()["status"] == "UNCHANGED", "failures")
        submit(bolt); check(select()["cost"] == 22, "late better")
        old = backend.ref(ACCEPTED) if isinstance(backend, Git) else None
        submit(high); check(select()["winner"] == high, "first optimum")
        submit(low); check(select()["winner"] == high and selections[-1]["status"] == "UNCHANGED",
                           "equal cost must retain incumbent")
        if isinstance(backend, Git):
            now = backend.ref(ACCEPTED)
            tests["storage_specific_old_CAS_rejected"] = not backend.update(ACCEPTED, old, old) and backend.ref(ACCEPTED) == now
        else:
            # Relay serializes selects and recomputes from current DB; its API does not take a CAS token.
            tests["storage_specific_reselect_preserves_current"] = backend.select()["winner"] == high
        check(select()["cost"] == 14, "final")
    else:
        submit(a); select()
        submit(stale, a, "washer")
        submit(optimum, a, "bolt")
        submit(bolt, a, "bolt")
        check(grades[optimum]["status"] == "FAIL", "out-of-scope")
        check(select()["winner"] == bolt, "valid scoped promotion")
        tests["old_parent_rejected"] = proof_rejected(lambda: backend.submit("late-old", data[stale], a, "washer"))
        submit("washer-retry", bolt, "washer", data[optimum])
        check(select()["winner"] == "washer-retry", "retry after current baseline")
        check(select()["status"] == "UNCHANGED", "retry selection")
    check(all(tests.values()), f"negative controls failed: {tests}")
    return {
        "receipts": receipt, "grades": grades, "selections": selections, "controls": tests,
        "promotions": sum(s["status"] == "SELECTED" for s in selections),
        "subprocesses": backend.commands,
        "elapsed_ms": round((time.perf_counter()-start)*1000, 1),
    }


def comparison():
    report = {"scope": "synthetic data; same fixed contract/verifier/policy; no model or real human",
              "contract_sha": REV, "verifier_sha256": CHECKER_SHA,
              "python": sys.version.split()[0], "cases": {}}
    with tempfile.TemporaryDirectory(prefix="relay-fair-") as tmp:
        root = Path(tmp)
        for kind in ("single-close", "rolling", "scoped"):
            left = scenario(root / f"{kind}-git", Git, kind)
            right = scenario(root / f"{kind}-relay", Relay, kind)
            for key in ("receipts", "grades", "selections", "promotions"):
                check(left[key] == right[key], f"{kind}: {key} differs")
            common = {k:v for k,v in left["controls"].items() if not k.startswith("storage_specific_")}
            check(common == {k:v for k,v in right["controls"].items() if not k.startswith("storage_specific_")},
                  "common negative outcomes differ")
            report["cases"][kind] = {"matched": True, "git": left, "relay": right}
    return report


if __name__ == "__main__":
    print(json.dumps(comparison(), indent=2, sort_keys=True))
