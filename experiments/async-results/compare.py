#!/usr/bin/env python3
"""Reproducible comparison of three collaboration modes on the same contract.

Modes (same contract.json, same six fixture artifacts, same trusted arena.grade):
  1. plain Git + scripted human acceptance
  2. full independent contest through the arena CLI
  3. scoped local challenges based on accepted baselines through the arena CLI

Only the six prebuilt fixture artifacts are used; no model, network, real human
or production Relay is involved.  Contract cost units are synthetic.  Wall time
is real measured elapsed time of these scripted runs on this machine, not human
or model time.  The "quicklook" variant is an explicitly simulated fallible
reviewer, not a measured human error rate.
"""
import json
import platform
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import arena

ROOT = Path(__file__).resolve().parent
CONTRACT_PATH = ROOT / "contract.json"
FIXTURES = ROOT / "fixtures"
ARENA_CLI = ROOT / "arena.py"

ARTIFACTS = [
    ("01-baseline", "01-baseline.json", "worker-1"),
    ("02-missing", "02-missing.json", "worker-2"),
    ("03-regression", "03-regression.json", "worker-3"),
    ("04-challenge", "04-challenge.json", "worker-4"),
    ("05-scope-change", "05-scope-change.json", "worker-2"),
    ("06-stale-candidate", "06-stale-candidate.json", "worker-3"),
]
BY_ID = {cid: (fixture, actor) for cid, fixture, actor in ARTIFACTS}


def load_contract():
    return arena.contract_from(CONTRACT_PATH.read_bytes())


def fixture_bytes(fixture):
    return (FIXTURES / fixture).read_bytes()


def contract_sha(contract):
    return arena.digest(arena.canonical(contract))


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def elapsed_ms(start):
    return round((time.perf_counter() - start) * 1000, 1)


class GitRepo:
    def __init__(self, path):
        self.path = path
        self.commands = 0

    def run(self, *args, check=True):
        self.commands += 1
        proc = subprocess.run(
            ["git", "-C", str(self.path), "-c", "commit.gpgsign=false", *map(str, args)],
            capture_output=True, text=True, timeout=30)
        if check and proc.returncode != 0:
            raise RuntimeError("git %s: %s" % (" ".join(map(str, args)), proc.stderr.strip()))
        return proc


class ArenaSession:
    def __init__(self, db):
        self.db = db
        self.commands = 0

    def call(self, *args):
        self.commands += 1
        proc = subprocess.run(
            [sys.executable, "-B", str(ARENA_CLI), "--db", str(self.db), *map(str, args)],
            capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            raise RuntimeError("arena %s: %s" % (" ".join(map(str, args)), proc.stderr.strip()))
        return json.loads(proc.stdout)


def exact_manual_review(contract, raw, current_cost):
    """Scripted stand-in for a reviewer applying the full acceptance criteria."""
    grade = arena.grade(contract, raw)
    if grade["status"] != "PASS":
        return False, grade, "acceptance failed: " + "; ".join(grade["findings"])
    if current_cost is not None and grade["cost"] >= current_cost:
        return False, grade, "not strictly cheaper than accepted result"
    return True, grade, "accepted"


def quicklook_review(contract, raw, current_item_cost, claimed_item="bolt"):
    """SIMULATED fallible human shortcut: check only the worker-declared item.

    It does not inspect other demand items.  Used only in the explicitly labelled
    sensitivity scenario; this is not a measured human error rate.
    """
    try:
        artifact = arena.parse(raw)
        line = artifact["picks"][claimed_item]
        total = 0
        cost = 0
        for name, qty in line.items():
            bin_ = contract["bins"].get(name)
            require(bin_ is not None and bin_["item"] == claimed_item,
                    "unknown or mismatched bin: " + str(name))
            require(type(qty) is int and 0 < qty <= bin_["stock"],
                    "quantity out of range: " + str(name))
            total += qty
            cost += qty * bin_["unit_cost"]
        require(total == contract["demand"][claimed_item], "claimed item demand not met")
    except (arena.Rejected, KeyError, TypeError, AttributeError, AssertionError) as exc:
        return False, None, "claimed item check failed: " + str(exc)
    if current_item_cost is not None and cost >= current_item_cost:
        return False, None, "claimed item not cheaper"
    return True, cost, "claimed item looks cheaper"


def _run_git_manual(root, quicklook=False):
    workdir = root / ("git-manual-quicklook" if quicklook else "git-manual")
    workdir.mkdir(parents=True)
    contract = load_contract()
    start = time.perf_counter()
    steps = []
    evaluations = {}
    accepted_history = []
    rejected = []
    erroneous = 0
    rework = 0

    repo_dir = workdir / "repo"
    repo_dir.mkdir()
    repo = GitRepo(repo_dir)
    repo.run("init", "-q", "-b", "main")
    repo.run("config", "user.name", "scripted-reviewer")
    repo.run("config", "user.email", "reviewer@example.invalid")
    (repo_dir / "contract.json").write_bytes(CONTRACT_PATH.read_bytes())
    repo.run("add", "contract.json")
    repo.run("commit", "-q", "-m", "init task contract")
    steps.append("git:init repository with frozen contract")
    current_cost = None
    current_bolt_cost = None
    main_commit = repo.run("rev-parse", "HEAD").stdout.strip()

    deliveries = ARTIFACTS
    if quicklook:
        deliveries = [item for item in ARTIFACTS if item[0] in ("01-baseline", "03-regression")]

    for cid, fixture, actor in deliveries:
        raw = fixture_bytes(fixture)
        branch = "attempt/" + cid
        repo.run("switch", "-q", "-c", branch, "main")
        (repo_dir / "result.json").write_bytes(raw)
        repo.run("add", "result.json")
        repo.run("commit", "-q", "-m", "deliver " + cid)
        steps.append("git:deliver %s on branch %s" % (cid, branch))

        if quicklook:
            accepted, item_cost, reason = quicklook_review(contract, raw, current_bolt_cost)
            grade = arena.grade(contract, raw)
            evaluations[cid] = {
                "reviewer": "simulated-quicklook",
                "review_accepted": accepted,
                "review_reason": reason,
                "trusted_status": grade["status"],
                "trusted_cost": grade["cost"],
                "trusted_findings": grade["findings"],
            }
            steps.append("review(quicklook) %s -> %s (%s)" % (
                cid, "ACCEPT" if accepted else "REJECT", reason))
            if accepted:
                main_commit = repo.run("rev-parse", "main").stdout.strip()
                repo.run("switch", "-q", "main")
                repo.run("merge", "-q", "--no-ff", branch, "-m", "accept " + cid)
                steps.append("git:merge %s into main" % cid)
                if grade["status"] != "PASS":
                    erroneous += 1
                    # Periodic trusted audit later detects the mistake and rolls back.
                    repo.run("reset", "--hard", "-q", main_commit)
                    rework += 1
                    steps.append("audit:trusted recheck fails (%s); rollback main" %
                                 "; ".join(grade["findings"]))
                    current_cost = None
                    current_bolt_cost = None
                else:
                    current_cost = grade["cost"]
                    current_bolt_cost = item_cost
                    accepted_history.append({"id": cid, "cost": grade["cost"], "trusted": "PASS"})
            else:
                repo.run("switch", "-q", "main")
                steps.append("git:return %s for rework" % cid)
                rejected.append(cid)
            continue

        accepted, grade, reason = exact_manual_review(contract, raw, current_cost)
        evaluations[cid] = {
            "status": grade["status"], "cost": grade["cost"],
            "findings": grade["findings"], "accepted": accepted,
        }
        steps.append("review %s -> %s (%s)" % (cid, "ACCEPT" if accepted else "REJECT", reason))
        if accepted:
            repo.run("switch", "-q", "main")
            repo.run("merge", "-q", "--no-ff", branch, "-m", "accept " + cid)
            steps.append("git:merge %s into main" % cid)
            current_cost = grade["cost"]
            accepted_history.append({"id": cid, "cost": grade["cost"], "trusted": grade["status"]})
            if grade["status"] != "PASS":
                erroneous += 1
        else:
            repo.run("switch", "-q", "main")
            steps.append("git:return %s for rework" % cid)
            rejected.append(cid)

    raw_final = (repo_dir / "result.json").read_bytes()
    final_grade = arena.grade(contract, raw_final)
    steps.append("verify final trusted grade -> %s cost=%s" %
                 (final_grade["status"], final_grade["cost"]))
    if final_grade["status"] != "PASS":
        erroneous += 1
    require(final_grade["status"] == "PASS", "git manual final result must pass")

    return {
        "description": ("plain Git branches/commits plus scripted reviewer; accepts a "
                        "delivery only when full trusted criteria pass and cost strictly improves"),
        "reviewer": "simulated-quicklook" if quicklook else "scripted-exact-criteria",
        "simulated": bool(quicklook),
        "artifacts_used": sorted(fixture for _, fixture, _ in deliveries),
        "steps": steps,
        "step_count": len(steps),
        "command_count": repo.commands,
        "manual_interventions": len(deliveries),
        "manual_intervention_breakdown": {
            "task_contract_definition": 1,
            "delivery_reviews": len(deliveries),
        },
        "evaluations": evaluations,
        "accepted_history": accepted_history,
        "rejected_deliveries": rejected,
        "rework_rounds": rework,
        "erroneous_acceptances": erroneous,
        "final": {
            "id": accepted_history[-1]["id"] if accepted_history else None,
            "status": final_grade["status"],
            "cost": final_grade["cost"],
            "findings": final_grade["findings"],
        },
        "elapsed_ms": elapsed_ms(start),
    }


def method_git_manual(root):
    result = _run_git_manual(root, quicklook=False)
    result["manual_interventions"] += 1  # shared contract definition/freeze
    return result


def method_git_manual_quicklook(root):
    result = _run_git_manual(root, quicklook=True)
    result["manual_interventions"] += 1  # shared contract definition/freeze
    return result


def method_independent_contest(root):
    workdir = root / "independent-contest"
    workdir.mkdir(parents=True)
    contract = load_contract()
    start = time.perf_counter()
    session = ArenaSession(workdir / "task.db")
    steps = []
    evaluations = {}
    rejected = []
    valid_not_selected = []

    init = session.call("init", CONTRACT_PATH)
    sha = init["contract_sha"]
    steps.append("init contract (sha=%s)" % sha[:12])
    for cid, fixture, actor in ARTIFACTS:
        session.call("submit", cid, "--actor", actor, "--artifact", FIXTURES / fixture,
                     "--contract-sha", sha)
        steps.append("submit %s as independent candidate" % cid)
    for cid, fixture, actor in ARTIFACTS:
        grade = session.call("evaluate", cid)
        evaluations[cid] = {"status": grade["status"], "cost": grade["cost"],
                            "findings": grade["findings"]}
        steps.append("evaluate %s -> %s cost=%s" % (cid, grade["status"], grade["cost"]))
        if grade["status"] != "PASS":
            rejected.append(cid)
    selection = session.call("select")
    steps.append("select -> %s winner=%s cost=%s" % (
        selection["status"], selection["winner"], selection["cost"]))
    status = session.call("status")
    steps.append("status final winner=%s" % status["winner"])
    require(selection["status"] == "SELECTED", "independent contest must select a winner")
    winner = selection["winner"]
    for cid, _, _ in ARTIFACTS:
        if cid != winner and evaluations[cid]["status"] == "PASS":
            valid_not_selected.append(cid)
    final_grade = arena.grade(contract, fixture_bytes(BY_ID[winner][0]))
    require(final_grade["status"] == "PASS", "selected result must pass trusted grade")
    require(final_grade["cost"] == selection["cost"], "selected cost must match trusted grade")
    steps.append("verify selected artifact trusted grade -> PASS cost=%s" % final_grade["cost"])

    return {
        "description": ("all six complete artifacts submitted/evaluated independently; "
                        "machine selection picks the cheapest trusted PASS"),
        "artifacts_used": sorted(fixture for _, fixture, _ in ARTIFACTS),
        "steps": steps,
        "step_count": len(steps),
        "command_count": session.commands,
        "manual_interventions": 1,
        "manual_intervention_breakdown": {
            "task_contract_definition": 1,
            "per_candidate_manual_reviews": 0,
        },
        "evaluations": evaluations,
        "accepted_history": [{"id": winner, "cost": final_grade["cost"], "trusted": "PASS"}],
        "rejected_deliveries": rejected,
        "valid_not_selected": valid_not_selected,
        "rework_rounds": 0,
        "erroneous_acceptances": 0,
        "final": {"id": winner, "status": final_grade["status"],
                  "cost": final_grade["cost"], "findings": final_grade["findings"]},
        "elapsed_ms": elapsed_ms(start),
    }


def method_scoped_challenge(root):
    workdir = root / "scoped-challenge"
    workdir.mkdir(parents=True)
    contract = load_contract()
    start = time.perf_counter()
    session = ArenaSession(workdir / "task.db")
    steps = []
    evaluations = {}

    init = session.call("init", CONTRACT_PATH)
    sha = init["contract_sha"]
    steps.append("init contract (sha=%s)" % sha[:12])

    def submit(cid, fixture, actor, parent=None, scope=None):
        extra = [] if parent is None else ["--parent", parent, "--scope", scope]
        session.call("submit", cid, "--actor", actor, "--artifact", FIXTURES / fixture,
                     "--contract-sha", sha, *extra)
        steps.append("submit %s%s" % (
            cid, "" if parent is None else " as %s-scope challenge on %s" % (scope, parent)))

    def evaluate(cid):
        grade = session.call("evaluate", cid)
        evaluations[cid] = {"status": grade["status"], "cost": grade["cost"],
                            "findings": grade["findings"]}
        steps.append("evaluate %s -> %s cost=%s%s" % (
            cid, grade["status"], grade["cost"],
            (" findings=" + "; ".join(grade["findings"])) if grade["findings"] else ""))
        return grade

    def select():
        selection = session.call("select")
        steps.append("select -> %s winner=%s cost=%s" % (
            selection["status"], selection["winner"], selection["cost"]))
        return selection

    # Initial complete candidates (all fail except the baseline).
    submit("01-baseline", "01-baseline.json", "worker-1")
    submit("02-missing", "02-missing.json", "worker-2")
    submit("03-regression", "03-regression.json", "worker-3")
    for cid in ("01-baseline", "02-missing", "03-regression"):
        evaluate(cid)
    first = select()
    require((first["status"], first["winner"], first["cost"]) ==
            ("SELECTED", "01-baseline", 37), "baseline must be selected first")

    # Valid washer challenge declared against the current baseline, then superseded.
    submit("06-stale-candidate", "06-stale-candidate.json", "worker-3",
           parent="01-baseline", scope="washer")
    # Cheaper overall, but changes washer while claiming only bolt scope.
    submit("05-scope-change", "05-scope-change.json", "worker-2",
           parent="01-baseline", scope="bolt")
    # Valid bolt-scope improvement over the baseline.
    submit("04-challenge", "04-challenge.json", "worker-4",
           parent="01-baseline", scope="bolt")
    evaluate("06-stale-candidate")
    evaluate("05-scope-change")
    evaluate("04-challenge")
    second = select()
    require((second["status"], second["winner"], second["cost"]) ==
            ("SELECTED", "04-challenge", 22), "valid bolt challenge must win at 22")
    status_after_second = session.call("status")
    stale = next(row for row in status_after_second["candidates"]
                 if row["id"] == "06-stale-candidate")
    steps.append("status: 06-stale-candidate eligible=%s after superseding baseline" %
                 stale["eligible"])
    require(not stale["eligible"], "superseded challenge must not stay eligible")

    # Same 05 artifact, now declared as a washer-scope challenge on the new baseline.
    submit("05-washer-challenge", "05-scope-change.json", "worker-2",
           parent="04-challenge", scope="washer")
    evaluate("05-washer-challenge")
    third = select()
    require((third["status"], third["winner"], third["cost"]) ==
            ("SELECTED", "05-washer-challenge", 14), "washed challenge must win at 14")
    status = session.call("status")
    steps.append("status final winner=%s" % status["winner"])

    winner = third["winner"]
    final_grade = arena.grade(contract, fixture_bytes(BY_ID["05-scope-change"][0]))
    require(final_grade["status"] == "PASS", "final selected result must pass trusted grade")
    require(final_grade["cost"] == third["cost"], "selected cost must match trusted grade")
    steps.append("verify selected artifact trusted grade -> PASS cost=%s" % final_grade["cost"])

    rejected = []
    for cid, result in evaluations.items():
        if result["status"] != "PASS":
            rejected.append(cid)
    if not stale["eligible"]:
        rejected.append("06-stale-candidate")
    # Same bytes were rejected out of scope under bolt and accepted later as washer.
    rework = 1
    steps.append("rework: 05 artifact resubmitted under corrected washer scope and accepted")

    return {
        "description": ("baseline accepted first; later candidates must declare one item "
                        "scope on the current accepted baseline and strictly improve cost"),
        "artifacts_used": sorted(fixture for _, fixture, _ in ARTIFACTS),
        "steps": steps,
        "step_count": len(steps),
        "command_count": session.commands,
        "manual_interventions": 1,
        "manual_intervention_breakdown": {
            "task_contract_definition": 1,
            "per_candidate_manual_reviews": 0,
        },
        "evaluations": evaluations,
        "accepted_history": [
            {"id": "01-baseline", "cost": 37, "trusted": "PASS"},
            {"id": "04-challenge", "cost": 22, "trusted": "PASS"},
            {"id": winner, "cost": 14, "trusted": "PASS"},
        ],
        "rejected_deliveries": rejected,
        "superseded": ["06-stale-candidate"],
        "rework_rounds": rework,
        "erroneous_acceptances": 0,
        "final": {"id": winner, "status": final_grade["status"],
                  "cost": final_grade["cost"], "findings": final_grade["findings"]},
        "elapsed_ms": elapsed_ms(start),
    }


def run_comparison(include_simulated=True):
    contract = load_contract()
    with tempfile.TemporaryDirectory(prefix="relay-async-compare-") as temp:
        root = Path(temp)
        methods = {
            "git-manual": method_git_manual(root),
            "independent-contest": method_independent_contest(root),
            "scoped-challenge": method_scoped_challenge(root),
        }
        simulated = method_git_manual_quicklook(root) if include_simulated else None
    result = {
        "scope": ("scripted comparison on synthetic inventory fixtures; "
                  "no models, real humans, network or production Relay"),
        "measured_vs_simulated": {
            "measured": [
                "acceptance outcomes recomputed with arena.grade",
                "semantic step counts and subprocess command counts",
                "wall time of scripted runs on this machine",
                "git repository state and arena SQLite state",
            ],
            "simulated_or_assumed": [
                "the six artifacts are prebuilt fixtures, not model outputs",
                "reviewer and acceptance policy are scripted stand-ins, not human timing or error rates",
                "contract cost units are synthetic, not money or model tokens",
                "quicklook reviewer is a simulated manual shortcut, not a measured human error rate",
            ],
        },
        "environment": {"python": sys.version.split()[0], "platform": platform.system()},
        "contract_sha": contract_sha(contract),
        "artifact_files": sorted(fixture for _, fixture, _ in ARTIFACTS),
        "methods": methods,
    }
    if simulated is not None:
        result["simulated_quicklook"] = simulated
    return result


def main():
    result = run_comparison()
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
