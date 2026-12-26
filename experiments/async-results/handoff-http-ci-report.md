# Scoped HTTP qualification on GitHub-hosted runner (2026-12-26)

The public repository used the standard `ubuntu-24.04` GitHub-hosted Linux runner, not a larger/paid or self-hosted runner. [GitHub Actions billing documentation](https://docs.github.com/en/actions/concepts/billing-and-usage) identifies standard hosted runner usage in public repositories as free. No user Work/Codex, paid API, production service, third-party credentials, or GitHub repo setting changes were used.

- Workflow and smoke code commit: [5ef45f9a3414be8b63f7a9f5470036649914785b](https://github.com/ttahc/agent-relay/commit/5ef45f9a3414be8b63f7a9f5470036649914785b)
- Actual [workflow run 51927933533](https://github.com/ttahc/agent-relay/actions/runs/51927933533): completed / success; [job 160550110793](https://github.com/ttahc/agent-relay/actions/runs/51927933533/job/160550110793): completed / success.
- Standard runner observed Python 3.13.18, local ext4 (/dev/sda1). Original production filesystem qualification 33 checks passed. No filesystem, lifecycle or AF_UNIX guard was bypassed.
- Scoped workflow triggered by only the named independent research branch and two workflow/smoke paths; GitHub token content permission read-only, checkout does not persist credentials. No secret inputs or external deployment.

## Actual result

| Check | Runner outcome |
| --- | --- |
| Build plus original `verify_phase1` | Success, 8s, including combined delivery/return/review/close, observer read-only and queued permission recheck |
| `verify_round` | Success, 14s, 31 distinct isolation cases; report backend ext4 / qualification 33 |
| `verify_assistant_integration` | Success, 21s, 10 assistant/delegation PASS markers |
| New `verify_handoff_http.py` | Success, 9/9 actual loopback HTTP smoke checks, with real service process restart and security schema 5 |

Selected genuine job log lines:

```text
Python 3.13.18
/      /dev/sda1 ext4
verify_phase1 ... ok (8s)
verify_round ... ok (14s)
verify_assistant_integration ... ok (21s)
3/3 项通过
PASS HTTP fixture qualified storage 33 checks
PASS HTTP fixture migrated security schema 5
PASS authorized HTTP reviewer reads exact output
PASS unassigned HTTP successor denied inherited file
PASS HTTP successor reads exact previous manifest
PASS HTTP successor recovers exact old bytes
PASS HTTP task detail provides required return goal
PASS HTTP same-project third worker denied file and inherited goals
HTTP_ARTIFACT_SHA256 55b8b6c0a2db6b0533581d29e3e1afbcda1aa9b263fe491666eccdf9736f1850
PASS HTTP role revoke removes inherited access and goals
HTTP_HANDOFF_SMOKE 9 checks passed
ROUND_BACKEND ext4 QUALIFICATION 33 CASES 31
```

The new smoke went through normal production service launch (including local Unix-domain control), genuine HTTP bearer/browser authentication, real file-backed ledger, original producer delivery, authorized return, explicit handoff, process shutdown and restart, successor claim, artifact HTTP endpoint readback and required-action task view. The exact old bytes and manifest were retrieved only after the valid successor claim; another project participant and revoked executor were denied. No old review record was shown to the successor.

Previous [local Service integration](service-integration-report.md) documented that the Dot cloud environment rejected AF_UNIX socket construction even before binding; the three original HTTP suites were blocked there, not reported as passed. The alternate public hosted runner now establishes the HTTP result without changing any guard, and complements the [multi-handoff actual Service tests](handoff-chain-report.md). This is **single-runner loopback HTTP** evidence, not a real independent device, remote LAN/TLS, long-duration deployment or rootless Podman production qualification. All fixtures are synthetic.
