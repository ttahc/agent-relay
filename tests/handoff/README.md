# Handoff integration candidate

This independent candidate is based directly on main `59712e058a681a5994d29f1b2c1e11c2a97fc163`. It contains only the verified handoff access/remaining-goal production changes, operation manual note and four targeted synthetic regression fixtures plus a scoped CI workflow. No experimental scoring framework, research databases, generated logs or historical toy artifacts are part of the candidate.

On a genuinely qualified local ext4 Linux volume with Python 3.13+ (and Node 22 for the project's existing checks), run:

```sh
python -B run_checks.py
python -B tests/handoff/verify_cold_service.py
python -B tests/handoff/verify_handoff_chain.py
python -B tests/handoff/verify_handoff_http.py
python -B tests/handoff/verify_handoff_restore.py
```

Set `TASKPOOL_VERIFY_TMP` to an isolated qualified local directory if needed. For actual HTTP the production service also requires its ordinary AF_UNIX lifecycle control. Do not bypass either guard. The tests use a new disposable file-backed ledger, synthetic identities and bytes; no production data, network service, secrets or model calls. Direct Service tests are not HTTP; the third fixture exercises normal actual server process and loopback HTTP, including byte-for-byte comparison of `/ai-client.zip` with the clean build and real CLI subprocesses in newly created directories. The synthetic accounts already have credentials; activation/enrollment is covered by the existing suites. Positive `claim`, `download TASK --output DIR` and `show TASK` use the downloaded client, with no old manifest path or checksum supplied; third-party, revoked, and old-scope cases check fresh workspaces, not deletion of data legitimately downloaded earlier. The fourth fixture requires OpenSSL. It snapshots the handoff boundary via the live `upgrade-control backup` entry point, uses the existing strict `ops/verify-backup.py` verifier, then manually reconstructs a new private store solely from checked archive objects (not the source store). Raw relocation is denied by the existing location guard; the explicit offline requalification helper verifies the exact snapshot and runs all 33 real destination probes without changing the historical chain. Malformed, mismatched, copied or repeated admissions are checked. With the original synthetic TLS key and pin, a separate listener serves the fixed build and fresh ordinary clients recover the old bytes and required goal; the source ledger remains unchanged. Both listeners are disposable; only loopback connections are made. This verifies data/business restoration and localhost TLS, not a remote LAN client, a timed systemd/Podman trigger, 24-hour soak or formal rootless deployment. The test-only reconstruction is not a supported automatic restore command and never overwrites existing data.

The source fixes and earlier external evidence are recorded in the independent research branches:

- [Actual service integration](https://github.com/ttahc/agent-relay/blob/research/cold-handoff-integration-v01/experiments/async-results/service-integration-report.md)
- [Multiple handoffs and minimal unresolved required goals](https://github.com/ttahc/agent-relay/blob/research/handoff-remaining-v01/experiments/async-results/handoff-chain-report.md)
- [Successful public standard runner HTTP qualification](https://github.com/ttahc/agent-relay/blob/research/handoff-http-ci-v01/experiments/async-results/handoff-http-ci-report.md)

The candidate does not grant historical review rights, score outcomes, auto-accept work, or alter physical resource permissions. It is not merged or deployed.
