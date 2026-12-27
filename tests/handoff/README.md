# Handoff integration candidate

This independent candidate is based directly on main `59712e058a681a5994d29f1b2c1e11c2a97fc163`. It contains only the verified handoff access/remaining-goal production changes, operation manual note and four targeted synthetic regression fixtures plus an independent-runner transfer fixture and scoped CI workflow. No experimental scoring framework, research databases, generated logs or historical toy artifacts are part of the candidate.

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

## Independent cloud runner cold exchange

The candidate workflow runs on every push to the candidate branch (not main). The four original targeted fixtures and the complete 59-group suite still execute on the exact commit. Two additional standard GitHub-hosted Ubuntu runners run concurrently without a shared workspace. The recipient generates a one-time local RSA key and uploads only its public certificate. The producer uses the same-run immutable artifact ID/name, recipient fingerprint and commit binding, stops its synthetic service after a strictly verified backup, and uploads only an OpenSSL CMS RSA-OAEP / AES-256-GCM envelope plus public nonsecret proof. The receiver's key never leaves its runner; authentication failure is a negative control before extraction. Both artifact names include run ID and attempt, polling is limited to 360 seconds, and artifacts have a one-day retention. Sender provenance is the trusted workflow/run and compared digests; the recipient certificate is not a producer signature. Do not use this public test transport with actual credentials, production archives or proprietary data.

The producer and successor use separate fixture credentials and actual published CLI packages. The successor independently builds the same commit, verifies the received snapshot, performs the real 33-probe restoration qualification, starts a localhost TLS listener on the second runner, claims, downloads the original sealed files and reads the exact required item. The deterministic fixture successor modifies only the returned output, preserving the separately checked protected file; the external reviewer verifies the actual revised bytes, and only that reviewer records acceptance. The producer's return record specifies the failed criterion, not an automatic acceptance of the protected file. A conventional Git bundle carries the same old files, manifest and explicit external return contract over the same transport and is independently cloned/repaired/checked as a baseline. No ranking, model calls or user-time/cost advantage are claimed.

This is a real cold file transfer and business continuation across two independent cloud machines, not two model providers, a live cross-device Relay TLS connection, a rootless Debian 13 deployment, systemd timer validation or a 24-hour soak. Both actors are deterministic synthetic test scripts, not paid model agents.

References: [GitHub workflow artifacts](https://docs.github.com/en/actions/tutorials/store-and-share-data), [artifact REST endpoints](https://docs.github.com/en/rest/actions/artifacts), [OpenSSL CMS authenticated encryption](https://docs.openssl.org/3.1/man3/CMS_encrypt/).
