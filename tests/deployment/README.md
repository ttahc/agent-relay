# Rootless deployment verification

The integrated candidate workflow runs this gate on a standard public GitHub-hosted Ubuntu runner with the same commit as the other three jobs. Its actual OS and engine versions are evidence of capabilities, not required host versions. The application runtime still requires Python 3.13+ and supported local storage; the rootless test needs a real private ext4 bind, ordinary local rootless Podman, a functioning existing systemd user manager and UID mapping. The host-side verifier uses `hashlib.file_digest` (Python 3.11+); actual CI uses Python 3.13. No host security settings or linger are changed, no privileged container, no production data or exposed public listener.

In a disposable qualified Linux cloud environment with those capabilities (not an existing production service), reserve an independent ext4 directory and run:

```sh
export TASKPOOL_VERIFY_TMP="$(mktemp -d /path/to/qualified-ext4/ar-rootless-XXXXXX)"
export GITHUB_RUN_ID="$(date +%s)" GITHUB_RUN_ATTEMPT=1
python -B build.py
python -B tests/deployment/rootless_preflight.py
python -B tests/deployment/verify_rootless_backup.py run
```

These fixture commands create their own private directories, temporary container names and user units. Do not run them on an ordinary user production environment without isolation. `rootless_preflight.py` observes the actual local engine/ordinary namespace, ext4 bind, existing user manager and a harmless transient marker timer. That marker is capability evidence, not proof of a scheduled production backup.

The second gate uses the normal pinned Containerfile and actual rootless engine, comparing both image-produced package fingerprints with the independent reference build. The actual fresh installer exercises its explicit optional `AR_BACKUP_DIR` and new named volume. A different actual source service uses a private ext4 bind mapped by `--userns=keep-id:uid=10001,gid=10001`; no host permission widening or implicit archive mount. Containers are nonprivileged, read-only except private mounts, drop capabilities and publish only loopback. Existing rootful WSL scripts are unchanged.

The [formal rootless entry](../../docs/运维与升级.md) installs a user-scoped `Persistent=true` calendar timer, does not enable linger, pins the existing container and private archive, and uses the same live `upgrade-control backup` plus strict `verify-backup.py`. The test triggers the actual installed timer, checks exact head/manifest, exercises same-config idempotency, conflicting configuration and missing/wrong bind/ID refusal, then deliberately produces a synthetic incomplete TLS snapshot and verifies the strict verifier makes the service fail visibly without falsely reporting success. Uninstall disables only its own timer/unit/config, preserves other units/container and both archive snapshots, and does not stop the source service.

After shutting down the source normally, a second actual rootless container uses a different canonical application root and exact image-matched package. Raw relocation must fail; actual 33-probe requalification then opens the intact ledger, and the ordinary published client claims/downloads/shows the required work over local TLS. Unauthorized access fails and the original ledger/backup stay unchanged. This relocated application root is a deliberate fixture, not instructions to change the production container's application path.

If the existing user manager is unavailable, a separately labeled direct local backup fallback may test independently available components, but the full timer gate fails rather than declaring acceptance. Do not bypass the rootless, storage or lifecycle guards. This short, actual calendar trigger does not prove persistence across logout/reboot, 24-hour service, remote LAN/TLS, or production installation. No real credentials or archives are uploaded.
