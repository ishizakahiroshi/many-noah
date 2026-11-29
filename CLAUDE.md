# Many Noah

Many Noah provides reproducible worker configuration and checkpoint recovery. The [README](README.md) describes the CLI and the [runbook](docs/operations.md) describes the trust boundaries. Iris owns scheduling and leases. kinko owns its local vault.

Use synthetic data in tests. Run `python -m unittest discover -s tests` before proposing code changes. Keep the receiver key, credentials and personal infrastructure outside Git. Fixtures must be inert and vendor authentication must remain provider-managed.

## Secret scans

Run `node scripts/secrets-scan.mjs --all-tracked --block` and `gitleaks dir --redact .` on the candidate. The staged hook is installed with `scripts/install-hooks.ps1`. Release requires a separate owner decision.
