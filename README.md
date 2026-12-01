# Many Noah

Many Noah preserves a worker definition and a reviewable Git checkpoint so an operator can rebuild the work on another machine. This local prototype separates the worker, the receiving PC and the recovery key. The offline adapters model a single approved operation and an existing Iris assignment.

Use Python 3.11+, Git and gitleaks. Install the pinned Python dependencies with `uv sync --locked` and activate that environment, or prefix the commands below with `uv run --locked`.

```sh
python -m many_noah --help
python -m many_noah render examples/worker.json
python -m unittest discover -s tests
python scripts/recovery_drill.py
```

The drill creates disposable workspaces, saves an unfinished text change, takes the source worker and primary vault out of use, and restores from an independent encrypted generation. Its JSON gives the age of the checkpoint at simulated loss and the elapsed time to a verified replacement checkout. The [acceptance record](docs/verification.md) gives the measured results and deployment limits.

The [first external worker rehearsal](docs/first-deployment.md) covers the Oracle capacity and cost checks, Windows receiving permissions, recovery from an independent Drive copy, and withdrawal.

For provisioning, put the selected official Linux executable or supported Devin distribution archive in the administrator-owned cache under its SHA-256 digest. Pin the version, architecture and digest in the worker definition. Render cloud-init for Ubuntu 24.04. The example selects no modules. The [operations guide](docs/operations.md) covers install, retry, export, restore and withdrawal. The [adapter contract](docs/integration.md) covers authorization, revocation and board progress.
