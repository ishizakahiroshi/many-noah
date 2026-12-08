# Many Noah

Many Noah preserves a worker definition and a reviewable Git checkpoint so an operator can rebuild the work on another machine. This local prototype separates the worker, the receiving PC and the recovery key. The offline adapters model a single approved operation and an existing Iris assignment.

## Who this is for

Many Noah is a reference implementation for operators who already run AI coding agents on Linux machines they administer. It is not a ready-made backup application. It runs from a clone of this repository, is not published on PyPI, and has no background service or user interface.

On one computer, without other infrastructure, you can render a worker configuration and run the recovery drill below. The drill checkpoints and restores synthetic work in temporary folders.

A real deployment needs the following, which you set up and operate yourself:

- A worker: an Ubuntu 24.04 machine or VM that you administer, with the vendor CLI executables you have verified placed in an administrator-owned cache. Vendor sign-in remains your task.
- A receiver: a trusted machine that holds the encrypted vault and the 32-byte recovery key, with a separate restricted staging area for each worker. The documents use Windows with an encrypted SMB share and NTFS permissions as the example.
- Transport and network rules: Noah writes packet files but does not move them. You copy each packet to the receiver and restrict who can reach it. The example grants only TCP 445 over Tailscale.
- Independent copies: you copy sealed exports to off-site storage and to offline media, and keep the key and the catalog of generations separately. The documents use Google Drive for desktop as the off-site copy.
- Operation: you run each command yourself or script it. Integration with Iris (task assignment) and kinko (secret storage) exists only as offline adapters and test fixtures. Connecting a live Iris board or kinko is deployment work.

The rehearsal guide follows one operator's setup (Oracle Cloud, a Windows receiver and Google Drive). Adapt it to your environment.

## Try it

Use Python 3.11+, Git and gitleaks. Install the pinned Python dependencies with `uv sync --locked` and activate that environment, or prefix the commands below with `uv run --locked`.

```sh
python -m many_noah --help
python -m many_noah render examples/worker.json
python -m unittest discover -s tests
python scripts/recovery_drill.py
```

The drill creates disposable workspaces, saves an unfinished text change, takes the source worker and primary vault out of use, and restores from an independent encrypted generation. Its JSON gives the age of the checkpoint at simulated loss and the elapsed time to a verified replacement checkout. The [acceptance record](docs/verification.md) gives the measured results and deployment limits.

## Replace a whole host

[Host recovery](docs/host-recovery.md) keeps a host's selected configuration, data and Git work in a plain directory store that any copy-only tool can mirror, for example to object storage and a synced folder. Snapshots are standard age files sealed to the owner's key, which never lives on a host, and every generation has a signed, hash-chained index entry. A clean host from any provider is prepared with `host-apply`, restored with `offsite-fetch`, `restore-host`, `place` and `apply-repo`, and installs Noah from an offline kit. Size profiles cover 1, 2 and 4 GB machines.

## Deploy

The [first external worker rehearsal](docs/first-deployment.md) covers the Oracle capacity and cost checks, Windows receiving permissions, recovery from an independent Drive copy, and withdrawal.

For provisioning, put the selected official Linux executable or supported Devin distribution archive in the administrator-owned cache under its SHA-256 digest. Pin the version, architecture and digest in the worker definition. Render cloud-init for Ubuntu 24.04. The example selects no modules. The [operations guide](docs/operations.md) covers install, retry, export, restore and withdrawal. The [adapter contract](docs/integration.md) covers authorization, revocation and board progress.
