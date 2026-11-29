# Local acceptance, 2026-11-29

## Environment replacement

Three fresh QEMU overlays booted Ubuntu 24.04.5 LTS amd64 using a read-only image and an offline official Codex artifact. Each reported `codex-cli 0.172.0`. On the next run the selected binary was ready, and the Claude and Devin paths were absent. The final guest validated its NoCloud user-data and network configuration. The guest reported 141.04 s of uptime at cloud-init completion. No vendor account was needed. Use the [verified worker definition](../examples/worker-codex-amd64.json) with the artifact whose SHA-256 it specifies. The measured image came from [Canonical's Noble cloud image archive](https://cloud-images.ubuntu.com/noble/20261017/).

Two guests exercised the separate receiving directories using two unprivileged Linux identities. Each could create its own incoming file. Each was denied listing that directory, reading or writing the other worker's files, and reading or overwriting protected generations. The Windows [descriptor fixture](../examples/windows-inbox-acl.json) ran a further 96 decisions through the actual Authz API in memory. Repeat on Windows with `pwsh -NoProfile -File scripts/test-windows-inbox-acl.ps1`. Real user groups, open writer handles, share negotiation, tailnet policy, firewall configuration and cloud synchronization require a deployment rehearsal.

Separate fresh Ubuntu guests ran the official [Claude Code 2.1.326 binary](../examples/worker-claude-amd64.json) and the [Devin 3000.15.14 archive](../examples/worker-devin-amd64.json) under UID 65534. Each guest installed the selected tool, ran its version command, confirmed that reapplying the definition reported ready, and removed it. The Devin bundle contained 248 files. These tests used offline artifacts and did not invoke provider login or inference.

## Network isolation

The offline network drill put the worker and six synthetic listeners in separate Linux network namespaces inside a guest without a host-facing NIC. Before filtering, all six endpoints responded. With the worker egress rules in place only the staging endpoint on TCP 445 responded. Each of the other five destinations had its own positive drop counter and timed out. All six still responded from inside the service namespace. The guest returned to a loopback-only configuration afterward.

## Checkpoint recovery on a single host

Three runs of `python scripts/recovery_drill.py` in a fresh locked Python 3.12 environment restored an unfinished 130-byte Git diff into a second clone. Each run made the initial workspace and primary vault unavailable, opened an independently exported encrypted generation with its separate recovery key, validated the pinned Git base and checked the recovered file hash. One later uncheckpointed file was lost in each run, as expected. All transfers used local storage on one Windows PC.

| Run | Checkpoint age at simulated loss | Loss to verified restoration |
|---|---:|---:|
| 1 | 1.860 s | 0.844 s |
| 2 | 1.875 s | 0.860 s |
| 3 | 1.875 s | 0.859 s |

The timings exclude image boot, provider sign-in, transport delay and off-site retrieval. Receiver acceptance binds the authenticated worker, generation ID and bytes. Signed receipts survived retries. Cross-worker substitution, damaged storage, a wrong vault key, a malformed patch and a wrong receipt were all rejected.

## Recovery onto a new Ubuntu guest

In a separate cold replacement drill the original Ubuntu guest produced an unfinished Git patch. The Windows host queued, sent, received and exported its protected generation and verified the local acknowledgement. After a forced stop of the old guest, the host imported the independent export into an empty receiver database. A fresh Ubuntu disk received only the base Git bundle and the restored packet. The guest checked and applied the patch. Both guests reported the same Git base, patch SHA-256, file SHA-256 and a single modified tracked file. The replacement had no access to the original guest disk and lacked its runtime marker.

The host's monotonic clock measured 102.562 seconds from the forced stop to verified recovery, including the replacement boot. The last checkpoint was 1.915 seconds old at the stop. All pending work in this trial had been checkpointed and survived. This one measurement used local transport and a locally available base image and Git bundle.

## Controller, Iris and kinko

A local workerd drill used the Iris board implementation at `34e385f5`. Two independent local state directories were used. SQLite backup preserved the logical content of all twelve application tables, including the checkpoint event, request, generation and lease. The old process stopped before release and reassignment. The replacement obtained a fresh generation. Its progress succeeded and the old generation was refused. The restored board required fresh gateway grants. This exercise covered a single offline snapshot. Live Cloudflare recovery, identity migration, OAuth KV records, R2 attachments, and concurrent controllers require their own recovery procedures. [Durable Object SQLite storage and recovery](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)

An independent fixture paired Noah's approved issue read with a fixed controller-side `kinko run` operation using kinko `18e594b9`. A single synthetic provider value reached only the fixed child. Scope and replay failures skipped the provider. A provider failure suppressed the success reply. The worker received only the approved issue number and state. The fixture used a temporary encrypted vault and inspected its logs and databases for the synthetic values. Production provider bindings and authentication remain deployment work.

## Build and distribution

The Windows test environment used the locked cryptography 49.0.0, cffi 2.1.1 and pycparser 3.12. The installed wheel metadata declared Apache-2.0 OR BSD-3-Clause, MIT-0 and BSD-3-Clause respectively. The cryptography wheel included OpenSSL 4.0.1 and a software bill of materials for 39 Rust components. Review the exact wheel for each platform prior to redistribution. Git and gitleaks are operator-installed tools. The repository does not redistribute them or the vendor CLI. MIT is a candidate for the project's own license pending the owner's decision.
