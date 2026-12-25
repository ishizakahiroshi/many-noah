# Local acceptance, 2026-11-29

## Environment replacement

Three fresh QEMU overlays booted Ubuntu 24.04.5 LTS amd64 using a read-only image and an offline official Codex artifact. Each reported `codex-cli 0.172.0`. On the next run the selected binary was ready, and the Claude and Devin paths were absent. The final guest validated its NoCloud user-data and network configuration. The guest reported 141.04 s of uptime at cloud-init completion. No vendor account was needed. Use the [verified worker definition](../examples/worker-codex-amd64.json) with the artifact whose SHA-256 it specifies. The measured image came from [Canonical's Noble cloud image archive](https://cloud-images.ubuntu.com/noble/20261017/).

Two guests exercised the separate receiving directories using two unprivileged Linux identities. Each could create its own incoming file. Each was denied listing that directory, reading or writing the other worker's files, and reading or overwriting protected generations. The Windows [descriptor fixture](../examples/windows-inbox-acl.json) ran a further 142 decisions through the actual Authz API in memory. Repeat on Windows with `pwsh -NoProfile -File scripts/test-windows-inbox-acl.ps1`. A Windows 11 NTFS rehearsal over encrypted SMB 3 showed why the upload descriptor is part of the fixture. When the receiving directory had no inheritable entries, each upload received the uploader's default descriptor. The worker could read back and overwrite its own upload, and the receiver could not read it without elevation. With the current inheritable receiver entry and inherit-only OWNER RIGHTS entry, the worker could still create a file. Reading it back and overwriting it were refused, and the receiver read the upload without elevation. In both runs, listing, renaming and smbclient's delete were refused. The smbclient delete lists the directory first. Anonymous, wrong-password and SMB 2.1 (unencrypted) connections were also refused. `smbclient --client-protection=off` still encrypts when the share requires it, so it does not test the unencrypted path. Real user groups, open writer handles, share negotiation, tailnet policy, firewall configuration and cloud synchronization require a deployment rehearsal.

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

A local workerd drill used the Iris board implementation at `34e385f5`. Two independent local state directories were used. SQLite backup preserved the logical content of all twelve application tables, including the checkpoint event, request, generation and lease. The old process stopped before release and reassignment. The replacement obtained a fresh generation. Its progress succeeded and the old generation was refused. The restored board required fresh gateway grants. This exercise covered a single offline snapshot. A second local workerd drill used Iris `4da467e`, whose board had 32 tables. It exported the board SQLite and read the attachment index from the exported table. It exported each text and image body from R2 by key and only counted the OAuth KV keys. An empty state directory received the SQLite and the bodies, but no KV records. The restored board kept the request, generation and progress event and served both attachments byte for byte. A token request from the earlier OAuth client returned `invalid_grant` on the original board and `invalid_client` on the restored board, and a new registration succeeded. The restored data was verified 30.5 seconds after the stop. Live Cloudflare recovery still needs an owner-only export path, because Durable Object SQLite cannot be downloaded directly. Identity migration and concurrent controllers also require their own procedures. [Durable Object SQLite storage and recovery](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)

An independent fixture paired Noah's approved issue read with a fixed controller-side `kinko run` operation using kinko `18e594b9`. A single synthetic provider value reached only the fixed child. Scope and replay failures skipped the provider. A provider failure suppressed the success reply. The worker received only the approved issue number and state. The fixture used a temporary encrypted vault and inspected its logs and databases for the synthetic values. Production provider bindings and authentication remain deployment work.

## Additional replacement trials

Three further old/new Ubuntu pairs used synthetic tracked changes and explicitly selected new text files. A temporary Git index left the real index and unrelated staged changes intact. Each time the receiver retained an independent encrypted copy, the old VM was forcibly stopped, and a freshly booted VM verified a new checkout against the saved file and patch hashes. The clock started when the old process stopped and ended when the replacement reported these checks. Cached boot images and a local offline transport were available.

| Receiver revision / scenario | Patch bytes | Checkpoint observation to loss | Loss to verified checkout | Edits after the saved checkpoint |
|---|---:|---:|---:|---|
| `690f99c` / small | 357 | 2.101 s | 152.121 s | None |
| `690f99c` / before next checkpoint | 81,888 | 2.004 s | 99.308 s | One later new file missing, one later tracked edit rolled back |
| `690f99c` / receiver unavailable, damaged copy rejected | 929,089 | 3.331 s | 97.864 s | None |
| `6dda374` / receiver-owned quarantine | 2,687 | 1.985 s | 101.781 s | None |

The three comparable trials had a median RTO of 99.308 s and a 54.257 s spread. The fourth trial exercised the new ingest path. The loss intervals describe these deliberately timed checkpoints. They do not establish a production backup schedule.

A stopped receiver produced zero receipts during a 7.163 s outage. Its sender kept both new packets and rejected two unreceipted acknowledgements. After restart, signed acknowledgements and restored file hashes were verified in 3.030 s. A separate trial filled all eight spool slots, refused a ninth, then delivered all eight. After deliberately damaging the newest export, the operator restored an explicitly selected earlier generation and measured the resulting loss.

A fresh Ubuntu guest with 1 GiB of configured RAM, no swap and no external NIC installed Codex 0.172.0, ran its version command unprivileged and reported ready on reapplication. This qualifies the memory-limited installation path. Real inference load, provider sign-in and cloud network latency remain unmeasured. Windows unit suites on Python 3.12 and 3.15 each passed 37 tests and skipped two POSIX-only tests. A separate Ubuntu guest exercised strict administrator umasks, protected cache permissions, public command traversal, and refusal to widen existing private directories.

The new receiver passed independent restart, wrong-key, queue-capacity, concurrent promotion and authenticated duplicate-delivery checks. The real kinko CLI contract passed in an isolated environment pointing at the revised package. A rerun of the local Iris recovery returned the saved request, generation and lease in 3.875 s, rejected the superseded synthetic credential and old heartbeat, and allowed only the replacement's update.

## Distribution inputs

The Windows test environment used the locked cryptography 49.0.0, cffi 2.1.1 and pycparser 3.12. The installed wheel metadata declared Apache-2.0 OR BSD-3-Clause, MIT-0 and BSD-3-Clause respectively. The cryptography wheel included OpenSSL 4.0.1 and a software bill of materials for 39 Rust components. Review the exact wheel for each platform prior to redistribution. Git and gitleaks are operator-installed tools. The repository does not redistribute them or the vendor CLI. The project's own license is MIT.

On 2026-12-25 the lock moved to cryptography 51.0.1 with the same cffi and pycparser. Every release from 44.0.0 to 49.0.0 has a published flaw in PKCS#7 decryption (CVE-2026-69247), which Noah does not call. The Windows wheel declares the same license, includes OpenSSL 4.1.1 and a software bill of materials for 40 Rust components. A vault and a receipt made with 49.0.0 were accepted by 51.0.1. The unit tests and the recovery drill passed on Windows with Python 3.11 and 3.14.
