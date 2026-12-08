# Host recovery (noah-host/v1)

Many Noah can preserve one Linux host's selected configuration, data and Git work so that a clean host from any provider can take over after the original is lost. This page is the contract for operators and for agents that run the procedure. The formats and commands below are version 1. Later versions add fields or commands; they do not change the meaning of these.

## What is kept and what is rebuilt

A snapshot keeps only what the host definition selects:

- Files and trees under named roots, for example a work account's home and a service's configuration directory.
- Git working copies: the HEAD commit, commits not yet on the upstream (as a Git bundle), the uncommitted diff against HEAD and untracked files that Git does not ignore.

The operating system, packages, caches and anything that can be downloaded again are rebuilt, not copied. Credentials are never copied: provider sign-in, SSH keys, storage keys and tokens are issued again for the new host. Process memory, terminal sessions and running AI sessions are not moved. Empty directories, symbolic links (except links that Git tracks in a working copy, which the diff carries), file ownership, ACLs, extended attributes, ignored files, submodule working trees and the split between staged and unstaged changes are not kept. Permission bits are. Names that are not valid UTF-8 are counted as `unportable` and skipped; a changed tracked file with such a name stops the snapshot, because the diff would carry it unchecked.

## Keys and who holds them

| Item | Where it lives | Purpose |
|---|---|---|
| Recovery identity (`AGE-SECRET-KEY-1...`) | The owner's trusted machine and an offline copy. On a host only while `restore-host` runs, removed right after | Opens snapshots. Any standard age tool can use it |
| Recipient (`age1...`) | The host definition | Seals snapshots. Public |
| Host signing key | `/etc/many-noah/host.sign`, root-only, on the host | Signs each index entry |
| Host public key (`ed25519:...`) | The owner's trust file | Restore accepts only entries that verify against it |
| Mirror write credential | rclone configuration of root on the host | Copies new files. Should not be able to delete or overwrite (see Retention) |
| Mirror administration credential | The owner only | Deletes expired generations |

A host that is compromised can read its own data and sign new entries, but it cannot open earlier generations, because it never holds the recovery identity. The work account on the host cannot read the signing key, the local store or the mirror credential.

## Size profiles

`host-check PROFILE` compares a machine with a profile. Work limits apply to the whole work account through its systemd user slice. They are starting points, not measured guarantees.

| Profile | Accepted memory | Work account limit (high / max) | Swap file | Snapshot interval | Snapshot size limit | Local generations | Free disk |
|---|---|---|---|---|---|---|---|
| `1g` | from 900 MiB | 512 / 640 MiB | 1 GiB | 30 min | 64 MiB | 3 | 2 GiB |
| `2g` | from 1,800 MiB | 1,280 / 1,536 MiB | 1 GiB | 15 min | 128 MiB | 5 | 4 GiB |
| `4g` | from 3,600 MiB | 2,816 / 3,328 MiB | 2 GiB | 15 min | 256 MiB | 8 | 8 GiB |

A snapshot from one profile can be restored on a host of another profile if the restored work fits there.

## Host definition

```json
{
  "format": "noah-host/v1",
  "host": "dev-a",
  "profile": "4g",
  "recipients": ["age1..."],
  "roots": {"acct": "/home/dev", "tool": "/etc/example-tool"},
  "files": [
    {"root": "acct", "path": ".config/example/config.toml"},
    {"root": "acct", "path": "notes", "tree": true},
    {"root": "tool", "path": "tool.conf"}
  ],
  "repos": [{"root": "acct", "path": "work/project"}],
  "exclude": ["node_modules", "cache", "*.log"],
  "deny": ["company"],
  "limits": {"max_files": 20000},
  "system": {"user": "dev", "remotes": ["primary:noah-store", "secondary:noah-store"]}
}
```

- `host` is a new identifier for every machine. A replacement gets its own name and signing key.
- Paths are relative POSIX paths under a root. Trees are walked without following links; links, sockets and devices are counted and skipped, and `.git` directories inside trees are skipped (list working copies under `repos`).
- Git runs as the owner of each working copy. A working copy is captured only if its `.git` directory and configuration belong to that owner and no other account can change them or the directories on its path (on the path, a sticky directory such as `/tmp` counts as unchangeable by others; group write is accepted only for the owner's user private group, named after the account and used by no one else, as far as the account databases show).
- `exclude` patterns skip files and directories. A pattern without `/` matches any path component.
- `deny` patterns make the snapshot fail if a selection reaches them. Use it for data that must never leave the host class, such as another organisation's work.
- Credential stores always fail the snapshot unless they are excluded explicitly: `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`, `.password-store`, `.cloudflared`, keyrings, `.config/gh`, `.config/gcloud`, `.config/rclone`, `.config/kinko`, `.env` and `.env.*`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `.pgpass`, `.vault-token`, `.s3cfg`, `.dockercfg`, `credentials*`, `auth.json`, WireGuard and NetworkManager connection files, `*.pem`, `*.key`, `id_*` key files, `*.sign` and similar.
- `limits` may lower or raise `max_total_bytes`, `max_file_bytes` and `max_files` up to 1 GiB, 256 MiB and 100,000.
- `system` is used by `host-apply` and `host-cycle`: `user` (required), `packages` (default `git`, `rclone`, `gitleaks`), `remotes` (up to four rclone remotes or local directories), and the paths `store`, `signing_key`, `definition_path`, `trigger_dir`, `status_path` and `noah_command`, which default to `/var/lib/many-noah/store`, `/etc/many-noah/host.sign`, `/etc/many-noah/host.json`, `/var/lib/many-noah/trigger`, `/var/lib/many-noah/status.json` and `/usr/local/bin/many-noah`.
- `host-apply` and `host-cycle` read the definition only if it and its directory are owned by root and not writable by others, because the definition decides what root copies.

## Store layout

```text
objects/<host>/<seq>-<digest16>.tar.gz.age   sealed snapshot (age, X25519)
index/<host>/<seq>.json                       signed entry: seq, time, object digest and size, previous entry hash
state/offsite/<remote-id>/<host>/<seq>        local only: copy verified on that mirror
state/content/<host>                          local only: digest of the last sealed content
tmp/, .lock                                   local only
```

Each index entry carries the SHA-256 of the previous entry, so a missing or replaced generation shows up as a gap or a broken chain. Index entries contain no file names. Inside the object is a gzip tar whose first member `noah/snapshot.json` lists every file with its SHA-256 and mode.

Without Many Noah, a generation opens with standard tools: `age -d -i recovery.key OBJECT | tar -xz`. Check the object's SHA-256 against a signed index entry first.

## Commands

All host commands print one JSON object on standard output. On failure they print `{"error": CODE, "detail": TEXT}` on standard error, where the detail never contains file contents.

| Command | Runs as | Result |
|---|---|---|
| `keygen-identity OUT` | owner | Writes a new recovery identity (refuses to overwrite). Prints the recipient |
| `keygen-host OUT`, `host-key-public KEY` | root on the host | Writes a signing key or prints its `ed25519:` public key |
| `host-check PROFILE [--path P]` | anyone | Observed memory, swap, disk and architecture with findings; `fits` is false on an error finding |
| `host-plan DEF` | root | What `host-apply` would change, and the profile check |
| `host-apply DEF [--skip STEP]` | root | Packages, work account (refused if it is in an administrative group), swap, slice and journal limits, store and signing key, snapshot units. Prints the signing public key |
| `snapshot DEF --store S --signing-key K [--allow-unscanned]` | root | Seals one generation. If the selected content is identical to the last generation, reports `unchanged: true` with that sequence number and adds nothing |
| `host-cycle DEF` | root (the service) | Snapshot, copy to every remote, prune local objects verified everywhere (or keep the profile's number of generations when there is no remote). Refuses with 4 when free disk is below the profile. `ok` is false if a remote failed; that copy stays pending |
| `request-snapshot [--wait SECONDS] [--status PATH]` | work account | Asks the service for a run. With `--wait`, returns after a run that started after the request has finished, with its `ok`, `seq` and per-remote result from the public status file. Requests are appended to a root-owned file; the status file's `run`, `epoch` and `covers_size` decide which requests a run covered, so a clock that steps backwards cannot confirm a request early |
| `store-verify STORE HOST --trust ... [--no-objects]` | anyone | Every generation with signature, chain and object status, `missing` sequence ranges, `problems`, `highest_present`, `latest_restorable`, its `age_seconds` and the total `bytes`. `ok` is true only when the highest index file present is restorable and nothing is missing or wrong |
| `offsite-push STORE REMOTE HOST` | root | Copies pending generations and verifies them by downloading them again. Generations whose verified copy disappeared from the remote are copied again, or reported with 8 when they are no longer local |
| `offsite-fetch REMOTE DEST HOST --trust ... [--seq N] [--min-seq N]` | restorer | Downloads the index and the newest generation whose object verifies. Reports `highest_present`, `problems`, `missing` and `age_seconds` |
| `restore-host STORE HOST OUT --identity ID --trust ... [--seq N] [--min-seq N] [--allow-older] [--grant ROOT=USER]` | root or owner | Verifies and unpacks one generation into a new directory or an empty one that only the caller can change. Refuses with 5 when the highest index file present is not restorable, unless `--allow-older` or `--seq` says which older generation to use; `--min-seq` refuses anything older. A grant moves that root's part into `OUT/grant-ROOT/`, owned by USER |
| `place STAGING --map ROOT=/path [--dry-run] [--replace]` | owner of each destination | Writes restored files. Existing different files, links and directories that another account can change are reported as conflicts and left alone; `--replace` replaces different regular files and keeps `<name>.noah-prev`. Roots without a mapping are listed as `unmapped_roots` |
| `apply-repo STAGING ROOT PATH CLONE [--allow-other-remote]` | owner of the clone | In a clean clone of the same remote: fetches the bundle, checks out the branch at the saved HEAD, applies the diff, writes untracked files and verifies every hash and tracked link |
| `store-prune STORE HOST --keep N --require-remote R...` | root | Removes local objects already verified on every named remote. Index entries stay |

Trust is given as `--trust HOST=ed25519:BASE64` or `--trust-file F` with `{"hosts": {"HOST": "ed25519:BASE64"}}`. For a lost or retired host use `{"key": "ed25519:BASE64", "until_seq": N, "until_hash": HASH}` or add `--retired HOST=N:HASH`, taking HASH from the `hash` that `store-verify` reports for generation N. Later entries are reported as `after-retirement` and entries the chain does not reach as `unanchored`; neither is restored.

Exit status: 0 success, 1 other failure, 2 usage, 3 the scanner matched, 4 a limit or capacity, 5 verification (signature, chain, digest, wrong identity), 6 the store is busy, 7 refused by a boundary (credential store, denied path, link, wrong owner), 8 transfer failed.

A generation counts as saved off-site only when `offsite-push` (or `host-cycle`) reports it for that remote: rclone copied it with `--immutable` and then read it back with `check --download`.

## Procedures

### Prepare a new host

1. On a trusted machine, build the offline kit and keep it next to the mirrors: `python scripts/make_kit.py KIT --python 3.12 --arch x86_64`. Record the printed `fingerprint` (the SHA-256 of `SHA256SUMS`) with the trust file, not inside the kit. On the host, as root, compare `sha256sum KIT/SHA256SUMS` with the recorded value, then run `sh KIT/install.sh FINGERPRINT`; it installs nothing if the value differs, any file fails its checksum, or the kit holds a link or a file the list does not name. The kit carries the source, the locked wheels and SHA256SUMS, so it needs neither GitHub nor PyPI.
2. `many-noah host-check 2g` (the intended profile).
3. Copy the host definition to `/etc/many-noah/host.json` and run `many-noah host-plan`, then `many-noah host-apply`.
4. Record the printed signing public key in the owner's trust file under the new host name.
5. Configure the mirrors in root's rclone configuration with credentials that can only add objects. Run `many-noah host-cycle /etc/many-noah/host.json` once and keep its JSON.

### Keep it protected

The timer runs `host-cycle` at the profile's interval, and the work account can call `many-noah request-snapshot --wait 300` after a configuration change or at the end of a task. A request made while a run is active is served by another run right after it, at most once a minute. The status file holds times, sequence numbers and remote ids only. Check `store-verify` against each mirror from the owner's side now and then; `ok` false or a large `age_seconds` needs attention. A failed remote copy stays pending and is retried on the next cycle.

### Replace a lost host

1. Keep the old host out of service: revoke its mirror credential, provider sessions, VPN identity and any task leases. Its index entries remain valid for restoring. In the trust file, record the last generation you accept and its `hash` from `store-verify` as `{"key": "ed25519:...", "until_seq": N, "until_hash": "..."}` (or pass `--retired OLD-HOST=N:HASH`). Only that entry and the earlier entries its chain reaches are restored, so a stolen key can neither add later generations nor replace earlier ones.
2. Build the new host as above with a new host name and signing key.
3. Fetch from every mirror that works, each into its own empty directory: `many-noah offsite-fetch REMOTE /root/restore/store-1 OLD-HOST --trust-file trust.json`. Use the mirror with the highest `seq`, and pass the largest `highest_present` of all mirrors as `--min-seq` in the next step so that a mirror that lost its newest files cannot roll the host back silently. If no mirror can restore the newest generation, decide explicitly whether an older one is acceptable (`--allow-older` or `--seq N`).
4. `many-noah restore-host /root/restore/store-1 OLD-HOST /var/lib/many-noah/restore/staging --identity owner.agekey --trust-file trust.json --min-seq N --grant acct=dev`. Check `age_seconds` (how old the restored state is) and `missing_generations`. Remove the identity from the host afterwards.
5. As root, `place` the root-owned roots from the staging directory. As the work account, `place STAGING/grant-acct --map acct=/home/dev`.
6. As the work account, clone each repository from its remote with the new host's own credentials and run `apply-repo STAGING/grant-acct acct work/project ~/work/project`.
7. Sign in to providers again through their official flows and resume work from the task system with a new assignment.

## Retention and storage budget

Noah never deletes anything from a mirror. Prune old generations with the owner's administration credential, keeping at least the newest verified generation of each host. With object storage, give the host a key that can add objects only, or enable object retention rules (for example bucket locks) so a compromised host cannot remove earlier generations. A synchronising client that mirrors deletions is not a backup by itself.

To stay within a free storage tier, estimate `object_bytes` × generations kept × hosts from `store-verify`, which reports the total bytes per host.

## Limits of this version

- Restore stages decrypted data on the restoring machine. Do it on a trusted machine or on the fresh host, and remove the identity afterwards.
- Selected files must be text or binary files up to the per-file limit; Git diffs may contain binary patches.
- The scanner finds known secret patterns only. It runs gitleaks when installed and always checks for private key blocks and age identities.
- Measurements are in [the acceptance record](verification.md). Provider provisioning time and cloud transfer time are deployment specific.
