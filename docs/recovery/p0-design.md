> Historical design. [On-demand recovery](on-demand.md) supersedes the scheduling and approval instructions below.

# Adaptive operational recovery — P0 design and inventory

**Installed backup update (#153).** The [live backup contract](live-backup-failure-policy.md)
supersedes earlier diagnostic retention and proof requirements for #3 and #152.
Keep application data, restoration metadata and live checks. Never require a
diagnostic file to admit or complete a backup.

Epic [#3](https://github.com/arthexis/gway-box/issues/3). Status: design only, not an operational implementation. No installation, timer change, service suspension, media mount, write, or physical boot test is authorized by this PR.

## Observed baseline (2026-12-16, America/Monterrey)

Read-only node inventory (GWay Remote receipts ending 489, 490, 491, 492). Historical backup ran 02:00–04:03:15; systemd result success. Root copy receipt completed 03:48:21, rsync 24, 248,417 checksums, 345 symlink records; 21 SQLite snapshots separately verified. Physical boot remains required. No receipt contents, private data, database dumps or card identifiers copied to Git. The historical reference is [legacy-backup.txt](reference/legacy-backup.txt); it is inert documentation, NOT an installer or executable.

| Host source | SHA-256 of original before redaction |
|---|---|
| /usr/local/bin/backup | 24d2245ba15876001c8b50740d1f67a1a052902da6c81991ab41f6a4f42b073d |
| /var/lib/gway-backup/snapshot-sqlite.py | 9db616214e5739eb3addded0bd161c6a179a180fbc94193df4a672c9fa4453c2 |
| recovery service | b98f603f02f7fc996621107cdc081468584b1a564acc7d0a0631ec5bb5b5b1b2 |
| recovery timer | 4db6f51d26cf9b124d8d03e9996c86bc7beb506e9af89a9642ead70cc6299e51 |
| 05-inserted-card.conf | 597d0c2feade44aac84c195733a26a83b132e0ef46e026eafd939d570fbf8fbc |
| 10-sqlite.conf | b4f51582e6905aa8a9f809851c2e279573b5b71fd6badf17c2f6f869f3f679a3 |

Reference contains only code and unit declarations with reader serial/PARTUUID redacted; original digests attest provenance, not equality with the redacted copy. Root device mmcblk0, root filesystem 117 GiB total, 79 GiB used, 33 GiB available (rounded df); previous destination ~125.07 GB decimal. No present media capacity/identity inspection or mount performed in P0. Dependencies present in root PATH: rsync, sfdisk, mkfs.vfat, mkfs.ext4, e2fsck, fsck.vfat, blkid, pg_dumpall; Python stdlib sqlite3, fcntl, subprocess. Backup also uses findmnt, lsblk, blockdev, udevadm, mount/umount, sync and systemctl; verify versions/packages in P1/P4.

Legacy excludes /dev, /proc, /sys, /run, /tmp, /mnt, /media, boot mount (copied separately), lost+found, swap files and backup state (separately staged dump/receipt). Journals were not excluded. Reader serial and source-root/hostname validation, capacity check and lock exist. Service has one-shot date and fixed PARTUUID guard; write regenerates PARTUUID and destroys/reformats target. Copy logs and local receipt are overwritten each run. Raw live database files are copied; logical dump and separate SQLite snapshots do not automatically make raw files restore-safe. Main check occurs before SQLite post-step; lock is separately acquired, not held end-to-end. A copy-complete receipt is not a boot-tested or final generation receipt. Copy check covers selected roots and symlinks, not every file. The old backup is verified offline but not boot accepted. Do not change it.

## Inventory and producer/consumer contract

This is an observed initial map, not an exhaustive dynamic inventory or authority grant. System services observed active: OCPP CSMS/discover/collector/dashboard/ingest/reader, PostgreSQL 15-main, SSH, NetworkManager, GWay Mail/tunnel, ADB, AgentOps status channel, GitHub runner, bastion SSH agent, AP/portal/kiosk, RFID and LCD/sound. User manager observed GWay Remote MCP/mobile API, Codex voice monitor, RFID runner, LCD lockfile, Piper/desktop services; timers include AgentOps scheduler/reconcile/report, bearer renewal, activity feed, catalog sync, fleet LCD, health alert and system info. Running-unit observations include the diagnostic operation itself and are not idle evidence.

| Component / producer | Persistent state / consumers | Proposed policy (not authorization) |
|---|---|---|
| AgentOps and Codex | durable tasks/leases, both Codex homes, sessions, history, state and workspaces; active jobs | authoritative idle/reservation handshake; preserve all operational state, including logs if needed for continuation |
| GWay Remote / runner | execution jobs and deployment receipts, tool registrations, credentials and worktrees | keep control plane; reserve against incompatible jobs/deployments; no forced cancellation |
| OCPP CSMS / PostgreSQL | charging sessions, CSMS state, relational data; reader depends on CSMS | keep critical traffic; defer if customer impact or consistency cannot be bounded |
| Reports Ingest / CSMS Reader | warehouse, auth DB, ingestion cursor; Ingest Requires Reader; Reader PartOf Ingest and Requires CSMS | candidate short quiescence; stop consumers first, restore dependencies first; prove cursor replay |
| Reports diagnostics import | timer-triggered oneshot, reports state | inhibit trigger, drain or defer, restore original state |
| Kindle FTP import / postbox | import queue, mail credentials and delivery state; both timer AND path trigger FTP | candidate quiescence only after replay/no-loss proof |
| GWay Mail / artifacts | receipts, queues, desktop artifact DB and referenced blobs | preserve receipt-to-blob relationships; keep or defer until consistency proven |
| Bastion / network / SSH / AP | credentials, identity, connectivity and maintenance access | keep essential control plane; private inputs protected |
| RFID, LCD, audio, kiosk, desktop | configuration and state; transient display/recording/caches | classify per component; optional recordings; do not suspend blindly |
| Git repos | refs, worktrees, staged/unstaged/untracked files, git metadata, worktree links | preserve; lock out conflicting changes or defer final pass |

Observed restart policy: Ingest and Reader both PrivateTmp=yes, Restart=on-failure. Kindle Postbox likewise; Kindle import PrivateTmp=yes, Restart=no, triggered by timer AND path. Diagnostics import PrivateTmp=no, Restart=no, timer triggered. At 02:13:57 and 03:35:50 Ingest failed; each restarted with Reader. Copy.log only identifies vanished PrivateTmp paths of those services. I/O causality unproven; journal counts are not write attribution, auditd inactive during earlier investigation. Do not stop services just to remove temporary-file warnings.

### Database inventory

All eight explicit candidates in historical snapshot helper present at observation:
- /var/lib/ocpp-reports/warehouse.sqlite and local-dashboard-auth.sqlite
- /var/lib/gway-desktop-artifacts/artifacts.sqlite
- /var/lib/gway-exec/jobs.sqlite3
- /var/lib/gway-mail/receipts.sqlite3
- /var/lib/gway-remote-exec-arthe/jobs.sqlite3
- /var/lib/arthexis-2/db.sqlite3
- /opt/arthexis/app/db.sqlite3 (WAL file present)

Both /home/arthe/.codex and /home/arthe/.local/share/gway-agent-ops/codex-home contain top-level SQLite files: goals_1, logs_2, memories_1, queue_1, state_5, thread_history_1; first home additionally turn_metadata_1. Total configured and discovered candidates: 21. WAL files present for several; absence of a WAL file is not proof of journal mode or inactivity. No database opened or dumped by P0. Discover additional DBs and external consumers via owning component contracts; this map does not prove completeness.

PostgreSQL logical dump is taken before root copy; restore into a clean compatible cluster, roles then data with dependency/extension checks and readiness gates. Do not boot a raw live PGDATA copy as authoritative. SQLite use online backup API, integrity_check, consistent sidecar handling, atomic restore to correct paths with owner/mode before producers start; don't reuse stale WAL/SHM. Preserve referenced artifacts and queue/cursor ordering. Individual snapshots are not a shared atomic consistency point. For coupled state require a producer quiescence/barrier or tested replay; otherwise defer. Record per-database timestamps, schema/engine versions and restore results. Missing required DB fails generation; optional absent requires explicit policy. No claims of restored data until tested.

## Ownership and versioned policy contract v1

GWay Box owns orchestration, component inventory, profiles, admission, recovery state and acceptance. GWay RPi Ops owns media/image preparation and inspection primitives; reuse those if reviewed and suitable. Component owners provide read-only admission and snapshot/restore contracts, not duplicated application code. GWay Guide can publish CLI help. Watchtower consumes bounded redacted health/receipts, not data or arbitrary media-write privileges.

Policy is per box, versioned and validated strictly (unknown fields/versions rejected; required critical inputs unknown => defer); see [proposed schema](policy-v1.schema.json) and [disabled example](gway-001.example.json). Profile choices:
- operational-recovery: boot + resume work; scope below.
- full-archive: explicit opt-in historical logs/recordings, independent capacity approval.
- clean-rebuild: configuration, pinned software references, durable state; separate non-bootable restore contract until reconstructed/accepted.

Default inclusion: boot/root, packages, service configs, permissions/ACL/xattrs/hardlinks, node credentials and certificates, worktrees, Codex and AgentOps state, receipts, application data. Default exclusion: /var/log/journal/***, /run/log/journal/***, /var/tmp/systemd-private-*/***, /tmp and scoped regenerable caches; ordinary diagnostic logs by component allowlist. Never use a blanket *.log or /var/log exclusion; distinguish Codex logs DB and operation ledgers from diagnostics. Excluded mountpoints recreated with correct metadata. Unclassified persistent paths remain included until classified. No source-control storage of secrets. Full archive is not the default.

## Admission and scheduling protocol (P1 contract, not implemented)

The approved P1/P2 refinement is [resource consistency](resource-consistency.md).
Reserve existing owner boundaries only for incompatible effects; a system-wide
mandatory write fence is not required. Capture each resource using its native
consistency contract or verified stability, and test coupled restore invariants.
No global admission or activation is implied.

Manual and scheduled requests share identical gates. CLI preview read-only; run submits a request; status/history return bounded receipts; verify read-only media check (must not implicitly write); schedule manages policy, not bypass. Stable JSON and exit/status semantics in P1. Proposed schedule 02:00 local America/Monterrey, retry 15m, window ends 06:00, no catch-up outside approved window. Estimate duration against remaining window; defer if insufficient. Durable request ID, idempotency and one concurrent reservation. No backup on merely low CPU: require fresh authoritative execution/lease state, deployment/update status, protected operator work, charging/customer impact, media health/identity/capacity/power and resource pressure. An unknown or stale critical observation defers.

Atomic reservations must be reused with AgentOps, GWay Remote and other incompatible dispatchers; a private flock or a separate read-then-start check is insufficient. Establish lock ordering and fencing token/expiry, crash reconciliation and ownership of release. Do not implement by killing jobs, granting new permissions, or relying on ps alone. No currently verified shared reservation API assumed; P1 must confirm/implement bilateral interfaces through owning repositories. Recheck under reservation before final copy/quiescence. Permit compatible work only with proven bounded I/O/consistency. On failure/interruption restore units using durable journal of original states (not systemd diagnostic journal), including triggers; release only after safe recovery. Keep remote reachability, defer rather than disrupt critical work.

State machine: requested -> deferred/skipped OR admitted -> reserved -> staged -> quiesced (if necessary) -> consistent -> services-restored -> verified -> committed. Failures -> recovery-needed -> restored/failed, with last-good unchanged; reboot reconciles incomplete state before new work. Separate boot-tested status. Preserve historical attempts and reasons; redact identity, secrets and sensitive paths from remote-facing summaries.

## Media/generation decision and threat model

Threats: wrong disk/reader swap, identity collision, partial copy, power interruption, out-of-space, changed policy, stale leases, raw DB corruption, lost credentials, cloned identity simultaneously online and exposed removable-media secrets. Authorization is explicit per medium, with private enrolled identity, source rejection, whole disk/mount/size checks, revalidation before writes, durable generation binding and physical-security/unlock plan. Reader serial alone is insufficient; current PARTUUID guard conflicts with randomized reformat. No format on normal backup.

Chosen conservative P0 design: require separate independently authorized bootable target for staging when a single target cannot prove transactional generations with rollback. Verify new generation offline and durably commit last-good pointer only after successful checks including database snapshots and service recovery; old card remains untouched until a later separately approved reuse policy. Alternating independent media is simplest initial implementation; same-media snapshots/boot selection only after demonstrated atomic boot/rollback semantics, no shared boot partition failure risk left unaddressed. In-place rsync to the only valid bootable card is rejected. At ~79 GiB root usage and ~116.5 GiB prior target, two full copies cannot be presumed to fit; measure actual selected bytes and storage overhead on authorized scratch media. If no safe second target or supported atomic strategy exists, defer, alert and preserve current card. Incremental rsync should use a suitable prior staged generation or reuse the non-last-good target, preserve metadata, handle deletions safely, and revalidate final checksums; never claim rsync alone is transactional. No reads/mounts of current card needed for P0.

Target RPO proposal: latest verified nightly generation, alert on age >24h (configurable; not guaranteed if work prevents backup). RTO unknown until physical drill. Source media remains intact; boot test with controlled connectivity to prevent simultaneous duplicate node identity; validate network, SSH/Watchtower, service health, clean database restores, queues/receipts, worktrees and Codex continuation. At-rest protection and credential recovery must be tested with actual boot design; don't assume encrypting everything preserves unattended boot. Do not publish identities or secret material.

## P0 exit and handoff

Captured source and observed inventory; design and proposed strict policy schema are reviewable. Open design dependencies for P1/P2: authoritative lease integration, complete component state ownership and queue replay proofs, actual scoped owner maintenance protocols, scoped cache/log paths and restore compatibility. P3 requires independently approved media/capacity and tested generation mechanism. P4 ships disabled via idempotent Ansible; P5 needs separate authorization for activation and real boot. No live configuration, service or media modification in P0. Do not close epic on documentation or offline verification alone.
