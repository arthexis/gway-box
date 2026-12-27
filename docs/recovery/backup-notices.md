# Local backup progress and lifecycle cues

For installed disposable copies, [fast copy and independent review](fast-copy.md) supersedes the staged verification and completion rules below. A pending boot notice confirms copy closure only.


Implementation for [Box #95](https://github.com/arthexis/gway-box/issues/95).
Enabled by default for authenticated backup attempts. [LCD/Sound #137](https://github.com/arthexis/gway-lcd-sound/issues/137)
requires [LCD/Sound #138](https://github.com/arthexis/gway-lcd-sound/pull/138).
Publication is best effort; receiver, mappings, user identity and volatile
storage are still verified separately before physical acceptance.

## Operator configuration

Manual and scheduled installed runners publish by default when `GWAY_BOX_LCD`
is unset. Set `GWAY_BOX_LCD=0` in the trusted runner environment to disable
future episodes, or `GWAY_BOX_LCD=1` to explicitly enable them. Other values
continue to suppress publication. Optional `GWAY_BOX_LCD_SECONDS` accepts
integers from 10 through 90; an invalid interval disables output. Missing
receivers are non-fatal. No timer or device is activated by installation.

The reviewed non-root selected user needs the installed `~/.local/bin/lcd`
and `~/.local/bin/sound` routes and a live user runtime under /run/user.
The worker forces local delivery with the normal event mappings. It retains only existing supplementary gpio membership and inherits no
recovery descriptors. Check session audio access
and mute/cooldown settings in the separate physical acceptance window.

## Episode boundaries

Use one observer around the installed coordinator for both manual and scheduled
runs. Keep the CLI, timer and opportunity ledger silent. Derive a stable opaque
episode ID from the admitted request (SHA-256 of a domain prefix and request ID,
first 32 hex characters). Use the reviewed box ID for both nodes.

| Existing boundary | Action |
| --- | --- |
| Preview, claim, invalid review, replay, reconciliation | No episode or cue |
| Authenticated fresh execution before budget and owner checks | Admission screen, no start sound; renew while checking |
| First successful owner admission | base for autonomous generation, prepare for selected staging; one start sound |
| recovery-selected-stage.py, staging members | capture, temporarily database around actual database adapters, then restore capture even on exception |
| Coordinator invokes assemble | assemble |
| recovery-card-writer.py, actual root and firmware copy loop | copy, including sync |
| Destination manifest pass | check with measured bytes as described below |
| Coordinator invokes offline after checking the in-memory writer result | offline |
| Normal return with candidate-offline-verified and offline_fs_check_verified true | completed / verified |
| Error or cooperative cancellation after start | failed / failed or interrupted / interrupted, preserve original exception and exit status |

Wait for owner scope exit, deadline checks, ledger completion and the final
completion receipt before announcing success. A successful rsync, writer
receipt or even verification.json alone cannot authorize it. VERIFIED means
offline candidate verification only. It grants neither boot-tested nor
production-last-good status.

## Measurement

For the initial implementation leave copy indeterminate. The current rsync
discards stdout. Incremental single-reader reuse, hard links and filesystem
allocation make target space and logical source size unsuitable transfer
counters. Keep the existing subprocess, pinned descriptors and timeout intact.

For **check**, sum expected root and firmware manifest bytes already held by
the writer. Count the bytes read by the existing destination _file_hash loop
across both partitions, using the same per-file counting rules as the manifest.
Show recheck without counters. Exclude the subsequent source recheck and reset to indeterminate for that
subphase. Never add scans. Discard invalid samples, retain a monotonic high
water mark within the measured pass, and drop the denominator on overrun.
For positive matching totals show min(99, floor(100 × done / total)).
Zero or uncertain totals show an activity indicator. Clear counters at phase
changes. Any future copy percentage needs equivalent measured transfer units.

## Local publication

Example input to the installed lcd notice command during a destination check.
The fixture uses synthetic counters.

```json
{
  "schema": "gway-notification/v1",
  "system": "backup",
  "origin_node": "gway-001",
  "target_node": "gway-001",
  "subject": {
    "type": "service",
    "name": "gway-box",
    "phase": "check",
    "elapsed_seconds": 1500,
    "done_bytes": 18000000000,
    "total_bytes": 78000000000
  },
  "state": "active",
  "severity": "important",
  "reason_code": "BACKUP_CHECK",
  "episode_id": "0123456789abcdef0123456789abcdef",
  "expires_in": 90
}
```

Keep subject type and name fixed. The receiver owns paging and arbitration.
Example pages are `CHECK 23%` / `18G/78G 00:25` and
`COPY ...` / `BACKUP 00:25`. Send null counters when unknown.
Allow only enumerated phase-derived reason codes and numeric samples.
Never pass resource names, paths, logs, exception messages or credentials.

| Transition | Severity | sound --source gway-box --event | Default |
| --- | --- | --- | --- |
| Admission | important | none | silent |
| First admitted active phase | important | backup-started | busy |
| Phase or periodic refresh | important | none | silent |
| completed | important | backup-completed | ok |
| failed or interrupted | error | backup-failed | warning |

An unprivileged worker starts once and reads small atomic records from a
nonblocking pipe. It coalesces samples before publication. The first terminal
transition discards pending updates and exits. Pipe saturation can drop
telemetry. The supervisor allows up to 10 seconds after all recovery scopes
exit for final delivery before returning the unchanged result. Do not
retry uncertain cues or reconstruct them from receipts. The read-only journal precheck and held reservation
prevent replay across dispatches. A hard kill may lose a cue.

Use monotonic time, a configurable 10–90 second refresh interval (default
30), active TTL three intervals and terminal TTL 30 seconds. Coalesce phase
changes to at most one active update per second. Terminal bypasses throttling.
On parent death stop renewing immediately. Require a volatile receiver lock
directory so reboot clears state. Never delete other owners' notices.

Keep all peripheral I/O off the recovery path. Use fixed installed commands
under the authorized LCD user, a clean environment, closed inherited handles,
no shell and timeouts of three seconds for LCD and six seconds for sound. Never execute user-owned code as
the root supervisor. Skip publication if that boundary cannot be established.
Isolate publisher startup and delivery failures. No waiting in owner scopes,
new persistent diagnostics, journal samples or changes to backup receipts.

## Acceptance

Run the coordinator and notices tests with disposable fixtures. Verify the
companion renderer (LCD Sound #147; deploy receiver first), TTL, priority and event mappings before physical acceptance.
In a separately authorized maintenance window with no active recovery,
observe one real backup, compare phases to receipts and confirm rotation
returns. Do not interrupt a backup to test failure. Set `GWAY_BOX_LCD=0` before the next episode for rollback and let its lease expire.
