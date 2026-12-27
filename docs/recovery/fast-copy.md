# Disposable media copy and optional comparison

Manual and scheduled installed backups use the same fast path on a fresh,
explicitly disposable destination. Existing rotation and sealed staging
contracts remain separate. Run the usual preflight and keep exclusive custody.
A single live transfer per volume can miss concurrent changes, silent media
damage and source inconsistencies. It provides no point-in-time guarantee.

1. Require successful root and firmware transfers, including zero rsync exit
   codes. Retain native database capture and provider checks, selected owner
   handoffs, Git publication and boot reference checks. Metadata projections
   support structural checks only. They cannot prove content equality.
2. Flush both volumes after the final changes, unmount normally and check
   clean shutdown flags. Failure blocks completion. Only after custody ends
   can the private attempt directory contain a completed `copy-status.json`.
   This small operational state binds the generation, provenance marker and
   volume identities. No additional payload, diagnostic database or reserve
   is required.
3. Treat `copy-completed-pending-boot` as pending a physical boot test.
   A successful boot tests startup only. Preserve the prior recovery medium.

## Independent review

After closure, use a trusted host with the disk and both partitions already
kernel read-only, unmounted and protected from automount. In a private mount
namespace as root, invoke the installed CLI with these arguments

    backup verify-copy --device DEVICE --status-file ATTEMPT/copy-status.json \
      --reference-root FROZEN_ROOT --reference-firmware FROZEN_FIRMWARE

Supply independent read-only reference trees of the expected final layout
including boot adjustments and provenance. The changing live source is
unsuitable. Fast copying does not create these trees. Comparison reads the
full file manifests and reports equality only within that scope (exit 0).
Without both references supplied together, omit both for a readability
scan (exit 3). Differences and failed checks never certify integrity.

The review mounts ext4 with journal replay disabled and refuses dirty media.
It treats SQLite and WAL files as bytes without opening a database connection.
SIGINT or SIGTERM requests cancellation at a safe boundary (exit 130).
Wait for normal unmount. Retry the review independently with the same copy
status. Cancellation cannot authorize reuse or invalidate the original copy.

## Interruption boundaries

During a live copy the process can wait at stage boundaries and continue
without repeating a completed transfer. It retains mount descriptors, package
locks and owner scopes. Check media identity, capacity, power, IPC and the
resource budget before continuing. The original deadline still applies and
provider waits have a six-second cap while services may be stopped.
Do not delay unmount after the final flush.

After clean closure and all owner exits, the coordinator stages the final
status in a single private inode named closed-<digest>.json, commits the
existing maintenance reservation, then renames the inode to copy-status.json.
If interrupted between journal commit and publication, run

    backup resume-closed --dispatch-sha256 PIN --request-id REQUEST

The command checks the approved review, request, enrollment, candidate identity
and committed maintenance row. Repetition returns the same historical outcome.
It cannot assert that the device is still attached or unchanged. No new
opportunity, media access, transfer or exhaustive review occurs.

A killed process before journal commit is **not** a resumable live checkpoint.
Partial transfers, active reservations, missing records or changed bindings
require reconciliation. Do not infer service restoration or exclusive custody
from progress notices, retained files or an old request identifier.
