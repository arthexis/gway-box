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
