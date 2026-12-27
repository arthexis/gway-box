# Single-use manual owner operation for gway-001

This static owner unit has no timer, install target, user command, environment
input or Remote grant. It is deliberately outside the inactive 37-file
installation. GitHub's existing installer may deliver the reviewed runtime
only. It cannot enroll this unit, write its approval or start a copy.
Never run privileged code from the Actions checkout. Only the authenticated
system owner through the existing managed root channel on 001 can provision
the reviewed unit and local policy. Do not delegate general systemctl,
Python, sudo or Ansible access. Do not route through an unresolved broker.

## Before provisioning

1. Confirm an idle maintenance window. Exclude deployment, existing backups,
   other device users and pending work for the duration. The job and process
   observations are additional checks, not mutual exclusion. The existing
   Box transfer transaction, package protection and held owner scopes apply.
2. Verify the exact approved inactive runtime receipt and its 37 files.
   In the private owner context compare local decisions via the owner
   preview. Keep a legacy site only when the approved dispatch still uses
   that site and there is no conflicting local profile. A local profile
   requires the matching fleet-bound release. No automatic migration.
3. Review the entire private schema 3 manual dispatch, its operational
   recovery policy and all selected mappings, dispositions and dependencies.
   Require the full 001 system and firmware, all original resource IDs,
   current native contracts and the **complete** Kindle file selection in
   archive-only-v1. Do not enable import. Membership alone cannot establish
   completeness. Reject stale or partial selections. Bind the reviewed
   selection digest and the exact dispatch digest in the owner approval.
4. Reconfirm the physical card and full enrollment independently. The adapter
   additionally binds the observed reader, both partition and filesystem
   fingerprints and capacity at /dev/sdb (125069950976 bytes), the boot and
   root partitions on /dev/mmcblk0 and the excluded /dev/sda unlock disk.
   These additional short fingerprints never replace full enrollment.
   Stop on change or ambiguity, including a cloned identity. The installed
   root and media owners must prove all namespaces, holders, swap, resources,
   post-prepare capacity, source identity and custody through the real writer.

## Single invocation

The owner configuration manager publishes only the reviewed static unit
packaging/systemd/gway-box-owner-once.service as a root-owned unit and
reloads its definition. Do not enable it. Keep its private StateDirectory
persistent and outside any restored or reset state. Never remove or reset a
consumption marker. Do not replace an active policy or any live grant.

Use the [existing protected local authority](recurring-owners.md#separate-local-authorization)
interface with root-only atomic publication, schema 1, enabled true, the
exact dispatch and erase enrollment digests, manual as the sole mode, and
a fresh valid_from/valid_until interval of at most 24 hours covering the
estimate inside the approved policy window. Add exactly these two fields:

* single_use = gway-001-full-kindle-archive-sdb-v1
* selection_sha256 = the private digest reviewed above

Keep all digests and the grant on the host. Ordinary run-installed and
scheduled attempts reject this extended record. Start only
`systemctl start --no-block gway-box-owner-once.service` through the
authenticated owner channel. No resume, import, exhaustive checksum pass
or automatic boot test is requested.

Monitor the unit result and the owner-only consumed.json and terminal.json
under /var/lib/gway-box-owner-once. Consumption is exclusive before owner
dispatch. It is never automatically cleared, including on crash. A pending
file, uncertain launch or missing terminal result demands inspection, not
a retry. Remove the temporary authorization through the owner manager at
terminal closure, including pre-admission failure. Revoking it during a run
interrupts authority. Existing resource owners handle service restoration
and media closure. Inspect native receipts and confirm safe unmount and
service health before releasing the medium. A pending-boot result means
only a flushed, unmounted candidate with boot references checked. A physical
boot and restore remain unverified.
