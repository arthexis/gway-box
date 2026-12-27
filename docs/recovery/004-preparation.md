# 004 qualification procedure

This procedure grants no installation or media authority. Never substitute
001's catalog, assume a default cursor path or connect to a charger to fill
an inventory gap. The first physical trial is 004 after review.

## Before installation

1. Reconcile the outstanding Watchtower deployment through its normal owner
   procedure. Check identity and effective declared deployment recipes for
   the intended host. Stop if a required recipe or matching revision is
   absent. Do not substitute remote shell installation.
2. Verify deployed owner releases against the tested pins in
   [.github/workflows/ocpp-profile.yml](../../.github/workflows/ocpp-profile.yml).
   Confirm that the site supplies authenticated owner_services components,
   their dependencies and service health admission. Check the Reports
   snapshot worker's isolation requirements under the actual executor.
   Verify Linux arm64 or x86-64 and Landlock ABI 3 or newer. Check an
   isolated fixture under the same runtime before admitting the warehouse.
   Do not relax the sandbox if unavailable. The worker may write only to
   its fresh private capture directory. A closing writer or a dormant WAL
   can make a snapshot unavailable. Keep partial outputs unapproved.
3. Establish the active CSMS writer, effective storage root and schema
   directory with the CSMS owner. Verify the reader and Discover are
   bound to that same active directory. A prepared schema is insufficient.
4. For Reports, inspect the effective forwarder unit including overrides,
   its active process and configuration through the owner's redacted
   interface. Record the exact --state and --database paths privately.
   Verify the ingest warehouse matches the latter. Require distinct regular
   files, one reviewed forwarding node identity and its source_bindings
   mapping to the same CSMS evidence identity as the warehouse. Verify
   sources.cursor against the last ingested event and the confirmed
   forward_cursors.sequence against the source's replication_changes.
   Never substitute a guessed filename, a cursor of zero or a new database.
   Missing acknowledgement history is ambiguous unless the owner explicitly
   confirms first operation before any acknowledgement and no cursor table
   exists. An empty cursor table always fails.
5. For Discover obtain the owner's explicit role and previously approved
   selection. Preserve any prior receipt requirement. Check the actual
   persistent and runtime directories, installed rules and the read-only
   Discover table observation. No receipt with unknown intent remains
   unconfirmed. Only explicit unconfigured intent plus clean owner checks
   permits receipt-free replay. No legacy claim, address journal, handoff,
   redirect or nonempty adaptation rules may remain. Do not run discovery
   or create a placeholder.

## Normal inactive installation and profile

Use the declared deployment of the reviewed inactive Box runtime
(packaging/ansible/install-recovery-runtime.yml). Confirm no timer or
backup was activated. Verify each root-owned provider declaration and
the installed file manifest. Use [local profile choices](node-profile.md)
after installation. Preview the following operations as the local owner.

```
/usr/bin/python3 -IB /opt/gway-box/scripts/gway-box.py profile init -M -j
/usr/bin/python3 -IB /opt/gway-box/scripts/gway-box.py profile update -M -j
```

Choose init only for a new profile, update only for an existing one.
Review each diff and explicit inclusion, exclusion or regenerable item.
Keep uncertain resources pending, retain the owner's earlier choices and
do not apply unless the exact proposal digest is approved. Recalculate
the release binding from the approved local profile. Check both manual
and scheduled plans without starting either. Check all SQLite overlays
and their sidecar exclusions. The unconfigured Discover site guard must
check both the source and the assembled root.

## Physical gate and recovery

Before a separately authorized trial require a reviewed source and an
exact distinct, unmounted target with no holders, adequate capacity and
valid custody. Retain maintenance and service protection. No eligible
target means no physical run. Test replay in isolation with forwarding,
network activation and charging disabled. Confirm the CSMS snapshot
lineage and head cover local ingestion, and independently verify the
collector's source binding and acknowledgement before enabling forwarding.
A local pair cannot establish remote delivery or authorize a cursor reset.
Review copy, verification and boot separately before qualifying 001.
