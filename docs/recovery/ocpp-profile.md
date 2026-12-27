# CSMS and Discover laboratory

See [004 preparation](004-preparation.md) for evidence and installation requirements.
The owner integration tests pin arthexis/ocpp-csms at 5d2cef615d09a40a8394e52330a6b6462258fb55.
Only the installed active storage observation and deployment lock path are
simulated. The evidence owner creates a real schema, takes an active WAL
snapshot and verifies an isolated restoration after the writer advances.
Discover persists, validates and restores its own durable redirect receipt.
No network rules, devices, service activation or live restoration are involved.

These adapters require authenticated owner modules, trusted private directories
and separately reviewed resource selection. They are not field admission or
global consistency proof. Select CSMS evidence once. Discover reads it but
does not own another copy. Keep routed HTTP policy and unit configuration in
the reviewed system scope. Do not infer any active schema from version order.
Do not replay transactions, apply firewall settings or change collector cursors.

## Installed group integration

Use scripts/recovery-ocpp.py as the component source for each selected
group. Package it with a separately reviewed site fragment defining
owner_services(bundle, group) in the same approved bytes. Return the native
owner module, the site's admission context and, for CSMS, the trusted Box
restore_sqlite callable. The installed loader verifies the complete package
digest before executing any of it. No executable or service name comes from
a profile. Without this fragment the builder refuses to run.

* ocpp-csms binds csms with an owner-contract selector of kind sqlite and
  ID active-store. Select the exact writer path. Map active-store back to that
  path and include the matching offline SQLite baseline. The owner observes
  the active database and performs its native bounded online snapshot.
* ocpp-discover binds discover with a file selector for discovered.json.
  Map that receipt to its original path. The application validates and restores
  the adaptation without installing a rule or issuing a network request.
* Both require the independently installed site witness for identity,
  coverage and customer impact. Their isolated restore is checked before
  checking the assembled file, original service UID, GID and mode. These
  components do not manage collector positions or authorize live recovery.

The laboratory uses the inactive Ansible playbook in a disposable stage,
the installed CLI parser for local init and update, synthetic component
authorization and fake mount roots. The same component loader and CLI
execute manual and scheduled copies. Restart terminates the first process
after the root boundary and reuses the static copy under a fresh request.
The owner API is real. Only synthetic active storage, lock location, site
health and node/medium authorities are used. No actual node inventory,
network ownership, charger safety, cold boot or physical target is certified.

## Satellite Reports and optional Discover

The ocpp-reports owner component needs an explicitly reviewed forwarder_id
and the owner's replication.recovery API. Select both warehouse and forwarder
as exact SQLite paths in one owner-contract binding. Use both original paths
as assembly destinations, covered by pending offline SQLite checks. Never
guess a state filename or substitute a warehouse for a missing cursor file.
The pair verifies local replay only. Before enabling forwarding compare CSMS
and collector lineage and heads through the owner procedures.

For a previously selected Discover receipt, absence remains an error. In an
explicitly unconfigured role the site system guard can call
unconfigured_discover_verifier with the owner API, the real persistent and
runtime directories and the site's bounded read-only live-table observation.
Invoke its returned verifier on the assembled offline root. Absent files alone
cannot establish intent. No adaptation is created or removed and existing
profile choices do not change. Additional address or transition state needs
owner review. The scheduled laboratory case simulates an explicitly empty
role, while manual and restart tests exercise the existing receipt.
