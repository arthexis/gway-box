# CSMS and Discover laboratory

The owner integration tests pin arthexis/ocpp-csms at faf50593118ce395b34b606ee295e0ecc303abbd.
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
