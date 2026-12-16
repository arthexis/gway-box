# Restore group dependency contract — source-only P2/P4

The proposed `gway-001.dependencies.json` references exactly the group IDs in
`gway-001.resources.json`. It separates restore ordering from package
dependency resolution and the owner-specific invariant. System preparation
precedes every application group; Reports replay follows charging recovery.
Artifact review follows Remote recovery as a conservative proposed ordering,
not a claim that all services depend on Watchtower. Other application-specific
edges remain subject to owner review; no service activation is implied.

Place both documents into the existing authenticated recovery bundle as
`metadata` artifacts at `recovery/inventory.json` and
`recovery/dependencies.json`. Retain the existing recovery-image and
restore-plan roles and package dependency contract. The existing builder,
importer and localhost Ansible staging path preserve these bytes unchanged.

    python3 -B scripts/gway-box.py backup verify-contract /private/stage/generation --manifest-sha256 TRUSTED_DIGEST --architecture arm64 --source-node gway-001

This verifies the original recovery-mode manifest and exact payload bytes,
required metadata roles, inventory coverage, node identity, graph completeness,
acyclic ordering and known minimum ordering constraints. An independently
authenticated manifest digest and a trusted immutable staging directory are
required. It never executes commands in the graph or grants an owner reservation.
It neither certifies inventory completeness nor performs any restore. The
existing integrity-only backup verify command is unchanged. For operational
acceptance, an owner must supply actual resource-scoped boundary and replay
evidence; fixture results are not production admission.

Privacy correction: GWay Remote's
[artifact-store contract](https://github.com/arthexis/gway-remote/blob/a7f7a038314e78be6371b43290d66d2d6015cc16/docs/artifact-store.md)
excludes private pixel data from backups by default. The desktop-blob scope is
a required review obligation, not a mandatory copy of captures. The owner
must define omission/replay semantics and verify retained references; opt-in
retention needs explicit policy. Never restore a dangling required reference
or silently retain private pixels.

P1 owner reservations, actual replay/restore adapters, complete private payload
and base-image acquisition, and live runner/installer remain outstanding.
No deployment, production changes, media writes or P5 acceptance.

The existing localhost staging playbook supports explicit
`box_stage_require_recovery_contract: true` in recovery mode. The authenticated
source is checked before any staging write (also in Ansible check mode), and
the independent destination is checked after import or re-verification. Invalid
metadata fails before creation; existing generic bundle staging remains
compatible when the new option is not requested. The real isolated Ansible
fixture checks valid, invalid, repeated and check-mode behavior. This is only
staging, not an installation or activation gate for production.
