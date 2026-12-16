# Offline implementation handoff (P1–P4, incomplete)

PRs #4 and #5 have been integrated after their unit and network-isolated CI passed. No production deployment, media authorization, format,
mount, backup activation, or physical acceptance is included.

## Local CLI

```sh
python3 -B scripts/gway-box.py backup preview --policy docs/recovery/gway-001.example.json
python3 -B scripts/gway-box.py bundle build /private/staged /private/new-generation --plan /private/build-plan.json
python3 -B scripts/gway-box.py bundle verify /private/new-generation --manifest-sha256 TRUSTED_SHA256 --mode provision --architecture arm64
```

Preview is read-only and returns 3 (deferred), 2 (rejected). It validates the
committed v1 policy schema locally with a deliberately limited standard-library
validator, rejects duplicate keys and unknown schema keywords, and checks the
local timezone and same-day window. It never grants admission: no authoritative
shared reservation adapter is implemented. Manual and scheduled backups must ultimately share that adapter
with existing local dispatchers and remain functional without Internet.
No live runner or timer exists.

Bundle build takes an explicit v1 local plan, with fields schema_version, mode,
architecture, source_node, artifacts. The entries contain path and role only;
the builder computes size and SHA-256. Example plan for disposable fixtures:

```json
{"schema_version":1,"mode":"provision","architecture":"arm64","source_node":null,
 "artifacts":[{"path":"base.img","role":"base-image"},{"path":"plan.json","role":"install-plan"}]}
```

The builder exclusively creates a new private directory, copies only declared
payloads and syncs files/directories. It never overwrites existing generations;
failed or interrupted staging must be inspected and retired explicitly. A
successful result supplies a digest only after re-verification; a manifest on
disk alone is not a commitment or trusted receipt. Protect the expected digest
through an independent authenticated offline channel. Use a trusted, quiescent
source and private destination filesystem; never treat this as an untrusted
media sandbox. Dependency closure, source pins, signature trust, image
compatibility and execution are not yet proven. GWay Remote owns online
acquisition and transport. The builder performs no network operation.

## SQLite snapshot primitive

```sh
python3 -B scripts/snapshot-sqlite.py /private/staged/source.db /private/new-snapshot.db
```

Uses SQLite online backup and integrity_check, requires a new private
destination without existing sidecars, records a SHA-256 digest. Does not
certify cross-component consistency or restore. SQLite read-only open can
require shared-memory coordination for WAL mode; only use reviewed staging or
explicitly authorized sources, not an arbitrary mounted recovery card.
No live invocation is authorized here.

## Remaining gates

- P1: durable requests/history, local shared fenced
  maintenance reservation and authoritative admission, no remote dependency.
- P2: component snapshot/restore adapters, PostgreSQL, queue/replay ordering,
  quiescence and crash recovery; verify SQLite restore and coupled state.
- P3: approved independent media, incremental staging, durable last-good
  pointer, power-loss tests, signed manifests and dependency closure.
- P4: offline package closure and pinned Ansible/media integration with
  separately authorized targets, unique fresh identities, restore of original
  identity only, network-disabled acceptance; no online fallback.
- P5: separately authorized physical test. Preserve existing gway-001 card.
