> Historical design. [On-demand recovery](on-demand.md) supersedes the scheduling and approval instructions below.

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
No live runner or installed timer exists. The [local timer plan](on-demand.md)
renders an inactive systemd unit pair and guards scheduled admission against
policy drift, late invocation and ambiguous local boundaries.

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

- P1: durable requests/history, existing scoped owner reservations for incompatible
  maintenance and authoritative admission, no remote dependency or global writer fence.
- P2: component snapshot/restore adapters, PostgreSQL, queue/replay ordering,
  quiescence and crash recovery; verify SQLite restore and coupled state.
- P3: approved independent media, incremental staging, durable last-good
  pointer, power-loss tests, signed manifests and dependency closure.
- P4: offline package closure and pinned Ansible/media integration with
  separately authorized targets, unique fresh identities, restore of original
  identity only, network-disabled acceptance; no online fallback.
- P5: separately authorized physical test. Preserve existing gway-001 card.

## Staging restore and declared plan preflight

`scripts/restore-sqlite.py` restores a standalone, SHA-256-pinned SQLite snapshot into a new file in a private staging directory. It verifies integrity before publishing the new file and refuses an existing destination or sidecars. This is an independently testable single-database round trip, not a live restore or cross-component recovery proof. The expected digest must be authenticated separately; no production data is included.

```sh
python3 -B scripts/restore-sqlite.py /private/snapshot.db /private/stage/restored.db --sha256 TRUSTED_SHA256
python3 -B scripts/gway-box.py bundle preflight /private/bundle --manifest-sha256 TRUSTED_SHA256 --mode provision --architecture arm64
```

The plan referenced by the bundle manifest must be a JSON object with schema_version (1), mode, architecture, source_node (null for provision or original node for recovery), packages (entries with id, path, pin, requires), and roots (package IDs). A component pin is a declared exact 40-hex revision, other pins match the payload SHA-256. The graph must be reachable from roots, acyclic and contain every listed component/package/wheel/configuration payload. This verifies the **declared graph** only: it cannot prove actual OS dependency resolution, wheel platform compatibility, correspondence of a component archive to a Git revision, installer behavior, trusted signature roots, or the absence of external dependencies in executable payloads. Those are still P3/P4 gates. No commands or media operations are executed.

## Verified staging generations (P3 reference)

`scripts/staged-generation-index.py` records SHA-256-verified staged bundles in a private SQLite index. New generations have unique IDs; re-recording an identical verified generation is idempotent, and previous receipts and payloads are retained. The latest receipt is scoped by mode, architecture and original node and is reverified before use. A corrupt latest generation fails closed instead of selecting older data silently. The staging and state directories must be separate, trusted and private; the caller must keep staged payloads immutable. The index is a library tested against disposable fixtures; it does not enable a live generation commit operation. A verified staging bundle is not a bootable recovery card or production last-good pointer. Incremental media updates, independent media enrollment, boot compatibility, power-loss qualification and actual restoration acceptance remain separate gates. No automatic deletion, formatting, or media writes are implemented.

## Incremental input, independent recovery generations

An authenticated previous full bundle can supply explicitly unchanged artifacts:

```sh
python3 -B scripts/gway-box.py bundle build /private/changed-input /private/new-generation --plan /private/full-plan.json --previous /private/prior-generation --previous-manifest-sha256 TRUSTED_PRIOR_SHA256 --reuse base.img
```

The plan still enumerates the complete desired generation. Each --reuse path must exist in the verified prior manifest with the same role, mode, architecture and source identity; all other paths must exist in the changed-input directory. No implicit fallback. Reused files are copied and checked against the old digest; no hardlink aliases or dependency on the prior generation. A failure never changes the previous bundle or commits the new generation receipt. This saves acquisition of unchanged inputs, not necessarily local storage or copy bandwidth. Physical-media incremental synchronization, boot acceptance and power-loss qualification remain pending. Do not use this on live node state or the existing card.

## Native dependency resolution (P4 increment)

`gway-box bundle resolve` requires an isolated Linux network namespace, a trusted immutable bundle, preinstalled native APT/dpkg and pip tools, and a native architecture matching the manifest. It verifies the declared plan first, then simulates APT against an empty disposable package state with no repositories, and pip against an empty installed environment using only the listed local wheel paths. Direct wheel dependency references are rejected; the pip report must select exactly the manifest wheel files. Missing metadata dependencies fail even if the declared graph passes. No downloads, installation or source acquisition occur. The APT empty base is conservative and does not model the actual base image; the Python interpreter/platform are those of the resolver. ARM64 requires ARM64 acceptance, not a simulated amd64 result. Signed acquisition/provenance, exact base image package state, installed extensions, Ansible installer execution and complete dependency closure are still separate gates. CI uses generated DEB/wheel fixtures and includes missing-dependency negative cases.

## Ansible local staging package (P4 increment)

The `bundle import` command and `packaging/ansible/stage-bundle.yml` import an authenticated full bundle into a new private local staging generation. Exact manifest bytes are retained; every copied artifact is independently checked. Existing identical generations are reverified without changes; incomplete, mismatched or corrupted destinations fail without automatic repair or overwrite. Check mode performs no import. The playbook is deliberately localhost-only, unprivileged and has no package installation, service activation, mount, format, external lookup or timer tasks. Supply an absolute private staging parent, an authenticated manifest SHA-256, mode and native/target architecture; supply the original node only for recovery. CI runs real Ansible on disposable fixtures in an isolated namespace. An actual OS provisioning/restore playbook, identity management, complete target dependency closure and physical acceptance remain separate gates. Nothing in this staging playbook authorizes changing an existing system.

## Coupled restore and native ARM64 fixture acceptance

The coordinated snapshot-set fixture API captures multiple components under a caller-owned test boundary, validates artifact hashes and restores/checks a coupled application invariant before publishing a receipt. The PostgreSQL integration fixture uses a shared writer lock and a matching SQLite/PostgreSQL epoch, then deliberately diverges the epochs and requires rejection without a sealed receipt. This is application-level fixture evidence, not actual service quiescence. The owner-defined boundary must cover the selected consistency group, not every node writer. GWay Remote #1083 remains a prerequisite for live use. See [resource consistency](resource-consistency.md).

The native ARM64 job runs APT/pip metadata resolution, extracts a synthetic ARM64 DEB into a disposable root directory and installs synthetic wheels into a new venv, checks installed dependencies and repeats installation without network. No dpkg host transaction, maintainer scripts, system services, physical media, or real component activation. This is native fixture acceptance, not a complete appliance installer or signed closure for the actual production base image.

## Real public OCPP components on native ARM64

CI pins OCPP CSMS/Discover at ed787d8908a3cb4c95e514aa974fecb3999dba4d and OCPP Reports at 4dd957ebdc425fb63a522d13515defab12db05d0. The acquisition step is online: build the two reviewed public source revisions and obtain a local binary wheel dependency set, recording each wheel digest. The independent offline step validates those digests, composes and imports a fixture bundle, then uses `scripts/install-offline-wheelset.py` to resolve and install exclusively its verified local wheels into a newly created private non-root venv. No replacement of an existing venv; no network, service startup, credentials, migrations, hardware or customer state. CI checks imports, pip check and command help. The fixture base marker is not an OS image. Third-party dependency versions are resolved at acquisition, not a pre-approved production lock or signed supply-chain proof; actual base-image/OS dependencies and private components still require independently authorized inputs. Private source repos must not be copied into public Box or accessed via new credentials.

## Additional public owner contracts

OCPP Simulator (eecf3e08306b27a73643d87d0a727c164ded7826) extends the real wheelset; test CLI help only, never start a charging session. AP Kiosk (17b3ac1e06789b1b299cc6634ad56941e3c611fb) uses its own exact-Git payload, lock, stage and verify API in a disposable root with no current pointer or pending activation. LCD Sound (18c0428b22e7e2fdcc6f949044b2cba8d73161d4) uses its own user installer in a disposable HOME with --no-restart and a systemctl tripwire: the fixture models daemon-reload as a no-op and rejects any other request. Repeated installation verifies the same release. No source vendoring, private credentials, real systemd manager, GPIO, AP, charging, customer state, or physical media. These are independent owner-contract tests, not a complete appliance image. The older source map requires reconciliation (RFID now owns its own repo, boot helper canonical in RPi Ops); private repository assets remain explicit separate inputs, never fetched by public CI with new access.

## Additional public packages and archive staging

RFID and Arthexis have separate native wheelsets and venvs, avoiding incompatible dependency constraints with OCPP. The acceptance uses RFID's deterministic mock reader and package metadata/entry point, not real cards or hardware. Arthexis checks the actual installed distribution and Django dependency without starting the application, connecting a database or migrating. Remote uses the pinned owner archive/unpack contract on two disposable directories; no installer pointer or executor is activated. These are real owner artifacts, but not complete service acceptance or a production dependency closure. Private components remain separately authorized inputs.

## Bastion and unresolved source inventory

The historical gway-bastion-security name resolves to canonical public gway-bastion. Pin 9041238292a5ab5059f598ef077faf3745f256d6 and exercise its owner staged-only Ansible entrypoint in an unprivileged disposable directory. Verify repeated hashes, executable bytes and staged evidence; never invoke key, SSH, USB or credential helpers, create current/active pointers, or change system services. The historical gway-field-usb and gway-boot-stagger repository lookups were unavailable; the shared boot helper is owned by gway-rpi-ops according to AP Kiosk's documented vendor pin. Private sources (Guide, RPi Ops, Jabra Recorder, Kindle Postbox) remain separately authorized inputs. AgentOps is excluded from execution in this work. Do not silently omit these components from a full production closure or rewrite historical inventory as if the missing owners were proven retired.

## Owner-supplied private payloads and base image contract

`gway-box bundle verify-owner-artifacts /private/bundle --manifest-sha256 TRUSTED_BUNDLE_DIGEST --catalog /private/trusted-catalog.json --catalog-sha256 TRUSTED_CATALOG_DIGEST` is a read-only provision preflight for ARM64. The catalog is supplied independently from the bundle; neither expected digest may be derived solely from an untrusted candidate. Catalog v1 contains schema_version, architecture, base (path, size, sha256, family=Raspberry Pi OS, format=raw-img or xz-img, owner_revision=exact RPi Ops source SHA), and private_components keyed by component ID (path under private/, size, sha256, repository, exact revision, format=owner-archive or wheelset-archive). Guide, RPi Ops, Jabra Recorder and Kindle Postbox are mandatory; additional reviewed private owner pins may be provided. Reject duplicate JSON keys, missing owners, extra private paths, role or digest substitution, multiple images and a catalog inside the bundle. No private data or sample credential is stored here. Tests use synthetic bytes only. A hash match is not a signature, source-to-artifact proof, image format/partition inspection or actual ARM64 boot evidence. The actual image, owner archives and authenticated catalog must be supplied through separately authorized private channels. Neither extraction nor installation is performed, and production closure stays false. External/legacy source inventory must still be reconciled rather than silently omitted.

## Raw base image structural preflight

`gway-box bundle verify-raw-image /private/base.img --sha256 TRUSTED_RAW_IMAGE_SHA256` checks an independently pinned ordinary raw file, conventional two-primary-partition MBR, in-bounds non-overlapping FAT and Linux partition entries, FAT boot-sector and ext superblock markers, and full SHA-256. No mounting, loop devices, block devices, decompression, writes or boot. A compressed image needs separate authenticated expansion and trusted expanded digest before this command. GPT or nonstandard layout rejects rather than guessing. Structural markers do not prove OS identity, filesystem integrity, bootability or production dependency closure. The tests are synthetic and no real base image or private archive was acquired. Owner-supplied payloads and exact independent digests remain prerequisites.

## Authenticated XZ expansion

`gway-box bundle expand-image /private/base.img.xz /private/stage/base.img --compressed-sha256 TRUSTED_COMPRESSED_SHA256 --raw-sha256 TRUSTED_RAW_SHA256 --raw-size TRUSTED_RAW_BYTES` verifies the compressed digest before decoding, limits XZ decoder memory and expansion to the separately trusted exact raw size (maximum 128 GiB), rejects extra streams/trailing bytes, checks the full raw digest and existing layout preflight, then publishes a new ordinary file without overwrite. Supply both digest pins and size through an authenticated owner channel; a self-generated checksum of untrusted input does not establish provenance. This is local file staging only; no mount, extraction of private owner archives, block device, boot or installation. Synthetic test evidence only. Actual owner catalog, private payloads and base image remain missing.

## Owner catalog v2 image binding

Catalog v2 adds raw_sha256 and raw_size to the base record. A raw image must have identical compressed/transport and raw pins; v1 remains valid for read-only artifact verification but cannot authorize image preparation. Run the existing verify-owner-artifacts command with --prepare-image (and --expanded-destination /private/stage/base.img only for XZ). All mandatory opaque private artifacts and their owner revision/size/digest pins are validated before image layout inspection or bounded expansion, using the independently authenticated catalog digest. No extraction of private components, no source disclosure, no mount, media or install; actual owner receipts, source provenance, filesystems and boot remain separate. Tests use synthetic payloads.

## Owner-signed provenance contract

`gway-box bundle verify-owner-provenance /private/bundle --manifest-sha256 BUNDLE_SHA --catalog /private/catalog.json --catalog-sha256 CATALOG_SHA --trust /private/trust/index.json --trust-sha256 TRUST_INDEX_SHA --signatures /private/signatures` verifies all catalog v2 artifact pins, then a distinct Ed25519 signature from every listed owner. The independent trusted index v1 contains keys keyed by component name, each with algorithm=ed25519 and sha256 of that owner's canonical public PEM file named OWNER.pem alongside index.json. Signatures directory contains exactly OWNER.sig (64 raw bytes). No private keys belong in Box. The signed statement is canonical ASCII JSON (sorted keys, compact separators, final newline): schema=gway-box/owner-artifact-attestation/v1, owner=arthexis/OWNER, catalog_sha256, architecture, component=the full catalog component record. The gway-rpi-ops statement additionally includes base=the full base record. Owners must independently review and sign those exact bytes through an authorized channel; the verifier never signs. Trust index, keys, signatures and catalog are independent inputs, not trust derived from the candidate bundle. Real Ed25519 tests use temporary ephemeral fixture keys only. A signature binds an owner's claim, not independently verified source-to-binary provenance or reproducible build, and does not authorize image preparation, installation or boot. No real private keys, signatures, private payloads or base image were supplied.

## Owner-local signing handoff

Each owner independently receives the authenticated catalog v2 digest and its own reviewed artifact. Run `gway-box bundle prepare-owner-statement --catalog /private/catalog.json --catalog-sha256 CATALOG_SHA --owner OWNER --revision REVIEWED_SOURCE_SHA --artifact /private/owner.tar --destination /private/out/OWNER.statement.json`. RPi Ops additionally supplies --base and --base-revision for its independently reviewed base-image transport bytes and revision. The command checks the strict catalog and local bytes, writes only the canonical unsigned statement to an existing private directory (0600, no replacement), and prints its digest. No other owners' payloads are required. Each owner reviews the actual source-to-artifact provenance and signs the exact statement using its already authorized Ed25519 signer outside Box; return only the detached 64-byte signature and public key via approved private channels. Do not send private keys, credentials, archives or signed statements through public issues. The assembler independently authenticates the public-key index and verifies every signature with verify-owner-provenance. Public key uniqueness is now checked on the decoded Ed25519 SPKI bytes as well as the PEM file hash. No actual owner signing or private payload acquisition performed by CI. No boot or installation authorization.

## Owner archive preparation

Owners with source-only installation contracts may commit offline-artifact.json (schema_version=1, owner=arthexis/OWNER, paths=explicit reviewed regular Git blob paths) in their own repository. Use `gway-box bundle build-owner-archive /private/checkout /private/out/owner.tar --revision EXACT_SHA --owner arthexis/OWNER`. Reads only the exact committed objects, not the worktree; preserves executable modes in a deterministic tar, excludes symlinks, directories, submodules, unlisted files and generated state. Existing private output required, no overwrite. Review every allowlisted file for secrets before export. The result is an opaque owner archive, not an installer, signature, dependency closure or permission to disclose sources. Use the existing owner-local statement contract after independent catalog assembly. Never upload real private payloads to public CI. No hardware, runtime, network or signing operations performed.

## Owner USTAR layout preflight

`gway-box bundle verify-owner-archive /private/out/owner.tar --sha256 INDEPENDENT_ARCHIVE_SHA --owner arthexis/OWNER` validates the deterministic Box archive format without extraction: canonical regular USTAR headers, executable modes, sorted unique paths, bounded member sizes, exact embedded owner allowlist, zero padding and exact end of file. It rejects alternate tar representations, links, traversal, additional members and trailing records. Use after the owner-local build and before signature preparation. This verifies the archive layout and independently supplied digest, not the actual Git source provenance, owner signature or dependency/install closure. No deployment or installation. Private CI runner assignment failures are not evidence of an archive failure; keep private repositories private and use an existing authorized local owner environment to execute the exact builder and verifier if hosted Actions cannot assign a runner. No archive or private sources should be uploaded to public CI.

## Retaining a detached fixture export independently of CI

The existing staged-generation Index accepts an explicitly selected unpacked
fixture export using retain_fixture_export(source, generation, manifest_digest,
architecture, node, receipt_digest). The caller provides independent digest
pins; the export checksum alone is not trust. Validate the detached receipt
and recovery contract before importing into the existing private staging
root, then record and attach through the same existing index. Reimport is
idempotent and a conflicting generation or receipt rejects. The imported
bundle and detached receipt bytes persist independently of the original export;
no new store, scheduler, signature, production admission or retention guarantee
on any installed node. CI exercises a disposable store only. The owner boundary
CI also acquires CSMS wheels before network isolation and installs offline;
private signed owner archives/base image are still required for P4.

## Explicit retained-generation verification

If the newest staged generation fails integrity verification, the existing
index continues to fail closed rather than silently selecting an older one.
An operator may independently authenticate the older manifest digest and
explicitly reverify its existing receipt and staged bytes:

```sh
python3 -B scripts/gway-box.py backup verify-generation \
  --state-directory /private/state --staging-directory /private/staging \
  --generation REVIEWED_ID --manifest-sha256 TRUSTED_SHA256 \
  --architecture arm64 --source-node gway-001
```

The read-only operation rejects missing receipts, identity or digest mismatches
and corrupted payloads; it neither changes the latest receipt nor authorizes
restore, installation, backup, rollback, or boot. No new index, media
operations, automatic fallback, scheduler or recovery authority is introduced.

## Offline import check mode

The existing bundle importer accepts `--check-only` to verify the source,
independent manifest pin, private destination parent, path separation and any
existing destination generation without creating or modifying staging. Ansible
check mode uses this same importer contract in both provision and recover modes,
including recovery graph preflight when selected. A corrupt existing generation
or input rejects rather than reporting a successful dry run. This is a point-in-
time staging integrity check only; it does not authorize writes, verify owner
signatures, prove dependency closure or permit installation or boot.

## Scoped historical staging receipts

`gway-box backup staged-history --state-directory STATE --staging-directory STAGE --architecture arm64 --source-node gway-001 --limit 50`
reads existing recovery staging receipts for exactly the selected node and architecture.
The limit (1–200) applies after filtering; no bundle payload is read or rehashed,
no earlier generation is selected, and no receipt is modified. This bounded
metadata view is distinct from `backup verify-generation`, which requires an
independently supplied digest and revalidates staged bytes. Historical entries
may refer to damaged or missing data; the view explicitly reports false for
current integrity, restoration, production last-good, admission and boot.
No Watchtower publication or live state integration is enabled.

Retained disposable fixture evidence now uses the same complete schema validator
on read as on attachment. Invalid scope, outcome, revision, extra fields, index
key mismatch and oversized/non-blob payloads reject even if their local digest
was recomputed. This detects malformed local records, not authenticated tamper
resistance against an actor who can replace valid data and its digest. No
additional store, signature authority or production promotion is introduced.
