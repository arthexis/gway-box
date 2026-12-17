# Signed owner revision binding

`gway-box bundle verify-owner-provenance --require-declared-plan ...` additionally
runs the existing offline graph verifier against the same authenticated bundle.
Every private component path must occur in the declared plan with the exact
revision in its independently signed owner catalog. A valid signature over an
archive does not suffice if the plan names a different revision or omits it.
This optional stricter preflight checks declared consistency, not native package
closure, reproducible builds, actual private payload availability or install
approval. Existing standalone pin verification remains available.

## Strict Ansible provision staging

Select `box_stage_require_owner_plan: true` explicitly in the existing local
staging playbook for ARM64 provisioning. Supply absolute independent paths
`box_stage_owner_catalog`, `box_stage_owner_trust` (index JSON),
`box_stage_owner_signatures` (directory), and independently authenticated
`box_stage_owner_catalog_digest` and `box_stage_owner_trust_digest` (SHA-256).
The same existing owner provenance verifier with `--require-declared-plan`
runs before any import in normal and check modes, and again on the staged
bundle after import. Keep inputs immutable and separate from staging.
Ordinary integrity-only staging and recovery graph preflight remain distinct
contracts. No image expansion, archive execution, installation, new owner
keys, deployment, or production dependency closure is authorized. CI uses
only the existing synthetic owner-signature fixture and private temp paths.
