# Signed owner revision binding

`gway-box bundle verify-owner-provenance --require-declared-plan ...` additionally
runs the existing offline graph verifier against the same authenticated bundle.
Every private component path must occur in the declared plan with the exact
revision in its independently signed owner catalog. A valid signature over an
archive does not suffice if the plan names a different revision or omits it.
This optional stricter preflight checks declared consistency, not native package
closure, reproducible builds, actual private payload availability or install
approval. Existing standalone pin verification remains available.
