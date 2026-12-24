# Offline contract timings (#103)

The Offline contract workflow keeps its exact pinned sources and isolated
acceptance. Timing evidence is diagnostic only; it never relaxes a failure,
network isolation, recovery admission, or a production gate.

The `box-unit-timing` and `box-offline-timing` artifacts contain JSON with
monotonic elapsed milliseconds per unittest, result counts, discovery and
suite time, runner architecture, Python version, source revision, and run
attempt. The log also lists the twenty slowest tests. Timing artifacts are
retained for 30 days, including ordinary failed tests. Setup/import errors are
reflected in suite totals; tests not reached after a failure do not receive
invented durations. No test result content or assertion text is stored.

`box-codex-phase-timing` records exact end-to-end command durations separately
for Cargo dependency fetch, synthetic fixture generation, network-isolated
`cargo test --no-run`, and the same isolated native test run. The latter may
include Cargo's incremental freshness check. Both compile and run remain
locked and offline. The upstream toolchain preparation and checkout costs
are separately visible in GitHub's job step timestamps; this is the pinned
x86-64 thread-store test, not a complete Codex install or ARM64 validation.

Compare JSON artifacts for the same workload/architecture and matched
revisions, runner setup and cache conditions. Use workflow job/step timestamps
for wall-clock critical path, distinguishing queue wait from execution; never
sum concurrent job durations as the elapsed workflow time. Keep timing data
separate from the existing synthetic backup evidence. This does not optimize,
cache, or change the actual recovery schedule.

## Native Codex warm target cache

The native test remains mandatory for every PR. Fetch exact upstream source
and locked dependencies, generate a fresh synthetic subset, and run the same
locked Cargo build and test in the network-isolated namespace even on a hit.
The target directory alone is an optimization: an exact cache key binds the
upstream revision, normalized lock file, native test source, Rust/Cargo and
linker versions, hosted image identity, architecture and fixed build flags.
There is no prefix fallback and missing identity means a cold build.

Because GitHub PR caches are isolated by ref, only an explicitly dispatched
trusted main-branch run of **Offline contract** saves an exact successful
target cache (at most 4 GiB). The dispatch runs only the Codex job, not an
extra post-merge CI suite; a PR can restore but cannot populate the shared
trusted cache. Warm it once after merging this change, then again only when an
exact key changes or expires. The cache contains no actual history, fixture
inputs, credentials, package registry, or SD-card backup content. It is
regenerable hosted CI data, not recovery evidence. No dependency validation
or actual native acceptance is skipped on a cache hit.

Compare the cache outcome JSON and the fetch/build/test phase timing artifacts
for equivalent cold and warm runs. Missing/evicted caches are ordinary misses,
not grounds for weakening the offline test. Do not publish speedups before
measuring a real exact hit.
