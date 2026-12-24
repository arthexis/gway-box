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
