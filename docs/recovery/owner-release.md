# P2.3 offline release review

Build in a disposable trusted workspace. Review the source revision and
supply the independently approved SHA-256 of each source file. Use Box
`owners/components/group-system-rebuild.py` for the baseline and the Remote
repository's `recovery/group-remote-continuation.py` and
`recovery/group-artifact-recovery.py` for the two Remote groups.

```sh
mkdir -m 700 "$stage/providers"
python3 -B scripts/recovery_release.py "$source" --source-sha256 "$pin" \
  --capacity "$reviewed_bounds" --providers "$stage/providers"
```

Repeat the Python command per group. Bounds use the six positive capture
and restore and nonnegative temporary fields in provider-contract-v1.md.
The command writes an opaque package and v1 manifest exclusively. Discard
the staging directory on failure. Review its reported catalog candidates
independently before signing a release. Run the P2.2 preview against a
separately approved inventory and compare coverage against the active role.

The static declaration comparison covers group ID, resource ownership,
methods and dependencies. It cannot establish semantic equivalence or
authorize execution. Never import these staged packages in discovery.
Keep existing installed profiles and private reservation checks until the
owner capture and replay implementation passes operational acceptance.
