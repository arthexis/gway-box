# Codex operational state

Box archives durable work. Local Codex sessions and their SQLite families,
logs, caches, credentials and generated execution artifacts are disposable.
Use pull requests, issues, committed files or explicitly selected persistent
project files to retain decisions. Provision Codex configuration and account
access separately from the backup.

Existing reviewed Codex discovery roots identify operational homes. A private
recovery profile can declare additional absolute canonical homes in
`content.codex_homes` of its recovery policy. Configure the actual home for any
service using a nonstandard location. The receiver does not infer it from the
environment of the backup process. Box retains the worktrees subtree and explicitly selected durable paths inside
an operational home. Keep other persistent files in project directories or
select them explicitly. A home itself cannot be selected as durable. Box
excludes the remaining tree, including files with unexpected names.
Source files stay in place.

The source and copy filters use the same roots. Destination verification
retains the exclusion and records the number of roots omitted. Space and inode
requirements for the archive use the retained source inventory. Independent
SQLite in application or AgentOps state remains eligible for normal capture.
Symbolic links into excluded Codex state are archived as link text. Box does
not follow them or archive their targets. The manifest counts those links.
Reinstall Codex to regenerate any launcher targets before testing readiness.

## Recovery checklist

1. Verify the core node services and the restored durable files.
2. Reprovision Codex configuration and credentials through the normal owner flow.
3. Verify a fresh Codex/WLE observation separately. The owner can adopt their
   normal session or configure the [optional read-only quota-display identity](https://github.com/arthexis/gway-agent-ops/blob/main/docs/quota-display-pacing.md#optional-owner-identity-for-the-display-reader-only).
   The restored image does not supply an account session or cached quota state.

The interactive home and the AgentOps-adopted home are distinct inventory
roles. If a configured home sits inside a worktree, only that home's
operational entries are excluded. The surrounding worktree remains in scope.
