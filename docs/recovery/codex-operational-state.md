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
