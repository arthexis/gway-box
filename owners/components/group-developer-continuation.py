"""Required developer-continuation bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("worktrees", "codex-primary", "codex-agent", "sessions", "tasks"))
    for key in ("worktrees", "codex-primary", "codex-agent"):
        r.hashes(row[key], labels=r.labels[key])
    r.sha(row["sessions"])
    r.restart(row["tasks"])


def build_authorities():
    members = {
        "worktrees": ("repository-owners", "git-worktree"),
        "codex-primary": ("gway-agent-ops", "sqlite-discovery"),
        "codex-agent": ("gway-agent-ops", "sqlite-discovery"),
        "agent-state": ("gway-agent-ops", "owner-contract"),
    }
    return "developer-continuation", members, ('system-rebuild',), validate
