"""Required remote-continuation bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("remote-jobs", "executor-jobs", "deployment_receipts", "registration"))
    for key in ("remote-jobs", "executor-jobs"):
        r.restart(row[key])
    r.hashes(row["deployment_receipts"])
    r.sha(row["registration"])


def build_authorities():
    members = {
        "remote-jobs": ("gway-remote", "sqlite"),
        "executor-jobs": ("gway-remote", "sqlite"),
        "remote-receipts": ("gway-remote", "owner-contract"),
    }
    return "remote-continuation", members, ('system-rebuild',), validate


def restart_plan(records, selected):
    """Project normalized owner records under a held reservation. Never enqueue."""
    import re
    states = {}
    for key, status in records:
        if (type(key) is not str or not re.fullmatch("[0-9a-f]{64}", key)
                or key in states or len(states) >= 100000
                or status not in ("pending", "active", "uncertain", "terminal")):
            raise ValueError("invalid job evidence")
        states[key] = status
    resume = []
    seen = set()
    for key in selected:
        if type(key) is not str or key in seen or states.get(key) != "pending":
            raise ValueError("unsafe restart selection")
        seen.add(key)
        resume.append(key)
    return {"states": states, "resume": sorted(resume)}


def verify_roundtrip(rules, captured, restored):
    """Check both ledgers, registration and receipts before any restart."""
    for row in (captured, restored):
        validate(rules, row, {})
    rules.require(captured == restored)
