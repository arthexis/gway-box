"""Required arthexis-recovery bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("local", "app", "local_refs", "app_refs", "payloads"))
    r.sha(row["local"])
    r.sha(row["app"])
    for key in ("local_refs", "app_refs", "payloads"):
        r.hashes(row[key])
    for refs in (row["local_refs"], row["app_refs"]):
        r.require(all(row["payloads"].get(key) == sha for key, sha in refs.items()))


def build_authorities():
    members = {
        "arthexis-local": ("arthexis", "sqlite"),
        "arthexis-app": ("arthexis", "sqlite"),
        "arthexis-state": ("arthexis", "owner-contract"),
    }
    return "arthexis-recovery", members, ('system-rebuild',), validate
