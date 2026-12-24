"""GWay Box's explicit owner-provider composition (dispatch schema 2).

Install separately, only with reviewed root/media/group source components.
No defaults, inferred selections, fake proof, import paths or effect at build.
The installed dispatcher authenticates all component bytes before compiling.
Owner components must independently check installed identity and authority;
this module only connects the actual callbacks and never asserts live flags.
"""
import copy
from contextlib import contextmanager


def _contract(value,fields):
    if type(value) is not dict or set(value)!=set(fields):
        raise ValueError("incomplete owner component contract")
    return value


def _callable(value):
    if not callable(value):
        raise ValueError("owner function required")
    return value


def _native(row):
    kinds={item["kind"] for item in row["selectors"]}
    return ((row["method"]=="sqlite" and kinds=={"sqlite"})
            or (row["method"]=="git-worktree" and "git-worktree" in kinds and
                (kinds=={"git-worktree"} or ("git_layout" in row and kinds <= {
                    "git-worktree", "git-note", "git-bundles", "git-bare", "git-container"})))
            or (row["method"]=="stable-tree" and kinds=={"directory"}))


def build_authorities(bundle, components, sqlite_set_capture):
    groups={row["id"]:tuple(row["members"]) for row in bundle["inventory"]["groups"]}
    selections={row["id"]:row for row in bundle["selection"]["bindings"]}
    required={"root","media"}|{"group-"+g for g in groups}
    if "group-adapters" in components:
        required.update(("group-adapters","site"))
    if (bundle["schema_version"]!=2 or set(components)!=required
            or set(bundle["provider_components"])!=set(components)):
        raise ValueError("complete exact owner components required")
    _callable(sqlite_set_capture)
    # The component builders receive isolated copies; no component can
    # rewrite another's binding or the dispatcher-owned approved review.
    def build(name,fields):
        return _contract(_callable(components[name])(copy.deepcopy(bundle)),fields)
    media=build("media",{"media_scope","hold_custody"})
    for fn in media.values():
        _callable(fn)
    # The bundled profiles and site authority are authenticated together.
    # Existing standalone group builders retain their original contract.
    adapters=None
    if "group-adapters" in components:
        profiles={g:components["group-"+g] for g in groups}
        adapters=_contract(components["group-adapters"](
            copy.deepcopy(bundle),profiles=profiles,site=components["site"]),groups)
    scopes,verifiers,captures,reconcile,guards={},{},{},{},{}
    for group,members in groups.items():
        system=group in bundle["system_reviews"]
        fields={"scope","verify","captures","sqlite_sets","hold_admission","verify_assembled"}|({"reconcile"} if system else set())
        row=(build("group-"+group,fields) if adapters is None
             else _contract(adapters[group],fields))
        guards[group]=(_callable(row["hold_admission"]),_callable(row["verify_assembled"]))
        scopes[group]=_callable(row["scope"])
        verifiers[group]=_callable(row["verify"])
        if system:
            reconcile[group]=_callable(row["reconcile"])
        required={name for name in members if not _native(selections[name])}
        explicit=row["captures"]
        sqlite_sets=row["sqlite_sets"]
        if (type(explicit) is not dict or type(sqlite_sets) is not list
                or any(type(name) is not str for name in sqlite_sets)
                or len(sqlite_sets)!=len(set(sqlite_sets))
                or set(sqlite_sets)&set(explicit)
                or set(explicit)|set(sqlite_sets)!=required
                or any(selections[name]["method"]!="sqlite-discovery" for name in sqlite_sets)):
            raise ValueError("exact group capture coverage required")
        captures.update({name:_callable(fn) for name,fn in explicit.items()})
        captures.update({name:sqlite_set_capture for name in sqlite_sets})

    root=_contract(_callable(components["root"])(copy.deepcopy(bundle),
                   hold_custody=media["hold_custody"],guards=guards),
                   {"root_scope","assembled_verifier"})
    for fn in root.values():
        _callable(fn)

    @contextmanager
    def group_scope_factory(name,directory,attempt,held):
        if name not in scopes:
            raise ValueError("unknown reviewed group")
        with scopes[name](directory,attempt,held) as proof:
            yield proof

    @contextmanager
    def reconciliation_scope_factory(pins,directory,deadline):
        name=pins.get("group")
        if name not in reconcile:
            raise ValueError("no reviewed fresh restoration scope")
        with reconcile[name](pins,directory,deadline) as proof:
            yield proof

    return {**root,"media_scope":media["media_scope"],"group_scope_factory":group_scope_factory,
            "verifiers":verifiers,"captures":captures,
            "reconciliation_scope_factory":reconciliation_scope_factory}
