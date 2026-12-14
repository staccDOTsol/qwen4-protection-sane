"""Scope inference over inventory from already-authenticated management adapters.

Only call infer() with provider-verified facts. The CLI has no live adapters yet.
No socket access, credential discovery, or host probing occurs here.
"""
from dataclasses import dataclass

OPS = frozenset({"observe", "challenge_controls", "repair"})

@dataclass(frozen=True)
class Observation:
    authority: str
    asset: str
    reachable: bool

@dataclass(frozen=True)
class Grant:
    authority: str
    asset: str
    operations: frozenset
    valid_until: int

def infer(observations, grants, now):
    """Intersect current reachability with exact asset-and-authority grants."""
    by_asset = {}
    for g in grants:
        if g.valid_until > now:
            key = (g.authority, g.asset)
            by_asset[key] = by_asset.get(key, frozenset()) | (g.operations & OPS)
    result = {}
    for o in observations:
        allow = by_asset.get((o.authority, o.asset), frozenset())
        if not o.reachable:
            status, allow = "unreachable", frozenset()
        elif not allow:
            status = "no_current_grant"
        else:
            status = "authorized"
        result[(o.authority, o.asset)] = {"status": status, "operations": sorted(allow)}
    return result
