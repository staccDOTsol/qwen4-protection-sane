"""F3: stable asset identities — enrolled keys, not IPs; IP is a discovery hint.

Failure mode F3 (SPEC.md §0): DHCP, roaming and multi-homing make "that
device" ambiguous. The mechanism that must exist:

  - stable asset identities from the controller inventory (enrolled keys);
  - IP only as a discovery hint — never an identity, never a join key;
  - the grant re-checked before any write (§4; F8 hook at the write gate).

resolve() joins discovery hints to enrolled identities on authenticated key
material ONLY (exact match). One match resolves; several matches are
ambiguous and fail closed; zero matches — or a blind hint with no key
material — stay unresolved. Unresolved assets remain visible: under F2 an
unknown device is a challenge to acquire, not something to exclude, and
identity-by-IP is exactly the churn F3 exists to kill.

write_gate() is the pre-write check: proceed only when the identity is
resolved and its grant has not expired; everything else pauses with a
reason the loop can show the user.
"""
import dataclasses
import ipaddress
from typing import Optional

__all__ = ["Invalid", "EnrolledIdentity", "DiscoveryHint", "resolve",
           "recheck_grant", "write_gate", "parse_enrolled", "parse_hints"]


class Invalid(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Invalid(message)


def _is_int(v):
    return type(v) is int


@dataclasses.dataclass(frozen=True)
class EnrolledIdentity:
    stable_id: str
    key: str


@dataclasses.dataclass(frozen=True)
class DiscoveryHint:
    ip: str
    key: Optional[str] = None
    mac: Optional[str] = None


def _check_enrolled(entries):
    require(type(entries) in (list, tuple), "enrolled must be a list")
    out, seen = [], set()
    for e in entries:
        require(type(e) is EnrolledIdentity, "enrolled entry must be EnrolledIdentity")
        require(type(e.stable_id) is str and e.stable_id, "invalid stable_id")
        require(type(e.key) is str and e.key, "invalid enrolled key")
        require(e.stable_id not in seen, "duplicate stable_id")
        seen.add(e.stable_id)
        out.append(e)
    return out


def _check_hints(hints):
    require(type(hints) in (list, tuple), "hints must be a list")
    out = []
    for h in hints:
        require(type(h) is DiscoveryHint, "hint must be DiscoveryHint")
        require(type(h.ip) is str and h.ip, "invalid hint ip")
        try:
            ipaddress.ip_address(h.ip)
        except ValueError:
            raise Invalid("hint ip is not an address") from None
        require(h.key is None or (type(h.key) is str and h.key), "invalid hint key")
        require(h.mac is None or (type(h.mac) is str and h.mac), "invalid hint mac")
        out.append(h)
    return out


def resolve(hints, enrolled):
    """Join discovery hints to enrolled identities on key material only."""
    enrolled = _check_enrolled(enrolled)
    hints = _check_hints(hints)
    by_key = {}
    for e in enrolled:
        by_key.setdefault(e.key, []).append(e)
    out = []
    for h in hints:
        matches = by_key.get(h.key, []) if h.key else []
        if len(matches) == 1:
            status, stable_id = "resolved", matches[0].stable_id
        elif len(matches) > 1:
            status, stable_id = "ambiguous", None
        else:
            status, stable_id = "unresolved", None
        out.append({"status": status, "stable_id": stable_id,
                    "hint": {"ip": h.ip, "key": h.key, "mac": h.mac}})
    return out


def recheck_grant(grant, now):
    """True only while the grant's validity window still covers `now`."""
    require(_is_int(now), "now must be an int")
    require(grant is not None, "grant is required")
    valid_until = getattr(grant, "valid_until", None)
    require(_is_int(valid_until), "grant.valid_until must be an int")
    return valid_until > now


def write_gate(resolution, grant, now):
    """Pre-write check: resolved identity + unexpired grant, else paused."""
    require(_is_int(now), "now must be an int")
    if not (type(resolution) is dict and resolution.get("status") == "resolved"
            and type(resolution.get("stable_id")) is str and resolution["stable_id"]):
        return {"action": "paused", "reason": "identity_unresolved"}
    if grant is None:
        return {"action": "paused", "reason": "grant_missing"}
    if recheck_grant(grant, now):
        return {"action": "proceed", "reason": "grant_valid"}
    return {"action": "paused", "reason": "grant_expired"}


def parse_enrolled(rows):
    """Strict JSON loader for enrolled identities: [{"stable_id","key"}]."""
    require(type(rows) is list, "enrolled must be a JSON array")
    out = []
    for row in rows:
        require(type(row) is dict and set(row) == {"stable_id", "key"},
                "enrolled row must have exactly stable_id+key")
        out.append(EnrolledIdentity(stable_id=row["stable_id"], key=row["key"]))
    return out


def parse_hints(rows):
    """Strict JSON loader for discovery hints: [{"ip","key"?,"mac"?}]."""
    require(type(rows) is list, "hints must be a JSON array")
    out = []
    for row in rows:
        require(type(row) is dict and set(row) <= {"ip", "key", "mac"} and "ip" in row,
                "hint row must have ip (and optionally key/mac)")
        out.append(DiscoveryHint(ip=row["ip"], key=row.get("key"), mac=row.get("mac")))
    return out