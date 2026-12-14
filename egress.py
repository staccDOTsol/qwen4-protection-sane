#!/usr/bin/env python3
"""egress.py: F9 transport enforcement contract (§1, F9, §14.1).

Onion-only egress is enforced at the transport chokepoint: every dial the
runtime makes must pass through EgressPolicy.decide() before the socket
opens, and every decision lands in an append-only trace that proves no
direct (clearnet) egress. Clearnet is dead in every policy mode; the Tor
daemon itself owns the relay uplink and the app never dials it directly.

stdlib only; fail-closed everywhere (unclassifiable endpoint = denied).
"""
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ONION_V3_LEN = 56  # base32 characters of a v3 rendezvous spec
POLICY_MODES = ("onion_only", "onion_with_lan_discovery")

_DNS_LABEL = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
                        r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def is_v3(endpoint):
    """Return True iff endpoint is a canonical lowercase v3 .onion address."""
    body = str(endpoint).removesuffix(".onion")
    return len(body) == ONION_V3_LEN and all(c in "abcdefghijklmnopqrstuvwxyz234567" for c in body)


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def _host_of(endpoint):
    """Extract a host from an endpoint (scheme/port/path tolerated).

    URL form normalizes case (RFC 3986); bare form is an endpoint identity
    literal and keeps its case because onion addresses are case-sensitive
    base32 and non-canonical casing must not silently address another service.
    """
    raw = str(endpoint or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            return (urlsplit(raw).hostname or "").lower()
        except ValueError:
            return ""
    head = raw.split("/", 1)[0]
    if head.startswith("["):
        end = head.find("]")
        return head[1:end].lower() if end > 0 else ""
    if ":" in head:
        try:
            ipaddress.ip_address(head)
            return head                      # valid bare IPv6 literal
        except ValueError:
            pass
        if head.count(":") == 1:
            head = head.rsplit(":", 1)[0]    # host:port
        else:
            return ""                        # ambiguous bare form
    return head


def classify_endpoint(endpoint):
    """-> onion_v3 | onion_v2 | lan | loopback | clearnet | unknown.

    onion_v3: valid v3 .onion (egress.is_v3, single source of truth, §8
    validity filter). onion_v2: legacy 16-char shape (deprecated). lan:
    RFC1918 / link-local IPs and .local mDNS names (local LAN discovery
    segment, F2). loopback: local IPC. clearnet: any other routable IP or
    hostname (public DNS = §1 violation). unknown: unparseable -> fail-closed
    denial downstream.
    """
    host = _host_of(endpoint)
    if not host or any(ch.isspace() for ch in host):
        return "unknown"
    hl = host.lower()
    if hl.endswith(".onion"):
        body = host[: -len(".onion")]        # original case: identity literal
        if is_v3(host):
            return "onion_v3"
        if len(body) == 16 and all(c in "abcdefghijklmnopqrstuvwxyz234567"
                                   for c in body):
            return "onion_v2"
        return "unknown"
    if hl.endswith(".local"):
        return "lan"
    if hl == "localhost":
        return "loopback"
    try:
        ip = ipaddress.ip_address(hl)
    except ValueError:
        # a dialed name needs a dotted FQDN; bare labels are unclassifiable
        # (public-DNS-dependent) -> unknown -> fail-closed denial.
        return "clearnet" if ("." in hl and _DNS_LABEL.match(hl)) else "unknown"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "lan"
    return "clearnet"


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    kind: str
    reason: str
    mode: str


class EgressPolicy:
    """Onion-only egress decisions. Clearnet is denied in EVERY mode;
    modes differ only in whether local LAN discovery (F2) is permitted.
    Tor-down denies onion dials explicitly and never falls back to clearnet."""

    def __init__(self, mode):
        require(mode in POLICY_MODES, f"invalid egress policy mode: {mode!r}")
        self.mode = mode

    def decide(self, endpoint, purpose, tor_down=False):
        kind = classify_endpoint(endpoint)
        if kind == "onion_v3":
            if tor_down:
                return EgressDecision(False, kind, "tor_down: no clearnet "
                                    "fallback; queue or fail", self.mode)
            return EgressDecision(True, kind, "tor transport: onion-only "
                                  "egress", self.mode)
        if kind == "loopback":
            return EgressDecision(True, kind, "local IPC (OS-ACL protected)",
                                  self.mode)
        if kind == "lan":
            if self.mode == "onion_with_lan_discovery":
                return EgressDecision(True, kind, "local LAN discovery segment; "
                                      "authenticated grant required at action layer",
                                      self.mode)
            return EgressDecision(False, kind, "lan disabled under "
                                  "onion_only", self.mode)
        if kind == "onion_v2":
            return EgressDecision(False, kind, "onion v2 deprecated; v3 "
                                  "required (§8 validity filter)", self.mode)
        if kind == "clearnet":
            return EgressDecision(False, kind, "no clearnet fallback (§1: "
                                  "trackers/DHT/public DNS are dead)",
                                  self.mode)
        return EgressDecision(False, kind, "fail-closed: unclassifiable "
                             "endpoint", self.mode)


class EgressTrace:
    """Append-only JSONL dial trace (the §14.1 acceptance evidence)."""

    def __init__(self, path):
        self.path = Path(path)

    def record(self, decision, endpoint, purpose, tor_down=False):
        rec = {"ts": datetime.now(timezone.utc).isoformat(),
               "endpoint": str(endpoint), "kind": decision.kind,
               "purpose": str(purpose), "allowed": bool(decision.allowed),
               "reason": decision.reason, "mode": decision.mode,
               "tor_down": bool(tor_down)}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        return rec


def verify_trace(path):
    """Audit a trace: verified iff zero clearnet-allowed dials (direct
    egress) and zero onion-allowed dials while Tor was down (fallback).
    Missing/corrupt traces fail closed."""
    path = Path(path)
    out = {"verified": False, "dials": 0, "allowed": 0, "denied": 0,
           "clearnet_allowed": 0, "tor_down_fallback": 0, "error": ""}
    if not path.exists():
        out["error"] = "trace missing"
        return out
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        out["error"] = f"trace unreadable: {exc}"
        return out
    for line in lines:
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
            kind = rec["kind"]
            allowed = bool(rec["allowed"])
            down = bool(rec.get("tor_down"))
        except (ValueError, KeyError, TypeError):
            out["error"] = "corrupt trace line"
            return out
        out["dials"] += 1
        if allowed:
            out["allowed"] += 1
            if kind == "clearnet":
                out["clearnet_allowed"] += 1
            elif kind == "onion_v3" and down:
                out["tor_down_fallback"] += 1
        else:
            out["denied"] += 1
    out["verified"] = (out["error"] == "" and out["clearnet_allowed"] == 0
                       and out["tor_down_fallback"] == 0 and out["dials"] > 0)
    return out


# §14.1 drill battery: both Tor states, every endpoint class, deterministic.
_DRILL_BATTERY = (
    (None, "catalog", False),      # valid v3 onion, Tor up
    (None, "chat-stream", True),   # valid v3 onion, Tor down -> no fallback
    ("127.0.0.1", "ipc", False),
    ("127.0.0.1", "ipc", True),
    ("192.168.1.5", "discovery", False),
    ("192.168.1.5", "discovery", True),
    ("abcdefghijklmnop.onion", "catalog", False),
    ("8.8.8.8", "tracker", False),
    ("example.com", "public-dns", False),
    ("not a host", "garbage", False),
)


def run_drill(trace_path, mode="onion_with_lan_discovery"):
    """Execute the Tor-down drill: scripted dials through policy + trace,
    then audit the trace. Returns the audit plus dial counts."""
    pol = EgressPolicy(mode)
    trace = EgressTrace(trace_path)
    if Path(trace_path).exists():
        Path(trace_path).unlink()  # drill always starts from a clean trace
    v3 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
    for ep, purpose, down in _DRILL_BATTERY:
        endpoint = v3 if ep is None else ep
        trace.record(pol.decide(endpoint, purpose=purpose, tor_down=down),
                     endpoint=endpoint, purpose=purpose, tor_down=down)
    res = verify_trace(trace_path)
    res["mode"] = mode
    return res
