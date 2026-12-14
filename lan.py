"""Passive, opt-in local OS neighbour-table discovery (F2, F3, F9).

Reads the local kernel neighbour table (ARP) only when explicitly enabled.
Zero packets are sent (F9-safe), and passive discovery is strictly
observation-only: it never confers access or change authority.

F3: IP is a hint, never an identity. The stable segment handle is the MAC when
the table exposes one; an IP-only row degrades to an explicit ``ip:<addr>``
handle, named as a degradation and never silently promoted to identity.
"""
import ipaddress
import os
import re
import subprocess

from egress import is_v3
from mode import Mode

__all__ = [
    "Invalid",
    "SOURCES",
    "parse_neigh_table",
    "to_entries",
    "to_discovery",
    "discover_lan",
    "discover_onion",
    "change_set",
    "merge_discovery",
    "source_chain",
    "scan",
]


class Invalid(ValueError):
    pass


_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IFACE_HEADER_RE = re.compile(r"^\s*interface\s*:", re.IGNORECASE)
_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
_BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
# Neighbour states that mean "not reachable": a device that failed discovery
# is not discovered (iproute2 INCOMPLETE/FAILED; net-tools <incomplete>/(incomplete)).
_DEAD_STATES = ("incomplete", "failed", "no_carrier", "no-carrier")


def _keep_ipv4(text):
    """Unicast IPv4 only: no multicast, loopback, unspecified, reserved, broadcast."""
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return None
    if (ip.is_multicast or ip.is_loopback or ip.is_unspecified
            or ip.is_reserved or ip == _BROADCAST):
        return None
    return str(ip)


def parse_neigh_table(text):
    """Tolerant neighbour-table line parser.

    Handles the three real dialects with one lenient pass: iproute2
    (``ip neigh``), net-tools (``arp -an``), and Windows (``arp -a``), because
    the formats differ only in decoration. Returns [{"ip", "mac"}] for
    reachable IPv4 neighbours in first-seen order; mac is None when the row
    exposes none.
    """
    if type(text) is not str:
        raise Invalid("neighbour table text required")
    rows = []
    for line in text.splitlines():
        if _IFACE_HEADER_RE.match(line):
            continue  # Windows "Interface: <own-ip>" header is not a neighbour
        low = line.lower()
        if any(dead in low for dead in _DEAD_STATES):
            continue  # unreachable: INCOMPLETE / FAILED / no-carrier rows
        m = _MAC_RE.search(line)
        mac = m.group(0).lower().replace("-", ":") if m else None
        if mac == _BROADCAST_MAC:
            continue  # broadcast row (directed or limited): no device behind it
        for cand in _IPV4_RE.findall(line):
            ip = _keep_ipv4(cand)
            if ip:
                rows.append({"ip": ip, "mac": mac})
                break
    return rows


def to_entries(rows):
    """Group parsed rows into devices: a MAC merges its leases (F3 device
    identity); IP-only rows degrade to an explicit ``ip:<addr>`` segment."""
    order, by_seg = [], {}
    for r in rows:
        if r["mac"]:
            seg = r["mac"]
            if seg not in by_seg:
                by_seg[seg] = {"segment": seg, "ips": [], "mac": seg}
                order.append(seg)
            if r["ip"] not in by_seg[seg]["ips"]:
                by_seg[seg]["ips"].append(r["ip"])
        else:
            seg = f"ip:{r['ip']}"
            if seg not in by_seg:
                by_seg[seg] = {"segment": seg, "ips": [r["ip"]], "mac": None}
                order.append(seg)
    return [by_seg[s] for s in order]


def to_discovery(entries, mode=Mode.DEFEN):
    """Convert neighbour entries to strictly observation-only discovery records.

    Passive LAN discovery never confers access or change authority.
    """
    if mode is not Mode.DEFEN:
        raise Invalid(f"unsupported mode: {mode!r}")
    return [{"id": e["segment"], "path": "lan", "authority": "observation_only",
             "operations": [],
             "hint": {"ip": e["ips"][0], "ips": list(e["ips"]), "mac": e["mac"]},
             "source": "builtin_arp"} for e in entries]


def discover_lan(neighbors, mode=Mode.DEFEN):
    """Build observation-only LAN discovery records from declared IDs."""
    if type(neighbors) is not list:
        raise Invalid("neighbors must be a list")
    if mode is not Mode.DEFEN:
        raise Invalid(f"unsupported mode: {mode!r}")
    return [{"id": n, "path": "lan", "authority": "observation_only",
             "operations": []} for n in neighbors]


def discover_onion(endpoints, mode=Mode.DEFEN):
    """Build observation-only v3 onion discovery records; invalid endpoints excluded."""
    if type(endpoints) is not list:
        raise Invalid("endpoints must be a list")
    if mode is not Mode.DEFEN:
        raise Invalid(f"unsupported mode: {mode!r}")
    out, rejected = [], []
    for ep in endpoints:
        if is_v3(ep):
            out.append(ep)
        else:
            rejected.append({"endpoint": ep, "reason": "not_v3"})
    return [{"id": ep, "path": "onion", "authority": "observation_only",
             "operations": []} for ep in out], rejected


def change_set(discovery, *, mode=Mode.DEFEN):
    """Separate passive discovery from writable scope (F2).

    Everything visible is listed and inspectable; passive discovery never
    grants write authority, so change_set is always empty.
    """
    if type(discovery) is not list:
        raise Invalid("discovery must be a list")
    if mode is not Mode.DEFEN:
        raise Invalid(f"unsupported mode: {mode!r}")
    listed = list(discovery)
    return {
        "discovery_list": listed,
        "change_set": [],
        "visible_unmanaged": len(listed),
        "req": "F2",
    }


def merge_discovery(cli_entries, builtin_entries):
    """Explicitly declared neighbours win over measured ones on id collision;
    the measured table fills in everything else."""
    seen = {e.get("id") for e in cli_entries}
    return list(cli_entries) + [e for e in builtin_entries
                                if e.get("id") not in seen]


SOURCES = (("ip_neigh", ("ip", "neigh")),
           ("arp_an", ("arp", "-an")),
           ("arp_a", ("arp", "-a")))


def source_chain(runner=None):
    """Ordered local neighbour-table sources (passive native reads only)."""
    return SOURCES


def scan(runner=None, timeout=10):
    """Measure the local OS neighbour table, trying each native source in order.

    ``runner`` (cmd-list -> stdout) exists for tests; None runs the local
    native commands. Returns (entries, degradations): degradations is empty on
    a clean measurement and carries explicit named reasons whenever nothing
    could be measured, including the terminal ``lan_scan_unavailable`` marker.
    """
    if runner is None:
        # Test seam: QW4_TEST_ARP_TABLE injects a fixed table so loop wiring
        # tests stay deterministic on any host.
        table = os.environ.get("QW4_TEST_ARP_TABLE")
        if table is not None:
            rows = parse_neigh_table(table)
            return to_entries(rows), ([] if rows else ["lan_scan_unavailable"])
    degr = []
    for name, cmd in source_chain(runner):
        try:
            if runner is not None:
                text = runner(list(cmd))
            else:
                text = subprocess.run(list(cmd), capture_output=True,
                                      text=True, timeout=timeout).stdout or ""
        except (OSError, subprocess.SubprocessError):
            degr.append(f"{name}_unavailable")
            continue
        rows = parse_neigh_table(text)
        if rows:
            return to_entries(rows), degr
        degr.append(f"{name}_empty")
    return [], degr + ["lan_scan_unavailable"]
