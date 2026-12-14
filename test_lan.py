"""Passive local LAN discovery tests (F2, F3, F9).

Reads the local OS neighbour table only when opted in, always emits
observation-only entries with empty operations, and uses native local
commands only.
"""
import unittest

from lan import (Invalid, SOURCES, change_set, discover_lan, discover_onion,
                 merge_discovery, parse_neigh_table, scan, source_chain,
                 to_discovery, to_entries)
from mode import Mode

IPROUTE2 = """\
192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
192.168.1.50 dev wlan0 lladdr 11:22:33:44:55:66 STALE
192.168.1.99 dev wlan0 INCOMPLETE
192.168.1.77 dev wlan0 lladdr de:ad:be:ef:fe:ed FAILED
192.168.1.250 dev wlan0 lladdr aa:bb:cc:dd:ee:ff PERMANENT
fe80::1 dev wlan0 router REACHABLE
192.168.1.9 dev wlan0 no-arp REACHABLE
"""

ARP_AN_LINUX = """\
? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on wlan0
? (192.168.1.60) at <incomplete> on wlan0
? (192.168.1.61) at 11:22:33:44:55:66 [ether] on wlan0
"""

ARP_A_MACOS = """\
? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ether]
? (192.168.1.99) at (incomplete) on en0
? (192.168.1.62) at 11:22:33:44:55:66 on en0 ifscope [ether]
"""

ARP_A_WINDOWS = """\

Interface: 192.168.1.20 --- 0x11
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.63          11-22-33-44-55-66     dynamic
  224.0.0.222           01-00-5e-00-00-16     static
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
"""

V3 = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"


class ParseTest(unittest.TestCase):
    def test_iproute2_dialect(self):
        rows = parse_neigh_table(IPROUTE2)
        ips = {r["ip"] for r in rows}
        self.assertIn("192.168.1.1", ips)     # REACHABLE
        self.assertIn("192.168.1.50", ips)    # STALE
        self.assertIn("192.168.1.250", ips)   # PERMANENT
        self.assertIn("192.168.1.9", ips)     # reachable, no lladdr -> mac None
        self.assertNotIn("192.168.1.99", ips)  # INCOMPLETE
        self.assertNotIn("192.168.1.77", ips)  # FAILED
        for r in rows:
            self.assertEqual(r["ip"].count("."), 3)  # IPv4 only

    def test_mac_normalized_lowercase_colon(self):
        rows = parse_neigh_table(ARP_A_WINDOWS)
        macs = {r["mac"] for r in rows if r["mac"]}
        self.assertIn("aa:bb:cc:dd:ee:ff", macs)

    def test_arp_an_linux_dialect(self):
        rows = parse_neigh_table(ARP_AN_LINUX)
        self.assertEqual({r["ip"] for r in rows}, {"192.168.1.1", "192.168.1.61"})

    def test_arp_a_macos_dialect(self):
        rows = parse_neigh_table(ARP_A_MACOS)
        self.assertEqual({r["ip"] for r in rows}, {"192.168.1.1", "192.168.1.62"})

    def test_arp_a_windows_dialect(self):
        rows = parse_neigh_table(ARP_A_WINDOWS)
        self.assertEqual({r["ip"] for r in rows},
                         {"192.168.1.1", "192.168.1.63"})

    def test_special_addresses_filtered(self):
        text = ("192.168.1.1 dev w lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
                "127.0.0.1 dev lo lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
                "224.0.0.250 dev wlan0 lladdr 01:00:5e:00:00:fb PERMANENT\n"
                "255.255.255.255 dev wlan0 lladdr ff:ff:ff:ff:ff:ff PERMANENT\n"
                "0.0.0.0 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
                "169.254.7.7 dev wlan0 lladdr 11:22:33:44:55:66 REACHABLE\n")
        rows = parse_neigh_table(text)
        self.assertEqual({r["ip"] for r in rows}, {"192.168.1.1", "169.254.7.7"})

    def test_garbage_and_empty(self):
        self.assertEqual(parse_neigh_table(""), [])
        self.assertEqual(parse_neigh_table("total garbage\n\n###\n"), [])

    def test_type_error(self):
        with self.assertRaises(Invalid):
            parse_neigh_table(None)


class EntryTest(unittest.TestCase):
    def test_mac_merges_ips_into_one_device(self):
        # F3: one device with two leases is one segment, keyed on its MAC.
        entries = to_entries(parse_neigh_table(
            "192.168.1.10 dev w lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
            "192.168.1.11 dev w lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["segment"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(sorted(entries[0]["ips"]), ["192.168.1.10", "192.168.1.11"])
        self.assertEqual(entries[0]["mac"], "aa:bb:cc:dd:ee:ff")

    def test_ip_only_falls_back_to_explicit_handle(self):
        entries = to_entries(parse_neigh_table(
            "192.168.1.9 dev wlan0 no-arp REACHABLE\n"))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["segment"], "ip:192.168.1.9")
        self.assertIsNone(entries[0]["mac"])

    def test_to_discovery_always_observation_only(self):
        entries = to_entries(parse_neigh_table(IPROUTE2))
        out = to_discovery(entries, Mode.DEFEN)
        self.assertTrue(out)
        for e in out:
            self.assertEqual(e["path"], "lan")
            self.assertEqual(e["authority"], "observation_only")
            self.assertEqual(e["operations"], [])
            self.assertEqual(e["source"], "builtin_arp")
            self.assertIn("ip", e["hint"])
        self.assertEqual(to_discovery(entries), out)
        with self.assertRaises(Invalid):
            to_discovery(entries, "other")

    def test_discover_lan_and_onion_are_observation_only(self):
        lan_out = discover_lan(["dev1", "dev2"], Mode.DEFEN)
        self.assertEqual([d["id"] for d in lan_out], ["dev1", "dev2"])
        self.assertTrue(all(d["authority"] == "observation_only" and d["operations"] == []
                            for d in lan_out))
        onion_out, rejected = discover_onion([V3, "bad.onion"], Mode.DEFEN)
        self.assertEqual([d["id"] for d in onion_out], [V3])
        self.assertEqual(onion_out[0]["authority"], "observation_only")
        self.assertEqual(onion_out[0]["operations"], [])
        self.assertEqual(rejected, [{"endpoint": "bad.onion", "reason": "not_v3"}])

    def test_change_set_never_promotes_discovery(self):
        entries = to_discovery(to_entries(parse_neigh_table(IPROUTE2)))
        cs = change_set(entries, mode=Mode.DEFEN)
        self.assertEqual(cs["discovery_list"], entries)
        self.assertEqual(cs["change_set"], [])
        self.assertEqual(cs["visible_unmanaged"], len(entries))
        self.assertEqual(cs["req"], "F2")

    def test_merge_cli_wins_over_builtin(self):
        cli = [{"id": "aa:bb:cc:dd:ee:ff", "path": "lan",
                "authority": "observation_only", "operations": [],
                "source": "declared"}]
        builtin = to_entries(parse_neigh_table(IPROUTE2))
        merged = merge_discovery(cli, to_discovery(builtin, Mode.DEFEN))
        seg = next(e for e in merged if e["id"] == "aa:bb:cc:dd:ee:ff")
        self.assertEqual(seg["source"], "declared")
        self.assertGreater(len(merged), 1)


class ScanTest(unittest.TestCase):
    def test_source_chain_uses_local_native_sources_only(self):
        self.assertEqual(source_chain(), SOURCES)
        self.assertEqual(source_chain(runner=lambda cmd: ""), SOURCES)
        for name, cmd in source_chain():
            self.assertNotEqual(name, "host_arp")
            self.assertIn(cmd[0], ("ip", "arp"))

    def test_injected_runner_first_source_wins(self):
        def runner(cmd):
            return IPROUTE2 if cmd[:2] == ["ip", "neigh"] else ""
        entries, degr = scan(runner=runner)
        self.assertTrue(entries)
        self.assertEqual(degr, [])

    def test_falls_through_to_next_dialect(self):
        calls = []
        def runner(cmd):
            calls.append(tuple(cmd))
            if cmd[:2] == ["ip", "neigh"]:
                raise FileNotFoundError(2, "no ip")
            return ARP_AN_LINUX
        entries, degr = scan(runner=runner)
        self.assertEqual({r["segment"] for r in entries},
                         {"aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"})
        self.assertEqual(calls[1], ("arp", "-an"))

    def test_all_empty_degrades_explicitly(self):
        entries, degr = scan(runner=lambda cmd: "")
        self.assertEqual(entries, [])
        self.assertTrue(any("lan_scan_unavailable" in d for d in degr))

    def test_real_scan_returns_shape(self):
        # Live OS probe on whatever host runs the tests: shape only, contents
        # depend on the neighbour table. Must never raise.
        entries, degr = scan()
        self.assertIsInstance(entries, list)
        self.assertIsInstance(degr, list)
        for e in entries:
            self.assertIn("segment", e)


if __name__ == "__main__":
    unittest.main()
