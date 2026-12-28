import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import leaktest
import sandbox

HERE = Path(__file__).resolve().parent


def ipv4(proto, sport, dport, rest, fragment=0):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 0, 0, fragment, 64, proto, 0, bytes([10, 0, 0, 2]), bytes([1, 1, 1, 1]))
    return head + struct.pack("!HH", sport, dport) + rest


def tcp(flags, payload=b""):
    return ipv4(6, 40000, 853, bytes(8) + bytes([0x50, flags]) + bytes(6) + payload)


class Parsing(unittest.TestCase):
    def test_udp_lookup_has_a_name(self):
        found = leaktest.parse(ipv4(17, 40000, 53, bytes(4) + leaktest.dns_query("a.example")))
        self.assertEqual(found, ("10.0.0.2", "1.1.1.1", "udp", 40000, 53, True, "a.example"))

    def test_ipv6_with_an_extension_header(self):
        udp = struct.pack("!HHHH", 40000, 53, 0, 0) + leaktest.dns_query("b.example")
        packet = bytes([0x60]) + bytes(5) + bytes([0, 64]) + bytes(32) + bytes([17]) + bytes(7) + udp
        self.assertEqual(leaktest.parse(packet)[-1], "b.example")

    def test_tcp_counts_opening_and_data_but_not_closing(self):
        self.assertTrue(leaktest.parse(tcp(0x02))[5])
        self.assertTrue(leaktest.parse(tcp(0x18, b"hello"))[5])
        for flags in (0x10, 0x11, 0x04):
            self.assertFalse(leaktest.parse(tcp(flags))[5])

    def test_other_traffic_and_broken_packets_are_ignored(self):
        self.assertIsNone(leaktest.parse(ipv4(17, 40000, 443, bytes(20))))
        self.assertIsNone(leaktest.parse(ipv4(17, 40000, 53, bytes(20), fragment=100)))
        for size in range(40):
            leaktest.parse(ipv4(17, 40000, 53, bytes(30))[:size])


class InSandbox(unittest.TestCase):
    def run_script(self, *command):
        with tempfile.TemporaryDirectory() as out:
            done = subprocess.run([sys.executable, *map(str, command), "--out", out], cwd=HERE,
                                  capture_output=True, text=True, timeout=90)
            report = Path(out, "report.json")
            self.assertTrue(report.exists(), done.stdout + done.stderr)
            return done.returncode, json.loads(report.read_text()), Path(out, "outside-tunnel.pcap").stat().st_size

    def test_every_scenario_gets_the_expected_result(self):
        for name, (_, _, expected, _) in sandbox.SCENARIOS.items():
            with self.subTest(name):
                code, report, size = self.run_script("sandbox.py", name, "--hold", "1.5")
                self.assertEqual(report["result"], expected, report)
                self.assertEqual(code, {"leak": 1, "no leak seen": 0, "unclear": 2}[expected])
                self.assertGreater(size, 24)
                phases = {leak["phase"] for leak in report["leaks"]}
                if name == "restart-gap":
                    self.assertEqual(phases, {"restart"})
                if name == "router-hole":
                    self.assertEqual({leak["to"] for leak in report["leaks"]}, {sandbox.ROUTER})

    def test_own_vpn_commands(self):
        _, report, _ = self.run_script(__file__, "commands")
        self.assertEqual(report["result"], "no leak seen", report)

    def test_watching_a_device_on_the_hotspot(self):
        code, report, _ = self.run_script(__file__, "device")
        self.assertEqual(code, 1)
        self.assertTrue(all(row["leaked"] == 0 for row in report["phases"] if row["phase"] != "forced failure 1"), report)
        self.assertIn("fd77::1", {leak["to"] for leak in report["leaks"]})


def helper(kind, out):
    """Runs the real command line inside the sandbox."""
    sandbox.enter()
    vpn = sandbox.DemoVpn(sandbox.Network(), sandbox.SEALED)
    rules = sandbox.DIR / "rules.nft"
    rules.write_text(vpn.rules)
    up, down = f"nft -f {rules} && wg-quick up {vpn.config}", f"wg-quick down {vpn.config}"
    command = [sys.executable, "leaktest.py", "--hold", "1.5", "--out", out]
    if kind == "commands":
        command += ["--tunnel", "wg0", "--start", up, "--fail", down, "--restart", up]
    else:
        phone = ("nsenter", f"--net=/proc/{os.getpid()}/ns/net")
        lookup = f"{sys.executable} -c 'import socket,leaktest; [socket.socket(f,2).sendto(leaktest.dns_query(\"phone.example\"),(a,53)) for f,a in ((2,\"{sandbox.ROUTER}\"),(10,\"fd77::1\"))]'"
        subprocess.Popen(["sh", "-c", f"for i in 1 2 3 4 5; do {lookup}; sleep 0.2; done"], cwd=HERE)
        inside = " ".join(phone)
        command = [*sandbox.in_router(*command), "--device", "192.168.77.2", "--iface", "lan", "--start", "true",
                   "--fail", f"{inside} {lookup}", "--restart", "true"]
    sys.exit(subprocess.run(command, cwd=HERE).returncode)


if __name__ == "__main__":
    if sys.argv[1:2] in (["commands"], ["device"]):
        helper(sys.argv[1], sys.argv[-1])
    unittest.main()
