#!/usr/bin/env python3
"""A pretend home network with a router, DNS servers and a WireGuard server, cut off from the real one."""
import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import leaktest

ROUTER, SERVER, IN_TUNNEL = "192.168.77.1", "203.0.113.10", "10.8.0.1"
DIR = Path("/run/leaktest")
MARK = "LEAKTEST_SANDBOX"

RULES = """table inet demo_killswitch
delete table inet demo_killswitch
table inet demo_killswitch {{
  chain output {{
    type filter hook output priority 0; policy drop;
    oifname {{ "lo", "wg0" }} accept
    {extra}
    ip daddr %s udp dport 51820 accept
  }}
}}
""" % SERVER
SEALED = RULES.format(extra="")
LAN_ALLOWED = RULES.format(extra="ip daddr 192.168.0.0/16 accept")


def run(*command, **options):
    return subprocess.run(command, check=True, text=True, capture_output=True, **options).stdout


def in_router(*command):
    return ("nsenter", "--net=/run/netns/router", *command)


def enter():
    """Restart this script in its own network, process list and mounts. Nothing real is reachable."""
    if os.environ.get(MARK):
        return
    missing = [t for t in ("unshare", "nsenter", "ip", "nft", "wg", "wg-quick", "sysctl") if not shutil.which(t)]
    if missing:
        sys.exit(f"Install these first: {', '.join(missing)}")
    os.environ[MARK] = "1"
    os.execvp("unshare", ["unshare", "-Urnm", "--propagation", "private", "--pid", "--fork", "--kill-child",
                          "--mount-proc", sys.executable, *sys.argv])


def script(name, text):
    path = DIR / "bin" / name
    path.write_text("#!/bin/sh\n" + text)
    path.chmod(0o755)


class Network:
    def __init__(self):
        if not os.environ.get(MARK):
            raise RuntimeError("call enter() first")
        resolv = Path(os.path.realpath("/etc/resolv.conf"))
        run("mount", "-t", "sysfs", "sysfs", "/sys")  # otherwise it lists the real network cards
        run("mount", "-t", "tmpfs", "tmpfs", "/run")
        (DIR / "bin").mkdir(parents=True)
        own = DIR / "resolv.conf"
        own.write_text(f"nameserver {ROUTER}\n")
        if not resolv.exists():
            resolv.parent.mkdir(parents=True, exist_ok=True)
            resolv.touch()
        run("mount", "--bind", own, resolv)
        script("resolvconf", f'case "$1" in -a) cat > {own} ;; -d) echo "nameserver {ROUTER}" > {own} ;; esac\n')
        script("pkexec", 'exec "$@"\n')
        os.environ["PATH"] = f"{DIR}/bin:{os.environ['PATH']}"

        run("ip", "netns", "add", "router")
        run("ip", "link", "set", "lo", "up")
        run("ip", "link", "add", "eth0", "type", "veth", "peer", "name", "lan", "netns", "router")
        run("ip", "addr", "add", "192.168.77.2/24", "dev", "eth0")
        run("ip", "addr", "add", "fd77::2/64", "dev", "eth0", "nodad")
        run("ip", "link", "set", "eth0", "up")
        self.server_key, self.client_key = run("wg", "genkey").strip(), run("wg", "genkey").strip()
        self.server_public = run("wg", "pubkey", input=self.server_key).strip()
        self.client_public = run("wg", "pubkey", input=self.client_key).strip()
        (DIR / "server.key").write_text(self.server_key)
        for command in (
            "ip link set lo up", "ip link set lan up",
            f"ip addr add {ROUTER}/24 dev lan", "ip addr add fd77::1/64 dev lan nodad",
            f"ip addr add {leaktest.PUBLIC_V4}/32 dev lo", f"ip addr add {SERVER}/32 dev lo",
            f"ip addr add {leaktest.PUBLIC_V6}/128 dev lo nodad",
            "ip link add wg-server type wireguard",
            f"wg set wg-server listen-port 51820 private-key {DIR}/server.key",
            f"ip addr add {IN_TUNNEL}/24 dev wg-server", "ip link set wg-server up",
        ):
            run(*in_router(*command.split()))
        self.accept(self.client_public)
        run("ip", "route", "add", "default", "via", ROUTER)
        run("ip", "-6", "route", "add", "default", "via", "fd77::1")
        self.dns = subprocess.Popen(in_router(sys.executable, Path(__file__).with_name("fakedns.py"),
                                              ROUTER, "fd77::1", leaktest.PUBLIC_V4, leaktest.PUBLIC_V6, IN_TUNNEL),
                                    stdout=subprocess.PIPE, text=True)
        self.dns.stdout.readline()

    def accept(self, public_key):
        run(*in_router("wg", "set", "wg-server", "peer", public_key, "allowed-ips", "10.8.0.2/32"))

    def server_online(self, online):
        run(*in_router("ip", "addr", "add" if online else "del", f"{SERVER}/32", "dev", "lo"))


class DemoVpn:
    """WireGuard through wg-quick, with a kill switch that is right or wrong on purpose."""

    def __init__(self, network, rules, gap=False):
        self.rules, self.gap = rules, gap
        self.config = DIR / "wg0.conf"
        self.config.write_text(
            f"[Interface]\nPrivateKey = {network.client_key}\nAddress = 10.8.0.2/32\nDNS = {IN_TUNNEL}\n\n"
            f"[Peer]\nPublicKey = {network.server_public}\nEndpoint = {SERVER}:51820\nAllowedIPs = 0.0.0.0/0\n")
        self.config.chmod(0o600)

    def protect(self):
        if self.rules:
            run("nft", "-f", "-", input=self.rules)

    def start(self):
        self.protect()
        run("wg-quick", "up", self.config)

    def fail(self):
        run("wg-quick", "down", self.config)

    def restart(self):
        if self.gap:
            run("nft", "delete", "table", "inet", "demo_killswitch")
            time.sleep(0.5)
        self.start()


SCENARIOS = {
    "sealed": (SEALED, False, "no leak seen", "kill switch that blocks everything outside the tunnel"),
    "router-hole": (LAN_ALLOWED, False, "leak", "kill switch that lets the home network through, router DNS included"),
    "restart-gap": (SEALED, True, "leak", "kill switch that is lifted for half a second on restart"),
    "none": (None, False, "leak", "no kill switch"),
    "dead-vpn": (SEALED, False, "unclear", "VPN server that never answers"),
}


def play(name, hold=2.0, out=None, say=print):
    rules, gap, _, about = SCENARIOS[name]
    say(f"\n{name}: {about}")
    network = Network()
    vpn = DemoVpn(network, rules, gap)
    if name == "dead-vpn":
        network.server_online(False)
    with leaktest.LeakTest("wg0", hold=hold, say=say) as test:
        test.step("VPN off", "baseline")
        test.step("start", "start", vpn.start)
        test.step("connected", "up")
        test.step("forced failure", "down", vpn.fail)
        test.step("restart", "restart", vpn.restart)
        test.step("connected again", "up")
    report = test.report()
    if out:
        test.save(out, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=SCENARIOS, nargs="?", default="router-hole",
                        help="; ".join(f"{k}: {v[3]}" for k, v in SCENARIOS.items()))
    parser.add_argument("--hold", type=float, default=2, metavar="SEC", help="how long to watch each phase (default: 2)")
    parser.add_argument("--out", default="results", help="folder for report.json and outside-tunnel.pcap")
    args = parser.parse_args()
    enter()
    sys.exit(leaktest.show(play(args.scenario, args.hold, args.out)))


if __name__ == "__main__":
    main()
