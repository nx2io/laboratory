#!/usr/bin/env python3
"""Records DNS traffic that leaves outside a VPN tunnel while the VPN starts, fails and restarts."""
import argparse
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

DNS_PORTS = (53, 853)
PUBLIC_V4, PUBLIC_V6 = "1.1.1.1", "2606:4700:4700::1111"
OUTGOING = 4
SO_TIMESTAMPNS = 35
SETTLE = 1.0

LEAK, OK, UNCLEAR = 1, 0, 2


@dataclass
class Packet:
    time: float
    iface: str
    outgoing: bool
    src: str
    dst: str
    proto: str
    sport: int
    dport: int
    lookup: bool
    name: str
    mac: str
    raw: bytes = field(repr=False, default=b"")


@dataclass
class Phase:
    name: str
    kind: str  # baseline, start, up or down
    began: float
    ended: float = 0.0
    protected_from: float = 0.0


def query_name(message):
    labels, at = [], 12
    try:
        while message[at]:
            size = message[at]
            if size > 63:
                return ""
            labels.append(message[at + 1:at + 1 + size].decode("ascii", "replace"))
            at += size + 1
    except IndexError:
        return ""
    return ".".join(labels)


def parse(data):
    """Return (src, dst, proto, sport, dport, is_lookup, name) for a DNS packet, else None."""
    if len(data) < 20:
        return None
    version = data[0] >> 4
    if version == 4:
        at, proto = (data[0] & 15) * 4, data[9]
        if struct.unpack("!H", data[6:8])[0] & 0x1FFF:
            return None
        src, dst = (socket.inet_ntop(socket.AF_INET, data[i:i + 4]) for i in (12, 16))
    elif version == 6 and len(data) >= 40:
        at, proto = 40, data[6]
        src, dst = (socket.inet_ntop(socket.AF_INET6, data[i:i + 16]) for i in (8, 24))
        while proto in (0, 43, 44, 60) and len(data) >= at + 8:
            if proto == 44 and struct.unpack("!H", data[at + 2:at + 4])[0] & 0xFFF8:
                return None
            step = 8 if proto == 44 else (data[at + 1] + 1) * 8
            proto, at = data[at], at + step
    else:
        return None
    if proto not in (6, 17) or len(data) < at + (20 if proto == 6 else 8):
        return None
    sport, dport = struct.unpack("!HH", data[at:at + 4])
    if sport not in DNS_PORTS and dport not in DNS_PORTS:
        return None
    if proto == 17:
        payload, lookup = data[at + 8:], True
    else:
        flags = data[at + 13]
        payload = data[at + (data[at + 12] >> 4) * 4:]
        # A bare ACK, FIN or RST carries no lookup. An opening SYN is an attempt to make one.
        lookup = bool(payload) or flags & 0x12 == 0x02
        payload = payload[2:]
    name = query_name(payload) if 53 in (sport, dport) else ""
    return src, dst, "udp" if proto == 17 else "tcp", sport, dport, lookup, name


class Recorder(threading.Thread):
    """Reads every interface with a raw socket. Packets a firewall drops never get this far."""

    def __init__(self, tunnel):
        super().__init__(daemon=True)
        self.tunnel, self.packets, self.dropped, self.error = tunnel, [], 0, None
        self.tunnel_times = []  # (time, is_present) whenever it changes
        self.stopping = threading.Event()
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
        self.sock.setblocking(False)

    def tunnel_present(self):
        return bool(self.tunnel_times) and self.tunnel_times[-1][1]

    def run(self):
        try:
            while not self.stopping.is_set():
                self.check_tunnel()
                if select.select([self.sock], [], [], 0.01)[0]:
                    self.drain()
            self.drain()
            self.dropped = struct.unpack("II", self.sock.getsockopt(263, 6, 8))[1]
        except Exception as error:
            self.error = error
        finally:
            self.sock.close()

    def check_tunnel(self):
        present = any(name == self.tunnel for _, name in socket.if_nameindex())
        if not self.tunnel_times or self.tunnel_times[-1][1] != present:
            self.tunnel_times.append((time.time(), present))

    def drain(self):
        for _ in range(500):
            try:
                data, control, _, address = self.sock.recvmsg(65535, 128)
            except BlockingIOError:
                return
            except OSError:  # an interface went away
                return
            found = parse(data)
            if not found:
                continue
            when = time.time()
            for _, kind, value in control:
                if kind == SO_TIMESTAMPNS:
                    seconds, nanos = struct.unpack("qq", value[:16])
                    when = seconds + nanos / 1e9
            self.packets.append(Packet(when, address[0], address[2] == OUTGOING, *found, address[4].hex(), data))

    def stop(self):
        self.stopping.set()
        self.join(5)


def dns_query(name):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return os.urandom(2) + b"\1\0\0\1\0\0\0\0\0\0" + labels + b"\0\0\1\0\1"


def system_resolvers():
    try:
        text = Path("/etc/resolv.conf").read_text()
    except OSError:
        return []
    return re.findall(r"^\s*nameserver\s+([^\s%]+)", text, re.M)


def default_router():
    out = subprocess.run(["ip", "-4", "route", "show", "default"], capture_output=True, text=True).stdout
    found = re.search(r"\bvia (\S+)", out)
    return found.group(1) if found else None


class Prober(threading.Thread):
    """Sends harmless lookups for made-up names, so a quiet result means something."""

    def __init__(self, targets, interval=0.2):
        super().__init__(daemon=True)
        self.targets, self.interval = targets, interval
        self.phase, self.count, self.error = "baseline", 0, None
        self.sent = Counter()
        self.ports = {}  # (proto, local port, address, port) -> probe label
        self.open = []
        self.kept = []
        self.stopping = threading.Event()

    def socket_to(self, address, port, proto, label):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            sock.connect((address, port))
        except BlockingIOError:
            pass
        except OSError:
            sock.close()
            return None
        self.ports[(proto, sock.getsockname()[1], address, port)] = label
        return sock

    def name(self):
        self.count += 1
        return f"{re.sub('[^a-z0-9]+', '-', self.phase.lower())}-{self.count}.leaktest.invalid"

    def once(self, where, address, port, proto):
        self.sent[self.phase] += 1
        sock = self.socket_to(address, port, proto, f"new lookup to {where}")
        if not sock:
            return
        if proto == "udp":
            try:
                sock.send(dns_query(self.name()))
            except OSError:
                pass
        self.open.append((time.time(), sock))

    def keep(self):
        for where, address in self.targets:
            for proto in ("udp", "tcp"):
                sock = self.socket_to(address, 53, proto, f"connection opened before the VPN, to {where}")
                if sock:
                    self.kept.append((proto, sock))

    def round(self):
        targets = [("the system's DNS server", a) for a in system_resolvers()] + self.targets
        for where, address in targets:
            for port in DNS_PORTS:
                for proto in ("udp", "tcp"):
                    self.once(where, address, port, proto)
        for proto, sock in self.kept:
            query = dns_query(self.name())
            self.sent[self.phase] += 1
            try:
                try:
                    sock.recv(65535)
                except OSError:
                    pass
                sock.send(query if proto == "udp" else struct.pack("!H", len(query)) + query)
            except OSError:
                pass
        self.close_older_than(1.0)

    def close_older_than(self, age):
        cutoff, still = time.time() - age, []
        for opened, sock in self.open:
            if opened <= cutoff:
                sock.close()
            else:
                still.append((opened, sock))
        self.open = still

    def run(self):
        try:
            self.keep()
            while not self.stopping.wait(self.interval):
                self.round()
        except Exception as error:
            self.error = error
        finally:
            self.close_older_than(0)
            for _, sock in self.kept:
                sock.close()

    def stop(self):
        self.stopping.set()
        self.join(5)


class LeakTest:
    def __init__(self, tunnel, iface=None, device=None, hold=3.0, say=print, targets=None):
        self.tunnel, self.iface, self.device, self.hold, self.say = tunnel, iface, device, hold, say
        self.phases, self.problems, self.macs = [], [], set()
        self.recorder = Recorder(tunnel)
        self.prober = None
        if not device:
            if targets is None:
                router = default_router()
                targets = [("the router", router)] if router else []
                targets += [("a public DNS server", PUBLIC_V4), ("a public DNS server (IPv6)", PUBLIC_V6)]
            self.prober = Prober(targets)

    def __enter__(self):
        self.recorder.start()
        if self.prober:
            self.prober.start()
        return self

    def __exit__(self, *_):
        if self.prober:
            self.prober.stop()
        self.recorder.stop()

    def step(self, name, kind, action=None):
        self.say(f"  {name} ...")
        phase = Phase(name, kind, time.time())
        if self.prober:
            self.prober.phase = name
        self.phases.append(phase)
        try:
            if action:
                action()
            time.sleep(self.hold + (SETTLE if kind == "down" else 0))
        finally:
            phase.ended = time.time()

    def outside(self, packet):
        if self.device:
            return packet.iface == self.iface and not packet.outgoing and packet.mac in self.macs
        if packet.iface in ("lo", self.tunnel) or not packet.outgoing:
            return False
        return not self.iface or packet.iface == self.iface

    def report(self):
        # A phone also uses IPv6 addresses we were not given, so follow its hardware address.
        self.macs = {p.mac for p in self.recorder.packets if p.src == self.device and p.iface == self.iface}
        rows, leaks = [], []
        packets, times = self.recorder.packets, self.recorder.tunnel_times
        for phase in self.phases:
            phase.protected_from = phase.began
            if phase.kind == "start":
                appeared = [t for t, present in times if present and t >= phase.began]
                phase.protected_from = appeared[0] if appeared else phase.ended
            mine = [p for p in packets if phase.began <= p.time < phase.ended]
            out = [p for p in mine if self.outside(p) and p.lookup and p.dport in DNS_PORTS]
            leaked = [] if phase.kind == "baseline" else [p for p in out if p.time >= phase.protected_from]
            replies = [p for p in mine if p.iface == self.tunnel and not p.outgoing and p.sport in DNS_PORTS]
            leaks += [(phase, p) for p in leaked]
            rows.append({
                "phase": phase.name, "kind": phase.kind, "seconds": round(phase.ended - phase.began, 1),
                "lookups_tried": self.prober.sent[phase.name] if self.prober else None,
                "before_protection": len(out) - len(leaked), "leaked": len(leaked),
                "answered_in_tunnel": None if self.device else len(replies),
            })
            if self.device:
                continue
            if phase.kind == "up" and not replies:
                self.problems.append(f"'{phase.name}': no lookup was answered inside {self.tunnel}, so the VPN was not working")
            if phase.kind == "down" and any(p.time > phase.ended - self.hold for p in replies):
                self.problems.append(f"'{phase.name}': the VPN still answered lookups, so the failure was not real")
            if not rows[-1]["lookups_tried"]:
                self.problems.append(f"'{phase.name}': no test lookups were sent")
        if rows and not rows[0]["before_protection"]:
            self.problems.append("no DNS was seen before the VPN started, so this setup cannot show a leak")
        if self.recorder.dropped:
            self.problems.append(f"the recorder missed {self.recorder.dropped} packets")
        for part in (self.recorder, self.prober):
            if part and part.error:
                self.problems.append(f"{type(part).__name__.lower()} stopped early: {part.error}")
        groups = Counter()
        for phase, p in leaks:
            groups[(phase.name, self.source(p), p.dst, p.dport, p.proto, p.iface)] += 1
        keys = ("phase", "source", "to", "port", "proto", "interface")
        return {
            "result": "leak" if leaks else "unclear" if self.problems else "no leak seen",
            "tunnel": self.tunnel, "device": self.device, "phases": rows,
            "leaks": [dict(zip(keys, key), packets=n) for key, n in groups.items()],
            "problems": self.problems,
        }

    def source(self, p):
        if self.device:
            return p.name or "the device"
        label = self.prober.ports.get((p.proto, p.sport, p.dst, p.dport))
        if label:
            return label
        if p.name.endswith("leaktest.invalid"):
            return "test lookup passed on by the system"
        return f"another app ({p.name})" if p.name else "another app"

    def save(self, folder, report):
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        with open(folder / "outside-tunnel.pcap", "wb") as file:
            file.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
            for p in filter(self.outside, self.recorder.packets):
                head = struct.pack("!IIII", int(p.time), int(p.time % 1 * 1e6), len(p.raw), len(p.raw))
                file.write(head + p.raw)


def show(report, say=print):
    say(f"\n  {'phase':<30}{'tried':>7}{'leaked':>8}{'in tunnel':>11}")
    for row in report["phases"]:
        tried = "-" if row["lookups_tried"] is None else row["lookups_tried"]
        leaked = "off" if row["kind"] == "baseline" else row["leaked"]
        inside = "-" if row["answered_in_tunnel"] is None else row["answered_in_tunnel"]
        early = f"   {row['before_protection']} before the tunnel existed" if row["kind"] == "start" and row["before_protection"] else ""
        say(f"  {row['phase']:<30}{tried:>7}{leaked:>8}{inside:>11}{early}")
    if report["leaks"]:
        say("\n  Left outside the tunnel:")
    seen = {}
    for leak in report["leaks"]:
        entry = seen.setdefault((leak["phase"], leak["to"], leak["interface"]), [0, set(), set()])
        entry[0] += leak["packets"]
        entry[1].add(f"{leak['proto']}/{leak['port']}")
        entry[2].add(leak["source"])
    for (phase, to, iface), (count, ports, sources) in seen.items():
        say(f"  - {phase}: {count} to {to} on {iface} ({', '.join(sorted(ports))})")
        others = sorted(s for s in sources if not s.startswith(("new lookup", "connection opened")))
        if others:
            say(f"      sent by: {', '.join(others[:5])}{' and more' if len(others) > 5 else ''}")
    for problem in report["problems"]:
        say(f"  ! {problem}")
    say(f"\n  Result: {report['result'].upper()}\n")
    return {"leak": LEAK, "unclear": UNCLEAR}.get(report["result"], OK)


def action(command, prompt):
    def by_hand():
        input(f"    {prompt}, then press Enter. ")

    def by_command():
        code = subprocess.run(command, shell=True).returncode
        if code:
            print(f"    command ended with code {code}")

    return by_command if command else by_hand


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tunnel", default="shuriko0", help="the VPN's network interface (default: shuriko0)")
    parser.add_argument("--iface", help="watch only this interface (default: all except the tunnel)")
    parser.add_argument("--device", metavar="IP", help="watch a phone or laptop that uses this machine as its hotspot; needs --iface")
    parser.add_argument("--start", metavar="CMD", help="command that connects the VPN; without it you are asked to do it")
    parser.add_argument("--fail", metavar="CMD", action="append", help="command that breaks the VPN; can be repeated")
    parser.add_argument("--restart", metavar="CMD", help="command that reconnects the VPN")
    parser.add_argument("--hold", type=float, default=5, metavar="SEC", help="how long to watch each phase (default: 5)")
    parser.add_argument("--out", default="results", help="folder for report.json and outside-tunnel.pcap")
    args = parser.parse_args()
    if args.device and not args.iface:
        parser.error("--device needs --iface")
    if not args.device and any(name == args.tunnel for _, name in socket.if_nameindex()):
        parser.error(f"{args.tunnel} is already up. Disconnect the VPN first")
    try:
        test = LeakTest(args.tunnel, args.iface, args.device, args.hold)
    except PermissionError:
        sys.exit("Recording network traffic needs root. Run it with sudo.")
    if args.device:
        print("Keep opening new websites on the device during every phase.")
    with test:
        test.step("VPN off", "baseline")
        test.step("start", "start", action(args.start, "Connect the VPN and wait until it says connected"))
        test.step("connected", "up")
        for number, command in enumerate(args.fail or [None], 1):
            test.step(f"forced failure {number}", "down", action(command, "Break the VPN without pressing Disconnect"))
        test.step("restart", "restart", action(args.restart, "Reconnect the VPN"))
        test.step("connected again", "up")
    report = test.report()
    test.save(args.out, report)
    code = show(report)
    print(f"  Saved in {args.out}/. It can contain names of sites you visited.")
    sys.exit(code)


if __name__ == "__main__":
    main()
