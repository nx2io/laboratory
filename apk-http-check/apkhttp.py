#!/usr/bin/env python3
"""Says whether an Android app file (APK) allows unencrypted HTTP."""
import os
import struct
import sys
import zipfile
from collections import namedtuple
from pathlib import Path

NO_ENTRY = 0xFFFFFFFF
REFERENCE, STRING, BOOLEAN = 0x01, 0x03, 0x12

# Shrinkers can strip attribute names, so android: attributes are matched by ID.
MIN_SDK, TARGET_SDK, VERSION_NAME = 0x0101020C, 0x01010270, 0x0101021C
USES_CLEARTEXT, NETWORK_CONFIG = 0x010104EC, 0x01010527

ANDROID = {24: "7", 25: "7.1", 26: "8", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12",
           32: "12L", 33: "13", 34: "14", 35: "15", 36: "16", 37: "17"}

Value = namedtuple("Value", "type data text")
Report = namedtuple("Report", "package version target verdict why allowed blocked notes")


class Unreadable(Exception):
    pass


class Node:
    def __init__(self, tag, attrs):
        self.tag, self.attrs, self.children, self.text = tag, attrs, [], ""

    def all(self, tag):
        return [c for c in self.children if c.tag == tag]


def chunks(data, start, end):
    while start + 8 <= end:
        kind, header, size = struct.unpack_from("<HHI", data, start)
        if size < 8 or start + size > end:
            raise Unreadable("damaged file")
        yield kind, start, header, size
        start += size


def string_pool(data, at):
    count, _, flags, strings = struct.unpack_from("<4I", data, at + 8)
    header = struct.unpack_from("<H", data, at + 2)[0]
    out = []
    for offset in struct.unpack_from(f"<{count}I", data, at + header):
        p = at + strings + offset
        if flags & 0x100:
            p += 2 if data[p] & 0x80 else 1
            length = data[p]
            p += 1
            if length & 0x80:
                length = (length & 0x7F) << 8 | data[p]
                p += 1
            out.append(data[p:p + length].decode("utf-8", "replace"))
        else:
            length = struct.unpack_from("<H", data, p)[0]
            p += 2
            if length & 0x8000:
                length = (length & 0x7FFF) << 16 | struct.unpack_from("<H", data, p)[0]
                p += 2
            out.append(data[p:p + length * 2].decode("utf-16-le", "replace"))
    return out


def parse_xml(data):
    """Android's compiled XML, as a tree. Attributes are keyed by ID and by name."""
    if len(data) < 8 or struct.unpack_from("<H", data)[0] != 0x0003:
        raise Unreadable("not a compiled Android XML file")
    strings, ids, root, stack = [], (), None, []
    for kind, at, header, size in chunks(data, struct.unpack_from("<H", data, 2)[0], len(data)):
        if kind == 0x0001:
            strings = string_pool(data, at)
        elif kind == 0x0180:
            ids = struct.unpack_from(f"<{(size - header) // 4}I", data, at + header)
        elif kind == 0x0102:
            body = at + header
            _, name, first, width, count = struct.unpack_from("<IIHHH", data, body)
            attrs = {}
            for i in range(count):
                _, key, raw, _, _, vtype, value = struct.unpack_from(
                    "<IIIHBBI", data, body + first + i * width)
                text = strings[raw] if raw != NO_ENTRY else strings[value] if vtype == STRING else None
                attrs[ids[key] if key < len(ids) and ids[key] else strings[key]] = Value(vtype, value, text)
            node = Node(strings[name], attrs)
            if stack:
                stack[-1].children.append(node)
            else:
                root = node
            stack.append(node)
        elif kind == 0x0103:
            stack.pop()
        elif kind == 0x0104 and stack:
            stack[-1].text += strings[struct.unpack_from("<I", data, at + header)[0]]
    if root is None:
        raise Unreadable("empty XML file")
    return root


def parse_resources(data):
    """Resource ID -> every value it has (one per phone type, language and so on)."""
    table = {}
    pool = []
    for kind, at, header, size in chunks(data, struct.unpack_from("<H", data, 2)[0], len(data)):
        if kind == 0x0001:
            pool = string_pool(data, at)
        elif kind == 0x0200:
            package = struct.unpack_from("<I", data, at + 8)[0]
            for sub, sat, shead, _ in chunks(data, at + header, at + size):
                if sub != 0x0201:
                    continue
                type_id, flags, _, count, start = struct.unpack_from("<BBHII", data, sat + 8)
                for i in range(count):
                    if flags & 1:
                        index, offset = struct.unpack_from("<HH", data, sat + shead + i * 4)
                        offset *= 4
                    elif flags & 2:
                        index, offset = i, struct.unpack_from("<H", data, sat + shead + i * 2)[0]
                        offset = NO_ENTRY if offset == 0xFFFF else offset * 4
                    else:
                        index, offset = i, struct.unpack_from("<I", data, sat + shead + i * 4)[0]
                    if offset == NO_ENTRY:
                        continue
                    p = sat + start + offset
                    esize, eflags = struct.unpack_from("<HH", data, p)
                    if eflags & 8:
                        vtype, value = eflags >> 8, struct.unpack_from("<I", data, p + 4)[0]
                    elif eflags & 1:
                        continue
                    else:
                        vtype, value = struct.unpack_from("<BI", data, p + esize + 3)
                    text = pool[value] if vtype == STRING else None
                    table.setdefault(package << 24 | type_id << 16 | index, []).append(
                        Value(vtype, value, text))
    return table


class Apk:
    def __init__(self, path):
        try:
            self.zip = zipfile.ZipFile(path)
        except (OSError, zipfile.BadZipFile) as e:
            raise Unreadable(f"cannot open it as an APK ({e})") from None
        if "AndroidManifest.xml" not in self.zip.namelist():
            raise Unreadable("no app manifest inside. For .xapk or .apks bundles, unzip it and check the base APK")
        self.manifest = parse_xml(self.zip.read("AndroidManifest.xml"))
        self.resources = (parse_resources(self.zip.read("resources.arsc"))
                          if "resources.arsc" in self.zip.namelist() else {})

    def resolve(self, value, depth=0):
        if value.type != REFERENCE:
            return [value]
        found = self.resources.get(value.data)
        if not found or depth > 10:
            raise Unreadable(f"setting points to a missing resource 0x{value.data:08x}")
        return [v for f in found for v in self.resolve(f, depth + 1)]

    def one(self, node, key):
        """A single value, or None when the attribute is not set."""
        if key not in node.attrs:
            return None
        values = {plain(v) for v in self.resolve(node.attrs[key])}
        if len(values) > 1:
            raise Unreadable("setting differs between phones")
        return values.pop()


def plain(value):
    if value.type == STRING:
        return {"true": True, "false": False}.get(value.text.lower(), value.text)
    return bool(value.data) if value.type == BOOLEAN else value.data


def read_config(apk, root, default):
    """(rule for everything else, {address: allowed}) from a network security config."""
    def permitted(node, inherited):
        value = apk.one(node, "cleartextTrafficPermitted")
        if value is not None and not isinstance(value, bool):
            raise Unreadable("network rule is neither true nor false")
        return inherited if value is None else value

    if root.tag != "network-security-config":
        raise Unreadable("network rules file has an unexpected format")
    base = default
    for node in root.all("base-config"):
        base = permitted(node, default)
    domains = {}

    def walk(parent, inherited):
        for node in parent.all("domain-config"):
            rule = permitted(node, inherited)
            for domain in node.all("domain"):
                name = domain.text.strip().lower()
                domains["*." + name if apk.one(domain, "includeSubdomains") else name] = rule
            walk(node, rule)

    walk(root, base)
    return base, domains


def check(path):
    apk = Apk(path)
    manifest = apk.manifest
    app = next(iter(manifest.all("application")), None)
    if app is None:
        raise Unreadable("the manifest has no application")
    sdk = next(iter(manifest.all("uses-sdk")), Node("uses-sdk", {}))
    minimum = apk.one(sdk, MIN_SDK) or 1
    target = apk.one(sdk, TARGET_SDK) or minimum
    if not isinstance(target, int) or not isinstance(minimum, int):
        raise Unreadable("built for a preview version of Android")
    default = target < 28
    flag = apk.one(app, USES_CLEARTEXT)
    notes = []

    if NETWORK_CONFIG in app.attrs:
        files = sorted({v.text for v in apk.resolve(app.attrs[NETWORK_CONFIG])})
        results = [read_config(apk, parse_xml(apk.zip.read(f)), default) for f in files]
        if any(r != results[0] for r in results):
            raise Unreadable("network rules differ between phones")
        base, domains = results[0]
        why = f"network rules file ({files[0]})"
        if minimum < 24:
            old = "allow" if flag is not False else "block"
            notes.append(f"Phones older than Android 7 ignore that file. There the app would {old} HTTP.")
    elif flag is not None and target < 38:
        base, domains, why = flag, {}, f"usesCleartextTraffic={str(flag).lower()} in the app manifest"
    else:
        base, domains = default, {}
        why = "not set, so Android's default applies"

    allowed = sorted(d for d, ok in domains.items() if ok and not base)
    blocked = sorted(d for d, ok in domains.items() if not ok and base)
    verdict = "ALLOWED" if base else "ALLOWED FOR SOME ADDRESSES" if allowed else "BLOCKED"
    package = manifest.attrs["package"].text
    return Report(package, apk.one(manifest, VERSION_NAME), target, verdict, why, allowed, blocked, notes)


def show(path, r, colour):
    paint = (lambda code, s: f"\x1b[{code}m{s}\x1b[0m") if colour else (lambda code, s: s)
    print(paint("1", Path(path).name))
    print(f"  Plain HTTP  {paint('1;32' if r.verdict == 'BLOCKED' else '1;31', r.verdict)}")
    print(f"  Decided by  {r.why}")
    if r.allowed:
        print(f"  Allowed to  {', '.join(r.allowed)}")
    if r.blocked:
        print(f"  Except      {', '.join(r.blocked)}")
    print(f"  App         {r.package} {r.version or ''}".rstrip())
    print(f"  Built for   Android {ANDROID.get(r.target, '')} (API {r.target})".replace("  (", " ("))
    for note in r.notes:
        print(f"  Note        {note}")
    print()


def main(paths):
    if not paths or paths[0] in ("-h", "--help"):
        print("Usage: python3 apkhttp.py app.apk [more.apk ...]")
        return 2
    status = 0
    for path in paths:
        try:
            report = check(path)
        except (Unreadable, struct.error, IndexError, KeyError, RuntimeError, zipfile.BadZipFile) as e:
            print(f"{Path(path).name}\n  Plain HTTP  COULD NOT TELL: {e}\n")
            status = 2
            continue
        show(path, report, sys.stdout.isatty() or "FORCE_COLOR" in os.environ)
        if report.verdict != "BLOCKED":
            status = max(status, 1)
    print("This shows what the app permits, not what it sends.")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
