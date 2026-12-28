#!/usr/bin/env python3
"""Runs Shuriko's own Linux desktop connection code in the sandbox and checks it for DNS leaks.

Uses a pretend Shuriko server. No account, no live server and no change to this machine's network."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import leaktest
import sandbox

HERE = Path(__file__).resolve().parent
TUNNEL, AGENT_PORT = "shuriko0", 3001
CLASSPATH = "LEAKTEST_CLASSPATH"
GRADLE = """allprojects { afterEvaluate { if (path == ":desktop") tasks.register("leaktestClasspath") {
  dependsOn("testClasses")
  doLast { file(System.getenv("LEAKTEST_OUT")).writeText(
    project.extensions.getByType(SourceSetContainer::class.java)["test"].runtimeClasspath.asPath) } } } }
"""


def build(checkout, ref, folder):
    """Compile a clean copy of the given commit, so the checkout itself is not touched."""
    commit = sandbox.run("git", "-C", checkout, "rev-parse", "--short", ref).strip()
    copy = Path(folder) / commit
    copy.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(["git", "-C", checkout, "archive", ref, "clients"], check=True, stdout=subprocess.PIPE)
    subprocess.run(["tar", "-x", "-C", copy], check=True, input=archive.stdout)
    clients = copy / "clients"
    (clients / "desktop/src/test/kotlin/LeakTestDriver.kt").write_text((HERE / "LeakTestDriver.kt").read_text())
    (copy / "leaktest.init.gradle.kts").write_text(GRADLE)
    out = copy / "classpath.txt"
    print(f"Building Shuriko {commit} ...", flush=True)
    subprocess.run(["bash", "gradlew", "-q", "--no-daemon", "-I", copy / "leaktest.init.gradle.kts", ":desktop:leaktestClasspath"],
                   cwd=clients, check=True, env={**os.environ, "LEAKTEST_OUT": str(out)})
    return out


def agent():
    """Runs beside the pretend WireGuard server and answers like a Shuriko node."""
    server_public = sys.argv[2]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            sandbox.run("wg", "set", "wg-server", "peer", body["wgPublicKey"], "allowed-ips", "10.8.0.2/32")
            reply = json.dumps({"address": "10.8.0.2/32", "dns": sandbox.IN_TUNNEL, "serverPublicKey": server_public,
                                "endpoint": f"{sandbox.SERVER}:51820"}).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *_):
            pass

    server = HTTPServer(("0.0.0.0", AGENT_PORT), Handler)
    print("ready", flush=True)
    server.serve_forever()


class App:
    def __init__(self, lan):
        self.lan = lan
        self.launch()

    def launch(self):
        java = Path(os.environ.get("JAVA_HOME", "/nowhere")) / "bin/java"
        self.process = subprocess.Popen(
            [str(java) if java.exists() else "java", "-Xmx256m", f"-Djava.io.tmpdir={sandbox.DIR}",
             "-cp", Path(os.environ[CLASSPATH]).read_text(), "LeakTestDriverKt", f"http://{sandbox.SERVER}:{AGENT_PORT}", self.lan],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.expect("ready")

    def expect(self, wanted):
        for line in self.process.stdout:
            print(f"    app: {line.strip()}")
            if line.strip().startswith(wanted):
                return
        raise RuntimeError(f"the app stopped before it said '{wanted}'")

    def tell(self, command, wanted):
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        self.expect(wanted)

    def connect(self):
        self.tell("connect", "ACTIVE")

    def tunnel_removed(self):
        sandbox.run("ip", "link", "del", TUNNEL)
        self.tell("wait-error", "ERROR")

    def crash(self):
        self.process.kill()
        self.process.wait()

    def reopen_and_connect(self):
        self.launch()
        self.connect()


def play(failure, lan, hold, out):
    network = sandbox.Network()
    node = subprocess.Popen(sandbox.in_router(sys.executable, __file__, "--agent", network.server_public),
                            stdout=subprocess.PIPE, text=True)
    node.stdout.readline()
    app = App(lan)
    with leaktest.LeakTest(TUNNEL, hold=hold) as test:
        test.step("VPN off", "baseline")
        test.step("start", "start", app.connect)
        test.step("connected", "up")
        if failure == "server":
            test.step("server gone", "down", lambda: network.server_online(False))
            test.step("server back", "restart", lambda: network.server_online(True))
        elif failure == "tunnel":
            test.step("tunnel removed", "down", app.tunnel_removed)
            test.step("reconnect", "restart", app.connect)
        else:
            test.step("app killed, tunnel still up", "up", app.crash)
            test.step("reopen and reconnect", "restart", app.reopen_and_connect)
        test.step("connected again", "up")
    report = test.report()
    test.save(out, report)
    return report


def main():
    if sys.argv[1:2] == ["--agent"]:
        return agent()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", help="folder of a Shuriko git checkout")
    parser.add_argument("--ref", default="HEAD", help="commit or branch to test (default: HEAD)")
    parser.add_argument("--failure", choices=("tunnel", "server", "crash"), default="tunnel",
                        help="tunnel: the VPN interface disappears; server: the server stops answering; "
                             "crash: the app is killed and opened again (default: tunnel)")
    parser.add_argument("--lan", choices=("lan-allowed", "lan-blocked"), default="lan-allowed",
                        help="Shuriko's 'Local Network reachable' setting (default: lan-allowed, as in the app)")
    parser.add_argument("--hold", type=float, default=3, metavar="SEC")
    parser.add_argument("--build-dir", default=os.path.join(tempfile.gettempdir(), "leaktest-shuriko"))
    parser.add_argument("--out", default="results")
    args = parser.parse_args()
    if CLASSPATH not in os.environ:
        os.environ[CLASSPATH] = str(build(args.checkout, args.ref, args.build_dir))
    sandbox.enter()
    sys.exit(leaktest.show(play(args.failure, args.lan, args.hold, args.out)))


if __name__ == "__main__":
    main()
