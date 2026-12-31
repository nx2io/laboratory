#!/usr/bin/env python3
"""Draws the real output of demo.sh as a terminal picture with headless Chromium."""
import html
import pathlib
import subprocess
import sys

source, target = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
rows = []
for line in pathlib.Path(source).read_text().strip().splitlines():
    text = html.escape(line, quote=False)
    kind = "txt"
    if line == "TLS certificate + key exchange":
        kind = "title"
    elif line.startswith(("OpenSSL ", "Checked ")):
        kind = "dim"
    elif line.startswith(("1. ", "2. ")):
        kind = "step"
    elif line.startswith("PASS:"):
        kind = "ok"
    elif line.startswith("Post-quantum KEX YES"):
        kind = "ok"
    elif line.startswith("Post-quantum KEX NO"):
        kind = "control"
    elif line.startswith("One run,"):
        kind = "dim"
    rows.append(f'<div class="{kind}">{text or "&nbsp;"}</div>')

page = target.with_suffix(".html")
page.write_text("""<meta charset="utf-8"><style>
body{margin:0;background:#0b0f14;padding:42px 48px;font:25px/1.45 'DejaVu Sans Mono',monospace;color:#c9d1d9}
.title{color:#79c0ff;font-weight:bold;font-size:30px}.dim{color:#8b949e}
.step{color:#fff;font-weight:bold}.ok{color:#3fb950;font-weight:bold}.control{color:#d29922;font-weight:bold}
</style>""" + "\n".join(rows))
subprocess.run([
    "chromium", "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
    "--force-device-scale-factor=1", "--window-size=1400,850",
    f"--screenshot={target}", page.as_uri(),
], check=True, stderr=subprocess.DEVNULL)
page.unlink()
