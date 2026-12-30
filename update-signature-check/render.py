"""Draws the real output of check.sh as a terminal picture with headless Chromium."""
import html, pathlib, subprocess, sys

source, target = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
rows = []
for line in pathlib.Path(source).read_text().strip().splitlines():
    text = html.escape(line, quote=False)
    kind = "cmd" if line.startswith("$") else "step" if line[:2] in ("1.", "2.", "3.") else "dim"
    if line.startswith("Android: "):
        kind = "ok" if line.endswith("Success") else "no"
    elif line.startswith("On the phone"):
        kind = "txt"
    rows.append(f'<div class="{kind}">{text or "&nbsp;"}</div>')
page = target.with_suffix(".html")
page.write_text("""<meta charset="utf-8"><style>
body{margin:0;background:#0b0f14;padding:44px 52px;font:25px/1.5 'DejaVu Sans Mono',monospace;color:#c9d1d9}
.dim{color:#8b949e}.cmd{color:#79c0ff}.step{color:#fff;font-weight:bold}.ok{color:#3fb950;font-weight:bold}.no{color:#ff7b72;font-weight:bold}
</style>""" + "\n".join(rows))
subprocess.run(["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                "--force-device-scale-factor=1", "--window-size=1200,860", f"--screenshot={target}", page.as_uri()],
               check=True, stderr=subprocess.DEVNULL)
page.unlink()
