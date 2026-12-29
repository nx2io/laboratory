#!/usr/bin/env python3
"""Builds tiny test APKs with Google's aapt2. They hold settings only, no code."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SDK = os.environ.get("ANDROID_HOME", "")


def newest(pattern):
    found = sorted(Path(SDK).glob(pattern)) if SDK else []
    return str(found[-1]) if found else None


AAPT2 = shutil.which("aapt2") or newest("build-tools/*/aapt2")
ANDROID_JAR = newest("platforms/*/android.jar")


def build(out, app_attrs="", files=None, target=36, minimum=26, link_args=()):
    """files: {"xml/rules.xml": "<...>"}, placed under res/."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "AndroidManifest.xml").write_text(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
            'package="com.example.httptest" android:versionName="1.0" android:versionCode="1">'
            f'<uses-sdk android:minSdkVersion="{minimum}" android:targetSdkVersion="{target}"/>'
            f'<application android:hasCode="false" {app_attrs}/></manifest>')
        compiled = []
        for name, text in (files or {}).items():
            source = tmp / "res" / name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(text)
            (tmp / "flat").mkdir(exist_ok=True)
            subprocess.run([AAPT2, "compile", "-o", tmp / "flat", source], check=True)
        if files:
            compiled = sorted((tmp / "flat").iterdir())
        subprocess.run([AAPT2, "link", "-o", out, "-I", ANDROID_JAR, "--manifest",
                        tmp / "AndroidManifest.xml", *link_args, *compiled], check=True)
    return out


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "test-app-http-on.apk"
    build(out, 'android:usesCleartextTraffic="true"')
    print(f"Built {out}: plain HTTP switched on in the manifest")
