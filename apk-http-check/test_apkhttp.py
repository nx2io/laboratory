import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import apkhttp
from make_test_apk import AAPT2, ANDROID_JAR, build

RULES = 'android:networkSecurityConfig="@xml/rules"'
ON = 'android:usesCleartextTraffic="true"'


def rules(body):
    return {"xml/rules.xml": f"<network-security-config>{body}</network-security-config>"}


@unittest.skipUnless(AAPT2 and ANDROID_JAR, "needs the Android SDK (set ANDROID_HOME)")
class ApkHttpTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.apk = Path(tmp.name) / "t.apk"

    def check(self, *args, **kwargs):
        return apkhttp.check(build(self.apk, *args, **kwargs))

    def test_manifest_switch_on(self):
        self.assertEqual(self.check(ON).verdict, "ALLOWED")

    def test_default_depends_on_target(self):
        self.assertEqual(self.check(target=28).verdict, "BLOCKED")
        self.assertEqual(self.check(target=27).verdict, "ALLOWED")

    def test_manifest_switch_off_on_old_target(self):
        self.assertEqual(self.check('android:usesCleartextTraffic="false"', target=27).verdict, "BLOCKED")

    def test_manifest_switch_ignored_from_api_38(self):
        self.assertEqual(self.check(ON, target=37).verdict, "ALLOWED")
        self.assertEqual(self.check(ON, target=38).verdict, "BLOCKED")

    def test_rules_file_beats_manifest(self):
        off = rules('<base-config cleartextTrafficPermitted="false"/>')
        self.assertEqual(self.check(f"{ON} {RULES}", off).verdict, "BLOCKED")
        self.assertEqual(self.check(f"{ON} {RULES}", rules("")).verdict, "BLOCKED")

    def test_rules_file_on(self):
        self.assertEqual(self.check(RULES, rules('<base-config cleartextTrafficPermitted="true"/>')).verdict, "ALLOWED")

    def test_some_addresses_with_nested_exception(self):
        r = self.check(RULES, rules(
            '<domain-config cleartextTrafficPermitted="true">'
            '<domain includeSubdomains="true">example.com</domain>'
            '<domain-config cleartextTrafficPermitted="false"><domain>safe.example.com</domain></domain-config>'
            '<domain-config><domain>10.0.2.2</domain></domain-config>'
            '</domain-config>'))
        self.assertEqual(r.verdict, "ALLOWED FOR SOME ADDRESSES")
        self.assertEqual(r.allowed, ["*.example.com", "10.0.2.2"])

    def test_allowed_except(self):
        r = self.check(RULES, rules(
            '<base-config cleartextTrafficPermitted="true"/>'
            '<domain-config cleartextTrafficPermitted="false"><domain>safe.example.com</domain></domain-config>'))
        self.assertEqual((r.verdict, r.blocked), ("ALLOWED", ["safe.example.com"]))

    def test_switch_stored_as_resource(self):
        files = {"values/b.xml": '<resources><bool name="http">true</bool></resources>'}
        for extra in ((), ("--enable-sparse-encoding",), ("--enable-compact-entries",)):
            with self.subTest(extra):
                r = self.check('android:usesCleartextTraffic="@bool/http"', files, minimum=34, link_args=extra)
                self.assertEqual(r.verdict, "ALLOWED")

    def test_differs_between_phones_is_not_guessed(self):
        files = {"values/b.xml": '<resources><bool name="http">false</bool></resources>',
                 "values-v31/b.xml": '<resources><bool name="http">true</bool></resources>'}
        with self.assertRaises(apkhttp.Unreadable):
            self.check('android:usesCleartextTraffic="@bool/http"', files)

    def test_old_phones_note(self):
        off = rules('<base-config cleartextTrafficPermitted="false"/>')
        self.assertIn("allow HTTP", self.check(RULES, off, minimum=23).notes[0])

    def test_exit_codes(self):
        def run(path):
            return subprocess.run([sys.executable, apkhttp.__file__, str(path)], capture_output=True, text=True)
        self.assertEqual(run(build(self.apk)).returncode, 0)
        self.assertEqual(run(build(self.apk, ON)).returncode, 1)
        with zipfile.ZipFile(self.apk, "w") as z:
            z.writestr("x", "")
        bad = run(self.apk)
        self.assertEqual(bad.returncode, 2)
        self.assertIn("COULD NOT TELL", bad.stdout)


if __name__ == "__main__":
    unittest.main()
