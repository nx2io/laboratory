# APK HTTP check

Reads an Android app file (APK) and says whether the app allows unencrypted HTTP: **allowed**, **allowed for some addresses** or **blocked**.

Needs Python 3.12 or newer. No packages, and the app is never installed or run.

```sh
python3 apkhttp.py app.apk
```

It follows [Android's rules](https://developer.android.com/privacy-and-security/security-config), in this order:

1. The app's network rules file, if it has one.
2. `usesCleartextTraffic` in the app manifest. Ignored for apps built for API 38 or higher.
3. Android's default: blocked for apps built for Android 9 (API 28) or higher, allowed for older ones.

Exit code: 0 blocked, 1 allowed (for all or some addresses), 2 could not tell.

## See it fail

A check that never fails proves nothing. This builds a tiny app with plain HTTP switched on (needs the Android SDK):

```sh
export ANDROID_HOME=~/Android/Sdk
python3 make_test_apk.py
python3 apkhttp.py test-app-http-on.apk
```

## Limits

- It shows what the app permits, not what it sends. "Allowed" does not mean the app uses HTTP.
- "Blocked" is not a guarantee. Code that opens its own connections can ignore this setting.
- It reads one APK. For `.xapk`, `.apks` or `.aab` files, get the base APK first.
- From Android 17, apps may always use HTTP to talk to themselves on the same phone (localhost). That is not reported.

## Tests

```sh
ANDROID_HOME=~/Android/Sdk python3 -m unittest
```
