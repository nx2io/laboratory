#!/bin/bash
# Installs the three files in order on a running emulator and prints Android's own answers.
# Exits 1 if any answer differs from what the demo claims.
set -uo pipefail
source "$(dirname "$0")/env.sh"
PKG=demo.update
fail=0

installed() { adb shell dumpsys package $PKG | sed -n 's/.*versionCode=\([0-9]*\).*/\1/p' | head -1; }
running() { # starts the app and reads the message that its own code writes
  adb logcat -c; adb shell am start -W -n $PKG/.MainActivity >/dev/null 2>&1
  local m=""
  for _ in $(seq 60); do
    m="$(adb logcat -d -s UpdateDemo:I | sed -n 's/.*UpdateDemo: //p' | tail -1 | tr -d '\r')"
    [ -n "$m" ] && break; sleep 2
  done
  adb shell am force-stop $PKG; echo "$m"
}
step() { # title file expected-answer expected-version expected-message
  local answer version message
  echo; echo "$1"; echo "\$ adb install -r $2"
  answer="$(adb install -r "$OUT/$2" 2>&1 | tr -d '\r' | grep -oE 'INSTALL_[A-Z_]+|^Success' | head -1)"
  version="$(installed)"; message="$(running)"
  echo "Android: ${answer:-no answer}"
  echo "On the phone now: version $version, runs \"$message\""
  [ "$answer" = "$3" ] && [ "$version" = "$4" ] && [ "$message" = "$5" ] || { echo "UNEXPECTED"; fail=1; }
}

[ "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1 ] || { echo "No emulator found"; exit 2; }
adb uninstall $PKG >/dev/null 2>&1
echo "Android $(adb shell getprop ro.build.version.release | tr -d '\r') emulator, own test app, throwaway keys"
step "1. Version 1, signed with key A" v1-key-a.apk Success 1 "original code"
step "2. Changed version 2, signed with key B" v2-key-b.apk INSTALL_FAILED_UPDATE_INCOMPATIBLE 1 "original code"
step "3. Same changed version 2, signed with \"stolen\" key A" v2-key-a.apk Success 2 "changed code"
exit $fail
