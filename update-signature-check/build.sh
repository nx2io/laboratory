#!/bin/bash
# Builds version 1 and one changed version 2, then signs that same version 2 with two different keys.
set -euo pipefail
source "$(dirname "$0")/env.sh"
rm -rf "$OUT"; mkdir -p "$OUT"

for key in a b; do
  keytool -genkeypair -keystore "$OUT/key-$key.p12" -storetype PKCS12 -storepass throwaway \
    -alias demo -keyalg RSA -keysize 2048 -validity 30 -dname "CN=Throwaway test key $key" 2>/dev/null
done

unsigned() { # version message
  local w="$OUT/v$1"; mkdir -p "$w/src" "$w/classes"
  sed "s/@MESSAGE@/$2/" "$HERE/app/src/demo/update/MainActivity.java" > "$w/src/MainActivity.java"
  aapt2 link -I "$PLATFORM" --manifest "$HERE/app/AndroidManifest.xml" \
    --version-code "$1" --version-name "$1.0" -o "$w/base.apk"
  javac -source 8 -target 8 -nowarn -Xlint:-options -cp "$PLATFORM" -d "$w/classes" "$w/src/MainActivity.java" 2>/dev/null
  d8 --lib "$PLATFORM" --min-api 28 --output "$w" $(find "$w/classes" -name '*.class')
  python3 -c "import sys,zipfile; zipfile.ZipFile(sys.argv[1],'a').write(sys.argv[2],'classes.dex')" "$w/base.apk" "$w/classes.dex"
  zipalign -f 4 "$w/base.apk" "$OUT/v$1-unsigned.apk"
}
sign() { # key input output
  apksigner sign --ks "$OUT/key-$1.p12" --ks-pass pass:throwaway --out "$OUT/$3" "$OUT/$2"
}

unsigned 1 "original code"
unsigned 2 "changed code"
sign a v1-unsigned.apk v1-key-a.apk
sign b v2-unsigned.apk v2-key-b.apk
sign a v2-unsigned.apk v2-key-a.apk
for f in v1-key-a v2-key-b v2-key-a; do
  echo "$f $(apksigner verify --print-certs "$OUT/$f.apk" | sed -n 's/.*certificate SHA-256 digest: //p')"
done
