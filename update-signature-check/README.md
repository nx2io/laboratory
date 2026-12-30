# Update signature check

Shows what Android's update check does and does not catch, with a small test app and throwaway keys.

1. Version 1 is installed, signed with key A.
2. A changed version 2, signed with key B, is offered as an update.
3. The same changed version 2, signed with key A as if it were stolen, is offered as an update.

## Run

Needs a JDK, the Android SDK (build-tools 35.0.0, platform 36) and a running emulator.
Set `JAVA_HOME` and `ANDROID_HOME`, then:

```
./build.sh
./check.sh | tee result.txt
python3 render.py result.txt result.png
```

`check.sh` exits 1 if Android answers differently from what is expected.
It asks for an emulator and refuses to run on a phone.

## Limit

A lab test with our own app. It does not show that anyone misused a real company's key.
The keys in `build/` are made fresh on every build. Do not commit them.
