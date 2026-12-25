# Xray upgrade gate: spec

**Date:** 25 December 2026

## Problem

Xray v26.12.22 no longer accepts nested outbound settings (`settings.vnext` and `settings.servers`). A config that loads on v26.11.9 can stop v26.12.22 from starting (exit code 23). The release page does not warn about it.

Source: [XTLS/Xray-core issue 7758](https://github.com/XTLS/Xray-core/issues/7758). Reproduced here with both official builds.

## Audience

People who run Xray servers.

## What it does

1. Takes a config: sample, pasted text or file.
2. Runs `xray run -test` on it with the real v26.11.9 and v26.12.22.
3. Shows a verdict, the exit codes and Xray's own error.
4. Makes a corrected copy, shows the changed lines and tests the copy on both versions.

## Rules

- The original file is never changed.
- Configs go to Xray through standard input. The app does not save them.
- The app listens on `127.0.0.1` only.
- Xray downloads must match pinned SHA-256 checksums.
- An outbound with more than one server or user is not converted. That choice belongs to the operator.
- "Pass" always means a real Xray exit code of 0.

## Done when

- The old-format VLESS sample passes on v26.11.9 and fails on v26.12.22.
- The corrected copy passes on both.
- VLESS, VMess, Trojan, Shadowsocks, SOCKS and HTTP outbounds are all covered by tests.
- A check takes less than 2 minutes.

## Not included

- Live traffic tests. `-test` proves that a config loads, not that it connects.
- Upgrading or restarting Xray.
- Command-line or CI version.
- Configs split over several files.
