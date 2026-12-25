# Xray upgrade gate

Xray v26.12.22 no longer accepts the older nested outbound settings (`settings.vnext` and `settings.servers`). This local web page tests a config on the real v26.11.9 and v26.12.22, corrects a copy, and tests the copy on both.

## Run

Needs [Node.js](https://nodejs.org) 20 or newer. There are no packages to install.

```sh
node server.mjs
```

Open http://127.0.0.1:4173. The first start downloads both official Xray versions into `bin/` and checks them against pinned checksums.

## Test

The first run downloads both Xray versions if they are missing.

```sh
node --test
```

## Limits

- It proves that a config loads, not that the connection works.
- Outbounds with several servers or users are flagged for a manual change.
- Only run on 64-bit Linux so far. Mac and Windows are set up but untested.

See [SPEC.md](SPEC.md) for the full scope.
