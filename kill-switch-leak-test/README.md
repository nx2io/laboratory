# Kill switch leak test

Records DNS lookups (ports 53 and 853) that leave outside the VPN tunnel while the VPN starts, is forced to fail, and restarts. It sends its own harmless lookups all the time, so "no leak" means they were tried and blocked.

Linux only. Needs Python 3.12 or newer, `iproute2`, `nftables` and `wireguard-tools`. No Python packages.

## See it work

```sh
python3 sandbox.py router-hole
```

This builds a pretend home network and VPN server inside Linux namespaces, so it needs no root and never touches your real network. Other scenarios: `sealed`, `restart-gap`, `none`, `dead-vpn`.

## Test Shuriko's desktop code

```sh
python3 shuriko.py ~/shuriko --ref develop --failure tunnel
```

Builds that commit in a temporary folder (needs JDK 17 or newer) and runs its real connection and kill switch code in the sandbox, against a pretend server. `--failure` is `tunnel`, `server` or `crash`. `--lan lan-blocked` turns off "Local Network reachable".

## Test an installed VPN app

Use a computer you own. Disconnect the VPN first, then:

```sh
sudo python3 leaktest.py --tunnel shuriko0
```

It tells you when to connect, break and reconnect the VPN. `--start`, `--fail` and `--restart` take commands instead.

## Test a phone

Share a Linux computer's connection as a hotspot, connect the phone, then watch it by its address:

```sh
sudo python3 leaktest.py --device 10.42.0.23 --iface wlan0
```

Here the tool cannot send lookups itself. Keep opening new websites on the phone in every phase.

## Reading the result

| Result | Exit code | Meaning |
|---|---|---|
| NO LEAK SEEN | 0 | Every lookup outside the tunnel was blocked |
| LEAK | 1 | At least one lookup left outside the tunnel |
| UNCLEAR | 2 | The test itself was not valid, for example the VPN never worked |

`results/` holds `report.json` and `outside-tunnel.pcap`, which opens in Wireshark. On a real computer they can contain names of sites you visited.

## Limits

- Lookups hidden in normal web traffic (DNS over HTTPS, port 443) are not seen.
- Lookups before the tunnel first appears are shown but not counted as leaks. In `--device` mode the tool cannot see the tunnel, so lookups during `start` are not counted at all.
- An opening TCP connection to port 53 or 853 counts as a leak, even before a name is sent.
- `shuriko.py` covers WireGuard through `wg-quick`, not the Go engine, the Linux helper, VLESS or Hysteria 2.

## Tests

```sh
python3 -m unittest
```

Idea: [VapourOS pull request 35](https://github.com/ShaddickDev/VapourOS/pull/35).
