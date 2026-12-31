# Laboratory

Small working demos, one per folder.

| Project | What it does |
|---|---|
| [xray-upgrade-gate](xray-upgrade-gate) | Checks whether an Xray config still loads after upgrading from v26.11.9 to v26.12.22, and fixes a copy if it doesn't |
| [kill-switch-leak-test](kill-switch-leak-test) | Records DNS lookups that escape a VPN while it starts, fails and restarts. Command line only, not hosted |
| [apk-http-check](apk-http-check) | Reads an Android app file and says whether the app allows unencrypted HTTP. Command line only, not hosted |
| [update-signature-check](update-signature-check) | Shows which changed Android updates the signature check refuses and which it accepts. Command line only, not hosted |
| [tls-pq-check](tls-pq-check) | Reports a TLS server's leaf-certificate curve and whether its negotiated key exchange includes ML-KEM. Command line only, not hosted |

## Hosting

One Synteq app, `laboratory`, serves every project at https://lab.shuriko.cc. The root `Dockerfile` builds one image: Caddy listens on `PORT` and forwards each path to its project.

| Path | Project | Internal port |
|---|---|---|
| `/xray-upgrade-gate` | xray-upgrade-gate | 4173 |

Run it locally:

```sh
docker build -t laboratory .
docker run --rm -p 8080:8080 laboratory
```

Open http://localhost:8080/xray-upgrade-gate/.

Deploy:

```sh
synteq deploy --app laboratory
```

To add a project, copy it in the `Dockerfile`, start it in `start.sh` on its own port, and add its path to the `Caddyfile`. Pages must use relative links, because Caddy removes the path prefix.
