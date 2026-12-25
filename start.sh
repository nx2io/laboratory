#!/bin/sh
# If either process stops, the container stops, so the host restarts both.
(PORT=4173 node xray-upgrade-gate/server.mjs; kill -QUIT $$) &
exec caddy run --config Caddyfile --adapter caddyfile
