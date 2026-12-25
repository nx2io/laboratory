FROM caddy:2-alpine AS caddy

FROM node:24-alpine
RUN apk add --no-cache tini
COPY --from=caddy /usr/bin/caddy /usr/bin/caddy
WORKDIR /srv

COPY xray-upgrade-gate/xray.mjs xray-upgrade-gate/
RUN node -e 'import("./xray-upgrade-gate/xray.mjs").then(({ OLD, NEW, install }) => Promise.all([install(OLD), install(NEW)]))'
COPY xray-upgrade-gate xray-upgrade-gate

COPY Caddyfile start.sh ./
# Visitors' configs run as "node", which can read these files but not change them.
RUN chmod -R a+rX,go-w /srv
ENV PORT=8080 XDG_CONFIG_HOME=/tmp XDG_DATA_HOME=/tmp
EXPOSE 8080
USER node
ENTRYPOINT ["tini", "-g", "--"]
CMD ["sh", "start.sh"]
