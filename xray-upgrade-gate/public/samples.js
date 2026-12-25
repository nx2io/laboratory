const tls = { network: "raw", security: "tls", tlsSettings: { serverName: "relay.example.com" } };
const socksIn = { listen: "127.0.0.1", port: 10808, protocol: "socks", settings: { udp: true } };
const id = "11111111-1111-4111-8111-111111111111";
const text = (config) => JSON.stringify(config, null, 2);

window.SAMPLES = {
  "Relay, old format": text({
    outbounds: [
      {
        tag: "relay",
        protocol: "vless",
        settings: {
          vnext: [{
            address: "relay.example.com",
            port: 443,
            users: [{ id, encryption: "none", flow: "xtls-rprx-vision" }],
          }],
        },
        streamSettings: tls,
      },
    ],
    inbounds: [socksIn],
  }),
  "Proxy chain, old format": text({
    outbounds: [
      {
        tag: "relay",
        protocol: "vless",
        settings: { vnext: [{ address: "relay.example.com", port: 443, users: [{ id, encryption: "none" }] }] },
        streamSettings: tls,
      },
      {
        tag: "exit",
        protocol: "socks",
        settings: { servers: [{ address: "192.0.2.10", port: 1080, users: [{ user: "demo", pass: "demo" }] }] },
      },
    ],
    inbounds: [socksIn],
  }),
  "Relay, new format": text({
    outbounds: [
      {
        tag: "relay",
        protocol: "vless",
        settings: { address: "relay.example.com", port: 443, id, encryption: "none", flow: "xtls-rprx-vision" },
        streamSettings: tls,
      },
    ],
    inbounds: [socksIn],
  }),
};
