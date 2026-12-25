const LEGACY_KEY = {
  vless: "vnext",
  vmess: "vnext",
  trojan: "servers",
  shadowsocks: "servers",
  socks: "servers",
  http: "servers",
};

// Xray accepts //, /* */ and # comments in JSON configs.
export function parseConfig(text) {
  const stripped = text
    .replace(/^\uFEFF/, "")
    .replace(/"(?:\\.|[^"\\])*"|\/\/[^\n]*|#[^\n]*|\/\*[\s\S]*?\*\//g, (m) => (m[0] === '"' ? m : " "));
  const config = JSON.parse(stripped);
  if (!config || typeof config !== "object" || Array.isArray(config)) {
    throw new SyntaxError("The config must be a JSON object.");
  }
  return config;
}

export function migrate(config) {
  const fixed = structuredClone(config);
  const changes = [];
  const skipped = [];
  const outbounds = Array.isArray(fixed.outbounds) ? fixed.outbounds : [];

  outbounds.forEach((outbound, index) => {
    const key = LEGACY_KEY[String(outbound?.protocol).toLowerCase()];
    if (!key || !outbound.settings || !(key in outbound.settings)) return;

    const name = outbound.tag || `outbound ${index + 1}`;
    const { [key]: servers, ...rest } = outbound.settings;
    if (!Array.isArray(servers) || servers.length !== 1) {
      skipped.push(`${name}: settings.${key} must have exactly one server to convert.`);
      return;
    }

    const { users = [], ...server } = servers[0];
    if (!Array.isArray(users) || users.length > 1) {
      skipped.push(`${name}: the server must have no more than one user to convert.`);
      return;
    }

    const before = outbound.settings;
    outbound.settings = { ...rest, ...server, ...users[0] };
    changes.push({ name, protocol: outbound.protocol, key, before, after: outbound.settings });
  });

  return { fixed, changes, skipped };
}
