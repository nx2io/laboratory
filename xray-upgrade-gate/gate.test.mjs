import assert from "node:assert/strict";
import { before, test } from "node:test";
import { migrate, parseConfig } from "./migrate.mjs";
import { NEW, OLD, install, testBoth } from "./xray.mjs";

const id = "11111111-1111-4111-8111-111111111111";
const server = { address: "192.168.1.10", port: 443 };
const LEGACY = {
  vless: { vnext: [{ ...server, users: [{ id, encryption: "none", level: 1 }] }] },
  vmess: { vnext: [{ ...server, users: [{ id, security: "auto" }] }] },
  trojan: { servers: [{ ...server, password: "demo" }] },
  shadowsocks: { servers: [{ ...server, method: "aes-256-gcm", password: "demo" }] },
  socks: { servers: [{ ...server, users: [{ user: "demo", pass: "demo" }] }] },
  http: { servers: [{ ...server, users: [{ user: "demo", pass: "demo" }] }], headers: { "X-Demo": "1" } },
};

before(() => Promise.all([install(OLD), install(NEW)]));

for (const [protocol, settings] of Object.entries(LEGACY)) {
  test(`${protocol}: old format breaks on ${NEW}, corrected copy loads on both`, async () => {
    const config = { outbounds: [{ protocol, settings }] };
    const original = JSON.stringify(config);

    const [oldBefore, newBefore] = await testBoth(original);
    assert.equal(oldBefore.code, 0, oldBefore.output);
    assert.equal(newBefore.code, 23, newBefore.output);
    assert.match(newBefore.error, /has been removed/);

    const { fixed, changes } = migrate(config);
    assert.equal(changes.length, 1);
    assert.equal(JSON.stringify(config), original);
    for (const result of await testBoth(JSON.stringify(fixed))) assert.equal(result.code, 0, result.output);
  });
}

test("keeps every value when it flattens", () => {
  const { fixed } = migrate({ outbounds: [{ protocol: "http", settings: LEGACY.http }] });
  assert.deepEqual(fixed.outbounds[0].settings, {
    headers: { "X-Demo": "1" }, ...server, user: "demo", pass: "demo",
  });
});

test("leaves several servers or users for the operator", () => {
  const two = { ...LEGACY.vless.vnext[0], users: [{ id }, { id }] };
  for (const vnext of [[two], [...LEGACY.vless.vnext, ...LEGACY.vless.vnext]]) {
    const config = { outbounds: [{ protocol: "vless", settings: { vnext } }] };
    const { fixed, changes, skipped } = migrate(config);
    assert.deepEqual(fixed, config);
    assert.equal(changes.length, 0);
    assert.equal(skipped.length, 1);
  }
});

test("reads comments without damaging URLs", () => {
  const config = parseConfig('{ // note\n "a": "https://x.test/#y", /* b */ "c": 1 # end\n}');
  assert.deepEqual(config, { a: "https://x.test/#y", c: 1 });
});
