import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdir, rename, stat, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";

export const OLD = "v26.11.9";
export const NEW = "v26.12.22";

const BIN = join(dirname(fileURLToPath(import.meta.url)), "bin");
const TIMEOUT_MS = 20_000;

const ASSETS = {
  "linux-x64": "linux-64",
  "linux-arm64": "linux-arm64-v8a",
  "darwin-x64": "macos-64",
  "darwin-arm64": "macos-arm64-v8a",
  "win32-x64": "windows-64",
  "win32-arm64": "windows-arm64-v8a",
};

// From the .dgst files published with each release.
const SHA256 = {
  [OLD]: {
    "linux-64": "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
    "linux-arm64-v8a": "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
    "macos-64": "488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0",
    "macos-arm64-v8a": "233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26",
    "windows-64": "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d",
    "windows-arm64-v8a": "9fdd48ff890e54ffdc37f92df9037c940fe4d4f914755b70cc644b97e9678a83",
  },
  [NEW]: {
    "linux-64": "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e",
    "linux-arm64-v8a": "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6",
    "macos-64": "feb840618e02b5df981a920f19b00222c5ff939dfde8e56ac2f7b2cf5a91e6da",
    "macos-arm64-v8a": "c3557df4142391c5d10e9f05ef35bd7ed5ea0bb6e6d847eeb03ec350db2f130d",
    "windows-64": "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d",
    "windows-arm64-v8a": "7617ed02a0cbe8c1257d042b3adc0ce480df148fbd60dce72259341e606811db",
  },
};

const EXE = process.platform === "win32" ? "xray.exe" : "xray";
const WANTED = new Set([EXE, "geoip.dat", "geosite.dat"]);
const binary = (version) => join(BIN, version, EXE);

function* unzip(zip) {
  let entry = zip.readUInt32LE(zip.lastIndexOf(Buffer.from("PK\x05\x06")) + 16);
  while (zip.readUInt32LE(entry) === 0x02014b50) {
    const method = zip.readUInt16LE(entry + 10);
    const size = zip.readUInt32LE(entry + 20);
    const nameLength = zip.readUInt16LE(entry + 28);
    const name = zip.toString("utf8", entry + 46, entry + 46 + nameLength);
    const local = zip.readUInt32LE(entry + 42);
    const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
    const data = zip.subarray(start, start + size);
    if (WANTED.has(name)) yield [name, method === 0 ? data : inflateRawSync(data)];
    entry += 46 + nameLength + zip.readUInt16LE(entry + 30) + zip.readUInt16LE(entry + 32);
  }
}

export async function install(version) {
  if (await stat(binary(version)).catch(() => null)) return;

  const asset = ASSETS[`${process.platform}-${process.arch}`];
  if (!asset) throw new Error(`No Xray build is set up for ${process.platform} ${process.arch}.`);

  console.log(`Downloading Xray ${version} (${asset})`);
  const url = `https://github.com/XTLS/Xray-core/releases/download/${version}/Xray-${asset}.zip`;
  const response = await fetch(url);
  if (!response.ok) throw new Error(`Download of Xray ${version} failed: HTTP ${response.status}`);
  const zip = Buffer.from(await response.arrayBuffer());
  if (createHash("sha256").update(zip).digest("hex") !== SHA256[version][asset]) {
    throw new Error(`Xray ${version} does not match its published checksum. Nothing was installed.`);
  }

  const folder = join(BIN, version);
  await mkdir(folder, { recursive: true });
  // The executable is renamed last, so an interrupted install is not mistaken for a complete one.
  for (const [name, data] of unzip(zip)) {
    const target = join(folder, name === EXE ? `${EXE}.part` : name);
    await writeFile(target, data);
  }
  await chmod(`${binary(version)}.part`, 0o755);
  await rename(`${binary(version)}.part`, binary(version));
}

export function test(version, config) {
  return new Promise((resolve, reject) => {
    const started = performance.now();
    const child = spawn(binary(version), ["run", "-test", "-format", "json", "-c", "stdin:"], {
      timeout: TIMEOUT_MS,
    });
    let output = "";
    child.stdout.on("data", (chunk) => (output += chunk));
    child.stderr.on("data", (chunk) => (output += chunk));
    child.stdin.on("error", () => {});
    child.on("error", reject);
    child.on("close", (code) => {
      const failure = output.split("\n").find((line) => line.startsWith("Failed to start:"));
      resolve({
        version,
        ok: code === 0,
        code,
        ms: Math.round(performance.now() - started),
        error: code === 0 ? null : failure?.split(" > ").at(-1) ?? "Xray stopped without an error message.",
        output: output.trim(),
      });
    });
    child.stdin.end(config);
  });
}

export const testBoth = (config) => Promise.all([test(OLD, config), test(NEW, config)]);
