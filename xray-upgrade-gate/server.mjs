import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { migrate, parseConfig } from "./migrate.mjs";
import { NEW, OLD, install, testBoth } from "./xray.mjs";

const PORT = Number(process.env.PORT ?? 4173);
const MAX_WAITING = 20;
const PUBLIC = join(dirname(fileURLToPath(import.meta.url)), "public");
const MAX_BYTES = 1024 * 1024;
const FILES = {
  "/": ["index.html", "text/html"],
  "/style.css": ["style.css", "text/css"],
  "/app.js": ["app.js", "text/javascript"],
  "/samples.js": ["samples.js", "text/javascript"],
};

const send = (res, status, body, type = "application/json") => {
  res.writeHead(status, { "content-type": `${type}; charset=utf-8`, "cache-control": "no-store" });
  res.end(type === "application/json" ? JSON.stringify(body) : body);
};

async function readConfig(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BYTES) throw new SyntaxError("The config is larger than 1 MB.");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

let queue = Promise.resolve();
let waiting = 0;

// One check at a time: each starts two Xray processes, and a small server has little memory.
async function inTurn(check) {
  waiting++;
  const result = queue.then(check);
  queue = result.catch(() => {});
  try {
    return await result;
  } finally {
    waiting--;
  }
}

async function handle(req, res) {
  // Other websites open in the same browser must not be able to use this server.
  const host = req.headers.host;
  const allowed = [`127.0.0.1:${PORT}`, `localhost:${PORT}`];
  const origin = req.headers.origin;
  if (!allowed.includes(host) || (origin && origin !== `http://${host}`)) {
    return send(res, 403, { error: "Open this page at http://127.0.0.1." });
  }

  if (req.method === "GET" && FILES[req.url]) {
    const [file, type] = FILES[req.url];
    return send(res, 200, await readFile(join(PUBLIC, file)), type);
  }
  if (req.method !== "POST" || !["/api/check", "/api/fix"].includes(req.url)) {
    return send(res, 404, { error: "Not found." });
  }

  const text = await readConfig(req);
  const { fixed, changes, skipped } = migrate(parseConfig(text));
  if (waiting >= MAX_WAITING) {
    return send(res, 503, { error: "Too many checks are running. Try again in a minute." });
  }
  if (req.url === "/api/check") {
    return send(res, 200, { results: await inTurn(() => testBoth(text)), fixable: changes.length, skipped });
  }
  const config = JSON.stringify(fixed, null, 2);
  send(res, 200, { results: await inTurn(() => testBoth(config)), changes, skipped, config });
}

await Promise.all([install(OLD), install(NEW)]);
createServer((req, res) => {
  handle(req, res).catch((error) => {
    const invalid = error instanceof SyntaxError;
    if (!invalid) console.error(error);
    send(res, invalid ? 400 : 500, {
      error: invalid ? `This config can't be read. ${error.message}` : "The check could not run. See the terminal.",
    });
  });
}).listen(PORT, "127.0.0.1", () => console.log(`Xray upgrade gate: http://127.0.0.1:${PORT}`));
