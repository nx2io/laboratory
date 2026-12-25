const $ = (id) => document.getElementById(id);
const VERSIONS = ["v26.11.9", "v26.12.22"];
const LOCAL = ["127.0.0.1", "localhost"].includes(location.hostname);
const NOTE = "This checks that Xray can load the config. It does not test a live connection."
  + (LOCAL ? "" : " Your config is sent to this server for the check and is not saved. Replace real keys and addresses first.");
let corrected = null;

const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};

function show(state, verdict, reason = "") {
  $("gate").dataset.state = state;
  $("verdict").textContent = verdict;
  $("reason").textContent = reason;
}

function showVersions(results) {
  $("versions").replaceChildren(...VERSIONS.map((version, i) => {
    const result = results?.[i];
    const item = el("li");
    const row = el("div", "row");
    row.append(el("b", "", version), el("small", "", i ? "new" : "before the upgrade"));
    const status = result ? `${result.ok ? "Loads" : "Won't start"}, exit ${result.code ?? "timeout"}` : "Not checked";
    row.append(el("strong", result ? (result.ok ? "pass" : "fail") : "", status));
    item.append(row);
    if (result?.error) item.append(el("code", "", result.error));
    return item;
  }));
}

function setActions({ check = "", fix = false, download = false }) {
  $("check").hidden = !check;
  $("check").textContent = check || "Check this config";
  $("check").classList.toggle("main", !fix);
  $("fix").hidden = !fix;
  $("fix").classList.add("main");
  $("download").hidden = !download;
  $("download").classList.add("main");
}

function showEditor() {
  corrected = null;
  $("config-title").textContent = "Your config";
  $("editor").hidden = $("tools").hidden = false;
  $("diff").hidden = $("back").hidden = true;
}

function reset() {
  showEditor();
  show("idle", "Will it survive the upgrade?", `Both real Xray versions will test this config on ${LOCAL ? "this computer" : "this server"}.`);
  showVersions();
  setActions({ check: "Check this config" });
  $("note").textContent = NOTE;
}

function diffLines(before, after) {
  const a = JSON.stringify(before, null, 2).split("\n");
  const b = JSON.stringify(after, null, 2).split("\n");
  // Lone brackets only match at the same depth, or the diff pairs unrelated ones.
  const key = (line) => (/\w/.test(line) ? line.trim() : line).replace(/,$/, "");
  const same = (i, j) => key(a[i]) === key(b[j]);
  const lcs = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      lcs[i][j] = same(i, j) ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }
  const lines = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && same(i, j)) {
      lines.push(["", `  ${b[j]}`]);
      i++;
      j++;
    } else if (j >= b.length || (i < a.length && lcs[i + 1][j] >= lcs[i][j + 1])) {
      lines.push(["out", `- ${a[i++]}`]);
    } else {
      lines.push(["in", `+ ${b[j++]}`]);
    }
  }
  return lines;
}

function showDiff(changes) {
  $("diff").replaceChildren(...changes.flatMap(({ name, protocol, before, after }) => {
    const pre = el("pre");
    pre.append(...diffLines(before, after).map(([type, line]) => el("span", type, line)));
    return [el("h3", "", `${name} (${protocol}) settings`), pre];
  }));
  $("config-title").textContent = "Corrected copy";
  $("editor").hidden = $("tools").hidden = true;
  $("diff").hidden = $("back").hidden = false;
  $("diff").scrollTop = 0;
}

async function run(path, onDone) {
  const buttons = [...document.querySelectorAll("button, select, #file, textarea")];
  buttons.forEach((node) => (node.disabled = true));
  try {
    const response = await fetch(path, { method: "POST", body: $("editor").value });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
    onDone(data);
  } catch (error) {
    const offline = error instanceof TypeError || error instanceof SyntaxError;
    const hint = LOCAL ? "Start it again with node server.mjs." : "Try again in a minute.";
    show("stop", "The check didn't run", offline ? `The server isn't answering. ${hint}` : error.message);
    showVersions();
    setActions({ check: "Check again" });
  } finally {
    buttons.forEach((node) => (node.disabled = false));
  }
}

function onChecked({ results, fixable, skipped }) {
  const [before, after] = results;
  showVersions(results);
  if (after.ok) {
    show("go", "Clear to upgrade", `${after.version} loads this config.`);
  } else if (before.ok) {
    show("stop", "Don't upgrade yet", `This config works on ${before.version}, but ${after.version} won't start with it.`);
  } else {
    show("stop", "This config fails on both", "It has a problem that isn't caused by the upgrade alone.");
  }
  setActions({ check: "Check again", fix: !after.ok && fixable > 0 });
  $("note").textContent = skipped.length ? `Needs a manual change. ${skipped.join(" ")}` : NOTE;
}

function onFixed({ results, changes, skipped, config }) {
  const [before, after] = results;
  corrected = config;
  showVersions(results);
  showDiff(changes);
  if (after.ok) {
    show("go", "The corrected copy loads", before.ok
      ? "It loads on both versions, so you can switch the config first and upgrade after."
      : `It loads on ${after.version}, but not on ${before.version}.`);
  } else {
    show("stop", "The copy still won't start", "The old format is fixed, but Xray found another problem.");
  }
  setActions({ download: true });
  $("note").textContent = skipped.length
    ? `Needs a manual change. ${skipped.join(" ")}`
    : "Your original is unchanged. Comments are not kept in the copy.";
}

for (const name of Object.keys(SAMPLES)) $("sample").append(new Option(name));
const loadSample = () => {
  $("editor").value = SAMPLES[$("sample").value];
  reset();
};

$("sample").addEventListener("change", loadSample);
$("editor").addEventListener("input", reset);
$("file").addEventListener("change", async ({ target }) => {
  if (!target.files[0]) return;
  $("editor").value = await target.files[0].text();
  target.value = "";
  reset();
});
$("back").addEventListener("click", reset);
$("check").addEventListener("click", () => run("api/check", onChecked));
$("fix").addEventListener("click", () => run("api/fix", onFixed));
$("download").addEventListener("click", () => {
  const link = el("a");
  link.href = URL.createObjectURL(new Blob([`${corrected}\n`], { type: "application/json" }));
  link.download = "config.fixed.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});

loadSample();
