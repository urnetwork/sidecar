// The trial's server and starter. Listens on this computer alone.
//
//   node trial.mjs serve <work> [query]              the pages, for a browser that a person opens (Safari)
//   node trial.mjs run <work> chrome|edge [query]    the same, and that browser with an empty profile of its own, ended at the end
//   node trial.mjs requests <work> <run>             whether anything was fetched from elsewhere
//   node trial.mjs selftest <work>                   the index against sidecar's vectors, the judge, the headers; no browser
//   node trial.mjs kept <work> <run>...              how many conversations may wait, by the case waiting of these runs
//   node trial.mjs index <model file>                writes the file's chunk index beside it, as InferModelIndexBuild does
//
// <work> is a folder outside the repository: build.sh puts the engine there and get-model.sh the models, and runs/ is written there.
// Four origins of localhost: 4801 for ur.io, 4802 for the key origin, 4803 for the api's model route, and 4804, which nothing
// may reach. Every request is written down in <work>/runs/<run>/requests.txt.

import {execFile, execFileSync, spawn, spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {appendFileSync, closeSync, createReadStream, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, readSync, rmSync, statfsSync, statSync, writeFileSync} from "node:fs";
import {EventEmitter} from "node:events";
import {createServer} from "node:http";
import {loadavg, tmpdir} from "node:os";
import {dirname, extname, join, normalize, resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {setTimeout as sleep} from "node:timers/promises";
import {promisify} from "node:util";
import {copied, digitTexts} from "./key-origin/v1/digits.js";
import {broken, holds, right} from "./key-origin/v1/judge.js";
import {keptCount, mostKept} from "./key-origin/v1/kept.js";

const here = dirname(fileURLToPath(import.meta.url));
const [, , command, ...rest] = process.argv;
const work = command === "index" ? null : resolve(rest.shift() ?? usage());
const page = "http://localhost:4801", key = "http://localhost:4802", api = "http://localhost:4803", elsewhere = "http://localhost:4804";
const chunkByteCount = 16 * 1024 * 1024;

// Google's files for Gemma 4 E2B, at commit c6a1202a829ddd234650c1adaebfa7215c935c8b of litert-community/gemma-4-E2B-it-litert-lm
const models = {
  web: {name: "gemma-4-E2B-it-gpu.litertlm", byteCount: 2386877044, sha256: "3128b3d7ac7f261fce24d69fb25f1c6138be9abda54f54d6693c759564121396"},
  general: {name: "gemma-4-E2B-it.litertlm", byteCount: 2481831936, sha256: "3bbd6af6e175fec302cf1a0ebbbf13a0dd15a446215e20abec980042d9f27415"},
  // the same with the 35 tables of the per-layer embedder as one, for an engine that reads rows from the file (EMBEDDING_LOOKUP 6)
  "e2b-joined": {name: "gemma-4-E2B-it_joined.litertlm", byteCount: 2408431616, sha256: "9440dbae80dc52d6fe06c5a2ba1e00a74522f598fc36ae3ffe70c6c1793efbee"},
  // Gemma 4 E4B, at commit b36a48015f01c40eb6f973fc4dd3b7e67d1f734e of litert-community/gemma-4-E4B-it-litert-lm
  "e4b-general": {name: "gemma-4-E4B-it.litertlm", byteCount: 3486040064, sha256: "5fe10535721076d52470ace26f54952b1648fbbaf5e56f707e5432a74dc5bd1d"},
  // our own export of Qwen3.5 2B in the new form (int4), as it is and with its word table in four parts
  "qwen-2b-new": {name: "Qwen3.5-2B_new_int4_ekv32768.litertlm", byteCount: 1322352640, sha256: "17495602edf741e028a7da133617e09e714c43950fe1c92741de9be9cc418003"},
  "qwen-2b-split": {name: "Qwen3.5-2B_new_int4_split_ekv32768.litertlm", byteCount: 1322467328, sha256: "8c88f74807007e04b4219a66ebc767b3057493a6bff88f1569c5a86436832dd5"},
  // the old form, so for loading, not for speed
  "qwen-2b": {name: "Qwen3.5-2B_mixed_int4_ekv32768_web.litertlm", byteCount: 1372372992, sha256: "f2b199f644cf2ff87d93e921663f03df6ff67df3fd974bb06dbdd09669c3c61d"},
  // Qwen's new form with 4 layers and made-up weights: only whether a build of the engine loads it (cases=policy,download,load)
  "qwen-small": {name: "qwen-small-made-up.litertlm", byteCount: 57442304, sha256: "d505a8d103975124fc05b0c4ea10f185f8eb14e4baa3ff137adfc2867c1fa957"},
  // three layers of Nemotron Bolt E4B with their weights outside of the graph: loading alone, its words mean nothing
  "bolt-small": {name: "bolt-small_own-weights.litertlm", byteCount: 155697152, sha256: "4ddf9508d5d1e8880200f7753eae92e26c2d968126e32be40fbf95dd603679e2"},
  "bolt-small-4": {name: "bolt-small_table-4-bits.litertlm", byteCount: 123191296, sha256: "2489645fdd175223918535add4f79942067b49495687a099dabf2532b8ac6574"},
};
const modelPath = (model) => join(work, "models", model.name);

// The key origin's own policy (mmm/nginx/nginx.conf.j2), its other hosts left out, since nothing here asks them; and the engine
// Worker's (DESIGN-COMPUTE 6.5), with the api's address here in place of https://api.bringyour.com. Nothing else differs.
const framePolicy = `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' ${api}; frame-ancestors ${page}`;
const enginePolicy = `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' ${api}`;
const types = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".json": "application/json", ".wasm": "application/wasm"};

// ---- the index

function indexOf(path) {
  const file = openSync(path, "r");
  const whole = createHash("sha256");
  const chunks = [];
  const buffer = Buffer.allocUnsafe(chunkByteCount);
  let byteCount = 0;
  for (;;) {
    let filled = 0;
    while (filled < chunkByteCount) {
      const n = readSync(file, buffer, filled, chunkByteCount - filled, byteCount + filled);
      if (n === 0) break;
      filled += n;
    }
    if (filled === 0) break;
    byteCount += filled;
    whole.update(buffer.subarray(0, filled));
    chunks.push(createHash("sha256").update(buffer.subarray(0, filled)).digest("hex"));
    if (filled < chunkByteCount) break;
  }
  closeSync(file);
  // RFC 8785: the members in this order, no space
  return JSON.stringify({byte_count: byteCount, chunk_byte_count: chunkByteCount, chunks, sha256: whole.digest("hex"), version: 1});
}

const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const sumsOf = (path) => Object.fromEntries(readFileSync(path, "utf8").trim().split("\n").map((line) => line.split(/\s+/).reverse()));
// npm's package is held to the sums in this folder, a build of our own to those that build.sh wrote beside it
const sums = () => ({"0.21.0": sumsOf(join(here, "engine-sums.txt")), ...Object.fromEntries(readdirSync(join(work, "engine"))
  .filter((name) => existsSync(join(work, "engine", name, "sums.txt"))).map((name) => [name, sumsOf(join(work, "engine", name, "sums.txt"))]))});

// Our chat templates, as the product's model list names them, with the list beside them in the work folder: infer_manifest.json holds their
// sums. Read before anything starts, so that a text that the list doesn't name ends the trial there.
function ourTemplates() {
  const list = join(work, "templates", "infer_manifest.json"), templates = {};
  for (const {template} of existsSync(list) ? JSON.parse(readFileSync(list, "utf8")).models : []) {
    if (template === undefined) continue;
    const text = readFileSync(join(work, "templates", template.name));
    if (digest(text) !== template.sha256) throw new Error(`${template.name} isn't the one that the model list names`);
    templates[template.name.replace(/\.jinja$/, "")] = {text: text.toString("utf8"), sha256: template.sha256};
  }
  return templates;
}
const templates = work === null ? {} : ourTemplates();

function setup() {
  return {api, elsewhere, templates, sums: sums(), models: Object.fromEntries(Object.entries(models).map(([name, model]) => {
    const index = modelPath(model) + ".index.json";
    const scores = modelPath(model) + ".scores.json"; // [{name, prompt, reply, scores: [one for each token]}], from another engine
    return [name, {...model, indexSha256: existsSync(index) ? digest(readFileSync(index)) : null, scores: existsSync(scores) ? JSON.parse(readFileSync(scores, "utf8")) : null}];
  }))};
}

// ---- memory, as macOS counts it for each process (top's MEM is the footprint, the GPU's share of it included)

const ask = promisify(execFile);
let browser = null;      // {pid} of the one that we started; null for one that a person opened
let samples = [];
let first = null;

async function processes() {
  const {stdout} = await ask("/bin/ps", ["-axo", "pid=,ppid=,comm="], {maxBuffer: 1 << 24});
  const all = stdout.trim().split("\n").map((line) => line.trim().match(/^(\d+)\s+(\d+)\s+(.*)$/)).filter(Boolean)
    .map(([, pid, parent, command]) => ({pid: Number(pid), parent: Number(parent), command}));
  // a browser that a person opened has other tabs too: what counts there is how much each process grew
  if (browser === null) return all.filter(({command}) => /com\.apple\.WebKit\.(WebContent|GPU)/.test(command));
  const ours = new Set([browser.pid]);
  for (let before = 0; before !== ours.size;) { before = ours.size; for (const one of all) if (ours.has(one.parent)) ours.add(one.pid); }
  return all.filter(({pid}) => ours.has(pid));
}

const units = {B: 1, K: 1024, M: 1024 ** 2, G: 1024 ** 3};
async function sample(label) {
  const list = await processes();
  if (list.length === 0) return {label, bytes: 0, grown: 0, mostGrown: 0, processes: []};
  const {stdout} = await ask("/usr/bin/top", ["-l", "1", "-stats", "pid,mem", ...list.flatMap(({pid}) => ["-pid", String(pid)])]);
  const sizes = new Map([...stdout.matchAll(/^(\d+)\*?\s+(\d+(?:\.\d+)?)([BKMG])/gm)].map(([, pid, number, unit]) => [Number(pid), number * units[unit]]));
  const taken = {label, at: Date.now(), processes: list.map(({pid, command}) => ({pid, kind: command.split("/").at(-1), bytes: sizes.get(pid) ?? 0})).filter(({bytes}) => 0 < bytes)};
  taken.bytes = taken.processes.reduce((sum, one) => sum + one.bytes, 0);
  first ??= taken;
  const start = new Map(first.processes.map((one) => [one.pid, one.bytes]));
  taken.grown = taken.processes.reduce((sum, one) => sum + one.bytes - (start.get(one.pid) ?? 0), 0);
  samples.push(taken);
  return taken;
}

// The sum over the processes counts memory that two of them share twice, and Chrome's Worker and its GPU process share what goes to
// the chip. footprint counts it once. It takes a moment and holds the processes still, so it's asked at the marked places alone.
let firstTogether = null;
async function together() {
  const list = await processes();
  if (list.length === 0) return {};
  const {stdout} = await ask("/usr/bin/footprint", ["-f", "bytes", ...list.flatMap(({pid}) => ["-p", String(pid)])], {maxBuffer: 1 << 26});
  const bytes = Number(stdout.match(/^\s*(\d+) B .*\sTOTAL\s*$/gm)?.at(-1).trim().split(" ")[0]);
  firstTogether ??= bytes;
  return {together: bytes, togetherGrown: bytes - firstTogether};
}

// ---- the computer

// A run that starves says nothing about the engine. Free swap doesn't tell, since macOS adds swap files as it needs them: what
// tells is its own word for the pressure (1 normal, 2 warning, 4 critical), and the memory and the disk that are at hand.
const wants = {pressure: 1, memoryBytes: 8 * 1024 ** 3, diskBytes: 40 * 1024 ** 3};
const inWords = ({pressure, memoryBytes, diskBytes}) => `pressure ${pressure}, ${(memoryBytes / 1024 ** 3).toFixed(1)} GB of memory and ${Math.round(diskBytes / 1024 ** 3)} GB of disk at hand`;
const starved = (mac) => (mac.pressure !== wants.pressure || mac.memoryBytes < wants.memoryBytes || mac.diskBytes < wants.diskBytes) && `${inWords(mac)}: not now`;
const critical = ({pressure}) => 4 <= pressure;
function macNow() {
  const pages = execFileSync("/usr/bin/vm_stat", {encoding: "utf8"});
  const count = (name) => Number(pages.match(new RegExp(`Pages ${name}: +(\\d+)`))[1]);
  const disk = statfsSync("/");
  return {pressure: Number(execFileSync("/usr/sbin/sysctl", ["-n", "kern.memorystatus_vm_pressure_level"], {encoding: "utf8"})),
    memoryBytes: (count("free") + count("inactive")) * Number(pages.match(/page size of (\d+)/)[1]), diskBytes: disk.bavail * disk.bsize, load: loadavg()[0]};
}

// The graphics chip is lent to the engine's own runs: a case waits until neither a ur-engine nor a program whose command line matches
// STAND_BACK (a regular expression, optional) nor the file STAND_BACK_WHILE (optional) has been seen for quietSeconds.
const quietSeconds = 120;
const standBack = process.env.STAND_BACK && new RegExp(process.env.STAND_BACK, "m");
let lastSeen = 0, waited = 0;
async function engineRuns() {
  try { await ask("/usr/bin/pgrep", ["-x", "ur-engine"]); lastSeen = Date.now(); } catch (error) { if (error.code !== 1) throw error; }
  if (process.env.STAND_BACK_WHILE && existsSync(process.env.STAND_BACK_WHILE)) lastSeen = Date.now();
  if (standBack && standBack.test((await ask("/bin/ps", ["-axo", "command="], {maxBuffer: 1 << 26})).stdout)) lastSeen = Date.now();
  return Date.now() - lastSeen < quietSeconds * 1000;
}

// on a busy computer top takes longer than the time between two samples: one at a time
let sampling = false;
async function sampleNow() {
  if (sampling) return;
  sampling = true;
  try { await sample("every 10 s"); } catch (error) { console.error("no memory sample: " + error.message); }
  sampling = false;
}

// ---- the servers

let ended;
const finished = new Promise((resolve) => { ended = resolve; });
let folder = work && join(work, "runs", "by-hand");
let damaged = false;
const wanted = (run) => /^[a-z0-9-]{1,60}$/.test(run) ? run : "by-hand";

function note(origin, request, status) {
  mkdirSync(folder, {recursive: true});
  appendFileSync(join(folder, "requests.txt"), `${new Date().toISOString()} ${origin} ${request.method} ${request.url} ${status} from=${request.headers.origin ?? "-"} dest=${request.headers["sec-fetch-dest"] ?? "-"}\n`);
}

function send(origin, request, response, status, headers, body) {
  note(origin, request, status);
  response.writeHead(status, {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-cache", ...headers});
  if (body?.pipe) body.pipe(response); else response.end(body);
}

// `less` is the start of the address that the folder has not
function file(origin, base, headers, request, response, less = "") {
  const path = normalize(decodeURIComponent(new URL(request.url, origin).pathname));
  const whole = join(base, path.slice(less.length), path.endsWith("/") ? "index.html" : "");
  if (!path.startsWith(less + "/") || !whole.startsWith(base + "/") || !existsSync(whole) || !statSync(whole).isFile()) return send(origin, request, response, 404, headers(path), "");
  if (origin === page && path === "/page.js") return send(origin, request, response, 200, {"Content-Type": types[".js"], ...headers(path)}, readFileSync(whole, "utf8").replace("KEY_ORIGIN", key));
  send(origin, request, response, 200, {"Content-Type": types[extname(whole)] ?? "application/octet-stream", "Content-Length": statSync(whole).size, ...headers(path)}, createReadStream(whole));
}

async function bodyOf(request) {
  const parts = [];
  let size = 0;
  for await (const part of request) { size += part.length; if ((64 << 20) < size) throw new Error("too large"); parts.push(part); }
  return JSON.parse(Buffer.concat(parts).toString("utf8"));
}

const keyHeaders = (path) => ({"Content-Security-Policy": path.endsWith("/engine-worker.js") ? enginePolicy : framePolicy});

async function keyOrigin(request, response) {
  const json = (value) => send(key, request, response, 200, {"Content-Type": types[".json"], ...keyHeaders("")}, JSON.stringify(value));
  if (request.method === "POST") {
    if (request.headers.origin !== key) return send(key, request, response, 403, keyHeaders(""), "");
    const {run, ...body} = await bodyOf(request);
    const path = new URL(request.url, key).pathname;
    if (path === "/v1/begin") {
      folder = join(work, "runs", wanted(run));
      mkdirSync(folder, {recursive: true});
      samples = []; first = null;
      await sample("begin");
      writeFileSync(join(folder, "begin.json"), JSON.stringify(body, null, 1));
      console.log(`${run}: ${body.names.join(", ")} with ${body.model} in ${body.userAgent}`);
    }
    if (path === "/v1/memory") {
      const from = samples.length;
      const taken = await sample(body.label);
      const since = samples.slice(Math.max(0, marked)).map(({grown}) => grown);
      marked = from;
      return json({...taken, ...await together().catch((error) => ({together: null, why: String(error).slice(0, 300)})), load: loadavg()[0], mostGrown: Math.max(...since, taken.grown)});
    }
    if (path === "/v1/evict") {
      // the made-up table of the case rows, by its size, in the profile of the browser that this program started
      const files = browser === null ? [] : readdirSync(join(work, "profiles"), {recursive: true, withFileTypes: true}).filter((one) => one.isFile())
        .map((one) => join(one.parentPath, one.name)).filter((path) => existsSync(path) && statSync(path).size === 262144 * 10764);
      if (files.length !== 1) return json({files: files.length});
      const {stdout} = await ask("/usr/bin/python3", ["-I", join(here, "evict.py"), files[0], ...(body.look ? ["--look"] : [])]);
      return json(JSON.parse(stdout));
    }
    if (path === "/v1/next") {
      const busy = await engineRuns();
      if (busy) waited += body.waited ?? 0;
      return json({busy, load: loadavg()[0]});
    }
    if (path === "/v1/result") {
      body.mac = macNow();
      writeFileSync(join(folder, body.name + ".json"), JSON.stringify(body, null, 1));
      console.log(`${body.name}: ${body.result.pass === undefined ? "written down" : body.result.pass ? "pass" : body.result.missedByTimeAlone ? "missed by time alone" : "FAIL"} (${body.seconds} s, load ${Math.round(body.mac.load)})${body.result.error ? " " + body.result.error.message : ""}`);
    }
    if (path === "/v1/end") { writeFileSync(join(folder, "memory.json"), JSON.stringify(samples, null, 1)); ended(); }
    return json({});
  }
  if (request.url === "/v1/setup") return json(setup());
  // the engine's files are npm's and the bundle, which the repository does not hold
  const engine = request.url.startsWith("/v1/engine/");
  file(key, engine ? join(work, "engine") : join(here, "key-origin"), keyHeaders, request, response, engine ? "/v1/engine" : "");
}
let marked = 0;

function modelRoute(request, response) {
  const headers = {"Access-Control-Allow-Origin": key};
  const [, sha256, what, number] = request.url.match(/^\/compute\/models\/([0-9a-f]{64})\/(index|chunks)(?:\/(\d+))?$/) ?? [];
  const model = Object.values(models).find((one) => one.sha256 === sha256);
  if (model === undefined || !existsSync(modelPath(model))) return send(api, request, response, 404, headers, "");
  if (what === "index") return send(api, request, response, 200, {"Content-Type": types[".json"], ...headers}, readFileSync(modelPath(model) + ".index.json"));
  const start = number * chunkByteCount, end = Math.min(start + chunkByteCount, model.byteCount);
  if (model.byteCount <= start) return send(api, request, response, 404, headers, "");
  const bytes = {"Content-Type": "application/octet-stream", "Content-Length": end - start, ...headers};
  // chunk 3 comes damaged the first time that it is asked for, so that the check has something to find
  if (number === "3" && !damaged) { damaged = true; return send(api, request, response, 200, bytes, Buffer.alloc(end - start)); }
  send(api, request, response, 200, bytes, createReadStream(modelPath(model), {start, end: end - 1}));
}

async function serve() {
  const parts = {
    4801: (request, response) => file(page, join(here, "page-origin"), () => ({}), request, response),
    4802: keyOrigin,
    4803: modelRoute,
    4804: (request, response) => send(elsewhere, request, response, 200, {"Access-Control-Allow-Origin": "*", "Content-Type": types[".js"]}, "/* nothing may ask for this */"),
  };
  const servers = [];
  for (const [port, handler] of Object.entries(parts)) for (const host of ["127.0.0.1", "::1"]) {
    const server = createServer((request, response) => Promise.resolve(handler(request, response)).catch((error) => { console.error(error); response.destroy(); }));
    await new Promise((resolve, reject) => server.once("error", reject).listen(Number(port), host, resolve));
    servers.push(server);
  }
  return () => { for (const server of servers) { server.close(); server.closeAllConnections(); } };
}

// ---- a browser of our own

// shell is Chromium's headless shell, of the same version as Chrome here: a program without an icon in the Dock
const programs = {shell: work && join(work, "browsers", "headless-shell-159.0.8154.6", "chrome-headless-shell"), chrome: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", edge: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"};

// A browser that ends before its run does was ended from outside, for example by a person who quit it in the Dock, and must not come
// back by itself. The mark that it leaves ends the list, and keeps every later run from starting until somebody has asked that person
// and taken it away.
const secondsToEnd = 10;     // for a browser that is asked to
const quitMark = (folder) => join(folder, "runs", "browser-was-quit");
function mayOpen(folder) {
  const mark = quitMark(folder);
  if (existsSync(mark)) throw new Error(`a browser of the trial ended before its run did: ${readFileSync(mark, "utf8").trim()}. Find out why, ask whoever quit it, then remove ${mark}`);
}

// what a program has started, and whether that is still there though the program is gone: the same number, begun at the same time, whose
// parent is now macOS's first process
const listed = (...which) => spawnSync("/bin/ps", ["-o", "pid=,ppid=,lstart=", ...which], {encoding: "utf8"}).stdout.split("\n").filter(Boolean)
  .map((line) => line.trim().split(/\s+/)).map(([pid, parent, ...began]) => ({pid: Number(pid), parent: Number(parent), began: began.join(" ")}));
const startedBy = (pid) => listed("-A").filter(({parent}) => parent === pid);
const leftAlone = ({pid, began}) => listed("-p", String(pid)).some((now) => now.parent === 1 && now.began === began);

// resolves once the run is over, by its own end or by `over`, and leaves the mark when the browser went first
async function untilOver(folder, run, child, ...over) {
  const left = new Promise((resolve) => child.once("exit", (code, signal) => resolve({left: signal ?? `exit code ${code}`})));
  const first = await Promise.race([left, ...over]);
  if (first?.left) writeFileSync(quitMark(folder), `${run} at ${new Date().toISOString()} (${first.left})\n`);
  else if (child.exitCode === null && child.signalCode === null) {
    const below = startedBy(child.pid);
    child.kill();
    // the headless shell with the graphics chip has gone on after being asked to end
    const force = setTimeout(() => child.kill("SIGKILL"), secondsToEnd * 1000);
    await left;
    clearTimeout(force);
    // its network process has gone on for minutes without it, beside the next run
    for (const from = Date.now(); below.some(leftAlone) && Date.now() - from < secondsToEnd * 1000;) await sleep(100);
    for (const one of below.filter(leftAlone)) process.kill(one.pid, "SIGKILL");
  }
  return first?.left === undefined;
}

// resolves once this program is told to end: a run then ends its browser first, and a list begins no other run
const toldToEnd = (program) => new Promise((resolve) => { for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) program.once(signal, () => resolve({told: signal})); });

async function runList(folder, queries, runOne, told = new Promise(() => {})) {
  let ended = false;
  told.then(() => { ended = true; });
  for (const query of queries) { if (ended) return; mayOpen(folder); await runOne(query, told); }
  mayOpen(folder);
}

// one run of a list: a process of its own, once nobody else has the chip and macOS says that memory isn't short, at most three hours
async function runOfList(name, query, told) {
  while (process.env.STAND_BACK_WHILE && existsSync(process.env.STAND_BACK_WHILE)) await sleep(10000);
  for (const from = Date.now(); starved(macNow());) {
    if (3 * 60 * 60 * 1000 < Date.now() - from) throw new Error(`no room in three hours: ${inWords(macNow())}`);
    await sleep(5000);
  }
  console.log(`== ${name} ${query} begins ${new Date().toTimeString().slice(0, 8)}`);
  const step = (...words) => new Promise((resolve) => {
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), ...words], {stdio: "inherit"}).once("exit", resolve);
    told.then(({told: signal}) => child.kill(signal));
  });
  await step("run", work, name, query);
  await step("requests", work, readdirSync(join(work, "runs")).filter((run) => run.startsWith(name + "-")).sort().at(-1));
  const minute = new Date().getMinutes();     // a run's folder has the minute in its name
  while (new Date().getMinutes() === minute) await sleep(1000);
}

async function runBrowser(name, query = "") {
  mayOpen(work);
  const mac = macNow();
  if (starved(mac)) throw new Error(starved(mac));
  console.log(`${inWords(mac)}, load ${Math.round(mac.load)}`);
  const run = `${name}-${new Date().toISOString().slice(0, 16).replace(/[-:]/g, "").toLowerCase()}`;
  const profile = join(work, "profiles", run), log = join(work, "runs", run);
  mkdirSync(profile, {recursive: true}); mkdirSync(log, {recursive: true});
  const stop = await serve();
  const child = spawn(programs[name], [`--user-data-dir=${profile}`, "--headless=new", "--no-first-run", "--no-default-browser-check", "--use-mock-keychain",
    "--password-store=basic", "--disable-sync", "--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-domain-reliability",
    "--disable-default-apps", "--disable-breakpad", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost", `--log-net-log=${join(log, "net.json")}`,
    ...(name === "shell" ? ["--enable-gpu"] : []),     // it draws with the processor otherwise, and has no graphics adapter then
    `${page}/?run=${run}${query && "&" + query}`], {stdio: ["ignore", "ignore", openSync(join(log, "browser.txt"), "w")]});
  browser = {pid: child.pid};
  console.log(`${name} is process ${child.pid}; results in ${log}`);
  const watch = setInterval(sampleNow, 10000);
  const from = Date.now();
  let guard;
  const over = new Promise((resolve) => { guard = setInterval(() => {
    const mac = macNow();
    if (critical(mac)) { writeFileSync(join(log, "starved.json"), JSON.stringify({at: Date.now(), ...mac}, null, 1)); console.log(`starved: ${inWords(mac)}. This says nothing about the engine.`); resolve(); }
    if (90 * 60 * 1000 < Date.now() - from - waited) { console.log("ended after 90 minutes"); resolve(); }
  }, 5000); });
  if (!await untilOver(work, run, child, finished, over, toldToEnd(process))) {
    writeFileSync(join(log, "memory.json"), JSON.stringify(samples, null, 1));
    console.log("the browser ended before the run did: no other run starts until it is clear why");
  }
  clearInterval(watch); clearInterval(guard);
  stop();
  rmSync(profile, {recursive: true, force: true});
}

// ---- what was fetched: the servers' own list, and Chromium's log of every request that it made

const mayAsk = [/^http:\/\/localhost:4801 GET \/(page\.js|favicon\.ico|\?\S*)? /, /^http:\/\/localhost:4802 GET \/v1\/(\?\S*|setup|trial\.js|judge\.js|digits\.js|limits\.js|toolset\.json|rows-worker\.js|engine\/[a-z0-9][a-z0-9.-]*\/(engine-worker|litertlm_wasm(_compat)?(_asyncify)?_internal)\.(js|wasm))? /,
  /^http:\/\/localhost:4802 POST \/v1\/(begin|evict|memory|next|result|end) /, /^http:\/\/localhost:4803 GET \/compute\/models\/[0-9a-f]{64}\/(index|chunks\/\d+) /];

function strangeRequests(lines, net) {
  const strange = lines.filter((line) => !mayAsk.some((one) => one.test(line.slice(line.indexOf(" ") + 1))));
  // a request that a page of ours began has its origin as the initiator; the browser's own have none, and find no host
  for (const {params} of net?.events ?? []) {
    if (typeof params?.url !== "string" || typeof params.initiator !== "string" || !params.initiator.startsWith("http://localhost")) continue;
    if (!/^(http:\/\/localhost:480[123]\/|blob:|data:)/.test(params.url)) strange.push("by the browser's log: " + params.url);
  }
  return [...new Set(strange)];
}

function netLogOf(text) {
  const cut = text.trimEnd().replace(/,$/, "");
  for (const end of ["", "}", "]}"]) try { return JSON.parse(cut + end); } catch (error) { if (end === "]}") throw error; }
}

function readRequests(run) {
  const folder = join(work, "runs", wanted(run));
  const log = join(folder, "net.json");
  let net;
  // Chromium leaves the list open when it is ended, and sometimes only the object around it
  if (existsSync(log)) net = netLogOf(readFileSync(log, "utf8"));
  const lines = readFileSync(join(folder, "requests.txt"), "utf8").trim().split("\n");
  const strange = strangeRequests(lines, net);
  console.log(`${lines.length} requests at our servers, ${net?.events.length ?? "no"} events in the browser's log; ${strange.length === 0 ? "pass: none elsewhere" : "FAIL"}`);
  for (const line of strange) console.log("  " + line);
}

// ---- without a browser

async function selftest() {
  const vectors = join(here, "../../testdata/infer/index");
  const scratch = join(work, "runs");
  mkdirSync(scratch, {recursive: true});
  let count = 0;
  const check = (name, good) => { count++; console.log(`${good ? "ok " : "BAD"} ${name}`); if (!good) process.exitCode = 1; };
  for (const vector of JSON.parse(readFileSync(join(vectors, "vectors.json"), "utf8")).vectors) {
    const path = join(scratch, "vector");
    const content = Buffer.allocUnsafe(vector.byte_count);
    for (let n = 0; n < content.length; n++) content[n] = n % 251;
    writeFileSync(path, content);
    const index = indexOf(path);
    rmSync(path);
    check("index " + vector.name, index === readFileSync(join(vectors, vector.index), "utf8") && digest(index) === vector.index_sha256);
  }
  const toolset = JSON.parse(readFileSync(join(here, "key-origin/v1/toolset.json"), "utf8"));
  const plain = (value) => value?.near ? value.near.join(" and ") : value?.end ?? value?.folder ?? value;
  const answerOf = (want) => want.words ? {content: "It is " + want.words[0]}
    : {content: "", tool_calls: want.calls.map((call) => ({function: {name: call.name, arguments: Object.fromEntries(Object.entries(call.arguments).map(([name, value]) => [name, plain(value)]))}}))};
  const wants = toolset.questions.flatMap((question) => question.then ? [question.want, question.then] : [question.want]);
  check("the judge takes each right answer", wants.every((want) => right(want, answerOf(want)) && broken(answerOf(want), toolset) === undefined));
  check("a name is right with or without its capitals, and wrong with another number", holds("Heliotrope-7731.", "heliotrope-7731") && holds("heliotrope-7731", "heliotrope-7731")
    && !holds("Heliotrope-7713", "heliotrope-7731") && !holds("Heliotrope", "heliotrope-7731"));
  for (const [said, isRight, words = ["42"]] of [["42", true], ["42.", true], ["17 + 25 = 42.", true], ["It is **42**, together.", true], ["42 files", true], ["_42_", true],
    ["425", false], ["142", false], ["42.5", false], ["0.42", false], ["42,000", false], ["-42", false], ["42nd", false], ["17 and 25", false], ["forty-two", false], ["", false],
    ["forty-two", true, ["42", "forty-two"]], ["There are three.", true, ["3", "three"]], ["The port is 8443.", true, ["8443"]], ["hedda", true, ["Hedda"]]])
    check(`the judge, for ${words.join(" or ")}: ${JSON.stringify(said)} is ${isRight ? "right" : "wrong"}`, right({words}, {content: said}) === isRight);
  check("the judge refuses the next question's answer", wants.every((want, n) => JSON.stringify(want) === JSON.stringify(wants[(n + 1) % wants.length]) || !right(want, answerOf(wants[(n + 1) % wants.length]))));
  const bad = structuredClone(answerOf(toolset.questions[3].want));
  bad.tool_calls[0].function.arguments.most = "5";
  check("the judge sees a wrong kind, a lost argument, a mark and an empty answer", broken(bad, toolset) !== undefined
    && broken({content: "", tool_calls: [{function: {name: "search", arguments: {pattern: "x"}}}]}, toolset) !== undefined
    && broken({content: "a <|tool_call"}, toolset) !== undefined && broken({content: " "}, toolset) === "empty");
  const notes = [1000, 2500, 4000].flatMap(digitTexts);
  const values = notes.flatMap((one) => Object.values(one.values));
  const digitsOf = (text) => text.replace(/\D/g, "");
  check("the texts hold their two values and no other digit", notes.every(({text, values: {id, amount}}) => text.split(id).length === 2 && text.split(amount).length === 2
    && digitsOf(text.replace(id, "").replace(amount, "")) === "") && values.every((value) => 12 <= digitsOf(value).length && digitsOf(value).length <= 26) && new Set(values).size === 24);
  check("a copy is right as it stands alone or in a sentence, and wrong with a digit doubled, lost, changed or taken from the other", values.every((value, n) =>
    copied(value, value) && copied(value, `The value is ${value}.`) && !copied(value, value.replace(/(\d)$/, "$1$1")) && !copied(value, value.slice(1))
    && !copied(value, value.replace(/^./, (one) => String((Number(one) + 1) % 10))) && !copied(value, values[(n + 1) % values.length])));
  const gib = 1024 ** 3, kept = (...grown) => keptCount(grown.map((bytes, waiting) => ({waiting, bytes: bytes * gib}))).count;
  check("no conversation is kept where one alone passes the limit, and as many as fit elsewhere, by the dearest one", kept(8.2, 8.5) === 0 && kept(6.5) === 0
    && kept(4.2, 4.5, 4.8) === 7 && kept(4.2, 4.3, 5.6) === 3 && kept(4.2, 6.6) === 0 && kept(1, 1.1) === mostKept);
  check("what the engine holds counts where the browser's memory hides it", keptCount([[0, 4.5, 2], [1, 4.4, 2.1], [2, 4.5, 2.5]].map(([waiting, bytes, alive]) =>
    ({waiting, bytes: bytes * gib, alive: alive * gib}))).count === 8 && keptCount([[0, 4.5, 2], [1, 4.4, 2.5]].map(([waiting, bytes, alive]) => ({waiting, bytes: bytes * gib, alive: alive * gib}))).count === 4);
  check("none is kept where the first one that waited broke the engine, and one fewer than broke it elsewhere",
    keptCount([{waiting: 0, bytes: gib}], 1).count === 0 && keptCount([{waiting: 0, bytes: gib}, {waiting: 1, bytes: 1.1 * gib}, {waiting: 2, bytes: 1.2 * gib}], 3).count === 2);
  check("a run that shows no cost gives no number", kept(4.2) === undefined && kept(4.2, 4.2) === undefined && keptCount([]).count === undefined
    && keptCount([{waiting: 1, bytes: 1}]).count === undefined);
  const stop = await serve();
  const get = async (url, options) => { const answer = await fetch(url, options); return {status: answer.status, policy: answer.headers.get("content-security-policy"), type: answer.headers.get("content-type"), text: await answer.text()}; };
  const worker = await get(key + "/v1/engine/0.21.0/engine-worker.js"), frame = await get(key + "/v1/");
  check("the engine Worker's policy", worker.status === 200 && worker.policy === enginePolicy && worker.type.startsWith("text/javascript"));
  check("the frame's policy", frame.status === 200 && frame.policy === framePolicy);
  check("the page names the frame", (await get(page + "/page.js")).text.includes(key + "/v1/"));
  check("a path outside is not served", (await Promise.all(["/v1/%2e%2e/%2e%2e/trial.mjs", "/v1/engine/%2e%2e/%2e%2e/runs/", "/v1/engine/%2e%2e%2f%2e%2e%2fpackage/core-0.21.0.tgz"].map((path) => get(key + path)))).every(({status}) => status === 404));
  check("a post from elsewhere is refused", (await get(key + "/v1/result", {method: "POST", headers: {Origin: elsewhere}, body: "{}"})).status === 403);
  const wasm = await fetch(key + "/v1/engine/0.21.0/litertlm_wasm_internal.wasm");
  check("the WASM is npm's", digest(Buffer.from(await wasm.arrayBuffer())) === sums()["0.21.0"]["litertlm_wasm_internal.wasm"]);
  check("no model yet is a 404", existsSync(modelPath(models.web)) || (await get(`${api}/compute/models/${models.web.sha256}/index`)).status === 404);
  const mac = macNow(), enough = {pressure: 1, memoryBytes: 8 * 1024 ** 3, diskBytes: 40 * 1024 ** 3};
  check(`a run waits for the Mac (${inWords(mac)}, load ${Math.round(mac.load)})`, 0 < mac.load && 1024 ** 3 < mac.memoryBytes && 1024 ** 3 < mac.diskBytes && !starved(enough)
    && starved({...enough, pressure: 2}) && starved({...enough, memoryBytes: enough.memoryBytes - 1}) && starved({...enough, diskBytes: enough.diskBytes - 1}));
  const place = mkdtempSync(join(tmpdir(), "trial-list-")), opened = [];
  mkdirSync(join(place, "runs"));
  // a program in the browser's place: "whole" ends its run, and "quit" is ended from outside before that
  const inItsPlace = async (query) => {
    const child = spawn("/bin/sleep", ["60"]);
    opened.push(query);
    if (query === "quit") spawn("/bin/kill", [String(child.pid)]);
    await untilOver(place, query, child, ...query === "whole" ? [sleep(100)] : []);
  };
  const refusal = (queries) => runList(place, queries, inItsPlace).then(() => "", (error) => error.message);
  check("a list goes on after a whole run", await refusal(["whole", "whole"]) === "" && opened.length === 2);
  check("a browser that is ended from outside ends the whole list", (await refusal(["whole", "quit", "whole"])).includes("quit at ") && opened.length === 4);
  check("and no later list begins, until the mark is taken away", (await refusal(["whole"])).includes("quit at ") && opened.length === 4);
  const deaf = spawn("/bin/sh", ["-c", "trap '' TERM; while :; do /bin/sleep 1; done"]);
  await sleep(200);
  await untilOver(place, "deaf", deaf, sleep(100));
  check("a browser that doesn't end when it's asked to is ended all the same", deaf.signalCode === "SIGKILL");
  // a browser whose own process stays when it goes, beside a program of somebody else's
  const strange = spawn("/bin/sleep", ["60"]), leaver = spawn("/bin/sh", ["-c", "/bin/sleep 60 & wait"]);
  await sleep(200);
  const [stays] = startedBy(leaver.pid);
  await untilOver(place, "leaves one", leaver, sleep(100));
  await sleep(200);
  check("what a browser started and left goes too, and nothing else", stays !== undefined && listed("-p", String(stays.pid)).length === 0 && listed("-p", String(strange.pid)).length === 1);
  strange.kill();
  rmSync(quitMark(place));
  check("once it is, lists run again", await refusal(["whole"]) === "" && opened.length === 5);
  const program = new EventEmitter(), told = toldToEnd(program), asked = [];
  await runList(place, ["one", "another"], async (query, told) => {
    asked.push(spawn("/bin/sleep", ["60"]));
    setTimeout(() => program.emit("SIGTERM"), 50);
    await untilOver(place, query, asked.at(-1), told);
  }, told).catch(() => {});
  check("a run that is told to end ends its browser, and its list goes no further", asked.length === 1 && asked[0].signalCode === "SIGTERM");
  rmSync(place, {recursive: true});
  check("a run ends at critical pressure, and not before", critical({pressure: 4}) && !critical({pressure: 2}) && !critical({pressure: 1}));
  for (const model of Object.values(models).filter((one) => existsSync(modelPath(one)))) {
    const route = `${api}/compute/models/${model.sha256}/`;
    const {chunks, sha256} = JSON.parse((await get(route + "index")).text);
    const chunk = async (n) => digest(Buffer.from(await (await fetch(route + "chunks/" + n)).arrayBuffer())) === chunks[n];
    check("the last chunk of " + model.name, sha256 === model.sha256 && await chunk(chunks.length - 1));
    if (!damaged) check("chunk 3 is damaged once", !await chunk(3) && await chunk(3));
  }
  browser = {pid: process.pid};
  const taken = await sample("this process");
  check(`memory is read (${Math.round(taken.bytes / 1048576)} MB)`, 10 * 1048576 < taken.bytes);
  const line = (rest) => "2026-12-30T00:00:00.000Z " + rest + " 200 from=- dest=-";
  check("the list of requests: ours pass, others don't", strangeRequests([line(key + " GET /v1/setup"), line(page + " GET /?run=x"), line(api + ` GET /compute/models/${models.web.sha256}/chunks/7`)],
    {events: [{params: {url: key + "/v1/", initiator: page}}, {params: {url: "https://update.example/"}}]}).length === 0
    && strangeRequests([line(elsewhere + " GET /control"), line(key + " GET /v1/other")], {events: [{params: {url: "https://cdn.jsdelivr.net/x", initiator: key}}]}).length === 3);
  check("a build of our own is asked for in its folder, and nothing above it", strangeRequests([line(key + " GET /v1/engine/plain-floats/litertlm_wasm_internal.wasm")], null).length === 0
    && strangeRequests([line(key + " GET /v1/engine/../setup.js"), line(key + " GET /v1/engine/x/y/engine-worker.js")], null).length === 2);
  check("the browser's log is read however it was cut off", ['{"events": [{"a": 1}]}', '{"events": [{"a": 1}]', '{"events": [{"a": 1},', '{"events": [{"a": 1}],\n'].every((text) => netLogOf(text).events.length === 1));
  stop();
  console.log(count + " checks");
}

const withQuery = (query) => query ? "&" + query : "";
if (command === "serve") {
  await serve();
  console.log(`open ${page}/?run=safari${withQuery(rest[0])}&forget`);
  setInterval(sampleNow, 10000);
  await finished;
  console.log("finished");
  process.exit();
} else if (command === "run") {
  await runBrowser(rest[0], rest[1]);
} else if (command === "list") {
  try { await runList(work, rest.slice(1), (query, told) => runOfList(rest[0], query, told), toldToEnd(process)); } catch (error) { console.error(error.message); process.exitCode = 3; }
} else if (command === "kept") {
  // of several runs of one model at one length, the most that was measured counts
  const all = new Map();
  for (const run of rest) {
    const {model, engine} = JSON.parse(readFileSync(join(work, "runs", run, "begin.json"), "utf8"));
    for (const {tokens, rounds, whole, error} of JSON.parse(readFileSync(join(work, "runs", run, "waiting.json"), "utf8")).result.lengths) {
      const name = [model, engine ?? "?", tokens].join(", ");
      const one = all.get(name) ?? {rounds: [], runs: 0, whole: true, failedAt: Infinity, errors: []};
      one.rounds.push(...rounds.map(({waiting, together, bytes, alive}) => ({waiting, bytes: together ?? bytes, alive})));
      one.runs++;
      one.whole &&= whole || error !== undefined;
      if (error !== undefined) { one.errors.push(error.message.slice(0, 160)); one.failedAt = Math.min(one.failedAt, rounds.length); }
      all.set(name, one);
    }
  }
  const gib = (bytes) => bytes === undefined ? "?" : (bytes / 1024 ** 3).toFixed(2) + " GiB";
  for (const [name, {rounds, runs, whole, failedAt, errors}] of all) {
    // a build that mixes two conversations up keeps none, whatever memory says
    const {count, each, running} = {...keptCount(rounds, failedAt), ...(!whole && {count: 0})};
    console.log(`${name}: ${count ?? "no number"} kept; one alone ${gib(running)}, each more ${gib(each)}, ${runs} run${runs === 1 ? "" : "s"}${whole ? "" : ", A WORD WAS LOST OR ANOTHER'S"}${errors.map((one) => "; " + one).join("")}`);
  }
} else if (command === "index") {
  const index = indexOf(rest[0]);
  writeFileSync(rest[0] + ".index.json", index);
  console.log(`${JSON.parse(index).byte_count} bytes, sha256 ${JSON.parse(index).sha256}, index sha256 ${digest(index)}`);
} else if (command === "requests") {
  readRequests(rest[0]);
} else if (command === "selftest") {
  await selftest();
} else {
  usage();
}

function usage() {
  console.error("serve <work> [query] | run <work> shell|chrome|edge [query] | list <work> shell|chrome|edge <query>... | requests <work> <run> | selftest <work> | index <model file>");
  process.exit(2);
}
