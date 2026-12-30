// The trial's server and starter. Listens on this computer alone.
//
//   node trial.mjs serve <work> [query]              the pages, for a browser that a person opens (Safari)
//   node trial.mjs run <work> chrome|edge [query]    the same, and that browser with an empty profile of its own, ended at the end
//   node trial.mjs requests <work> <run>             whether anything was fetched from elsewhere
//   node trial.mjs selftest <work>                   the index against sidecar's vectors, the judge, the headers; no browser
//   node trial.mjs index <model file>                writes the file's chunk index beside it, as InferModelIndexBuild does
//
// <work> is a folder outside the repository: build.sh puts the engine there and get-model.sh the models, and runs/ is written there.
// Four origins of localhost: 4801 for ur.io, 4802 for the key origin, 4803 for the api's model route, and 4804, which nothing
// may reach. Every request is written down in <work>/runs/<run>/requests.txt.

import {execFile, execFileSync, spawn} from "node:child_process";
import {createHash} from "node:crypto";
import {appendFileSync, closeSync, createReadStream, existsSync, mkdirSync, openSync, readFileSync, readSync, rmSync, statSync, writeFileSync} from "node:fs";
import {createServer} from "node:http";
import {dirname, extname, join, normalize, resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {promisify} from "node:util";
import {copied, digitTexts} from "./key-origin/v1/digits.js";
import {broken, right} from "./key-origin/v1/judge.js";

const here = dirname(fileURLToPath(import.meta.url));
const [, , command, ...rest] = process.argv;
const work = command === "index" ? null : resolve(rest.shift() ?? usage());
const page = "http://localhost:4801", key = "http://localhost:4802", api = "http://localhost:4803", elsewhere = "http://localhost:4804";
const chunkByteCount = 16 * 1024 * 1024;

// Google's files for Gemma 4 E2B, at commit c6a1202a829ddd234650c1adaebfa7215c935c8b of litert-community/gemma-4-E2B-it-litert-lm
const models = {
  web: {name: "gemma-4-E2B-it-gpu.litertlm", byteCount: 2386877044, sha256: "3128b3d7ac7f261fce24d69fb25f1c6138be9abda54f54d6693c759564121396"},
  general: {name: "gemma-4-E2B-it.litertlm", byteCount: 2481831936, sha256: "3bbd6af6e175fec302cf1a0ebbbf13a0dd15a446215e20abec980042d9f27415"},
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
const sums = () => Object.fromEntries(readFileSync(join(here, "engine-sums.txt"), "utf8").trim().split("\n").map((line) => line.split(/\s+/).reverse()));

function setup() {
  return {api, elsewhere, sums: sums(), models: Object.fromEntries(Object.entries(models).map(([name, model]) => {
    const index = modelPath(model) + ".index.json";
    return [name, {...model, indexSha256: existsSync(index) ? digest(readFileSync(index)) : null}];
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
      return json({...taken, mostGrown: Math.max(...since, taken.grown)});
    }
    if (path === "/v1/result") {
      writeFileSync(join(folder, body.name + ".json"), JSON.stringify(body, null, 1));
      console.log(`${body.name}: ${body.result.pass === undefined ? "written down" : body.result.pass ? "pass" : "FAIL"} (${body.seconds} s)${body.result.error ? " " + body.result.error.message : ""}`);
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

const programs = {chrome: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", edge: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"};

// a run that starves says nothing about the engine
const freeSwapFloor = 4096;
const starved = (free) => free < freeSwapFloor && `only ${free} MB of swap are free, and a run wants ${freeSwapFloor}: not now`;
function freeSwapMegabytes() { return Number(execFileSync("/usr/sbin/sysctl", ["-n", "vm.swapusage"], {encoding: "utf8"}).match(/free = ([\d.]+)M/)[1]); }

async function runBrowser(name, query = "") {
  const free = freeSwapMegabytes();
  if (starved(free)) throw new Error(starved(free));
  const run = `${name}-${new Date().toISOString().slice(0, 16).replace(/[-:]/g, "").toLowerCase()}`;
  const profile = join(work, "profiles", run), log = join(work, "runs", run);
  mkdirSync(profile, {recursive: true}); mkdirSync(log, {recursive: true});
  const stop = await serve();
  const child = spawn(programs[name], [`--user-data-dir=${profile}`, "--headless=new", "--no-first-run", "--no-default-browser-check", "--use-mock-keychain",
    "--password-store=basic", "--disable-sync", "--disable-extensions", "--disable-background-networking", "--disable-component-update", "--disable-domain-reliability",
    "--disable-default-apps", "--disable-breakpad", "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost", `--log-net-log=${join(log, "net.json")}`,
    `${page}/?run=${run}${query && "&" + query}`], {stdio: ["ignore", "ignore", openSync(join(log, "browser.txt"), "w")]});
  browser = {pid: child.pid};
  console.log(`${name} is process ${child.pid}; results in ${log}`);
  const left = new Promise((resolve) => child.once("exit", resolve));
  const watch = setInterval(sampleNow, 10000);
  let late;
  await Promise.race([finished, left, new Promise((resolve) => { late = setTimeout(resolve, 90 * 60 * 1000); })]);
  clearInterval(watch); clearTimeout(late);
  if (child.exitCode === null) child.kill();
  await left;
  stop();
  rmSync(profile, {recursive: true, force: true});
}

// ---- what was fetched: the servers' own list, and Chromium's log of every request that it made

const mayAsk = [/^http:\/\/localhost:4801 GET \/(page\.js|favicon\.ico|\?\S*)? /, /^http:\/\/localhost:4802 GET \/v1\/(\?\S*|setup|trial\.js|judge\.js|digits\.js|limits\.js|toolset\.json|engine\/0\.21\.0\/(engine-worker|litertlm_wasm(_compat)?(_asyncify)?_internal)\.(js|wasm))? /,
  /^http:\/\/localhost:4802 POST \/v1\/(begin|memory|result|end) /, /^http:\/\/localhost:4803 GET \/compute\/models\/[0-9a-f]{64}\/(index|chunks\/\d+) /];

function strangeRequests(lines, net) {
  const strange = lines.filter((line) => !mayAsk.some((one) => one.test(line.slice(line.indexOf(" ") + 1))));
  // a request that a page of ours began has its origin as the initiator; the browser's own have none, and find no host
  for (const {params} of net?.events ?? []) {
    if (typeof params?.url !== "string" || typeof params.initiator !== "string" || !params.initiator.startsWith("http://localhost")) continue;
    if (!/^(http:\/\/localhost:480[123]\/|blob:|data:)/.test(params.url)) strange.push("by the browser's log: " + params.url);
  }
  return [...new Set(strange)];
}

function readRequests(run) {
  const folder = join(work, "runs", wanted(run));
  const log = join(folder, "net.json");
  let net;
  // Chromium leaves the list open when it is ended
  if (existsSync(log)) { const text = readFileSync(log, "utf8"); try { net = JSON.parse(text); } catch { net = JSON.parse(text.trimEnd().replace(/,$/, "") + "]}"); } }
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
  const stop = await serve();
  const get = async (url, options) => { const answer = await fetch(url, options); return {status: answer.status, policy: answer.headers.get("content-security-policy"), type: answer.headers.get("content-type"), text: await answer.text()}; };
  const worker = await get(key + "/v1/engine/0.21.0/engine-worker.js"), frame = await get(key + "/v1/");
  check("the engine Worker's policy", worker.status === 200 && worker.policy === enginePolicy && worker.type.startsWith("text/javascript"));
  check("the frame's policy", frame.status === 200 && frame.policy === framePolicy);
  check("the page names the frame", (await get(page + "/page.js")).text.includes(key + "/v1/"));
  check("a path outside is not served", (await Promise.all(["/v1/%2e%2e/%2e%2e/trial.mjs", "/v1/engine/%2e%2e/%2e%2e/runs/", "/v1/engine/%2e%2e%2f%2e%2e%2fpackage/core-0.21.0.tgz"].map((path) => get(key + path)))).every(({status}) => status === 404));
  check("a post from elsewhere is refused", (await get(key + "/v1/result", {method: "POST", headers: {Origin: elsewhere}, body: "{}"})).status === 403);
  const wasm = await fetch(key + "/v1/engine/0.21.0/litertlm_wasm_internal.wasm");
  check("the WASM is npm's", digest(Buffer.from(await wasm.arrayBuffer())) === sums()["litertlm_wasm_internal.wasm"]);
  check("no model yet is a 404", existsSync(modelPath(models.web)) || (await get(`${api}/compute/models/${models.web.sha256}/index`)).status === 404);
  check(`a run waits for free swap (${freeSwapMegabytes()} MB now)`, starved(1500) && starved(4095) && !starved(4096));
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
  console.error("serve <work> [query] | run <work> chrome|edge [query] | requests <work> <run> | selftest <work> | index <model file>");
  process.exit(2);
}
