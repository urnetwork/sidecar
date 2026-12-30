// The trial's engine Worker: a classic dedicated Worker of the key origin's stand-in, which holds no key and follows the
// CSP that its own script is served with. It does what its frame asks over one port, one request at a time but for
// cancel, and says every policy violation and every line that the engine writes to the console.
//
// It is the trial's, not the product's: the product's adapter is written once the trial has passed.

import {ActivationDataType, Backend, Engine, loadLiteRtLm, SamplerType, SpeculativeDecodingMode} from "@litert-lm/core";

const chunkRetries = 2;
const parallelChunks = 4;

let port = null;
let engine = null;
let wasmHeap = null;
const conversations = new Map();
const say = (event) => port?.postMessage({event: {at: performance.now(), ...event}});

// every refusal of the policy, with what was refused
addEventListener("securitypolicyviolation", (violation) => say({kind: "violation",
  directive: violation.effectiveDirective, blocked: violation.blockedURI, source: violation.sourceFile, line: violation.lineNumber}));
addEventListener("unhandledrejection", (rejection) => say({kind: "unhandled", text: String(rejection.reason?.stack ?? rejection.reason)}));
// what the engine writes, since a line could hold a prompt
for (const level of ["log", "info", "warn", "error", "debug"]) {
  const written = console[level].bind(console);
  console[level] = (...words) => {
    say({kind: "console", level, text: words.map(String).join(" ").slice(0, 2000)});
    written(...words);
  };
}

const hex = (buffer) => Array.from(new Uint8Array(buffer), (byte) => byte.toString(16).padStart(2, "0")).join("");
const sha256 = async (bytes) => hex(await crypto.subtle.digest("SHA-256", bytes));

// ---- the browser

async function validates(bytes) {
  return WebAssembly.validate(new Uint8Array(bytes));
}

async function probe() {
  const adapter = await navigator.gpu?.requestAdapter({powerPreference: "high-performance"});
  const limits = {};
  for (const name of ["maxBufferSize", "maxStorageBufferBindingSize", "maxStorageBuffersPerShaderStage", "maxTextureDimension2D"]) limits[name] = adapter?.limits[name];
  const {quota, usage} = await navigator.storage.estimate();
  return {
    userAgent: navigator.userAgent,
    origin: location.origin, script: location.href, secure: self.isSecureContext,
    webgpu: navigator.gpu !== undefined,
    adapter: adapter && {vendor: adapter.info?.vendor, architecture: adapter.info?.architecture, fallback: adapter.info?.isFallbackAdapter ?? adapter.isFallbackAdapter},
    features: adapter && [...adapter.features], limits,
    jspi: "Suspending" in WebAssembly,
    // the package's own test module for relaxed SIMD
    relaxedSimd: await validates([0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 15, 1, 13, 0, 65, 1, 253, 15, 65, 2, 253, 15, 253, 128, 2, 11]),
    deviceMemory: navigator.deviceMemory, cores: navigator.hardwareConcurrency,
    sharedArrayBuffer: typeof SharedArrayBuffer !== "undefined", crossOriginIsolated: self.crossOriginIsolated,
    quota, usage, persisted: await navigator.storage.persisted?.(), buckets: navigator.storageBuckets !== undefined,
  };
}

// ---- what the policy must refuse. Asked in a Worker of its own, so that a run with no violation means something.

async function control({elsewhere}) {
  const refused = {};
  try { await fetch(elsewhere + "/control"); refused.fetch = false; } catch { refused.fetch = true; }
  try { (0, eval)("1"); refused.eval = false; } catch { refused.eval = true; }
  try { importScripts(elsewhere + "/control.js"); refused.importScripts = false; } catch { refused.importScripts = true; }
  await new Promise((resolve) => setTimeout(resolve, 200));
  return refused;
}

// ---- the engine's runtime: our copy of its WASM, checked before a byte of it is compiled

const buildOf = ({jspi, relaxedSimd}) => "litertlm_wasm" + (relaxedSimd ? "" : "_compat") + (jspi ? "" : "_asyncify") + "_internal";

async function runtime({folder, sums, asyncify = false}) {
  // Safari 26 has no JSPI. The package picks its build by this one name, so taking it away tries that build elsewhere.
  if (asyncify) delete WebAssembly.Suspending;
  const {jspi, relaxedSimd} = await probe();
  const build = buildOf({jspi, relaxedSimd});
  const times = {};
  let start = performance.now();
  const bytes = await (await fetch(folder + build + ".wasm")).arrayBuffer();
  times.fetch = performance.now() - start;
  start = performance.now();
  if (await sha256(bytes) !== sums[build + ".wasm"]) throw new Error("the engine's program is not the one of this release");
  times.check = performance.now() - start;
  let ours = 0;
  // Emscripten's own seam: the package gives self.Module to its program's factory
  self.Module = {
    instantiateWasm(imports, receive) {
      ours++;
      start = performance.now();
      WebAssembly.instantiate(bytes, imports).then(({instance, module}) => {
        times.compile = performance.now() - start;
        receive(instance, module);
      }, (error) => say({kind: "fault", text: "the engine's program does not start: " + error}));
      return {};
    },
  };
  start = performance.now();
  const loaded = await loadLiteRtLm(folder);
  times.load = performance.now() - start;
  wasmHeap = () => loaded.liteRtLmWasm.HEAPU8.byteLength;
  return {build, byteCount: bytes.byteLength, times, instantiatedOurs: ours === 1};
}

// ---- the model's file: checked chunks into a file of the origin's private file system

// a storage bucket of the models' own where the browser has buckets (Chromium), so that a browser that clears it leaves
// what else the origin keeps
const modelBucket = "ur-models";
const modelRoot = async () => navigator.storageBuckets === undefined ? navigator.storage.getDirectory()
  : (await navigator.storageBuckets.open(modelBucket, {persisted: false})).getDirectory();
const modelFolder = async () => (await modelRoot()).getDirectoryHandle("models", {create: true});

async function download({api, sha256: name, indexSha256, stopAfter = Infinity}) {
  const start = performance.now();
  const indexBytes = await (await fetch(`${api}/compute/models/${name}/index`, {credentials: "omit"})).arrayBuffer();
  if (await sha256(indexBytes) !== indexSha256) throw new Error("the index is not the one that is pinned");
  const index = JSON.parse(new TextDecoder().decode(indexBytes));
  const folder = await modelFolder();
  const part = await (await folder.getFileHandle(name + ".part", {create: true})).createSyncAccessHandle();
  const doneFile = await (await folder.getFileHandle(name + ".done", {create: true})).createSyncAccessHandle();
  const done = new Uint8Array(index.chunks.length);
  doneFile.read(done, {at: 0});
  const before = done.reduce((sum, one) => sum + one, 0);
  let next = 0, fetched = 0, again = 0;
  const taker = async () => {
    for (;;) {
      while (next < done.length && done[next]) next++;
      if (done.length <= next || stopAfter <= fetched) return;
      const n = next++;
      fetched++;
      for (let attempt = 0; ; attempt++) {
        const bytes = await (await fetch(`${api}/compute/models/${name}/chunks/${n}`, {credentials: "omit"})).arrayBuffer();
        if (await sha256(bytes) === index.chunks[n]) {
          part.write(new Uint8Array(bytes), {at: n * index.chunk_byte_count});
          part.flush();
          doneFile.write(new Uint8Array([1]), {at: n});
          doneFile.flush();
          done[n] = 1;
          break;
        }
        again++;
        if (attempt === chunkRetries) throw new Error("download_corrupt: chunk " + n);
      }
    }
  };
  try {
    await Promise.all(Array.from({length: parallelChunks}, taker));
  } finally {
    part.close();
    doneFile.close();
  }
  const whole = done.every((one) => one === 1);
  return {before, fetched, again, whole, chunkCount: done.length, milliseconds: performance.now() - start};
}

const modelFile = async (name) => (await (await modelFolder()).getFileHandle(name + ".part")).getFile();

// ---- the engine

const drafterModes = {off: SpeculativeDecodingMode.OFF, on: SpeculativeDecodingMode.ON, adaptive: SpeculativeDecodingMode.ADAPTIVE};

async function load({sha256: name, tokens, drafter = "off", backend, activations}) {
  const model = await modelFile(name);
  const start = performance.now();
  engine = await Engine.create({
    model, maxNumTokens: tokens, benchmarkEnabled: true, modelCache: false,
    ...(backend && {backend: Backend[backend]}), ...(activations && {activationDataType: ActivationDataType[activations]}),
    speculativeDecodingConfig: {mode: drafterModes[drafter]},
  });
  const settled = engine.settings;
  return {milliseconds: performance.now() - start, byteCount: model.size, heap: wasmHeap(),
    backend: Object.entries(Backend).find(([, value]) => value === settled.backend)?.[0], tokens: settled.maxNumTokens, activations: settled.activationDataType};
}

// k: 1 beside GREEDY, since 0.21.0 samples with the model's own k otherwise (LiteRT-LM #5293)
async function create({key, system, tools, messages, read = true, most = 256, drafter}) {
  const start = performance.now();
  conversations.set(key, await engine.createConversation({
    ...(system && {systemMessage: system}), ...(tools && {tools, automaticToolCalling: false, enableConstrainedDecoding: true}),
    ...(messages && {initialMessages: messages}),
    prefillPrefaceOnInit: read, thinkingConfig: {enableThinking: false},
    sessionConfig: {samplerParams: {type: SamplerType.GREEDY, k: 1}, maxOutputTokens: most,
      ...(drafter && {speculativeDecodingConfig: {mode: drafterModes[drafter]}})},
  }));
  return {milliseconds: performance.now() - start, tokens: await conversations.get(key).getTokenCount()};
}

const textOf = (content) => typeof content === "string" ? content : (content ?? []).map((part) => part.text ?? "").join("");

async function send({key, message, cancelAfter, loseAfter}) {
  const start = performance.now();
  const answer = {role: "assistant", content: "", tool_calls: []};
  let first, count = 0, last = start, longest = 0;
  for await (const chunk of conversations.get(key).sendMessageStream(message)) {
    const now = performance.now();
    if (chunk.finish_reason) { answer.finish_reason = chunk.finish_reason; answer.stats = chunk.executor_stats; continue; }
    if (first === undefined) first = now - start; else longest = Math.max(longest, now - last);
    last = now;
    count++;
    answer.content += textOf(chunk.content);
    answer.tool_calls.push(...(chunk.tool_calls ?? []));
    say({kind: "chunk", key, count});
    if (count === cancelAfter) conversations.get(key).cancel();
    if (count === loseAfter) engine.webGpuDevice.destroy();
  }
  return {answer, first, chunks: count, longestPause: longest, milliseconds: performance.now() - start};
}

async function clone({key, to}) {
  const start = performance.now();
  conversations.set(to, await conversations.get(key).clone());
  return {milliseconds: performance.now() - start};
}

async function close({key}) {
  const conversation = conversations.get(key);
  conversations.delete(key);
  await conversation.close();
  return {};
}

// Everything that this origin keeps now, by name and size
async function kept() {
  const files = [];
  const walk = async (folder, path) => {
    for await (const [name, handle] of folder.entries()) {
      if (handle.kind === "directory") await walk(handle, path + name + "/");
      else files.push({path: path + name, byteCount: (await handle.getFile()).size});
    }
  };
  await walk(await navigator.storage.getDirectory(), "/");
  if (navigator.storageBuckets !== undefined) await walk(await modelRoot(), modelBucket + ":/");
  return {files, databases: (await indexedDB.databases?.())?.map(({name}) => name), caches: await self.caches?.keys(),
    buckets: await navigator.storageBuckets?.keys(), locks: (await navigator.locks?.query())?.held.map(({name}) => name), usage: (await navigator.storage.estimate()).usage};
}

const operations = {
  probe, control, runtime, download, load, create, send, clone, close, kept,
  cancel: ({key}) => { conversations.get(key).cancel(); return {}; },
  tokens: async ({key}) => ({tokens: await conversations.get(key).getTokenCount()}),
  benchmark: ({key}) => conversations.get(key).getBenchmarkInfo(),
  heap: () => ({heap: wasmHeap()}),
  unload: async () => {
    for (const key of [...conversations.keys()]) await close({key});
    await engine.close();
    engine = null;
    return {};
  },
  forget: async () => { await (await modelRoot()).removeEntry("models", {recursive: true}); return {}; },
};

addEventListener("message", ({data, ports}) => {
  if (data !== "port" || port !== null) return;
  port = ports[0];
  port.onmessage = async ({data: {id, op, args}}) => {
    try {
      port.postMessage({id, result: await operations[op](args ?? {})});
    } catch (error) {
      port.postMessage({id, error: {name: error?.name, code: error?.code, message: String(error?.message ?? error), stack: String(error?.stack ?? "").slice(0, 1500)}});
    }
  };
  port.start();
  say({kind: "ready"});
});
