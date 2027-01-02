// Runs the frame's cases in node against a stand-in for the engine Worker that answers right, while `trial.mjs serve` runs. Every
// case has to pass here: one that fails is the trial's own fault, not the engine's. It says nothing about the engine.
//
//   node standin.mjs ["&cases=context,traces"]
//   node standin.mjs "&cases=digits&faulty"       a stand-in that doubles digits in long texts as #3913 has it: digits has to FAIL
//   node standin.mjs "&cases=drafter&faulty"      with the drafter on, its seventh copy fails as in #5301: drafter has to say so
//   node standin.mjs "&cases=waiting&faulty"      a stand-in that gives one conversation another's text: waiting has to say so
//   node standin.mjs "&cases=checked&faulty"      an engine that doesn't ask the chip: checked has to say so
//   node standin.mjs "&cases=anew&faulty"         a conversation that goes on has read less than one that is opened anew: anew has to say so

import {readFileSync} from "node:fs";

const query = process.argv[2] ?? "";
const base = "http://localhost:4802";
const toolset = JSON.parse(readFileSync(new URL("key-origin/v1/toolset.json", import.meta.url), "utf8"));
const plain = (v) => v?.near ? v.near.join(" and ") : v?.end ?? v?.folder ?? v;
const answerOf = (w) => w.words ? {content: "It is " + w.words[0], tool_calls: []} : {content: "", tool_calls: w.calls.map((c) => ({function: {name: c.name, arguments: Object.fromEntries(Object.entries(c.arguments).map(([k, v]) => [k, plain(v)]))}}))};
const byAsk = new Map(toolset.questions.map((q) => [q.ask, q.want]));
const byResult = new Map(toolset.questions.filter((q) => q.then).map((q) => [q.results[0], q.then]));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
globalThis.location = {search: "?run=standin" + query};
let shown = "";
globalThis.document = {getElementById: () => ({get textContent() { return shown; }, set textContent(t) { process.stdout.write(t.slice(shown.length)); shown = t; }})};
Object.defineProperty(globalThis, "navigator", {value: {userAgent: "the stand-in", storage: {estimate: async () => ({quota: 1, usage: 1}), persisted: async () => false, persist: async () => false}}});
const real = globalThis.fetch;
globalThis.fetch = (path, options = {}) => real(path.startsWith("/") ? base + path : path, {...options, headers: {...options.headers, Origin: base}});
let part = new Set(), damaged = false;
globalThis.Worker = class {
  talks = new Map(); dead = false; lost = false;
  postMessage(_, [port]) { this.port = port; port.onmessage = ({data}) => this.take(data); }
  terminate() { this.dead = true; }
  say(event) { if (!this.dead) this.port.postMessage({event}); }
  async take({id, op, args}) {
    try { const result = await this[op](args ?? {}); if (!this.dead) this.port.postMessage({id, result}); }
    catch (error) { if (!this.dead) this.port.postMessage({id, error: {message: error.message, code: error.code, name: error.name}}); }
  }
  probe() { return {webgpu: true, adapter: {fallback: false}}; }
  control() { this.say({kind: "violation", directive: "connect-src"}); return {fetch: true, eval: true, importScripts: true}; }
  runtime() { return {instantiatedOurs: true}; }
  download({stopAfter = Infinity}) { const before = part.size; let fetched = 0; for (let n = 0; n < 143 && fetched < stopAfter; n++) if (!part.has(n)) { part.add(n); fetched++; } const again = damaged ? 0 : 1; damaged = true; return {before, fetched, again, whole: part.size === 143, chunkCount: 143}; }
  load({activations, drafter}) { this.lost = false; this.drafter = drafter; this.copies = 0; this.whole = activations === "FLOAT32"; return {milliseconds: 5, heap: 1}; }
  create({key, system = "", messages = []}) { this.talks.set(key, {system, said: messages.map(({content}) => content)}); return {milliseconds: 1, tokens: system.split(" ").length + 60}; }
  scores({reply}) { return {scores: reply.trim().split(/\s+/).map(() => -1)}; }
  clone({key, to}) { const t = this.talks.get(key); if (!t) throw new Error("no conversation " + key); if (query.includes("&faulty") && this.drafter === "on" && ++this.copies === 7) throw new Error("Cannot auto-resize tensor"); this.talks.set(to, {system: t.system, said: [...t.said]}); return {}; }
  close({key}) { if (!this.talks.delete(key)) throw new Error("no conversation " + key); return {}; }
  cancel({key}) { this.talks.get(key).cut = true; return {}; }
  tokens({key}) { return {tokens: query.includes("&faulty") && key === "kept" ? 1 : 2}; }
  copy(text, line) { const value = text.match(line)[1]; return query.includes("&faulty") && !this.whole && 2048 < text.split(" ").length ? value.replace(/(\d)$/, "$1$1") : value; }
  benchmark() { return {lastDecodeTokensPerSecond: 50}; }
  heap() { return {heap: 1}; }
  watch() { return {}; }
  answerScopes() { return {asked: query.includes("&faulty") ? 0 : 3 * 256}; }
  watched() { return query.includes("&watch") ? {aliveBytes: 2 ** 30 + this.talks.size * 2 ** 28} : {}; }
  unload() { this.talks.clear(); return {}; }
  forget() { return {}; }
  kept() { return {files: [], databases: [], caches: [], buckets: []}; }
  async send({key, message, cancelAfter, loseAfter}) {
    const talk = this.talks.get(key); if (!talk) throw new Error("no conversation " + key);
    const text = typeof message.content === "string" ? message.content : message.content[0].response;
    const all = talk.said.join("\n") + talk.system;
    talk.said.push(text);
    if (text.startsWith("Write the numbers")) for (let n = 1; n < 400; n++) {
      await wait(20); this.say({kind: "chunk", key});
      if (n === cancelAfter || talk.cut) throw Object.assign(new Error("Task cancelled"), {code: 1});
      if (n === loseAfter) throw Object.assign(new Error("lost"), {code: "WEBGPU_DEVICE_LOST"});
    }
    let answer = {content: "ok", tool_calls: []};
    if (byAsk.has(text)) answer = answerOf(byAsk.get(text));
    else if (byResult.has(text)) answer = answerOf(byResult.get(text));
    else if (text.includes("my boat called")) answer.content = all.match(/heliotrope-\d+/)?.[0] ?? "none";
    else if (text.includes("What is my secret word")) answer.content = (query.includes("&faulty") && key === "agent0" && this.talks.has("agent1") ? this.talks.get("agent1").system : all).match(/zinnia-\d+/g)?.at(-1) ?? "none";
    else if (text.includes("17 and 25")) answer.content = "42";
    else if (text.includes("the payment id")) answer.content = this.copy(all, /Payment id: (\S+)/);
    else if (text.includes("the amount due")) answer.content = this.copy(all, /Amount due: (\S+)/);
    else if (/^What is (.*)\? Only that/.test(text)) answer.content = all.match(new RegExp(text.match(/^What is (.*)\? Only that/)[1] + " is ([A-Za-z0-9]+)"))?.[1] ?? "?";
    // a kept opening is read; one of its own is read at the first word
    const first = key === "alone" ? 40 : 2;
    await wait(first);
    return {answer: {role: "assistant", ...answer, finish_reason: "stop"}, first, milliseconds: first};
  }
};
await import("./key-origin/v1/trial.js");
process.exit();
