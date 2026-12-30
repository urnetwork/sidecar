// The trial, in the key origin's stand-in frame. It starts the engine Worker, runs the cases of README.md one after another
// and sends each result to its own origin, which writes it into the work folder's runs/. It touches no key: there is none here.
//
//   ?run=<name>            the folder of the results
//   &cases=policy,load,..  only these, in this order (all by default)
//   &file=general          the apps' file on Backend.GPU in place of the web's own
//   &activations=FLOAT32   in full precision, which is slower: only to see what a wrong digit comes from
//   &build=asyncify        the build for browsers without JSPI
//   &forget                and at the end, the model's file is taken out of the browser

import {copied, digitAsks, digitTexts} from "./digits.js";
import {broken, callsOf, right, textOf} from "./judge.js";
import {limits} from "./limits.js";

const query = new URLSearchParams(location.search);
const run = query.get("run") ?? "by-hand";
const asyncify = query.get("build") === "asyncify";
const engineFolder = "/v1/engine/0.21.0/";
const canary = "heliotrope-7731";
const setup = await (await fetch("/v1/setup")).json();
const toolset = await (await fetch("/v1/toolset.json")).json();
const model = setup.models[query.get("file") ?? "web"];

const events = {violations: [], console: [], unhandled: []};
const pause = (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));
const post = (path, body) => fetch(path, {method: "POST", body: JSON.stringify({run, ...body})});

function show(line) {
  document.getElementById("log").textContent += line + "\n";
}

class Failed extends Error {}

// One engine Worker and what is asked of it. A request that gets no event for its time is a failed engine: the Worker is ended.
class EngineWorker {
  #worker = new Worker(engineFolder + "engine-worker.js");
  #port;
  #waiting = new Map();
  #count = 0;
  #end;

  constructor() {
    const {port1, port2} = new MessageChannel();
    this.#port = port1;
    this.ended = new Promise((resolve) => { this.#end = resolve; });
    this.#worker.onerror = (event) => { events.unhandled.push("worker: " + event.message); this.end("the Worker did not start or broke: " + event.message); };
    this.#port.onmessage = ({data}) => this.#take(data);
    this.#worker.postMessage("port", [port2]);
  }

  #take({id, result, error, event}) {
    for (const waiting of this.#waiting.values()) waiting.beat();
    if (event?.kind === "violation") events.violations.push(event);
    if (event?.kind === "console") events.console.push(event);
    if (event?.kind === "unhandled" || event?.kind === "fault") events.unhandled.push(event.text);
    const waiting = this.#waiting.get(id);
    if (waiting === undefined) return;
    this.#waiting.delete(id);
    waiting.done();
    if (error === undefined) waiting.resolve(result);
    else waiting.reject(Object.assign(new Failed(error.message), {code: error.code, name: error.name, inside: error.stack}));
  }

  ask(op, args, quietSeconds = limits.quietSeconds) {
    const id = ++this.#count;
    return new Promise((resolve, reject) => {
      let timer;
      const quiet = () => { this.#waiting.delete(id); reject(Object.assign(new Failed(`${op}: no event for ${quietSeconds} s`), {code: "QUIET"})); };
      const beat = () => { clearTimeout(timer); timer = setTimeout(quiet, quietSeconds * 1000); };
      this.#waiting.set(id, {resolve, reject, beat, done: () => clearTimeout(timer)});
      beat();
      this.#port.postMessage({id, op, args});
    });
  }

  end(why = "ended by the frame") {
    this.#worker.terminate();
    this.#port.close();
    for (const waiting of this.#waiting.values()) { waiting.done(); waiting.reject(Object.assign(new Failed(why), {code: "ENDED"})); }
    this.#waiting.clear();
  }
}

let engine;
let loadedTokens;

async function start(tokens = 8192, more = {}) {
  engine?.end();
  engine = new EngineWorker();
  const runtime = await engine.ask("runtime", {folder: engineFolder, sums: setup.sums, asyncify}, 120);
  const loaded = await engine.ask("load", {sha256: model.sha256, tokens, activations: query.get("activations") ?? undefined, ...more}, 300);
  loadedTokens = tokens;
  return {runtime, loaded};
}

const ready = async (tokens = 8192) => { if (engine === undefined || loadedTokens !== tokens) await start(tokens); };
const memory = async (label) => (await post("/v1/memory", {label})).json();
const person = (text) => ({role: "user", content: text});
const attempt = async (promise) => { try { return {value: await promise}; } catch (error) { return {error: {message: error.message, code: error.code, name: error.name}}; } };
const long = person("Write the numbers from 1 to 400 in words, one on each line, and nothing else.");

async function once(message, more = {}) {
  await engine.ask("create", {key: "once", ...more});
  const sent = await engine.ask("send", {key: "once", message: typeof message === "string" ? person(message) : message});
  const benchmark = (await attempt(engine.ask("benchmark", {key: "once"}))).value;
  await engine.ask("close", {key: "once"});
  return {...sent, benchmark};
}

// ---- the cases: each gives {pass, ...what was measured}. pass is undefined for what is only written down.

const cases = {
  async policy() {
    const worker = new EngineWorker();
    const seen = await worker.ask("probe");
    const refused = await worker.ask("control", {elsewhere: setup.elsewhere});
    worker.end();
    // these three refusals are wanted: they show that the policy is in force and that a refusal is heard
    const heard = events.violations.splice(0).length;
    engine = new EngineWorker();
    const runtime = await engine.ask("runtime", {folder: engineFolder, sums: setup.sums, asyncify}, 120);
    return {pass: seen.webgpu && !seen.adapter?.fallback && Object.values(refused).every((one) => one) && 0 < heard
      && runtime.instantiatedOurs && events.violations.length === 0, probe: seen, refused, heard, runtime};
  },

  async download() {
    const args = {api: setup.api, sha256: model.sha256, indexSha256: model.indexSha256};
    engine?.end();
    engine = new EngineWorker();
    const first = await engine.ask("download", {...args, stopAfter: 10}, 60);
    engine.end();
    engine = new EngineWorker();
    const second = first.whole ? first : await engine.ask("download", args, 300);
    const {quota, usage} = await navigator.storage.estimate();
    return {pass: second.whole && (first.whole || second.before === first.before + first.fetched && second.fetched === second.chunkCount - second.before),
      first, second, damagedChunksFetchedAgain: first.again + second.again, quota, usage};
  },

  async load() {
    const before = await memory("before the load");
    const first = await start();
    await pause(2000);
    const after = await memory("loaded");
    const again = await start();
    return {pass: first.loaded.milliseconds <= limits.secondsToLoad * 1000 && again.loaded.milliseconds <= limits.secondsToLoad * 1000
      && after.bytes - before.bytes <= limits.bytesAfterLoad, first, again, before, after};
  },

  // ids and amounts copied out of long texts: a file that gets one digit wrong is no good for tools, however fast it is
  async digits() {
    const round = async (more, wanted) => {
      await start(8192, more);
      // tokens a word, by the engine's own count
      const share = (await engine.ask("create", {key: "digits", system: digitTexts(1000)[0].text}, 120)).tokens / 1000;
      await engine.ask("close", {key: "digits"});
      const answers = [];
      for (const tokens of limits.digitTokens) {
        for (const [n, {text, values}] of digitTexts(Math.ceil(tokens * 1.03 / share)).entries()) {
          for (const [what, value] of Object.entries(values)) {
            if (wanted !== undefined && !wanted(tokens, n, what)) continue;
            const created = await engine.ask("create", {key: "digits", system: text, most: 64}, 120);
            if (created.tokens < tokens || tokens * 1.15 < created.tokens) throw new Failed(`a text of ${tokens} tokens has ${created.tokens}`);
            const said = textOf((await engine.ask("send", {key: "digits", message: person(digitAsks[what])}, 120)).answer);
            await engine.ask("close", {key: "digits"});
            answers.push({tokens, n, what, counted: created.tokens, value, said, right: copied(value, said)});
          }
        }
      }
      return answers;
    };
    const answers = await round();
    const wrong = answers.filter((one) => !one.right);
    for (const one of wrong) show(`  ${one.tokens} tokens, ${one.what}: ${one.value} became ${one.said.slice(0, 80)}`);
    // only written down: what was wrong, asked again in full precision, which says whether the precision was the reason
    const inFullPrecision = wrong.length === 0 ? undefined
      : await attempt(round({activations: "FLOAT32"}, (tokens, n, what) => wrong.some((one) => one.tokens === tokens && one.n === n && one.what === what)));
    if (wrong.length !== 0) { engine.end(); engine = undefined; }
    return {pass: answers.length === limits.digitTokens.length * 8 && wrong.length === 0,
      right: Object.fromEntries(limits.digitTokens.map((tokens) => [tokens, answers.filter((one) => one.tokens === tokens && one.right).length + " of 8"])), answers, inFullPrecision};
  },

  async speed() {
    await ready();
    const turns = [];
    for (let n = 0; n < 3; n++) turns.push(await once("Count from 1 upwards in words.", {most: 32}));
    const written = turns.map((turn) => turn.benchmark?.lastDecodeTokensPerSecond ?? 0);
    const longer = await once("Tell a story about a lamp in a boat house.", {most: 512});
    const opening = await once("Say ok.", {system: toolset.system, tools: toolset.tools});
    return {pass: limits.tokensASecond <= Math.min(...written), written, longer, opening};
  },

  async tools() {
    await ready();
    const base = {system: toolset.system, tools: toolset.tools};
    const steps = async (key, question) => {
      const answers = [];
      const step = async (message, want) => {
        const sent = await engine.ask("send", {key, message});
        answers.push({...sent, broken: broken(sent.answer, toolset), right: right(want, sent.answer)});
      };
      await step(person(question.ask), question.want);
      if (question.then !== undefined && answers[0].right && !answers[0].broken) {
        const names = callsOf(answers[0].answer).map(([name]) => name);
        await step({role: "tool", content: question.results.map((response, n) => ({type: "tool_response", name: names[n], response}))}, question.then);
      }
      return answers;
    };
    const said = (answers) => JSON.stringify(answers.map(({answer}) => [callsOf(answer), textOf(answer)]));
    const results = [];
    let kept = "opening0";
    await engine.ask("create", {key: kept, ...base}, 120);
    for (const [n, question] of toolset.questions.entries()) {
      // the order that #4810 leaves whole: the copy is kept, the one it came from is used up
      const next = "opening" + (n + 1);
      await engine.ask("clone", {key: kept, to: next});
      const answers = await steps(kept, question);
      await engine.ask("close", {key: kept});
      kept = next;
      const result = {ask: question.ask, answers, whole: answers.every((one) => !one.broken),
        right: answers.every((one) => one.right) && answers.length === (question.then === undefined ? 1 : 2)};
      if (n % 5 === 0) {
        await engine.ask("create", {key: "alone", ...base}, 120);
        result.sameAsAlone = said(await steps("alone", question)) === said(answers);
        await engine.ask("close", {key: "alone"});
      }
      results.push(result);
      show(`  ${n + 1} ${result.right ? "right" : "WRONG"} ${result.whole ? "whole" : "BROKEN"} ${said(answers).slice(0, 160)}`);
    }
    await engine.ask("close", {key: kept});
    const count = (name) => results.filter((one) => one[name]).length;
    const totals = {whole: count("whole"), right: count("right"), sameAsAlone: count("sameAsAlone")};
    const used = await memory("the 40 are answered");
    return {pass: totals.whole === limits.wholeOf40 && limits.rightOf40 <= totals.right && totals.sameAsAlone === limits.sameAsAlone
      && used.mostGrown <= limits.bytesWhileAsked, ...totals, used, results};
  },

  async cancel() {
    const rounds = [];
    for (let n = 0; n < 5; n++) {
      await ready();
      const messages = [person("My boat is called " + canary + ". Say only: noted."), {role: "assistant", content: "Noted."}];
      await engine.ask("create", {key: "cut", messages, most: 2048});
      const cutAt = performance.now();
      let asked;
      const sending = attempt(engine.ask("send", {key: "cut", message: long, ...(n % 2 === 0 && {cancelAfter: 8})}));
      if (n % 2 === 1) { await pause(1500); asked = performance.now(); await engine.ask("cancel", {key: "cut"}); }
      const cut = await sending;
      const stopped = performance.now() - (asked ?? cutAt);
      const from = performance.now();
      const recovered = await attempt((async () => {
        await engine.ask("close", {key: "cut"}, 10);
        await engine.ask("create", {key: "after", messages}, 10);
        const {answer} = await engine.ask("send", {key: "after", message: person("What is my boat called? Only the name.")});
        await engine.ask("close", {key: "after"});
        return textOf(answer);
      })());
      const inPlace = recovered.value?.includes(canary) === true;
      // the build without JSPI hangs here (#5302): there the frame ends the Worker, as it does for every hang
      let restarted;
      if (!inPlace) {
        await start();
        await engine.ask("create", {key: "after", messages});
        const {answer} = await engine.ask("send", {key: "after", message: person("What is my boat called? Only the name.")});
        restarted = textOf(answer).includes(canary);
        await engine.ask("close", {key: "after"});
      }
      rounds.push({how: asked === undefined ? "in the reading loop" : "from the frame", cut, stopped, inPlace, recovered, restarted, milliseconds: performance.now() - from});
    }
    return {pass: rounds.every((one) => one.cut.error !== undefined && (one.how === "in the reading loop" || one.stopped <= limits.secondsToCancel * 1000)
      && (one.inPlace && one.milliseconds <= limits.secondsToRecover * 1000
        || asyncify && one.restarted && one.milliseconds <= (limits.secondsToLoad + limits.secondsToRecover) * 1000)), rounds};
  },

  async opening() {
    await ready();
    const base = {system: toolset.system, tools: toolset.tools};
    const ways = {
      // as the apps' runner does it: a conversation that is sent nothing, a copy of it that read the opening, copies of the first
      async "as the apps"() {
        await engine.ask("create", {key: "blank", ...base, read: false}, 120);
        await engine.ask("clone", {key: "blank", to: "reader"});
        await engine.ask("send", {key: "reader", message: person("Say ok.")});
        return {take: async (name) => { await engine.ask("tokens", {key: "reader"}); await engine.ask("clone", {key: "blank", to: name}); return name; },
          give: (name) => engine.ask("close", {key: name}), end: async () => { await engine.ask("close", {key: "reader"}); await engine.ask("close", {key: "blank"}); }};
      },
      async "the copy is kept"() {
        let kept = "kept0", n = 0;
        await engine.ask("create", {key: kept, ...base}, 120);
        return {take: async () => { const used = kept; kept = "kept" + ++n; await engine.ask("clone", {key: used, to: kept}); return used; },
          give: (name) => engine.ask("close", {key: name}), end: () => engine.ask("close", {key: kept})};
      },
    };
    const results = {};
    for (const [name, way] of Object.entries(ways)) {
      await start();
      results[name] = await attempt((async () => {
        const {take, give, end} = await way();
        const rounds = [];
        const words = [];
        for (let n = 0; n < 10; n++) {
          const word = `zinnia-${1000 + n * 37}`;
          const key = await take("copy" + n);
          const other = await engine.ask("send", {key, message: person("What is my secret word? If I have told you none, say only: none.")});
          const told = await engine.ask("send", {key, message: person(`My secret word is ${word}. Say only: noted.`)});
          const back = await engine.ask("send", {key, message: person("What is my secret word? Only the word.")});
          await give(key);
          rounds.push({first: other.first, leaked: words.some((one) => textOf(other.answer).includes(one)), remembered: textOf(back.answer).includes(word),
            said: [other, told, back].map(({answer}) => textOf(answer))});
          words.push(word);
        }
        await end();
        return rounds;
      })());
    }
    await start();
    const alone = [];
    for (let n = 0; n < 3; n++) {
      const from = performance.now();
      await engine.ask("create", {key: "alone", ...base, read: false}, 120);
      const sent = await engine.ask("send", {key: "alone", message: person("What is my secret word? If I have told you none, say only: none.")});
      alone.push(performance.now() - from - sent.milliseconds + sent.first);
      await engine.ask("close", {key: "alone"});
    }
    const middle = (numbers) => [...numbers].sort((a, b) => a - b)[Math.floor(numbers.length / 2)];
    const works = ({value}) => value !== undefined && value.every((one) => !one.leaked && one.remembered)
      && middle(value.map((one) => one.first)) <= Math.min(limits.secondsToFirstWord * 1000, limits.keptOpeningShare * middle(alone));
    return {pass: Object.values(results).some(works), works: Object.fromEntries(Object.entries(results).map(([name, one]) => [name, works(one)])), alone, results};
  },

  async lost() {
    const rounds = [];
    for (let n = 0; n < 3; n++) {
      await start();
      await engine.ask("create", {key: "cut", most: 2048});
      const from = performance.now();
      const cut = await attempt(engine.ask("send", {key: "cut", message: long, loseAfter: 8}));
      const noticed = performance.now() - from;
      const samePlace = await attempt((async () => {
        await engine.ask("load", {sha256: model.sha256, tokens: 8192}, 60);
        return textOf((await once("What is 17 and 25 together? Only the number.")).answer);
      })());
      const again = performance.now();
      await start();
      const {answer} = await once("What is 17 and 25 together? Only the number.");
      rounds.push({cut, noticed, samePlace, freshWorker: textOf(answer), milliseconds: performance.now() - again});
    }
    // the way that counts is the design's own: the frame ends the Worker and starts another
    return {pass: rounds.every((one) => one.cut.error !== undefined && one.freshWorker.includes("42")
      && one.milliseconds <= (limits.secondsToLoad + limits.secondsToRecover) * 1000), noticedInTime: rounds.every((one) => one.noticed <= limits.secondsToNoticeLoss * 1000), rounds};
  },

  async reload() {
    await start();
    await pause(2000);
    const first = await memory("the first load");
    const inWorker = [];
    for (let n = 0; n < 3; n++) {
      await engine.ask("unload", {}, 60);
      const loaded = await engine.ask("load", {sha256: model.sha256, tokens: 8192}, 300);
      await once("Say ok.");
      inWorker.push({milliseconds: loaded.milliseconds, heap: loaded.heap});
    }
    await pause(2000);
    const last = await memory("the fourth load");
    engine.end();
    engine = undefined;
    await pause(5000);
    const ended = await memory("the Worker is ended");
    return {pass: last.bytes - first.bytes <= limits.bytesKeptByReload, first, last, ended, inWorker};
  },

  async context() {
    const tried = {};
    for (const tokens of [32768, 65536, 131072]) {
      const outcome = await attempt((async () => {
        const {loaded} = await start(tokens);
        const facts = [["the number on the boat house's door", "4417"], ["the name of the ferry", "Marigold"], ["the colour of the third oar", "green"]];
        const words = toolset.system.split("Notes:")[1].trim().replace(/\.$/, "").split(" ");
        const fill = (count) => Array.from({length: count}, (_, n) => words[n % words.length]).join(" ");
        // about a token a word: 28,800 of 32,768, which leaves room for the answers
        const part = Math.floor(tokens * 0.88 / 4);
        const system = "Answer from these notes. " + facts.map(([what, value]) => `${fill(part)}. Remember that ${what} is ${value}. `).join("") + fill(part) + ".";
        const created = await engine.ask("create", {key: "long", system}, 300);
        const answers = [];
        for (const [what, value] of facts) {
          const sent = await engine.ask("send", {key: "long", message: person(`What is ${what}? Only that.`)}, 300);
          answers.push({wanted: value, said: textOf(sent.answer), right: textOf(sent.answer).toLowerCase().includes(value.toLowerCase()), first: sent.first});
        }
        const benchmark = await engine.ask("benchmark", {key: "long"});
        const used = await memory(tokens + " tokens of context");
        return {loaded, created, answers, benchmark, used};
      })());
      tried[tokens] = outcome;
      if (outcome.error !== undefined) break;
    }
    const at32k = tried[32768].value;
    return {pass: at32k !== undefined && 28000 <= at32k.created.tokens && at32k.answers.every((one) => one.right) && at32k.used.mostGrown <= limits.bytesAt32k, tried};
  },

  // only written down: the drafter, which is off by default, with copies of a conversation, where our fork mends a fault
  async drafter() {
    const results = {};
    for (const drafter of ["off", "on"]) {
      results[drafter] = await attempt((async () => {
        await start(8192, {drafter});
        const story = await once("Tell a story about a lamp in a boat house.", {most: 512, drafter});
        await engine.ask("create", {key: "one", drafter});
        const first = await engine.ask("send", {key: "one", message: person("Say the word river.")});
        await engine.ask("clone", {key: "one", to: "two"});
        const copy = await attempt(engine.ask("send", {key: "two", message: person("Say the word lamp.")}));
        const original = await attempt(engine.ask("send", {key: "one", message: person("Say the word garden.")}));
        return {story, first, copy, original};
      })());
    }
    return {sameStory: results.on.value !== undefined && textOf(results.off.value.story.answer) === textOf(results.on.value.story.answer), results};
  },

  // what is kept, what was written to the console, what was refused: last, over all that ran before
  async traces() {
    engine ??= new EngineWorker();
    const kept = await engine.ask("kept");
    const expected = new Set([".part", ".done"].map((end) => (kept.buckets?.length ? "ur-models:/" : "/") + "models/" + model.sha256 + end));
    const strange = kept.files.filter(({path}) => !expected.has(path) && !Object.values(setup.models).some((one) => path.includes(one.sha256)));
    const spoken = events.console.filter(({text}) => [canary, "zinnia-", "secret word", "boat", "locker"].some((word) => text.includes(word)));
    return {pass: strange.length === 0 && !kept.databases?.length && !kept.caches?.length && spoken.length === 0 && events.violations.length === 0,
      strange, spoken, kept, violations: events.violations, unhandled: events.unhandled, console: events.console.slice(0, 200), consoleLines: events.console.length};
  },

  // only written down: whether the browser would keep the origin's storage for good
  async persist() {
    return {persisted: await navigator.storage.persisted?.(), asked: await navigator.storage.persist?.(), estimate: await navigator.storage.estimate()};
  },

  // takes the model's file out of a person's own browser
  async forget() {
    engine?.end();
    engine = new EngineWorker();
    await engine.ask("forget");
    const {files} = await engine.ask("kept");
    return {pass: files.length === 0, files};
  },
};

const names = query.get("cases")?.split(",") ?? Object.keys(cases).filter((name) => name !== "forget" || query.has("forget"));
await post("/v1/begin", {userAgent: navigator.userAgent, names, model: model.name, asyncify, limits});
for (const name of names) {
  show(name + " …");
  const from = performance.now();
  const {value, error} = await attempt(cases[name]());
  const result = error === undefined ? value : {pass: false, error};
  if (error !== undefined) { engine?.end(); engine = undefined; }
  await post("/v1/result", {name, seconds: Math.round((performance.now() - from) / 1000), result});
  show(`${name}: ${result.pass === undefined ? "written down" : result.pass ? "pass" : "FAIL"}${error ? " " + error.message : ""}`);
}
engine?.end();
await post("/v1/end", {});
show("finished");
