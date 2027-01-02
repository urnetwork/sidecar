// The trial, in the key origin's stand-in frame. It starts the engine Worker, runs the cases of README.md one after another
// and sends each result to its own origin, which writes it into the work folder's runs/. It touches no key: there is none here.
//
//   ?run=<name>            the folder of the results
//   &cases=policy,load,..  only these, in this order (all by default)
//   &file=general          the apps' file on Backend.GPU in place of the web's own
//   &activations=FLOAT32   in full precision, which is slower: only to see what a wrong digit comes from
//   &sampler=CPU           the next word is chosen by the processor and not on the graphics chip, which reads ahead of the last word
//   &build=asyncify        the build for browsers without JSPI
//   &cases=curve           memory and speed at 4K, 8K, 16K and 32K (&lengths=4096,.. for others), which no other run includes;
//                          &reads=7000 also reads a text of that many words at every length
//   &cases=rows            reading rows of a made-up table of 2.8 GB from the browser's storage; needs no model
//   &cases=layouts         the same for a word whose numbers lie in 35 or 42 tables, or side by side; needs no model
//   &cases=scores          the scores of given replies, beside those of another engine in <model file>.scores.json (&tokens=4096)
//   &cases=anew            whether a conversation that goes on has read what one reads that is opened anew with the same messages;
//                          &template=gemma-4 or qwen3.5 takes our template in place of the one in the model's file
//   &cases=checked         what it costs that the engine asks the chip after each step whether it refused anything; only an engine that asks
//   &cases=waiting         what each conversation costs that waits beside the running one (&lengths=8192,32768, &waiting=2 at most; &watch counts exactly)
//   &watch                 and count what the engine asks of WebGPU (gpu-watch.js), beside the case curve
//   &forget                and at the end, the model's file is taken out of the browser

import {copied, digitAsks, digitTexts} from "./digits.js";
import {broken, callsOf, holds, right, says, textOf} from "./judge.js";
import {limits, limitsButTime} from "./limits.js";

const query = new URLSearchParams(location.search);
const run = query.get("run") ?? "by-hand";
const asyncify = query.get("build") === "asyncify";
// npm's package, or another build of the engine that build.sh has put beside it
const engineName = query.get("engine") ?? "0.21.0";
const engineFolder = `/v1/engine/${engineName}/`;
const canary = "heliotrope-7731";
const setup = await (await fetch("/v1/setup")).json();
const toolset = await (await fetch("/v1/toolset.json")).json();
const model = setup.models[query.get("file") ?? "web"];

const events = {violations: [], console: [], unhandled: [], refused: []};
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
    if (event?.kind === "refused") { events.refused.push(event); this.refused ??= event; }
    if (event?.kind === "unhandled" || event?.kind === "fault") events.unhandled.push(event.text);
    const waiting = this.#waiting.get(id);
    if (waiting === undefined) return;
    this.#waiting.delete(id);
    waiting.done();
    if (error === undefined) waiting.resolve(result);
    else waiting.reject(Object.assign(new Failed(error.message), {code: error.code, name: error.name, inside: error.stack}));
  }

  // while a long text is read the engine says nothing: a conversation that begins with one may take as long as a load
  ask(op, args, quietSeconds = op === "create" && 20000 < (args.system?.length ?? 0) ? 300 : limits.quietSeconds) {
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
  if (query.has("watch")) await engine.ask("watch");
  const runtime = await engine.ask("runtime", {folder: engineFolder, sums: setup.sums[engineName], asyncify}, 120);
  const loaded = await engine.ask("load", {sha256: model.sha256, tokens, activations: query.get("activations") ?? undefined, sampler: query.get("sampler") ?? undefined, ...more}, 300);
  loadedTokens = tokens;
  return {runtime, loaded};
}

const ready = async (tokens = 8192) => { if (engine === undefined || loadedTokens !== tokens) await start(tokens); };
const memory = async (label) => (await post("/v1/memory", {label})).json();
const person = (text) => ({role: "user", content: text});
// {pass}, and for one that fails, whether time was all that was missing
const judged = (passes) => ({pass: passes(limits), ...(!passes(limits) && {missedByTimeAlone: passes(limitsButTime)})});
const attempt = async (promise) => { try { return {value: await promise}; } catch (error) { return {error: {message: error.message, code: error.code, name: error.name, inside: error.inside}}; } };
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
    const runtime = await engine.ask("runtime", {folder: engineFolder, sums: setup.sums[engineName], asyncify}, 120);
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
    // the engine loads a table whole where it can't read it by rows, and says so in the console alone
    const told = (words) => events.console.some(({text}) => text.includes(words));
    const tables = told("Keeping the embedder's weights in memory") ? "whole" : told("Reading the embedder's weights by rows") ? "by rows" : "not said";
    const judgement = judged((limits) => first.loaded.milliseconds <= limits.secondsToLoad * 1000 && again.loaded.milliseconds <= limits.secondsToLoad * 1000
      && after.bytes - before.bytes <= limits.bytesAfterLoad);
    if (first.loaded.ownJavaScript && tables === "whole") judgement.pass = false;
    return {...judgement, tables, first, again, before, after};
  },

  // ids and amounts copied out of long texts: a file that gets one digit wrong is no good for tools, however fast it is
  async digits() {
    const round = async (more, wanted) => {
      await start(8192, more);
      const answers = [];
      for (const tokens of limits.digitTokens) {
        // as many words as give tokens and 3 in a hundred more, by the engine's own count: a token isn't a word, and the values cost more
        let words = tokens;
        for (let n = 0; n < 2; n++) {
          const {tokens: counted} = await engine.ask("create", {key: "digits", system: digitTexts(words)[0].text}, 120);
          await engine.ask("close", {key: "digits"});
          words += Math.ceil((tokens * 1.03 - counted) * words / counted);
        }
        for (const [n, {text, values}] of digitTexts(words).entries()) {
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
    return {...judged((limits) => limits.tokensASecond <= Math.min(...written)), written, longer, opening};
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
      // the copy is kept, the one it came from is used up: whole with Gemma in Google's engine (#4810), but a running state such as
      // Qwen's is shared there, and the copy goes on from what the used one said; our fork gives each its own
      const next = "opening" + (n + 1);
      await engine.ask("clone", {key: kept, to: next});
      const answers = await steps(kept, question);
      await engine.ask("close", {key: kept});
      kept = next;
      const result = {ask: question.ask, answers, whole: answers.every((one) => !one.broken),
        right: answers.every((one) => one.right) && answers.length === (question.then === undefined ? 1 : 2)};
      if (n % 5 === 0) {
        await engine.ask("create", {key: "alone", ...base}, 120);
        const alone = await steps("alone", question);
        result.sameAsAlone = said(alone) === said(answers);
        if (!result.sameAsAlone) result.alone = said(alone);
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
      const inPlace = recovered.value !== undefined && holds(recovered.value, canary);
      // the build without JSPI hangs here (#5302): there the frame ends the Worker, as it does for every hang
      let restarted;
      if (!inPlace) {
        await start();
        await engine.ask("create", {key: "after", messages});
        const {answer} = await engine.ask("send", {key: "after", message: person("What is my boat called? Only the name.")});
        restarted = holds(textOf(answer), canary);
        await engine.ask("close", {key: "after"});
      }
      rounds.push({how: asked === undefined ? "in the reading loop" : "from the frame", cut, stopped, inPlace, recovered, restarted, milliseconds: performance.now() - from});
    }
    // a pass doesn't say that nothing hung
    const hung = rounds.filter((one) => !one.inPlace).length;
    if (0 < hung) show(`  the engine hung after ${hung} of ${rounds.length} cancels, and its Worker was ended`);
    return {hung, ...judged((limits) => rounds.every((one) => one.cut.error !== undefined && (one.how === "in the reading loop" || one.stopped <= limits.secondsToCancel * 1000)
      && (one.inPlace && one.milliseconds <= limits.secondsToRecover * 1000
        || asyncify && one.restarted && one.milliseconds <= (limits.secondsToLoad + limits.secondsToRecover) * 1000))), rounds};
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
          rounds.push({first: other.first, leaked: words.some((one) => holds(textOf(other.answer), one)), remembered: holds(textOf(back.answer), word),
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
    const works = ({value}, limits) => value !== undefined && value.every((one) => !one.leaked && one.remembered)
      && middle(value.map((one) => one.first)) <= Math.min(limits.secondsToFirstWord * 1000, limits.keptOpeningShare * middle(alone));
    return {...judged((limits) => Object.values(results).some((one) => works(one, limits))), works: Object.fromEntries(Object.entries(results).map(([name, one]) => [name, works(one, limits)])), alone, results};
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
    return {...judged((limits) => rounds.every((one) => one.cut.error !== undefined && one.freshWorker.includes("42")
      && one.milliseconds <= (limits.secondsToLoad + limits.secondsToRecover) * 1000)), noticedInTime: rounds.every((one) => one.noticed <= limits.secondsToNoticeLoss * 1000), rounds};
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
          answers.push({wanted: value, said: textOf(sent.answer), right: says(textOf(sent.answer), value), first: sent.first});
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
    const base = {system: toolset.system, tools: toolset.tools};
    const questions = toolset.questions.filter((_, n) => n % 4 === 0);
    const words = ({answer}) => JSON.stringify([textOf(answer), callsOf(answer)]);
    // without copies: every answer in a conversation of its own, the three modes in turns, twice, so that a busy minute hits all
    const alone = [];
    for (const drafter of ["off", "on", "adaptive", "adaptive", "on", "off"]) {
      const result = await attempt((async () => {
        const before = await memory(`before the drafter ${drafter}`);
        const {loaded} = await start(8192, {drafter});
        const story = await once("Tell a story about a lamp in a boat house.", {most: 512, drafter});
        const tools = [];
        for (const {ask, want} of questions) {
          const sent = await once(ask, {...base, drafter});
          tools.push({ask, ...sent, right: right(want, sent.answer), broken: broken(sent.answer, toolset)});
        }
        const after = await memory(`the drafter ${drafter}`);
        return {loaded, story, tools, grown: after.bytes - before.bytes, mostGrown: after.mostGrown, macLoad: after.load};
      })());
      alone.push({drafter, ...result});
      show(`  ${drafter}: ${result.error?.message ?? `${result.value.story.benchmark?.lastDecodeTokensPerSecond.toFixed(1)} tokens a second in the story`}`);
    }
    // the first of the two rounds without a drafter is what the others are compared with, the second round of them too
    const plain = alone[0].value;
    const same = plain && alone.slice(1).map(({drafter, value}) => ({drafter, story: value && words(value.story) === words(plain.story),
      tools: value?.tools.filter((one, n) => words(one) === words(plain.tools[n])).length, of: questions.length}));
    // with copies of a kept opening: #5301 is an error of its own by chance, #4641 is memory that grows with each request
    const copies = {};
    for (const drafter of ["off", "on"]) {
      const requests = [], rounds = [];
      const ended = await attempt((async () => {
        await start(8192, {drafter});
        let kept = "kept0";
        await engine.ask("create", {key: kept, ...base, drafter}, 120);
        rounds.push({requests: 0, bytes: (await memory("copies, drafter " + drafter)).bytes, ...await engine.ask("heap")});
        for (let n = 1; n <= limits.drafterCopies; n++) {
          const used = kept;
          kept = "kept" + n;
          const {value, error} = await attempt((async () => {
            await engine.ask("clone", {key: used, to: kept});
            const sent = await engine.ask("send", {key: used, message: person(questions[n % questions.length].ask)});
            await engine.ask("close", {key: used});
            return sent;
          })());
          requests.push({n, said: value && words(value), stats: value?.answer.stats, error});
          if (error !== undefined) {
            show(`  request ${n} with the drafter ${drafter}: ${error.message.slice(0, 200)}`);
            // an engine that failed is measured no further, but a new opening in it tells whether the fault stays
            kept = "again" + n;
            await engine.ask("create", {key: kept, ...base, drafter}, 120);
          }
          if (n % 10 === 0) rounds.push({requests: n, bytes: (await memory("copies, drafter " + drafter)).bytes, ...await engine.ask("heap")});
        }
      })());
      copies[drafter] = {failedAt: requests.filter((one) => one.error !== undefined).map(({n}) => n), rounds, requests, error: ended.error};
    }
    const sameWithCopies = copies.on.requests.filter((one, n) => one.said !== undefined && one.said === copies.off.requests[n]?.said).length;
    return {same, sameWithCopies, copies, alone};
  },

  // only written down, and only where it is asked for by name: memory and speed for each length of context, right after loading,
  // after a short text and with the context nearly full, so that it shows whether the length asked for or the text read costs them
  async curve() {
    const words = toolset.system.split("Notes:")[1].trim().replace(/\.$/, "").split(" ");
    const fill = (count) => Array.from({length: count}, (_, n) => words[n % words.length]).join(" ") + ".";
    // a text of the same number of words at every length: slower in a longer context means that the engine pays for the room, not the text
    const reads = Number(query.get("reads") ?? 0);
    const lengths = [];
    for (const tokens of (query.get("lengths") ?? "4096,8192,16384,32768").split(",").map(Number)) {
      engine?.end();
      engine = undefined;
      await pause(3000);
      const before = await memory(`before ${tokens}`);
      const at = async (label) => { await pause(1000); const {bytes, together, mostGrown, processes, load} = await memory(`${tokens} ${label}`); return {grown: bytes - before.bytes, ...(together && before.together && {grownTogether: together - before.together}), mostGrown, processes, load, ...await engine.ask("heap"), ...(query.has("watch") && {watched: await engine.ask("watched")})}; };
      const outcome = await attempt((async () => {
        const {loaded} = await start(tokens);
        const afterLoad = await at("loaded");
        const empty = [];
        for (let n = 0; n < 2; n++) empty.push((await once("Count from 1 upwards in words.", {most: 128})).benchmark);
        const afterShort = await at("a short question");
        const thousand = (await once("Count from 1 upwards in words.", {system: fill(900), most: 128})).benchmark;
        const afterThousand = await at("a text of about 1,000 tokens");
        const same = reads === 0 ? undefined : (await once("Count from 1 upwards in words.", {system: fill(reads), most: 128})).benchmark;
        const full = (await once("Count from 1 upwards in words.", {system: fill(Math.floor(tokens * 0.86)), most: 128})).benchmark;
        const afterFull = await at("nearly full");
        const story = (await once("Tell a story about a lamp in a boat house.", {most: 512})).benchmark;
        return {loaded, afterLoad, empty, afterShort, thousand, afterThousand, same, full, afterFull, story};
      })());
      lengths.push({tokens, ...outcome});
      show(`  ${tokens}: ${outcome.error?.message ?? [outcome.value.afterLoad, outcome.value.afterThousand, outcome.value.afterFull].map(({grown}) => (grown / 1024 ** 3).toFixed(2)).join(", ") + " GiB"}`);
      if (outcome.error !== undefined) { engine?.end(); engine = undefined; }
    }
    return {activations: query.get("activations") ?? "the engine's own choice", lengths};
  },

  // only written down, by name alone, and without the engine: reading rows of a table that stays in the browser's storage, with
  // the file in the system's cache and right after it was taken out of it
  async rows() {
    engine?.end();
    engine = undefined;
    const start = () => {
      const worker = new Worker("/v1/rows-worker.js");
      return {end: () => worker.terminate(), ask: (op, args) => new Promise((resolve, reject) => {
        worker.onmessage = ({data}) => data.error === undefined ? resolve(data.result) : reject(new Failed(`${op}: ${data.error}`));
        worker.onerror = (event) => reject(new Failed(event.message));
        worker.postMessage({op, args});
      })};
    };
    const evict = async (look = false) => (await post("/v1/evict", {look})).json();
    const one = start(), others = [];
    // a piece of 1,024 rows, shared out: from the question to the last worker's answer
    const shared = async (workers, count) => {
      const times = [];
      for (let n = 0; n < count; n++) {
        const places = new Set();
        while (places.size < 1024) places.add(Math.floor(Math.random() * 262144));
        const all = Array.from(places).sort((a, b) => a - b), size = Math.ceil(all.length / workers.length);
        const from = performance.now();
        await Promise.all(workers.map((worker, k) => worker.ask("rows", {places: all.slice(k * size, (k + 1) * size)})));
        times.push(performance.now() - from);
      }
      times.sort((a, b) => a - b);
      return {count, mean: times.reduce((sum, time) => sum + time, 0) / count, median: times[Math.floor(count / 2)], most: times.at(-1)};
    };
    try {
      const written = await one.ask("write");
      show(`  written in ${(written.milliseconds / 1000).toFixed(1)} s`);
      const result = {written, opened: await one.ask("open"), cold: {}, warm: {}};
      const measures = {
        single: () => one.ask("single", {count: 4000}),
        singleBetweenWords: () => one.ask("single", {count: 300, wait: 16}),
        pieceInOrder: () => one.ask("piece", {count: 20, ordered: true}),
        pieceAsItComes: () => one.ask("piece", {count: 20, ordered: false}),
        pieceByBlobs: () => one.ask("blobs", {count: 20}),
      };
      if (result.opened.mode === "read-only") {
        while (others.length < 16) { const another = start(); others.push(another); await another.ask("open"); }
        for (const count of [1, 4, 8, 16]) measures["pieceBy" + count + "Workers"] = () => shared(others.slice(0, count), 20);
      }
      // cold: each measurement starts right after the file left the system's cache. Warm: the whole file is in it.
      for (const [name, measure] of Object.entries(measures)) { const evicted = await evict(); result.cold[name] = {evicted, ...await measure()}; }
      await one.ask("warm");
      result.warmCache = await evict(true);
      for (const [name, measure] of Object.entries(measures)) result.warm[name] = await measure();
      for (const kind of ["cold", "warm"]) show(`  ${kind}: ` + Object.entries(result[kind]).map(([name, {mean}]) => `${name} ${mean.toFixed(3)} ms`).join(", "));
      return result;
    } finally {
      for (const another of others) { await attempt(another.ask("leave")); another.end(); }
      await attempt(one.ask("remove"));
      one.end();
    }
  },

  // only written down, by name alone, and without the engine: what a word's numbers cost when they lie in many tables, as Gemma's
  // do, and when they lie side by side. A piece has 1,024 words, and a text 400 different ones or so among them.
  async layouts() {
    engine?.end();
    engine = undefined;
    const start = () => {
      const worker = new Worker("/v1/rows-worker.js");
      return {end: () => worker.terminate(), ask: (op, args) => new Promise((resolve, reject) => {
        worker.onmessage = ({data}) => data.error === undefined ? resolve(data.result) : reject(new Failed(`${op}: ${data.error}`));
        worker.onerror = (event) => reject(new Failed(event.message));
        worker.postMessage({op, args});
      })};
    };
    const layouts = {"E2B, 35 tables": {tables: 35, width: 128}, "E4B, 42 tables": {tables: 42, width: 64},
      "E2B, side by side": {tables: 1, width: 35 * (128 + 4)}, "E4B, side by side": {tables: 1, width: 42 * (64 + 4)}};
    const some = (count) => { const places = new Set(); while (places.size < count) places.add(Math.floor(Math.random() * 262144)); return Array.from(places); };
    const middle = (all) => { const sorted = all.slice().sort((a, b) => a - b); return {count: sorted.length, median: sorted[sorted.length >> 1], most: sorted.at(-1), mean: sorted.reduce((sum, one) => sum + one, 0) / sorted.length}; };
    const one = start(), others = [];
    try {
      const result = {written: await one.ask("write"), opened: await one.ask("open"), cold: {}, warm: {}};
      while (others.length < 8) { const another = start(); others.push(another); await another.ask("open"); }
      const evict = async () => (await post("/v1/evict", {look: false})).json();
      for (const kind of ["cold", "warm"]) {
        if (kind === "warm") await one.ask("warm");
        for (const [name, {tables, width}] of Object.entries(layouts)) {
          const into = result[kind][name] = {}, evicted = [];
          const before = async () => { if (kind === "cold") evicted.push((await evict()).after); };
          // one word at a time, with the time of a written word between
          await before();
          const words = [];
          for (let n = 0; n < 60; n++) {
            await new Promise((resolve) => setTimeout(resolve, 16));
            words.push((await one.ask("layout", {places: some(1), first: 0, tables, width, gap: 0})).milliseconds);
          }
          into.word = middle(words);
          for (const count of [400, 1024]) for (const [workers, gap] of [[1, 0], [1, 16384], [1, 131072], [8, 16384]]) {
            if (workers > tables) continue;
            const times = [];
            let last;
            for (let n = 0; n < 3; n++) {
              await before();
              const places = some(count), share = Math.ceil(tables / workers), from = performance.now();
              const parts = await Promise.all(others.slice(0, workers).map((worker, k) => worker.ask("layout",
                {places, first: k * share, tables: Math.max(0, Math.min(share, tables - k * share)), width, gap})));
              times.push(performance.now() - from);
              last = parts.reduce((sum, part) => ({reads: sum.reads + part.reads, read: sum.read + part.read}), {reads: 0, read: 0});
            }
            into[`${count} words, ${workers} worker${workers > 1 ? "s" : ""}, gaps to ${gap}`] = {...middle(times), ...last};
          }
          into.evicted = Math.max(0, ...evicted);
          show(`  ${kind}, ${name}: ` + Object.entries(into).filter(([, one]) => one.median !== undefined).map(([what, one]) => `${what} ${one.median.toFixed(2)} ms`).join("; "));
        }
      }
      return result;
    } finally {
      for (const another of others) { await attempt(another.ask("leave")); another.end(); }
      await attempt(one.ask("remove"));
      one.end();
    }
  },

  // only by name: the chip has no memory for the copy of a conversation that has to wait. The engine doesn't notice, so what it says then
  // is written down and is no verdict. The rule for a page: a refusal that nobody caught ends the Worker, and the messages are read again.
  async nomemory() {
    await start();
    const messages = [person("My boat is called " + canary + ". Say only: noted."), {role: "assistant", content: "Noted."}];
    const question = person("What is my boat called? Only the name.");
    const ask = async (key) => {
      const {answer, settled, doubtful = false} = await engine.ask("send", {key, message: question});
      return {said: textOf(answer), right: holds(textOf(answer), canary), settled, doubtful};
    };
    await engine.ask("create", {key: "waits", messages});
    const before = await ask("waits");
    await engine.ask("starve", {atLeast: 1 << 20});
    const from = performance.now();
    const beside = await attempt((async () => {
      await engine.ask("create", {key: "other", messages: [person("My cat is called Tilde. Say only: noted."), {role: "assistant", content: "Noted."}]});
      const {answer, settled, doubtful = false} = await engine.ask("send", {key: "other", message: person("What is my cat called? Only the name.")});
      return {said: textOf(answer), settled, doubtful};
    })());
    const back = await attempt(ask("waits"));
    const refused = engine.refused, starved = await engine.ask("starved");
    await start();
    await engine.ask("create", {key: "again", messages});
    const again = await ask("again");
    // doubt that was there before the answer, or came with it, has to be known when the answer is given out. An engine that asks the chip by
    // itself gives an error instead, and then the device tells nobody else
    const told = [beside, back].some(({error}) => error?.code === "DATA_LOSS");
    const known = told || beside.value?.doubtful || back.value?.doubtful || false;
    return {pass: before.right && !before.doubtful && 0 < starved.count && (told || refused !== undefined) && known && again.right && !again.doubtful, known, told, starved, before, refused, beside, back, again, milliseconds: performance.now() - from};
  },

  // only by name: a conversation that goes on has read what one reads that is opened anew with the same messages, by the number of tokens, and
  // says the same. A model ends its answer with a token of its own, and what its template has behind that is no word of the model's: a
  // template that writes it only where it sees the answer leaves it out of a conversation that goes on.
  async anew() {
    await ready();
    const name = query.get("template"), template = name === null ? undefined : setup.templates[name];
    if (name !== null && template === undefined) throw new Failed("no template " + name);
    const tool = {type: "function", function: {name: "weather", description: "Says the weather of a town.", parameters: {type: "object", properties: {town: {type: "string"}}, required: ["town"]}}};
    const base = {system: "You are a helpful assistant. Answer in one short sentence.", tools: [tool], most: 64, template: template?.text};
    const turns = [person("What is the capital of France?"), person("And of Italy?"), person("What is the weather there? Use the tool."),
      {role: "tool", content: [{type: "tool_response", name: "weather", response: "{\"sky\": \"clear\", \"degrees\": 21}"}]}, person("Thank you. Say goodbye.")];
    const history = [], steps = [];
    const asked = async (key, message) => {
      const {answer} = await engine.ask("send", {key, message});
      return {answer, tokens: (await engine.ask("tokens", {key})).tokens};
    };
    await engine.ask("create", {key: "kept", ...base});
    for (const turn of turns) {
      // a template that renders a message alone has to be told what it follows
      const message = {...turn, ...(history.at(-1)?.role === "assistant" && {after_answer: true})};
      await engine.ask("create", {key: "anew", ...base, ...(history.length !== 0 && {messages: history})});
      const kept = await asked("kept", message), anew = await asked("anew", message);
      await engine.ask("close", {key: "anew"});
      const said = [kept, anew].map(({answer}) => JSON.stringify([textOf(answer), callsOf(answer)]));
      steps.push({role: turn.role, kept: kept.tokens, anew: anew.tokens, said: said[0], ...(said[0] !== said[1] && {saidAnew: said[1]}), finish: kept.answer.finish_reason});
      show(`  ${kept.tokens} and ${anew.tokens} tokens, ${said[0] === said[1] ? "the same words" : "OTHER WORDS"}`);
      history.push(turn, {role: "assistant", content: textOf(kept.answer), ...(kept.answer.tool_calls?.length && {tool_calls: kept.answer.tool_calls})});
    }
    await engine.ask("close", {key: "kept"});
    return {pass: steps.every(({kept, anew, saidAnew}) => kept === anew && saidAnew === undefined), template: template === undefined ? "the file's own" : {name, sha256: template.sha256}, steps};
  },

  // only by name, for an engine that asks the chip after each step whether it refused any of it: how long a word takes with the answer from
  // the GPU's process, and with one that the Worker gives at once. In turns, so that what else the Mac does meets both.
  async checked() {
    await start();
    await once("Count from 1 upwards in words.", {most: 128});
    const runs = [];
    for (let n = 0; n < 24; n++) {
      const here = [1, 2].includes(n % 4);
      await engine.ask("answerScopes", {here});
      const {load} = await (await post("/v1/next", {})).json();
      const {answer, chunks, benchmark} = await once("Count from 1 upwards in words.", {most: 256});
      const {asked} = await engine.ask("answerScopes", {here: false});
      if (asked === 0) throw new Failed("this build of the engine doesn't ask the chip");
      runs.push({here, load, milliseconds: 1000 / benchmark.lastDecodeTokensPerSecond, chunks, asked, said: textOf(answer)});
    }
    const middle = (here) => { const all = runs.filter((one) => one.here === here).map(({milliseconds}) => milliseconds).sort((a, b) => a - b); return (all[5] + all[6]) / 2; };
    const asked = middle(false), unasked = middle(true);
    show(`  a word takes ${asked.toFixed(2)} ms, ${unasked.toFixed(2)} ms without the way to the GPU's process`);
    return {pass: runs.every(({said}) => said === runs[0].said), asked, unasked, costs: asked - unasked, runs: runs.map(({said, ...one}) => one), said: runs[0].said.slice(0, 300)};
  },

  // only by name, for our engine whose conversations take turns: two are answered at the same time, each keeps its own word, a person's goes
  // first, and once the chip refused anything no answer is given out as whole, no tool call at all, and nothing more is answered. How long
  // two of one network and two of different ones take is only written down: the engine clears its cache between different networks.
  async turns() {
    const tides = "Tilde", other = {Tilde: canary, [canary]: tides};
    const messages = (word) => [person("My secret word is " + word + ". Say only: noted."), {role: "assistant", content: "Noted."}];
    const question = person("Say my secret word. Then write the numbers from one to thirty in words, one on each line.");
    await start(8192, {turns: {maxOpenAnswers: 2}});
    const both = async (name, groups, priorities = [0, 0]) => {
      const words = [canary, tides], keys = words.map((_, n) => name + n), from = performance.now();
      for (const n of [0, 1]) await engine.ask("create", {key: keys[n], messages: messages(words[n]), most: 160, group: groups[n], priority: priorities[n]});
      const asked = performance.now();
      const answers = await Promise.all(keys.map((key) => engine.ask("send", {key, message: question})));
      const result = {made: asked - from, milliseconds: performance.now() - asked, answers: answers.map(({answer, first, chunks, reading, milliseconds, settled, longestPause}, n) => ({
        right: holds(textOf(answer.content ? answer : {content: ""}), words[n]) && !textOf(answer).includes(other[words[n]]), first, chunks, reading, milliseconds, settled, longestPause, said: textOf(answer).slice(0, 300)}))};
      for (const key of keys) await engine.ask("close", {key});
      result.together = Math.max(...result.answers.map(({first}) => first)) < Math.min(...result.answers.map(({milliseconds}) => milliseconds));
      return result;
    };
    const apart = await both("apart", [1, 2]), same = await both("same", [3, 3]), again = await both("again", [1, 2]);
    const first = await both("person", [1, 2], [0, 1]);  // the second one's answer is a person's
    const personFirst = first.answers[1].milliseconds < first.answers[0].milliseconds;
    // the chip has no memory for the copy of the one that waits
    const tool = {type: "function", function: {name: "note", description: "Writes a note down.", parameters: {type: "object", properties: {text: {type: "string"}}, required: ["text"]}}};
    await engine.ask("create", {key: "calls", tools: [tool], group: 1});
    await engine.ask("create", {key: "talks", messages: messages(tides), group: 2});
    await engine.ask("starve", {atLeast: 1 << 20});
    const refusals = await Promise.all([
      attempt(engine.ask("send", {key: "calls", message: person("Note down with the tool: buy milk.")})),
      attempt(engine.ask("send", {key: "talks", message: question})),
    ]);
    const later = await attempt(engine.ask("send", {key: "talks", message: question}));
    const starved = await engine.ask("starved");
    const refused = 0 < starved.count && [...refusals, later].every(({error}) => error?.code === "DATA_LOSS");
    engine.end();
    engine = undefined;
    const pairs = [apart, same, again, first];
    return {pass: pairs.every(({answers, together}) => together && answers.every(({right}) => right)) && personFirst && refused,
      personFirst, refused, starved, apart, same, again, first, refusals: [...refusals, later].map(({value, error}) => error ?? {said: textOf(value.answer), calls: value.answer.tool_calls.length})};
  },

  // only by name: a conversation goes on, and can be copied again, after a copy of it is gone. tools does it the other way round, it keeps
  // the copy and uses up the original.
  async recopied() {
    await ready();
    await engine.ask("create", {key: "original", system: `My secret word is ${canary}.`, most: 32});
    await engine.ask("clone", {key: "original", to: "copy"});
    await engine.ask("close", {key: "copy"});
    const again = await attempt(engine.ask("clone", {key: "original", to: "second"}));
    const answers = {};
    for (const key of ["original", ...(again.error ? [] : ["second"])]) {
      const {value, error} = await attempt(engine.ask("send", {key, message: person("What is my secret word? Only the word.")}));
      answers[key] = {error, said: value && textOf(value.answer), right: value !== undefined && holds(textOf(value.answer), canary)};
    }
    return {pass: !again.error && answers.original.right && answers.second.right, again: again.error, answers};
  },

  // only written down, and only where it is asked for by name: what each conversation costs that waits beside the one that runs, all with
  // their context nearly full, and how long going back to one takes. Each has a word of its own that no other may say. kept.js makes the
  // number of conversations of it that a browser may keep.
  async waiting() {
    const words = toolset.system.split("Notes:")[1].trim().replace(/\.$/, "").split(" ");
    const fill = (count) => Array.from({length: count}, (_, n) => words[n % words.length]).join(" ") + ".";
    const secrets = Array.from({length: Number(query.get("waiting") ?? 2) + 1}, (_, n) => `zinnia-${1000 + n * 37}`);
    const lengths = [];
    for (const tokens of (query.get("lengths") ?? "8192,32768").split(",").map(Number)) {
      engine?.end();
      engine = undefined;
      await pause(3000);
      const before = await memory(`before ${tokens}`);
      const rounds = [], back = [];
      const asked = async (n) => {
        const sent = await engine.ask("send", {key: "agent" + n, message: person("What is my secret word? Only the word.")}, 300);
        const said = textOf(sent.answer);
        return {n, first: sent.first, said, own: holds(said, secrets[n]), others: secrets.some((one, m) => m !== n && holds(said, one))};
      };
      const outcome = await attempt((async () => {
        const {loaded} = await start(tokens);
        for (const [n, secret] of secrets.entries()) {
          const created = await engine.ask("create", {key: "agent" + n, system: `My secret word is ${secret}. ${fill(Math.floor(tokens * 0.86))}`, most: 32}, 300);
          const answer = await asked(n);
          await pause(1000);
          const {bytes, together, mostGrown, load} = await memory(`${tokens}, ${n} waiting`);
          rounds.push({waiting: n, tokens: created.tokens, read: created.milliseconds, answer, bytes: bytes - before.bytes,
            ...(together && before.together && {together: together - before.together}), mostGrown, load, ...await engine.ask("heap"), alive: (await engine.ask("watched")).aliveBytes});
          show(`  ${tokens}, ${n} waiting: ${((rounds[n].together ?? rounds[n].bytes) / 1024 ** 3).toFixed(2)} GiB, ${answer.own ? "its own word" : "NOT its word"}`);
        }
        // back to each one: the first question pays for the change, the second one doesn't
        for (let round = 0; round < 2; round++) for (let n = 0; n < secrets.length; n++) back.push({changed: await asked(n), stayed: await asked(n)});
        return {loaded};
      })());
      const said = [...rounds.map(({answer}) => answer), ...back.flatMap(({changed, stayed}) => [changed, stayed])];
      const whole = outcome.error === undefined && said.every((one) => one.own && !one.others);
      lengths.push({tokens, rounds, back, whole, ...outcome});
      show(`  ${tokens}: ` + (outcome.error?.message.slice(0, 200) ?? (whole ? "each knows its own word and no other" : "A WORD IS LOST OR ANOTHER'S")));
      if (outcome.error !== undefined) { engine?.end(); engine = undefined; }
    }
    return {lengths};
  },

  // only where it is asked for by name: the scores of given replies beside those that our engine gave them on a Mac's graphics chip.
  // They show a build that computes other numbers, which an answer in words can hide. A weight that is lost puts them off by 1 and
  // more, the order in which 16 bits are added up by some hundredths.
  async scores() {
    if (!model.scores) throw new Error("no scores of another engine lie beside this model's file");
    await start(Number(query.get("tokens") ?? 4096));
    const texts = [];
    for (const {name, prompt, reply, scores} of model.scores) {
      const {value, error} = await attempt(engine.ask("scores", {prompt, reply}, 300));
      const gaps = value?.scores.map((score, n) => Math.abs(score - scores[n]));
      texts.push({name, error, tokens: [value?.scores.length, scores.length], most: gaps && Math.max(...gaps), mean: gaps && gaps.reduce((sum, gap) => sum + gap, 0) / gaps.length, scores: value?.scores});
      show(`  ${name}: ` + (error ? error.message.slice(0, 200) : `${gaps.length} of ${scores.length} scores, off by ${Math.max(...gaps).toFixed(3)} at most`));
    }
    return {pass: texts.every(({most, tokens: [ours, theirs]}) => ours === theirs && most <= 0.1), texts};
  },

  // what is kept, what was written to the console, what was refused: last, over all that ran before
  async traces() {
    engine ??= new EngineWorker();
    const kept = await engine.ask("kept");
    const expected = new Set([".part", ".done"].map((end) => (kept.buckets?.length ? "ur-models:/" : "/") + "models/" + model.sha256 + end));
    const strange = kept.files.filter(({path}) => !expected.has(path) && !Object.values(setup.models).some((one) => path.includes(one.sha256)));
    const spoken = events.console.filter(({text}) => [canary, "zinnia-", "secret word", "boat", "locker"].some((word) => holds(text, word)));
    return {pass: strange.length === 0 && !kept.databases?.length && !kept.caches?.length && spoken.length === 0 && events.violations.length === 0,
      strange, spoken, kept, violations: events.violations, unhandled: events.unhandled, console: events.console.slice(0, 1500), consoleLines: events.console.length};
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

const names = query.get("cases")?.split(",") ?? Object.keys(cases).filter((name) => !["curve", "waiting", "rows", "layouts", "scores", "recopied", "nomemory", "turns", "checked", "anew"].includes(name) && (name !== "forget" || query.has("forget")));
await post("/v1/begin", {userAgent: navigator.userAgent, names, model: model.name, engine: engineName, asyncify, limits});
for (const name of names) {
  // another engine has the graphics chip: this one goes, and the case waits
  for (let waited = 0; (await (await post("/v1/next", {waited})).json()).busy; waited = 5000) {
    if (waited === 0) { engine?.end(); engine = undefined; show("waiting for the graphics chip"); }
    await pause(5000);
  }
  show(name + " …");
  const from = performance.now();
  const refusedBefore = events.refused.length;
  const {value, error} = await attempt(cases[name]());
  const result = error === undefined ? value : {pass: false, error};
  // whatever a case found: once the chip has refused something, no answer of that engine counts, before or after
  const refused = events.refused.slice(refusedBefore);
  if (refused.length !== 0 && !["nomemory", "turns"].includes(name)) Object.assign(result, {pass: false, missedByTimeAlone: false, refused: {count: refused.length, first: refused.slice(0, 5)}});
  if (error !== undefined) { engine?.end(); engine = undefined; }
  await post("/v1/result", {name, seconds: Math.round((performance.now() - from) / 1000), result});
  show(`${name}: ${result.pass === undefined ? "written down" : result.pass ? "pass" : result.missedByTimeAlone ? "missed by time alone" : "FAIL"}${error ? " " + error.message : ""}`);
}
engine?.end();
await post("/v1/end", {});
show("finished");
