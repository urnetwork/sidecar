// A Go app's host for the tests: Node's own WASI, and the contract of the runtime we ship
// (cmd/gotoolchain/library/runtime/host_wasip1.go.txt). It never waits
// inside a call, as a web engine can't: between two calls of the file it is idle, and setTimeout brings the next one.
//
//   node host.mjs <file.wasm> [folder that the file sees as /]
//
// It answers the bridge's calls of files, information and one published name (ur/ has the form), with files in memory and
// one visitor, whose answer it prints on stdout. A read of a file named never.txt is never answered.
//
// It ends with the file's exit code, or 90 when every goroutine waits for nothing. HOST_STATS=1 prints a line of
// numbers on stderr.
import { readFileSync } from 'node:fs';
import { WASI } from 'node:wasi';

// The bridge's error codes that it uses (ur/ur.go).
const NOT_FOUND = 2, CONFLICT = 3, CLOSED = 8, FAILED = 9;

class Exit extends Error {
  constructor(code) { super('exit ' + code); this.code = code; }
}

const [file, folder] = process.argv.slice(2);
const wasi = new WASI({ version: 'preview1', args: [file], env: {}, preopens: folder ? { '/': folder } : {} });
// through functions of ours, for the reason in tool.mjs
const wasiCalls = Object.fromEntries(Object.entries(wasi.wasiImport).map(([name, call]) => [name, (...args) => call(...args)]));
const imports = {
  wasi_snapshot_preview1: {
    ...wasiCalls,
    proc_exit: (code) => { throw new Exit(code); },
    // a Go app that sleeps in here holds the engine, which the runtime's hook is there to prevent
    poll_oneoff: () => { throw new Error('the file waits inside poll_oneoff'); },
  },
  'ur.rt': {
    idle: (due) => { if (idled) throw new Error('idle called twice in one call'); idled = true; nextDue = due; },
    take: (id, pointer, byteCount) => {
      if (taking?.id !== id) throw new Error('took an answer that is not there');
      const content = taking.content.subarray(0, byteCount);
      new Uint8Array(instance.exports.memory.buffer, pointer, content.length).set(content);
      taking = null;
      return content.length;
    },
  },
  'ur.app': { info: bridge(appInfo), cancel: bridge(appCancel) },
  'ur.evs': { read: bridge(evsRead), list: bridge(evsList), write: bridge(evsWrite), remove: bridge(evsRemove) },
  'ur.tls': { listen: bridge(tlsListen), accept: bridge(tlsAccept), read: bridge(tlsRead), write: bridge(tlsWrite), close: bridge(tlsClose) },
};

let idled = false;
let nextDue = -1n;
let calls = 0;
let longestCall = 0;
let taking = null;
// calls that wait, by id, and the answers that the file hasn't been told of yet
const open = new Set();
const answers = [];
let wake = () => {};

const { instance } = await WebAssembly.instantiate(readFileSync(file), imports);

function call(run, mayNotIdle) {
  idled = false;
  const start = performance.now();
  try {
    run();
  } catch (err) {
    if (!(err instanceof Exit)) throw err;
    if (process.env.HOST_STATS) {
      console.error(JSON.stringify({ calls, longestCallMs: Math.round(longestCall), memoryBytes: instance.exports.memory.buffer.byteLength }));
    }
    process.exit(err.code);
  }
  calls += 1;
  longestCall = Math.max(longestCall, performance.now() - start);
  if (!idled && !mayNotIdle) throw new Error('the file returned without calling idle');
}

// An import of the bridge: reads the request, returns at once, and hands the call to run with a way to answer it once.
function bridge(run) {
  return (id, pointer, byteCount) => {
    if (id === 0 || open.has(id)) throw new Error('a call with an id that waits: ' + id);
    open.add(id);
    const request = Buffer.from(new Uint8Array(instance.exports.memory.buffer, pointer, byteCount));
    const headByteCount = request.readUInt32LE(0);
    const head = JSON.parse(request.subarray(4, 4 + headByteCount));
    if (head.call !== id) throw new Error('a request names call ' + head.call + ' and is ' + id);
    run(head.args, request.subarray(4 + headByteCount), (code, answer = {}, content = Buffer.alloc(0)) => {
      if (!open.delete(id)) return;
      const answerHead = Buffer.from(JSON.stringify(answer));
      const length = Buffer.alloc(4);
      length.writeUInt32LE(answerHead.length);
      answers.push({ id, code, content: Buffer.concat([length, answerHead, content]) });
      wake();
    }, id);
  };
}

function appInfo(args, content, answer) {
  answer(0, { name: 'bridge', sha256: '', device: 'desk', canListen: true, bridgeVersion: 1 });
}

const neverAnswered = new Map();

function appCancel(args, content, answer) {
  neverAnswered.get(args.canceled)?.(FAILED);
  answer(0);
}

const files = new Map();
const filePath = (args) => (args.folder ? args.folder + '/' : '') + args.path;

function evsRead(args, content, answer, id) {
  const file = files.get(filePath(args));
  if (filePath(args).endsWith('never.txt')) neverAnswered.set(id, answer);
  // in another turn than the call, as a store answers
  else setImmediate(() => (file ? answer(0, { version: String(file.version) }, file.content) : answer(NOT_FOUND)));
}

function evsWrite(args, content, answer) {
  const version = files.get(filePath(args))?.version;
  if ((args.version ?? '') !== String(version ?? '')) return answer(CONFLICT);
  files.set(filePath(args), { version: (version ?? 0) + 1, content });
  answer(0, { version: String((version ?? 0) + 1) });
}

function evsRemove(args, content, answer) {
  answer(files.delete(filePath(args)) ? 0 : NOT_FOUND);
}

function evsList(args, content, answer) {
  const folder = filePath(args) + '/';
  answer(0, { entries: [...files.keys()].filter((name) => name.startsWith(folder)).sort().map((name) => ({ name: name.slice(folder.length) })) });
}

// The one name, id 1, and its one visitor, id 2, whose request comes in two parts.
const visitor = { parts: ['GET /all HTTP/1.1\r\nHost: notes.home.exam', 'ple\r\nConnection: close\r\n\r\n'], received: [], accepted: false, closed: false };
let acceptWaits = null;
let readWaits = null;

function tlsListen(args, content, answer) {
  answer(0, { listener: 1, url: 'https://notes.home.example', audience: args.audience ?? 'members' });
}

function tlsAccept(args, content, answer) {
  if (visitor.accepted) acceptWaits = answer;
  else setTimeout(() => answer(0, { id: 2 }), 20);
  visitor.accepted = true;
}

function tlsRead(args, content, answer) {
  const part = visitor.parts.shift();
  if (part === undefined) readWaits = answer;
  else setTimeout(() => answer(0, {}, Buffer.from(part)), 20);
}

function tlsWrite(args, content, answer) {
  visitor.received.push(content);
  answer(0);
}

function tlsClose(args, content, answer) {
  answer(0);
  if (args.id === 1) return acceptWaits?.(CLOSED);
  readWaits?.(CLOSED);
  if (!visitor.closed) process.stdout.write(Buffer.concat(visitor.received).toString().replaceAll('\r\n', '\n') + '\n');
  visitor.closed = true;
}

call(() => wasi.initialize(instance), true);
call(() => instance.exports.ur_start());
for (;;) {
  const answer = answers.shift();
  if (answer) {
    taking = answer;
    call(() => instance.exports.ur_done(answer.id, answer.code, answer.content.length));
    taking = null;
    continue;
  }
  if (nextDue < 0n && open.size === 0) {
    console.error('host: every goroutine waits, and no timer is set');
    process.exit(90);
  }
  // until the timer is due or an answer comes, whichever is first
  const due = await new Promise((resolve) => {
    const timer = nextDue < 0n ? null : setTimeout(resolve, Math.min(Math.ceil(Number(nextDue) / 1e6), 2 ** 31 - 1), true);
    wake = () => { clearTimeout(timer); resolve(false); };
  });
  wake = () => {};
  if (due) call(() => instance.exports.ur_wake());
}
