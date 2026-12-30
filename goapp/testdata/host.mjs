// A Go app's host for the tests: Node's own WASI, and the contract of the runtime we ship
// (cmd/gotoolchain/library/runtime/host_wasip1.go.txt). It never waits
// inside a call, as a web engine can't: between two calls of the file it is idle, and setTimeout brings the next one.
//
//   node host.mjs <file.wasm> [folder that the file sees as /]
//
// It holds the app's end of the pipe (protocol/wire has its form) and answers the calls of files, information, one published
// name and public addresses, with files in memory, one visitor, whose answer it prints on stdout, and one web server that
// says which path was asked. A read of a file named never.txt and a dial of never.example are never answered, and a watch
// tells of one change and is then taken back. Of the forms of a path it knows /evs/ and ur:// alone, since those are the
// app's to read, and the tests of the app have them all. Paths under changed/ are written by somebody else between a read
// that is to write and the write.
//
// It ends with the file's exit code, or 90 when every goroutine waits for nothing. HOST_STATS=1 prints a line of
// numbers on stderr.
import { readFileSync } from 'node:fs';
import { WASI } from 'node:wasi';

// The bridge's error codes that it uses (protocol/wire/code.go), and the pipe's own frames.
const REFUSED = 1, NOT_FOUND = 2, CONFLICT = 3;
const CREDIT = 1, CLOSE = 2, OPEN = 3;
const FRAME_BYTES = 64 * 1024, CREDIT_BYTES = 64 * 1024;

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
  },
  'ur.pipe': {
    read: (pointer, byteCount) => {
      const content = reading.subarray(0, byteCount);
      new Uint8Array(instance.exports.memory.buffer, pointer, content.length).set(content);
      reading = reading.subarray(content.length);
      return content.length;
    },
    write: (pointer, byteCount) => receive(Buffer.from(new Uint8Array(instance.exports.memory.buffer, pointer, byteCount))),
  },
  'ur.device': { open: (id) => open(id, { info: deviceInfo, dial: deviceDial }) },
  'ur.evs': { open: (id) => open(id, { read: evsRead, list: evsList, write: evsWrite, remove: evsRemove, watch: evsWatch }) },
  'ur.tls': { open: (id) => open(id, { listen: tlsListen }) },
};

let idled = false;
let nextDue = -1n;
let calls = 0;
let longestCall = 0;
// what the ur_data that runs has to read
let reading = Buffer.alloc(0);
// the open streams by number, and the frames that the file hasn't been told of yet
const streams = new Map();
const frames = [];
let lastFileId = -1;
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

function send(id, content) {
  const head = Buffer.alloc(8);
  head.writeUInt32LE(id, 0);
  head.writeUInt32LE(content.length, 4);
  frames.push(head, content);
  wake();
}

function control(kind, id, value) {
  const content = Buffer.alloc(12);
  [kind, id, value].forEach((number, i) => content.writeUInt32LE(number, 4 * i));
  send(0, content);
}

// One stream of the pipe. The host has room for all that comes, and says so as it comes.
class Stream {
  constructor(id) {
    this.id = id;
    this.received = Buffer.alloc(0);
    this.fileCredit = CREDIT_BYTES;
    this.hostCredit = CREDIT_BYTES;
    this.fileEnded = false;
    this.hostEnded = false;
    // called for each part, and for the end or the close
    this.onContent = () => {};
    this.onEnd = () => {};
    streams.set(id, this);
  }

  write(content) {
    if (!streams.has(this.id)) return;
    if (this.hostCredit < content.length) throw new Error('the tests write no more than a stream has room for');
    this.hostCredit -= content.length;
    for (let at = 0; at < content.length; at += FRAME_BYTES) send(this.id, content.subarray(at, at + FRAME_BYTES));
  }

  message(head, content = Buffer.alloc(0)) {
    const headBytes = Buffer.from(JSON.stringify(head));
    const length = Buffer.alloc(4);
    length.writeUInt32LE(headBytes.length);
    this.write(Buffer.concat([length, headBytes, content]));
  }

  end() {
    if (!streams.has(this.id) || this.hostEnded) return;
    this.hostEnded = true;
    send(this.id, Buffer.alloc(0));
    if (this.fileEnded) streams.delete(this.id);
  }

  close(code) {
    if (streams.delete(this.id)) control(CLOSE, this.id, code);
  }

  // The first message that came, without its content, once all of its head is there.
  takeHead() {
    if (this.received.length < 4 || this.received.length < 4 + this.received.readUInt32LE(0)) return undefined;
    const end = 4 + this.received.readUInt32LE(0);
    const head = JSON.parse(this.received.subarray(4, end));
    this.received = this.received.subarray(end);
    return head;
  }
}

// The file opened a stream of an area: once its request is there, the call of that name has it.
function open(id, calls) {
  if (id % 2 !== 1 || id <= lastFileId) throw new Error('stream ' + id + ' is not a new one');
  lastFileId = id;
  const stream = new Stream(id);
  stream.onContent = () => {
    const request = stream.takeHead();
    if (!request) return;
    stream.onContent = () => {};
    calls[request.call](request.args, stream);
  };
}

function receive(content) {
  while (content.length) {
    const id = content.readUInt32LE(0);
    const byteCount = content.readUInt32LE(4);
    if (byteCount > FRAME_BYTES || content.length < 8 + byteCount) throw new Error('a frame that is not whole');
    const part = content.subarray(8, 8 + byteCount);
    content = content.subarray(8 + byteCount);
    if (id === 0) {
      const [kind, of, value] = [0, 4, 8].map((at) => part.readUInt32LE(at));
      const stream = streams.get(of);
      if (kind === CREDIT) {
        if (stream) stream.hostCredit += value;
      } else if (kind === CLOSE) {
        streams.delete(of);
        stream?.onEnd();
      } else throw new Error('a control frame of kind ' + kind);
      continue;
    }
    const stream = streams.get(id);
    if (!stream) continue;
    if (stream.fileEnded) throw new Error('bytes for stream ' + id + ' after its end');
    if (byteCount === 0) {
      stream.fileEnded = true;
      if (stream.hostEnded) streams.delete(id);
      stream.onEnd();
      continue;
    }
    stream.fileCredit -= byteCount;
    if (stream.fileCredit < 0) throw new Error('more bytes for stream ' + id + ' than it has room for');
    stream.received = Buffer.concat([stream.received, part]);
    stream.fileCredit += byteCount;
    control(CREDIT, id, byteCount);
    stream.onContent();
  }
}

// Answers a call, whole.
function answer(stream, code, result = {}, content) {
  stream.message(code ? { code } : { code, result }, content);
  stream.end();
}

function deviceInfo(args, stream) {
  answer(stream, 0, { name: 'bridge', sha256: '', device: 'desk', canListen: true });
}

function deviceDial(args, stream) {
  if (args.address === 'never.example:80') return;
  if (args.network !== 'tcp' || args.address !== 'example.com:80') return answer(stream, REFUSED);
  stream.message({ code: 0, result: { localAddress: '192.0.2.1:40000', remoteAddress: '192.0.2.7:80' } });
  stream.onContent = () => {
    const request = stream.received.toString();
    if (!request.endsWith('\r\n\r\n')) return;
    const body = 'asked for ' + request.split(' ')[1] + ' at ' + /^Host: (.*)$/m.exec(request)[1].trim();
    stream.write(Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: ' + body.length + '\r\nConnection: close\r\n\r\n' + body));
    stream.end();
  };
}

const files = new Map([['/evs/family/visits.csv', { version: 1, content: Buffer.from('day,who\nmonday,ada\ntuesday,ben\n') }]]);
const filePath = (args) => ((args.folder ? args.folder + '/' : '') + args.path).replace(/^ur:\/\//, '/evs/');

function evsRead(args, stream) {
  const path = filePath(args);
  const file = files.get(path);
  if (path.endsWith('never.txt')) return;
  if (path.startsWith('/evs/hidden/')) return answer(stream, NOT_FOUND);
  // in another turn than the call, as a store answers
  setImmediate(() => {
    if (!file && !args.toWrite) return answer(stream, NOT_FOUND);
    answer(stream, 0, { version: String(file?.version ?? ''), path }, args.noContent ? undefined : file?.content);
    if (args.toWrite && path.startsWith('changed/')) files.set(path, { version: (file?.version ?? 0) + 1, content: Buffer.from('theirs') });
  });
}

function evsWrite(args, stream) {
  // its content goes to the end of the file's direction
  const written = () => {
    const version = files.get(filePath(args))?.version;
    if ((args.version ?? '') !== String(version ?? '')) return answer(stream, CONFLICT);
    files.set(filePath(args), { version: (version ?? 0) + 1, content: stream.received });
    answer(stream, 0, { version: String((version ?? 0) + 1), path: filePath(args) });
  };
  if (stream.fileEnded) written();
  else stream.onEnd = written;
}

function evsRemove(args, stream) {
  answer(stream, files.delete(filePath(args)) ? 0 : NOT_FOUND);
}

function evsList(args, stream) {
  const folder = filePath(args) + '/';
  answer(stream, 0, { entries: [...files.keys()].filter((name) => name.startsWith(folder)).sort().map((name) => ({ name: name.slice(folder.length) })) });
}

function evsWatch(args, stream) {
  let askedCount = 0;
  const asked = () => {
    if (!stream.takeHead()) return;
    askedCount += 1;
    setTimeout(() => {
      if (askedCount === 1) stream.message({ events: [{ op: 'written', path: 'a.txt', version: String(Number(args.since) + 1), own: !args.skipOwn }] });
      else stream.close(REFUSED);
    }, 20);
  };
  stream.message({ code: 0, result: { folder: args.folder } });
  stream.onContent = asked;
  asked();
}

// The one visitor, on the host's first stream, whose request comes in two parts.
function tlsListen(args, listener) {
  listener.message({ code: 0, result: { url: 'https://notes.home.example', audience: args.audience ?? 'members' } });
  setTimeout(() => {
    control(OPEN, 2, listener.id);
    const visitor = new Stream(2);
    visitor.message({});
    let printed = false;
    visitor.onEnd = () => {
      if (!printed) process.stdout.write(visitor.received.toString().replaceAll('\r\n', '\n') + '\n');
      printed = true;
    };
    visitor.write(Buffer.from('GET /all HTTP/1.1\r\nHost: notes.home.exam'));
    setTimeout(() => visitor.write(Buffer.from('ple\r\nConnection: close\r\n\r\n')), 20);
  }, 20);
}

call(() => wasi.initialize(instance), true);
call(() => instance.exports.ur_start());
for (;;) {
  if (frames.length) {
    reading = Buffer.concat(frames.splice(0));
    call(() => instance.exports.ur_data(reading.length));
    if (reading.length) throw new Error('the file left ' + reading.length + ' bytes unread');
    continue;
  }
  if (nextDue < 0n && streams.size === 0) {
    console.error('host: every goroutine waits, and no timer is set');
    process.exit(90);
  }
  // until the timer is due or something comes on the pipe, whichever is first
  const due = await new Promise((resolve) => {
    const timer = nextDue < 0n ? null : setTimeout(resolve, Math.min(Math.ceil(Number(nextDue) / 1e6), 2 ** 31 - 1), true);
    wake = () => { clearTimeout(timer); resolve(false); };
  });
  wake = () => {};
  if (due) call(() => instance.exports.ur_wake());
}
