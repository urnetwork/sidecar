// A Go app's host for the tests: Node's own WASI, and the contract of the runtime we ship
// (cmd/gotoolchain/library/runtime/host_wasip1.go.txt). It never waits
// inside a call, as a web engine can't: between two calls of the file it is idle, and setTimeout brings the next one.
//
//   node host.mjs <file.wasm> [folder that the file sees as /]
//
// It ends with the file's exit code, or 90 when every goroutine waits for nothing. HOST_STATS=1 prints a line of
// numbers on stderr.
import { readFileSync } from 'node:fs';
import { WASI } from 'node:wasi';

class Exit extends Error {
  constructor(code) { super('exit ' + code); this.code = code; }
}

const [file, folder] = process.argv.slice(2);
const wasi = new WASI({ version: 'preview1', args: [file], env: {}, preopens: folder ? { '/': folder } : {} });
const imports = {
  wasi_snapshot_preview1: {
    ...wasi.wasiImport,
    proc_exit: (code) => { throw new Exit(code); },
    // a Go app that sleeps in here holds the engine, which the runtime's hook is there to prevent
    poll_oneoff: () => { throw new Error('the file waits inside poll_oneoff'); },
  },
  'ur.rt': { idle: (due) => { if (idled) throw new Error('idle called twice in one call'); idled = true; nextDue = due; } },
};

let idled = false;
let nextDue = -1n;
let calls = 0;
let longestCall = 0;
const { instance } = await WebAssembly.instantiate(readFileSync(file), imports);

function call(run) {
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
  if (!idled) throw new Error('the file returned without calling idle');
}

call(() => wasi.initialize(instance));
call(() => instance.exports.ur_start());
for (;;) {
  if (nextDue < 0n) {
    console.error('host: every goroutine waits, and no timer is set');
    process.exit(90);
  }
  await new Promise((resolve) => setTimeout(resolve, Math.min(Math.ceil(Number(nextDue) / 1e6), 2 ** 31 - 1)));
  call(() => instance.exports.ur_wake());
}
