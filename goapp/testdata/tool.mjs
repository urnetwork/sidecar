// The toolchain's wasm program, run once by Node's own WASI for the tests: the folder is all it sees, and it has no
// environment. It ends with the program's exit code.
//
//   node tool.mjs <go-tool.wasm> <folder> compile|link <arguments>
import { readFileSync } from 'node:fs';
import { WASI } from 'node:wasi';

const [file, folder, ...args] = process.argv.slice(2);
const wasi = new WASI({ version: 'preview1', args: ['go-tool', ...args], env: {}, preopens: { '/': folder }, returnOnExit: true });
// Node 22.23.3 crashes in the linker (signal 11) when wasm calls these functions directly, and not through one of ours
const { wasi_snapshot_preview1: direct } = wasi.getImportObject();
const calls = Object.fromEntries(Object.entries(direct).map(([name, call]) => [name, (...args) => call(...args)]));
const { instance } = await WebAssembly.instantiate(readFileSync(file), { wasi_snapshot_preview1: calls });
process.exitCode = wasi.start(instance);
if (process.env.TOOL_STATS) {
  console.error(JSON.stringify({ memoryBytes: instance.exports.memory.buffer.byteLength, ms: Math.round(performance.now()) }));
}
