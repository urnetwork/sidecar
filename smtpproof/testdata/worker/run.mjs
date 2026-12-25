// Runs smtpproofworker in Node as ur.io's worker.js does: a MessagePort on the global, one request at a time. Node runs
// V8, Chrome's engine, and stands in for a browser.
//
//   node run.mjs wasm_exec.js program.wasm request...
//
// Each request is a file. Its answer goes to the file of the same name with .answer, and a line of JSON says how long it
// took and what the program's memory has grown to.
import { readFileSync, writeFileSync } from "node:fs"
import { MessageChannel } from "node:worker_threads"
import vm from "node:vm"

const [wasmExecPath, programPath, ...requestPaths] = process.argv.slice(2)
vm.runInThisContext(readFileSync(wasmExecPath, "utf8"), { filename: wasmExecPath })

const { port1: here, port2: there } = new MessageChannel()
globalThis.urnetworkSidecarPort = there
const go = new globalThis.Go()
const { instance } = await WebAssembly.instantiate(readFileSync(programPath), go.importObject)
go.run(instance).then(() => { console.error("the program ended"); process.exit(1) })

for (const path of requestPaths) {
	const request = new Uint8Array(readFileSync(path)).buffer
	const start = performance.now()
	const answer = await new Promise((resolve) => {
		here.once("message", resolve)
		here.postMessage(request, [request])
	})
	const milliseconds = performance.now() - start
	writeFileSync(path + ".answer", new Uint8Array(answer))
	console.log(JSON.stringify({ milliseconds, memoryByteCount: instance.exports.mem.buffer.byteLength }))
}
process.exit(0)
