//go:build js || sidecar_http

// §5.9's Argon2id cost on wasm, which js/wasm's one thread and a Worker's working set call for (§18.4): the sidecar_http
// leg's default (settings_http.go), and on ur.io's sidecar_page leg, whose defaults are the apps' connect legs', what
// the page Worker, its host, applies to the settings it passes down, as an app's host adjusts its own (owner decision
// 794). A js build alone, or the sidecar_http leg's, carries it, so no other leg's files change.

package sidecar

// OWASP's 19 MiB, t=2, p=1.
func wasmSidecarPassCost() (memoryByteCount int64, iterationCount int, threadCount int) {
	return 19 * 1024 * 1024, 2, 1
}

// Sets the pass's cost to §5.9's wasm cost, for a browser host on a leg whose defaults are another platform's.
func (self *SidecarKeychainSettings) ApplyWasmPassCost() {
	self.PassMemoryByteCount, self.PassIterationCount, self.PassThreadCount = wasmSidecarPassCost()
}
