//go:build sidecar_http || sidecar_page

// Argon2id's cost on the browser's legs (§5.9): the sidecar_http leg the extension's Worker keeps, and the sidecar_page
// leg ur.io's page Worker builds from M13a (§18.10; owner decision 794), each js/wasm on one thread.

package sidecar

// OWASP's 19 MiB, t=2, p=1, §5.9's wasm cost, since js/wasm runs one thread and a page's Worker keeps within §18.4's
// working set.
func defaultSidecarPassCost() (memoryByteCount int64, iterationCount int, threadCount int) {
	return 19 * 1024 * 1024, 2, 1
}
