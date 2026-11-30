//go:build !sidecar_http && !sidecar_page

// Argon2id's cost on the legs that run off the browser's one wasm thread (§5.9).

package sidecar

// RFC 9106 §4's 64 MiB, t=3, p=4. An sdk mobile host lowers it to OWASP's 19 MiB, t=2, p=1 as it adjusts its other
// settings (§18.4).
func defaultSidecarPassCost() (memoryByteCount int64, iterationCount int, threadCount int) {
	return 64 * 1024 * 1024, 3, 4
}
