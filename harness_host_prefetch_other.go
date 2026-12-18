//go:build (!linux || android) && !ios_extension && !sidecar_http

// Cache hints are confined to the enclave platform.
package sidecar

// Only the Linux enclave has the isolated build cache.
func harnessWarmBuildCache(root harnessJobRoot, settings HarnessHostSettings, shard byte, allowed func() bool) int64 {
	return 0
}
