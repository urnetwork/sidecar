//go:build ios_extension

// The forwarding extension's stand-in for the index a search keeps between its reads (evs_index_cache.go, on every other
// leg): the extension searches nothing, so it links no index code and holds no index in its memory.

package sidecar

// The extension's evs client keeps no index.
type evsIndexCache struct{}

// None: no search runs here.
func newEvsIndexCache(clock Clock) *evsIndexCache {
	return nil
}
