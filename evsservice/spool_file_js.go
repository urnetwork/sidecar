//go:build js

package evsservice

// The most kept records' bytes an evacuation run spools by default: 32 MiB of the browser's disk. What a run leaves
// waits for the next.
func defaultSpoolByteCount() int64 {
	return 32 * 1024 * 1024
}

// A new spool on the island's own disk: a browser's Worker has no directory for one.
func openSpoolFile(place spoolPlace) (spoolFile, error) {
	return openStoreSpoolFile(place.blobs)
}
