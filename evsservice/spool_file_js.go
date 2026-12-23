//go:build js

package evsservice

// The most kept records' bytes an evacuation run spools by default: 32 MiB of the Worker's memory. What a run leaves
// waits for the next.
func defaultSpoolByteCount() int64 {
	return 32 * 1024 * 1024
}

// A new spool in memory: a browser's Worker has no directory for one.
func openSpoolFile(directory string) (spoolFile, error) {
	return &memorySpoolFile{}, nil
}
