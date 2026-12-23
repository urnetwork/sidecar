//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !linux && !darwin && !windows

// A system this release reads no open files or owners on: a file is rewritten only once it has been left alone
// (ScrubStoreSettings.QuietInterval).

package sidecar

import "os"

// How many names a file has, and whether it is this account's own: not read here.
func scrubStoreFileOwner(home *os.Root, name string, info os.FileInfo) (links uint64, owned bool) {
	return 1, true
}

// Nothing to do here.
func scrubStoreSyncFolder(home *os.Root, folder string) {
}

// Whether another program has the file at name open: unknown here.
func scrubStoreOpenElsewhere(name string) (held bool, known bool) {
	return false, false
}
