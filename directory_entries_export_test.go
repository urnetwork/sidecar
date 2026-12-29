//go:build !ios_extension && !sidecar_http

// Lets a test's directory client write its items as announce entries, for the tests of a directory that holds some: no
// daemon writes one, and readers, expiry and erasure still take them.

package sidecar

import "sync"

var directoryEntryClients sync.Map

func init() {
	directoryWritesEntries = func(client *DirectoryClient) bool {
		_, ok := directoryEntryClients.Load(client)
		return ok
	}
}

// Has client write entries, or its card and repo files again.
func DirectoryWriteEntries(client *DirectoryClient, entries bool) {
	if entries {
		directoryEntryClients.Store(client, true)
	} else {
		directoryEntryClients.Delete(client)
	}
}
