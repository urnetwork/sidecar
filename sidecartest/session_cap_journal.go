//go:build !ios_extension && !sidecar_http

// Bounded journal size support on the in-memory store for Community history.
package sidecartest

import (
	"math"
	"strings"
)

// Count the fake store's own files without allocating a listing.
func (self *fakeStoreDirectory) CountJournalBytes(directory string, batch int) (int64, error) {
	path, err := self.path(directory)
	if err != nil {
		return 0, err
	}
	prefix := path + "/"
	self.store.stateLock.Lock()
	defer self.store.stateLock.Unlock()
	var total int64
	for name, content := range self.store.pathContents {
		if strings.HasPrefix(name, prefix) {
			total += min(int64(len(content)), math.MaxInt64-total)
		}
	}
	return total, nil
}
