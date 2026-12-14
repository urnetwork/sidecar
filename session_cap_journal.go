//go:build !ios_extension && !sidecar_http

// Community caps need the on-disk size of record files across all logs. A full SidecarStore.List
// builds a slice of every pending name and the sealed store builds another copy of that slice.
package sidecar

import (
	"errors"
	"math"
	"strings"
)

// Optional for stores. A backend without a bounded count holds Community history until it can be counted.
type sessionJournalCounter interface {
	CountJournalBytes(directory string, batch int) (int64, error)
}

// Resolve the directory with the ordinary sealed-store checks before counting ciphertext sizes.
func (self *sealedStore) CountJournalBytes(directory string, batch int) (int64, error) {
	keychain, path, err := self.resolve(directory)
	if err != nil {
		return 0, err
	}
	if err := keychain.requireOpen(); err != nil {
		return 0, err
	}
	counter, ok := self.instance.backend.(sessionJournalCounter)
	if !ok || batch <= 0 {
		return 0, errors.New("session caps: bounded journal count unavailable")
	}
	self.instance.touch()
	return counter.CountJournalBytes(networkFilePath(*self.networkId, path), batch)
}

// The backing map already owns the paths. Read only sizes and retain no names.
func (self *memoryStoreBackend) CountJournalBytes(directory string, batch int) (int64, error) {
	prefix := directory + "/"
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var total int64
	for path, content := range self.pathContents {
		if strings.HasPrefix(path, prefix) {
			total += min(int64(len(content)), math.MaxInt64-total)
		}
	}
	return total, nil
}
