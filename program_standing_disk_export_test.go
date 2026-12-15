//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A fault on one registered approval's outcome. The requester uses the native
// store, with a fresh backend object on each reopen of the same private directory.

package sidecar

import (
	"bytes"
	"sync"
	"testing"
)

// Remember only ciphertext for comparison after the writer and its instance close.
type standingDiskOutcome struct {
	directory string
	stateLock sync.Mutex
	prefix    []byte
	torn      []byte
	reopens   int
}

// The requester's keys are synthetic. The ledger, state and signed writer identity are sealed on disk.
func NewStandingDiskRestartForTest(t *testing.T, network Id) *StandingRestartForTest {
	t.Helper()
	disk := &standingDiskOutcome{directory: t.TempDir()}
	backend, err := NewSidecarOsBackend(disk.directory)
	if err != nil {
		t.Fatal(err)
	}
	return &StandingRestartForTest{
		backend: &standingOutcomeBackend{SidecarStoreBackend: backend, disk: disk},
		keys:    newFakeKeyStore(), network: network,
	}
}

// An append to an existing approval, after its original file has the complete reservation.
func (self *standingDiskOutcome) interrupt(backend SidecarStoreBackend, path string, failure error) (SidecarStoreBackendAppendFile, bool, error) {
	file, created, err := backend.OpenAppend(path)
	if err != nil {
		return nil, false, err
	}
	if created {
		file.Close()
		return nil, false, ErrSidecarStoreAbsent
	}
	return &standingTornAppend{
		SidecarStoreBackendAppendFile: file, disk: self, backend: backend, path: path, failure: failure,
	}, false, nil
}

// Forward the keychain's own sealed bytes except the very last byte of the record.
type standingTornAppend struct {
	SidecarStoreBackendAppendFile
	disk    *standingDiskOutcome
	backend SidecarStoreBackend
	path    string
	failure error
}

// Sync the incomplete frame before returning a short write with the injected fault.
// A different storage error cannot satisfy the test's exact interruption check.
func (self *standingTornAppend) Write(p []byte) (int, error) {
	disk := self.disk
	disk.stateLock.Lock()
	defer disk.stateLock.Unlock()
	if disk.torn != nil || !standingWholeFrame(p) {
		return 0, ErrSidecarStoreFailed
	}
	size, err := self.Size()
	if err != nil || size <= 0 || size > StoreLogRecordMaxByteCount {
		return 0, ErrSidecarStoreFailed
	}
	prefix, err := readBackendFile(self.backend, self.path, int(size))
	if err != nil || int64(len(prefix)) != size || !bytes.HasPrefix(prefix, []byte(storeLogMagic)) {
		return 0, ErrSidecarStoreFailed
	}
	part := p[:len(p)-1]
	n, err := self.SidecarStoreBackendAppendFile.Write(part)
	if err != nil || n != len(part) {
		return n, ErrSidecarStoreFailed
	}
	if err := self.Sync(); err != nil {
		return n, err
	}
	disk.prefix, disk.torn = prefix, bytes.Clone(part)
	return n, self.failure
}

// This append contains exactly one complete frame under the existing log header.
func standingWholeFrame(p []byte) bool {
	length := len(p) - storeLogFrameByteCount
	return storeLogSealedMinByteCount <= length && length <= StoreLogRecordMaxByteCount+storeLogSealedMinByteCount &&
		bytes.Equal(p[:storeLogFrameByteCount], storeLogFrame(length))
}

// Check the durable bytes through a fresh backend before the next instance can touch the ledger.
// First require the exact torn append. After reconciliation require a single replacement frame
// immediately after the unchanged reservation. The new keychain authenticates the full log.
func (self *standingDiskOutcome) reopen(t *testing.T, path string) SidecarStoreBackend {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.prefix) == 0 || len(self.torn) == 0 || self.reopens >= 2 {
		t.Fatal("unexpected standing ledger reopen")
	}
	backend, err := NewSidecarOsBackend(self.directory)
	if err != nil {
		t.Fatal(err)
	}
	maxSize := len(self.prefix) + storeLogFrameByteCount + storeLogSealedMinByteCount + StoreLogRecordMaxByteCount
	raw, err := readBackendFile(backend, path, maxSize)
	if err != nil || !bytes.HasPrefix(raw, self.prefix) {
		t.Fatal("the original sealed approval changed")
	}
	tail := raw[len(self.prefix):]
	if self.reopens == 0 {
		if !bytes.Equal(tail, self.torn) || standingWholeFrame(tail) {
			t.Fatal("the failed outcome did not leave the exact incomplete frame")
		}
	} else if !standingWholeFrame(tail) || bytes.HasPrefix(tail, self.torn) {
		t.Fatal("recovery did not replace the torn tail with one fresh frame")
	}
	self.reopens++
	return backend
}
