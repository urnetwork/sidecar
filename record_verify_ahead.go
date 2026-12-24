// The header signatures of a stream's coming entries, checked on several goroutines while the sync takes the entries
// in order (RECORD.md section 5.5's step 2). Two signatures are nearly all of what an entry costs to read, and which
// entry is checked first changes nothing about either.
//
// A check here says one thing: that an entry's Signed verifies under the identity key its writer has in the state the
// sync reads. The sync still judges every entry itself, in the stream's order, and takes that answer only for the same
// bytes under the key it judges by. For anything else, a refusal included, it checks the signature itself. So an entry
// is refused at its own place in the stream, with the error and the alarm it always had.

package sidecar

import (
	"bytes"
	"sync"
	"sync/atomic"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// entries a block holds for each check at once: a sync that stops at an entry wastes at most two blocks
	recordSignatureBlockEntryCount = 16
	// an entry past this is left to the sync, so a block never reads a large inline body a second time
	recordSignatureEntryMaxByteCount = 64 * 1024
)

// One entry's Signed that verified, and the key it verified under; nil where it was not checked or did not pass.
type recordCheckedSignature struct {
	signedBytes []byte
	key         []byte
}

// Whether signedBytes are the bytes that verified, under key.
func (self *recordCheckedSignature) covers(signedBytes []byte, key []byte) bool {
	return self != nil && 0 < len(key) && bytes.Equal(self.key, key) && bytes.Equal(self.signedBytes, signedBytes)
}

// The checks of one stream's versions, a block ahead of the one goroutine that asks of. close ends them before the
// versions close.
type recordSignatures struct {
	auth       RecordAuthView
	checkCount int

	blocks chan map[*RecordStreamEntry]*recordCheckedSignature
	stop   chan struct{}
	ended  chan struct{}

	// the block of the entry last asked for
	block map[*RecordStreamEntry]*recordCheckedSignature
}

// Starts checking the entries of versions past afterVersion, checkCount at once; nil, which answers nothing, where
// one core or one entry leaves nothing to gain.
func newRecordSignatures(auth RecordAuthView, checkCount int, versions []*RecordStreamVersion, afterVersion uint64) *recordSignatures {
	entries := []*RecordStreamEntry{}
	for _, version := range versions {
		if afterVersion < version.Version {
			entries = append(entries, version.Entries...)
		}
	}
	if checkCount < 2 || len(entries) < 2 {
		return nil
	}
	signatures := &recordSignatures{
		auth:       auth,
		checkCount: checkCount,
		blocks:     make(chan map[*RecordStreamEntry]*recordCheckedSignature),
		stop:       make(chan struct{}),
		ended:      make(chan struct{}),
	}
	go signatures.run(entries)
	return signatures
}

// Checks entries a block at a time, holding each block until the sync has come to it.
func (self *recordSignatures) run(entries []*RecordStreamEntry) {
	defer close(self.ended)
	defer close(self.blocks)
	for 0 < len(entries) {
		count := min(recordSignatureBlockEntryCount*self.checkCount, len(entries))
		block := self.check(entries[:count])
		entries = entries[count:]
		select {
		case self.blocks <- block:
		case <-self.stop:
			return
		}
	}
}

// One block's checks, checkCount at once, ended early by a stop.
func (self *recordSignatures) check(entries []*RecordStreamEntry) map[*RecordStreamEntry]*recordCheckedSignature {
	checked := make([]*recordCheckedSignature, len(entries))
	var next atomic.Int64
	var checks sync.WaitGroup
	for range min(self.checkCount, len(entries)) {
		checks.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if len(entries) <= i {
					return
				}
				select {
				case <-self.stop:
					return
				default:
				}
				checked[i] = self.checkEntry(entries[i])
			}
		})
	}
	checks.Wait()
	block := make(map[*RecordStreamEntry]*recordCheckedSignature, len(entries))
	for i, entry := range entries {
		block[entry] = checked[i]
	}
	return block
}

// One entry's signature under its writer's key in the state now. Every failure is the sync's to find and to name.
func (self *recordSignatures) checkEntry(entry *RecordStreamEntry) *recordCheckedSignature {
	if entry == nil || entry.Entry == nil || recordSignatureEntryMaxByteCount < entry.Entry.Size() {
		return nil
	}
	entryBytes, err := RecordStreamBytes(entry.Entry)
	if err != nil {
		return nil
	}
	fields := &recordEntryFields{}
	if err := fields.parseFields(entryBytes, false); err != nil {
		return nil
	}
	header, signed, err := recordSignedHeader(fields.signed)
	if err != nil {
		return nil
	}
	key := self.auth.IdentityKey(recordIdOf(header.Header.GetWriterSidecarId()))
	if len(key) == 0 {
		return nil
	}
	if err := verifyRecordSignature(signed, key); err != nil {
		return nil
	}
	return &recordCheckedSignature{signedBytes: bytes.Clone(fields.signed), key: key}
}

// The check of entry, waited for where it is still running; nil where there is none. Entries are asked for in the
// stream's order.
func (self *recordSignatures) of(entry *RecordStreamEntry) *recordCheckedSignature {
	if self == nil {
		return nil
	}
	for {
		if checked, ok := self.block[entry]; ok {
			return checked
		}
		block, ok := <-self.blocks
		if !ok {
			self.block = nil
			return nil
		}
		self.block = block
	}
}

// Ends the checks and waits for those running, which read the versions' blobs.
func (self *recordSignatures) close() {
	if self == nil {
		return
	}
	close(self.stop)
	<-self.ended
}

// The signature of a record header's Signed under a writer's identity key.
func verifyRecordSignature(signed *bridge.Signed, key []byte) error {
	return bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, bridge.SignedKeyAlgSigning, key)
}
