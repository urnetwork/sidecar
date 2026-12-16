//go:build !js && !ios_extension && !sidecar_http

// Local erasures use the reader's existing ID, key and expiry maps. A
// reserved log also has detached body sources. Revoke access at the same
// reader decision, then close those sources once their readers are done.
package sidecar

import "errors"

// Called under reader.stateLock. An idle owner takes a reference to
// apply the withdrawal after unlock. Otherwise the last user does it.
// No callback waits for a visitor, a stream or its own storage read.
func (self *recordPayloadGeneration) withdrawWithLock() func() {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.withdrawn = true
	if self.retired || self.refs != 1 || self.refreshing {
		return nil
	}
	self.refs++
	return func() {
		// noteErased and noteExpired cannot return errors. dropReference
		// records any cleanup failure for the next call and final wait.
		self.release()
	}
}

// The caller has exclusive update access and a reference. The reader
// lock covers metadata only. A new local withdrawal during storage I/O
// sets withdrawn again and the same reference drains another pass.
func (self *recordPayloadGeneration) applyWithdrawals() error {
	reader := self.reader
	log := reader.readLog(self.logId)
	func() {
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		for _, entry := range log.ordered {
			if erased, _ := log.erasedEntryWithLock(entry); erased || log.erasedCopyWithLock(entry) {
				recordEraseEntryWithLock(entry)
			}
		}
		log.markExpiredWithLock()
		self.lock.Lock()
		self.withdrawn = false
		self.lock.Unlock()
	}()
	var first error
	for i := range self.rows {
		ref := &self.rows[i]
		if !ref.entry.State.KeyGone() {
			continue
		}
		ref.continues, ref.inner = nil, nil
		if self.archive != nil {
			delete(self.archive.before, ref.entry)
			delete(self.archive.sizes, ref.entry)
		}
		if err := ref.closeBody(); first == nil {
			first = err
		}
	}
	return first
}

// A large body is borrowed through one visit. Revocation prevents even
// a retained reader from serving a cached chunk. The generation lock
// guards source. A nil source means the visit already ended.
type recordPayloadBorrow struct {
	owner  *recordPayloadGeneration
	source BlobSource
	size   int64
}

// The borrowed payload's length in bytes.
func (self *recordPayloadBorrow) Size() int64 {
	return self.size
}

// The extra reference protects a concurrent read that outlasts its visit.
// A withdrawal during the read invalidates every byte in the buffer,
// including a partial result from an underlying failed read.
func (self *recordPayloadBorrow) ReadAt(p []byte, off int64) (n int, err error) {
	owner := self.owner
	owner.lock.Lock()
	source := self.source
	if source == nil || owner.revokedWithLock() {
		owner.lock.Unlock()
		clear(p)
		return 0, ErrBlobClosed
	}
	owner.refs++
	owner.lock.Unlock()
	defer func() {
		withdrawn, cleanup := owner.dropReference(self)
		if withdrawn {
			clear(p)
			n, err = 0, ErrBlobClosed
		}
		if cleanup != nil {
			clear(p)
			n, err = 0, errors.Join(err, cleanup)
		}
	}()
	return source.ReadAt(p, off)
}

// A pending withdrawal remains set through the end of every lease.
func (self *recordPayloadGeneration) revoked() bool {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.revokedWithLock()
}

// A cached header or borrowed body may need no new file admission.
// Bound readers must also stop at an observed host detachment.
func (self *recordPayloadGeneration) revokedWithLock() bool {
	return self.withdrawn || self.pinHost != nil && (self.retired || self.pinHost.check() != nil)
}

// A detached value rejected before it reaches the visitor.
func (self *recordPayloadValue) discard() {
	clear(self.SignedBytes)
	clear(self.Body)
	clear(self.Sealed)
	clear(self.Salt)
}

// Inline bytes belong to the caller once admitted. Borrowed sources
// remain revocable. Never invoke a visitor under either lock.
func (self *recordPayloadGeneration) visit(value *recordPayloadValue, visit func(*recordPayloadValue) (bool, error)) (bool, error) {
	if self.revoked() {
		value.discard()
		return false, errRecordPayloadBusy
	}
	if value.BodyBlob == nil && value.CommittedBlob == nil {
		return visit(value)
	}
	var body, committed *recordPayloadBorrow
	if source := value.BodyBlob; source != nil {
		body = &recordPayloadBorrow{owner: self, source: source, size: source.Size()}
		value.BodyBlob = body
	}
	if source := value.CommittedBlob; source != nil {
		committed = &recordPayloadBorrow{owner: self, source: source, size: source.Size()}
		value.CommittedBlob = committed
	}
	defer func() {
		self.lock.Lock()
		defer self.lock.Unlock()
		if body != nil {
			body.source = nil
		}
		if committed != nil {
			committed.source = nil
		}
	}()
	return visit(value)
}
