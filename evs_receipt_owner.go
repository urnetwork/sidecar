//go:build !js && !ios_extension && !sidecar_http

package sidecar

import "context"

// A private component must release the exact token before discarding
// its receipts and join the returned channel outside any EVS callback.
func (self *EvsClient) ownRecordReceipts(receipts *RecordReceipts) (*evsReceiptOwner, error) {
	if receipts == nil || receipts.writer == nil {
		return nil, ErrEvsReceiptGate
	}
	return self.ownReceiptDepositor(NewEvsRecordReceiptDepositor(receipts))
}

// Install the ordinary gate and its deposit rules for a single owner.
// Do not stack another scoped gate over one that can still be using its
// writer, even when an ordinary setter has already replaced that gate.
func (self *EvsClient) ownReceiptDepositor(deposit EvsReceiptDepositFunction) (*evsReceiptOwner, error) {
	return self.installReceiptDepositor(deposit, nil)
}

// A lifetime stages a gate with admission closed until the owner accepts
// it. Existing token users still install the same active hook immediately.
func (self *EvsClient) installReceiptDepositor(deposit EvsReceiptDepositFunction, lifetime *evsReceiptLifetime) (*evsReceiptOwner, error) {
	if deposit == nil {
		return nil, ErrEvsReceiptGate
	}
	owner := &evsReceiptOwner{client: self, done: make(chan struct{})}
	gate := NewEvsReceiptGate(self, func(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) error {
		// Config, identity and endpoint lookups can call back into the client.
		if !owner.current() {
			return ErrEvsReceiptGate
		}
		return deposit(ctx, repoId, refId, objectIds)
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.receiptOwner != nil {
		return nil, ErrEvsReceiptGate
	}
	if lifetime != nil && (lifetime.client != self || lifetime.token != nil || lifetime.stopped || evsReceiptFinished(lifetime.writerDone)) {
		return nil, ErrEvsReceiptGate
	}
	owner.previous = self.preDecryptHook
	self.receiptOwner = owner
	self.preDecryptHook = func(ctx context.Context, repoId Id, refId Id, objectIds [][]byte) (err error) {
		// A reader can hold an old hook after taking its snapshot.
		if !owner.enter() {
			return ErrEvsReceiptGate
		}
		defer func() {
			if !owner.leave() && err == nil {
				err = ErrEvsReceiptGate
			}
		}()
		return gate(ctx, repoId, refId, objectIds)
	}
	if lifetime != nil {
		lifetime.token, lifetime.pending = owner, self.preDecryptHook
		// A hook sampled during staging must stay closed even after
		// activation. Never invoke the writer in this critical section.
		self.preDecryptHook = func(context.Context, Id, Id, [][]byte) error { return ErrEvsReceiptGate }
	}
	return owner, nil
}

// Whether this owner is still the client's receipt owner and has not stopped.
func (self *evsReceiptOwner) current() bool {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	return self.client.receiptOwner == self && !self.stopped
}

// Admits one call and counts it active while this owner is current; false once it is not.
func (self *evsReceiptOwner) enter() bool {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	if self.client.receiptOwner != self || self.stopped {
		return false
	}
	self.active++
	return true
}

// An admitted deposit can already have committed. Do not report
// permission to decrypt if this owner lost its gate during the call.
func (self *evsReceiptOwner) leave() bool {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	self.active--
	self.finishWithLock()
	return !self.stopped
}

// Never wait here. A deposit can itself trigger release. A caller
// outside the callback can join before reuse or storage teardown.
func (self *evsReceiptOwner) release() <-chan struct{} {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	self.stopWithLock(false)
	return self.done
}
