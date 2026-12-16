//go:build !js && !ios_extension && !sidecar_http

package sidecar

import "errors"

var errEvsReceiptBusy = errors.New("evs: receipt retirement in progress")

// A single private attachment attempt. The enclosing owner keeps its
// original store reservation until done and must drain ordinary writer
// work independently. This helper owns neither the store nor its client.
// All mutable fields are guarded by client.stateLock.
type evsReceiptLifetime struct {
	client     *EvsClient
	writerDone <-chan struct{}
	done       chan struct{}

	token   *evsReceiptOwner
	pending EvsPreDecryptFunction
	stopped bool
}

// The caller must retain this attempt before prepare. Stop before writer
// teardown, and close writerDone only after that writer has drained.
// Neither an observer's context nor a component's cancellation is a join.
func newEvsReceiptLifetime(client *EvsClient, writerDone <-chan struct{}) (*evsReceiptLifetime, error) {
	if client == nil || evsReceiptFinished(writerDone) {
		return nil, ErrEvsReceiptGate
	}
	return &evsReceiptLifetime{client: client, writerDone: writerDone, done: make(chan struct{})}, nil
}

// Installs a depositor for receipts' writer on the client, owned by this lifetime; ErrEvsReceiptGate when there is no
// writer.
func (self *evsReceiptLifetime) prepare(receipts *RecordReceipts) error {
	if receipts == nil || receipts.writer == nil {
		return ErrEvsReceiptGate
	}
	_, err := self.client.installReceiptDepositor(NewEvsRecordReceiptDepositor(receipts), self)
	return err
}

// The enclosing owner must validate the exact binding before activation.
// A concurrent stop or ordinary replacement wins without being undone.
func (self *evsReceiptLifetime) activate() error {
	client := self.client
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	if self.stopped || self.pending == nil || client.receiptOwner != self.token || self.token.stopped || evsReceiptFinished(self.writerDone) {
		return ErrEvsReceiptGate
	}
	client.preDecryptHook, self.pending = self.pending, nil
	return nil
}

// May run inside a receipt callback. Stop admission and give every caller
// the same completion signal. Only the independent waiter joins a callback.
func (self *evsReceiptLifetime) stop() <-chan struct{} {
	self.client.stateLock.Lock()
	defer self.client.stateLock.Unlock()
	if self.stopped {
		return self.done
	}
	self.stopped, self.pending = true, nil
	var calls <-chan struct{}
	if token := self.token; token != nil {
		token.stopWithLock(false)
		calls = token.done
	}
	if evsReceiptFinished(calls) && evsReceiptFinished(self.writerDone) {
		close(self.done)
	} else {
		go func() {
			if calls != nil {
				<-calls
			}
			<-self.writerDone
			close(self.done)
		}()
	}
	return self.done
}

// Missing writer joins cannot authorize installation. A missing token
// during retirement has no admitted calls to wait on.
func evsReceiptFinished(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return done == nil
	}
}

// No caller identity is inferred. Even a fresh context could have come
// from inside the receipt being withdrawn. An outside coordinator can
// retry on this exact lifetime after observing its completion.
func (self *evsReceiptLifetime) preflight() error {
	if !evsReceiptFinished(self.stop()) {
		return errEvsReceiptBusy
	}
	return nil
}
