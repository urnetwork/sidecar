//go:build sidecar_testhooks && !sidecar_http

package sidecar

import "github.com/urnetwork/sidecar/protocol"

// Serves messageType with handler in place of the one its component registered, until restore puts that one back: a
// peer that answers what no version of this one does, for a case about what its caller makes of the answer.
func (self *Subprotocol) ReplaceHandlerForTest(messageType protocol.MessageType, handler SubprotocolHandler, options *HandleOptions) (restore func(), err error) {
	key := uint32(messageType)
	replaced := func() *subprotocolDispatch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		dispatch := self.messageTypeDispatches[key]
		delete(self.messageTypeDispatches, key)
		return dispatch
	}()
	if replaced == nil {
		return nil, errHandleType
	}
	putBack := func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.messageTypeDispatches[key] = replaced
	}
	remove, err := self.Handle(messageType, handler, options)
	if err != nil {
		putBack()
		return nil, err
	}
	return func() {
		remove()
		putBack()
	}, nil
}
