//go:build sidecar_testhooks && !sidecar_http

package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
)

// Serves messageType with handler in place of the one its component registered, until restore puts that one back: a
// peer that answers what no version of this one does, for a case about what its caller makes of the answer. Not SEARCH,
// whose rules are its handler's (Handle).
func (self *Subprotocol) ReplaceHandlerForTest(messageType protocol.MessageType, handler SubprotocolHandler, options *HandleOptions) (restore func(), err error) {
	if handler == nil || handleTypeReserved(messageType) || messageType == protocol.MessageType_SEARCH {
		return nil, errHandleType
	}
	handleOptions := HandleOptions{}
	if options != nil {
		handleOptions = *options
	}
	return self.replaceDispatchForTest(messageType, func(subprotocolDispatchFunction) subprotocolDispatchFunction {
		return func(ctx context.Context, message *subprotocolMessage) {
			self.dispatchRequest(handler, &handleOptions, message)
		}
	})
}

// Has what replacing makes of messageType's registered function take its messages, until restore gives them back. Each is
// one step: a message that arrives meanwhile meets one or the other, and is never refused as of a type nothing serves.
func (self *Subprotocol) replaceDispatchForTest(messageType protocol.MessageType, replacing func(registered subprotocolDispatchFunction) subprotocolDispatchFunction) (restore func(), err error) {
	key := uint32(messageType)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	replaced := self.messageTypeDispatches[key]
	if replaced == nil {
		return nil, errHandleType
	}
	dispatch := &subprotocolDispatch{function: replacing(replaced.function)}
	self.messageTypeDispatches[key] = dispatch
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.messageTypeDispatches[key] == dispatch {
			self.messageTypeDispatches[key] = replaced
		}
	}, nil
}
