//go:build sidecar_testhooks && !sidecar_http

package sidecar

import (
	"context"
	"sync/atomic"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Loses the answer to the next request of messageType, which the registered handler serves whole: its caller hears
// nothing, as where the connection between the two ended. Every request after it is served and answered. The func it
// returns ends this and says whether an answer was lost.
func (self *Subprotocol) LoseAnswerForTest(messageType protocol.MessageType) (restore func() (lost bool), err error) {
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
	var lost atomic.Bool
	remove, err := self.setMessageTypeDispatch(messageType, func(ctx context.Context, message *subprotocolMessage) {
		if !lost.CompareAndSwap(false, true) {
			replaced.function(ctx, message)
			return
		}
		// the answer names a request its caller never made, which the caller drops
		unheard := *message
		unheard.envelope = proto.CloneOf(message.envelope)
		unheard.envelope.RequestId = ^message.envelope.RequestId
		replaced.function(ctx, &unheard)
	})
	if err != nil {
		putBack()
		return nil, err
	}
	return func() bool {
		remove()
		putBack()
		return lost.Load()
	}, nil
}
