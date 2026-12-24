//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"fmt"
)

// MailClient.MessagesErased on a paired device: the receiver's answer now, never one kept from before. While it is away
// this device cannot say, and a receiver that does not know the question answers an error alike.
func (self *mailRemoteCall) messagesErased(ctx context.Context, refs []MailMessageRef) ([]bool, error) {
	request := &mailRemoteErasedRequest{Refs: []*mailRemoteMessageRequest{}}
	for _, ref := range refs {
		request.Refs = append(request.Refs, &mailRemoteMessageRequest{Month: ref.Month, Id: ref.Id})
	}
	encoded, err := mailRemoteJson(request)
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallErased, encoded)
	if err != nil {
		return nil, err
	}
	answer := &mailRemoteErasedReply{}
	if err := mailRemoteReplyInto(reply, answer); err != nil {
		return nil, err
	}
	if len(answer.Erased) != len(refs) {
		return nil, fmt.Errorf("%w: an answer out of shape", ErrMailRemoteRefused)
	}
	return answer.Erased, nil
}
