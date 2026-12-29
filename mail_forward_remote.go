//go:build !sidecar_http && !ios_extension

// Forwarding on a paired device (mail_forward_manage.go): forward reads the receiver's entry and sources, and
// forward_put writes the entry. Both are the owner's consented devices' alone, as the reverse aliases' key is, since the
// entry sends a person's mail out of the network. Neither is cached or queued: with the receiver away they answer the
// offline error. The receiver holds the sources and the target to its own records, as it would its own person's; that
// the target gave its word is the paired device's to say, as it is this device's own where the mailbox is here.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// The receiver's ForwardStatus, with no code of its own.
func (self *mailRemoteCall) forwardStatus(ctx context.Context) (*MailForwardStatus, error) {
	if err := self.awayError(); err != nil {
		return nil, err
	}
	request, err := mailRemoteJson(struct{}{})
	if err != nil {
		return nil, err
	}
	reply, err := self.send(ctx, MailRemoteCallForward, request)
	if err != nil {
		return nil, err
	}
	status := &MailForwardStatus{}
	if err := mailRemoteReplyInto(reply, status); err != nil {
		return nil, err
	}
	status.Code = nil
	return status, nil
}

// Has the receiver write a forwarding entry for this paired device.
func (self *mailRemoteCall) actForward(ctx context.Context, act *mailForwardAct) error {
	reply, err := self.act(ctx, MailRemoteCallForwardPut, act)
	if err != nil {
		return err
	}
	return reply.Close()
}

// forward's and forward_put's answers here, for the paired device ctx names.
func (self *MailClient) serveRemoteForward(ctx context.Context, call string, body []byte) (any, error) {
	if err := self.remotePeerConsented(ctx); err != nil {
		return nil, err
	}
	if remote, err := self.remoteFor(ctx); err != nil {
		return nil, err
	} else if remote != nil {
		return nil, fmt.Errorf("%w: %w", ErrMailClientInvalid, errors.New("the mail is on another device"))
	}
	if call == MailRemoteCallForward {
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, ErrMailClientInvalid
		}
		return self.forwardStatusHere(ctx)
	}
	act := &mailForwardAct{}
	if err := mailRemoteUnjsonRequest(body, act); err != nil {
		return nil, ErrMailClientInvalid
	}
	if err := self.actForwardHere(ctx, act); err != nil {
		return nil, err
	}
	return struct{}{}, nil
}
