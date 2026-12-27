//go:build !ios_extension && !sidecar_http

// The person's forwarding over one request, which the apps of this process and those of a daemon share
// (mail_forward_manage.go). Available only over a confirmed app call, never as an agent's tool.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// The operations of a MailForwardRequest. Format values.
const (
	// What stands, and nothing changes.
	MailForwardActionRead = "read"
	// Sends Address a code for Sources (SetForward).
	MailForwardActionSet = "set"
	// Takes Code (ConfirmForward).
	MailForwardActionConfirm = "confirm"
	// Sources replace those that stand (ChangeForward).
	MailForwardActionChange = "change"
	// Drops the code that is pending (DropForwardCode).
	MailForwardActionDrop = "drop"
	// Ends forwarding (EndForward).
	MailForwardActionEnd = "end"
)

// One confirmed operation.
type MailForwardRequest struct {
	Network string `json:"network,omitempty"`
	Action  string `json:"action"`
	Address string `json:"address,omitempty"`
	Code    string `json:"code,omitempty"`
	// The member's own addresses and categories whose mail goes on, a category by its label or its address.
	Sources []string `json:"sources,omitempty"`
}

// What stands after an operation, nil where only that could not be read, and the approval a set waits for, nil for none.
type MailForwardResult struct {
	Forward    *MailForwardStatus `json:"forward,omitempty"`
	ApprovalId *Id                `json:"approval_id,omitempty"`
}

// Refuses mixed or missing arguments before it does an owner's operation. *ApprovalPendingError while a code's send
// waits for a person's decision: the same request sends it after.
func (self *MailClient) ForwardRequest(ctx context.Context, request *MailForwardRequest) (*MailForwardResult, error) {
	if request == nil || (request.Address != "") != (request.Action == MailForwardActionSet) ||
		(request.Code != "") != (request.Action == MailForwardActionConfirm) ||
		(0 < len(request.Sources)) != (request.Action == MailForwardActionSet || request.Action == MailForwardActionChange) {
		return nil, ErrMailClientInvalid
	}
	burners, addresses := self.forwardSplitSources(request.Sources)
	var err error
	switch request.Action {
	case MailForwardActionRead:
	case MailForwardActionSet:
		var pending *MailForwardPending
		pending, err = self.SetForward(ctx, &MailSetForwardArgs{Address: request.Address, Burners: burners, Addresses: addresses})
		if err == nil && !pending.sent() {
			err = ErrMailForwardNotSent
		}
	case MailForwardActionConfirm:
		_, err = self.ConfirmForward(ctx, request.Code)
	case MailForwardActionChange:
		err = self.ChangeForward(ctx, burners, addresses)
	case MailForwardActionDrop:
		err = self.DropForwardCode()
	case MailForwardActionEnd:
		err = self.EndForward(ctx)
	default:
		err = ErrMailClientInvalid
	}
	if err != nil {
		return nil, err
	}
	status, err := self.ForwardStatus(ctx)
	if err != nil && request.Action != MailForwardActionRead {
		// it was done: the caller reads again
		return &MailForwardResult{}, nil
	}
	return &MailForwardResult{Forward: status}, err
}

// sources as burners and addresses: one that names an address of this network is that address, any other a burner.
func (self *MailClient) forwardSplitSources(sources []string) (burners []string, addresses []string) {
	row := self.forwardRow()
	for _, source := range sources {
		recipient, ok := mailForwardRecipient(row, dnsAsciiLower(strings.TrimSpace(source)))
		if ok && recipient.BurnerLabel == "" {
			addresses = append(addresses, source)
		} else {
			burners = append(burners, source)
		}
	}
	return burners, addresses
}

// Whether the code went: a send the gate had down as done already, or one an outbox took.
func (self *MailForwardPending) sent() bool {
	return self.Send != nil && (self.Send.replayed || slices.ContainsFunc(self.Send.Recipients, func(recipient *MailSendRecipient) bool {
		return recipient.Outcome == MailSendQueued
	}))
}

// The result a daemon answers for err: the approval it waits for as an answer, any other error as it is.
func MailForwardResultOf(result *MailForwardResult, err error) (*MailForwardResult, error) {
	var pending *ApprovalPendingError
	if errors.As(err, &pending) {
		approvalId := pending.ApprovalId
		return &MailForwardResult{ApprovalId: &approvalId}, nil
	}
	return result, err
}
