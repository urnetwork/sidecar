//go:build !sidecar_http && !ios_extension

// Who sends the member's mail to addresses outside the network (§14.5, D-SMTP-18): this device, where it proves (owner
// decision 1214), or another of the member's. An app says from it whether it must stay open for a mail
// (MailClient.OutsideSender).

package sidecar

import "context"

// See MailClient.OutsideSender: this device where its sender is bound or runs, a computer where a consented device of
// the member's has a prover record in p/ (§15.7), whether it is on now or not, and none where neither is so.
func (self *MailClient) outsideSender(ctx context.Context) (MailOutsideSender, error) {
	binding, _, state, err := self.state()
	if err != nil {
		return MailOutsideSenderUnknown, err
	}
	running := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.senderStatus.Running
	}()
	if running || binding.Sender != nil {
		return MailOutsideSenderHere, nil
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok {
		return MailOutsideSenderUnknown, ErrMailNoMailbox
	}
	mailbox, _, err := self.sendMailbox()
	if err != nil {
		return MailOutsideSenderUnknown, err
	}
	records, err := mailbox.ListProverRecords(ctx)
	if err != nil {
		return MailOutsideSenderUnknown, err
	}
	for sidecarId := range records {
		if sidecarId != self.sidecarId && state.ConsentedFor(sidecarId, memberId) {
			return MailOutsideSenderComputer, nil
		}
	}
	return MailOutsideSenderNone, nil
}
