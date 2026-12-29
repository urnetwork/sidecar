//go:build !ios_extension

// Whether a finished mail_send still answers the same message sent again (owner decision 1461; SidecarEffectStanding). A
// message that somebody has is a deed, which its use answers for good, so that no retry delivers it twice. One that
// surely nobody has is none: the person sends it again once they allowed its domain, or after they took it back, and the
// gate asks for it anew. Nothing here sends by itself.
//
//	nobody       each recipient's domain ended without it: refused or cancelled, or tls_refused or failed where the
//	             message has one recipient there. A recipient inside the network has no outcome here, and may have it
//	maybe        an unconfirmed domain may have it, and so may one of several recipients at a domain that ended tls_refused
//	             or failed, since its record forgets at its end who took it before. A too_large one may still go from
//	             another computer (SmtpOutboxRunner.leaveTooLarge). Whether to send it once more is the person's to decide:
//	             only a call that they pressed themselves (person_start.go) asks for it
//	waiting      queued or deferred: the first one still goes
//	not known    a record that is gone or doesn't read: somebody may have it
//
// On a paired device the receiver's record is read. Nothing here logs an address or a domain (I-13).

package sidecar

import (
	"context"
	"slices"
	"strings"
	"time"
)

var (
	_ SidecarEffectStanding  = (*mailSendEffect)(nil)
	_ SidecarEffectStanding  = (*mailRemoteSendEffect)(nil)
	_ SidecarEffectTakenBack = (*mailSendEffect)(nil)
	_ SidecarEffectTakenBack = (*mailRemoteSendEffect)(nil)
	_ SidecarEndedEffect     = (*mailSendEffect)(nil)
	_ SidecarEndedEffect     = (*mailRemoteSendEffect)(nil)
)

// See SidecarEndedEffect and MailSendArgs.AgainMillis: a use done by the time
// that the person was told of no longer answers for the mail.
func (self *mailSendEffect) Ended(ctx context.Context, effectRef []byte, doneAt time.Time) bool {
	return self.content != nil && self.content.draft != nil && doneAt.UnixMilli() <= self.content.draft.AgainMillis
}

// As mailSendEffect's.
func (self *mailRemoteSendEffect) Ended(ctx context.Context, effectRef []byte, doneAt time.Time) bool {
	return self.request != nil && doneAt.UnixMilli() <= self.request.AgainMillis
}

// See SidecarEffectTakenBack (mail_send_taken_back.go). A draft that nobody planned can't be compared, so it asks.
func (self *mailSendEffect) TakenBack(ctx context.Context) (bool, time.Time) {
	if self.content == nil || self.content.draft == nil || personStartsKind(ctx, SidecarActionMail) {
		return false, time.Time{}
	}
	if self.plan == nil {
		return true, time.Time{}
	}
	return self.client.sendTakenBackAt(ctx, self.plan, self.content.draft)
}

// See SidecarEffectTakenBack. The receiver has the sends and their copies, so it is asked. Where it doesn't answer, nobody
// can tell, and the mail asks.
func (self *mailRemoteSendEffect) TakenBack(ctx context.Context) (bool, time.Time) {
	if len(self.outside) == 0 || personStartsKind(ctx, SidecarActionMail) {
		return false, time.Time{}
	}
	takenBack, at, err := self.call.sendTakenBack(ctx, self.request)
	if err != nil {
		return true, time.Time{}
	}
	return takenBack, at
}

// Whether draft, as plan sends it, is a mail that the person took back and that wasn't sent since (sendTakenBackAt).
func (self *MailClient) sendTakenBack(ctx context.Context, plan *mailSendPlan, draft *MailSendArgs) bool {
	takenBack, _ := self.sendTakenBackAt(ctx, plan, draft)
	return takenBack
}

// See SidecarEffectStanding.
func (self *mailSendEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	return self.client.sendStands(ctx, self.approved.GetRecipients(), effectRef), nil
}

// See SidecarEffectStanding.
func (self *mailRemoteSendEffect) Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error) {
	return self.call.client.sendStands(ctx, self.recipients, effectRef), nil
}

// Whether the send that effectRef names, to recipients, stands (see the file header).
func (self *MailClient) sendStands(ctx context.Context, recipients []string, effectRef []byte) bool {
	sendId, err := IdFromBytes(effectRef)
	if err != nil || sendId == (Id{}) {
		return true
	}
	result, err := self.SendResult(ctx, sendId)
	if err != nil || result == nil {
		return true
	}
	return mailSendStands(recipients, result.Domains, personStartsKind(ctx, SidecarActionMail))
}

// sendStands by the outcomes: pressed says that the person's own press asks.
func mailSendStands(recipients []string, outcomes []*SmtpDomainOutcome, pressed bool) bool {
	domainOf := func(recipient string) string {
		return strings.ToLower(recipient[strings.LastIndexByte(recipient, '@')+1:])
	}
	counts := map[string]int{}
	for _, recipient := range recipients {
		counts[domainOf(recipient)] += 1
	}
	for domain, count := range counts {
		index := slices.IndexFunc(outcomes, func(outcome *SmtpDomainOutcome) bool { return outcome.Domain == domain })
		if index < 0 || 0 < len(outcomes[index].progress.GetDelivered()) {
			return true
		}
		switch outcomes[index].Outcome {
		case SmtpOutcomeRefused, SmtpOutcomeCancelled:
		case SmtpOutcomeTlsRefused, SmtpOutcomeFailed:
			if 1 < count && !pressed {
				return true
			}
		case SmtpOutcomeTooLarge, SmtpOutcomeUnconfirmed:
			if !pressed {
				return true
			}
		default:
			return true
		}
	}
	return len(counts) == 0
}
