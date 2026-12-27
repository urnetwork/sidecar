//go:build !sidecar_http && !ios_extension

// A message a person writes from a category's address (§15.9's Replies; MailSendArgs.Category): Send, CheckSend and
// SendOnApproval hold it to a reply's rules (mail_burner_reply.go). Off the page Worker's own mail, which writes no
// mailcfg; a page paired with a receiver sends through it.

package sidecar

import "context"

// The label of the category args are written from, "" for any other From, and ErrMailSendFromRefused for an address that
// is no live category's of this member.
func (self *MailClient) categorySendLabel(ctx context.Context, args *MailSendArgs) (string, error) {
	if args == nil || !args.Category {
		return "", nil
	}
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return "", err
	}
	return self.replyBurner(ctx, args.From)
}

// Marks the category as one that writes, once its mail to the internet is queued.
func (self *MailClient) categorySent(ctx context.Context, plan *mailSendPlan, result *MailSendResult) {
	if plan.burnerLabel != "" && result != nil && 0 < len(result.EffectKey) {
		self.markBurnerReplying(ctx, plan.burnerLabel)
	}
}
