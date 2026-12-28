//go:build sidecar_http && !ios_extension

package sidecar

import "context"

// A page Worker's own mail has no category to write from (mail_category_send.go).
func (self *MailClient) categorySendLabel(ctx context.Context, args *MailSendArgs) (string, error) {
	if args == nil || !args.Category {
		return "", nil
	}
	return "", ErrMailSendFromRefused
}

// Nothing: see the file's header.
func (self *MailClient) categorySent(ctx context.Context, plan *mailSendPlan, result *MailSendResult) {
}
