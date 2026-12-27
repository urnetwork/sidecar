//go:build sidecar_http && !ios_extension

// A send's check and its results on the page Worker's leg, which sends no mail and runs no component (§18.10):
// mail_send_result.go's twin, each answering ErrMailSendUnavailable, which an app reads as MAIL_UNAVAILABLE.

package sidecar

import (
	"context"
	"fmt"
	"time"
)

// No check on this leg.
func (self *MailClient) checkSend(ctx context.Context, args *MailSendArgs) (*SmtpSendCheck, error) {
	return nil, fmt.Errorf("%w: a page Worker sends no mail", ErrMailSendUnavailable)
}

// No send's result on this leg.
func (self *MailClient) sendResult(ctx context.Context, sendId Id) (*SmtpSendResult, error) {
	return nil, fmt.Errorf("%w: a page Worker sends no mail", ErrMailSendUnavailable)
}

// Nothing sends on this leg.
func (self *MailClient) outsideSender(ctx context.Context) (MailOutsideSender, error) {
	return MailOutsideSenderUnknown, fmt.Errorf("%w: a page Worker sends no mail", ErrMailSendUnavailable)
}

// Nothing waits on this leg.
func (self *MailClient) waitingSends(ctx context.Context) ([]*MailWaitingSend, error) {
	return nil, nil
}

// Nothing waits on this leg.
func (self *MailClient) cancelSend(ctx context.Context, sendId Id) (*SmtpSendResult, error) {
	return nil, fmt.Errorf("%w: a page Worker sends no mail", ErrMailSendUnavailable)
}

// Nothing waits on this leg, so nothing was taken back.
func (self *MailClient) sendTakenBackAt(ctx context.Context, plan *mailSendPlan, draft *MailSendArgs) (bool, time.Time) {
	return false, time.Time{}
}

// Nothing receives on this leg, and nothing asks to.
func (self *MailClient) stopComponentReceiver() {
}

// This build asks no receiver, so there is no wait.
func (self *MailClient) unansweredAskTimeout() time.Duration {
	return 0
}

// The page Worker has no Harness observing sent copies.
func mailSentCopyObserver(ctx context.Context) func(string) {
	return nil
}
