//go:build sidecar_http && !ios_extension

package sidecar

import "context"

// The page Worker's leg runs no ingestor, so its lists hold the mailbox's own messages alone.
func (self *MailClient) waitingIngestor() *MailIngestor {
	return nil
}

// See mail_grace_waiting.go's: none here.
func (self *MailClient) waitingList(ctx context.Context) *MailWaitingList {
	return nil
}
