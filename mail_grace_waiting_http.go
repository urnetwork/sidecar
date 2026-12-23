//go:build sidecar_http && !ios_extension

package sidecar

// The page Worker's leg runs no ingestor, so its lists hold the mailbox's own messages alone.
func (self *MailClient) waitingIngestor() *MailIngestor {
	return nil
}
