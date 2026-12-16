//go:build !sidecar_http && !ios_extension

// Remote mail's coverage call (mail_remote.go, mail_remote_wire.go): a paired device reads the network's receiver
// coverage through the receiver (§15.4, §18.5). Off the page Worker's leg and the extension's, as MailCoverage is
// (mail_coverage.go).

package sidecar

import (
	"context"
)

// coverage's reply.
type mailRemoteCoverageResult struct {
	Coverage MailCoverage `json:"coverage"`
}

// The receiver's coverage (MailClient.ReceiverCoverage).
func (self *mailRemoteCall) coverage(ctx context.Context) (MailCoverage, error) {
	reply, err := self.read(ctx, MailRemoteCallCoverage, struct{}{}, "")
	if err != nil {
		return "", err
	}
	wire := &mailRemoteCoverageResult{}
	if err := mailRemoteReplyInto(reply, wire); err != nil {
		return "", err
	}
	return wire.Coverage, nil
}
