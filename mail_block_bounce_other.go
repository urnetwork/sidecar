//go:build js && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A browser leaves blocking work, the notices of its replies included, to
// the member's native devices.
func (self *MailClient) mailBlockBounce(ctx context.Context, repo Id, deposit *protocol.MailDeposit, receiveTime time.Time, message BlobSource) error {
	return nil
}
