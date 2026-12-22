//go:build !ios_extension && (sidecar_http || js)

package sidecar

import "context"

// A browser leaves blocking work, the notices of its replies included, to
// the member's native devices.
func (self *MailClient) mailBlockBounce(ctx context.Context, message BlobSource) error { return nil }
