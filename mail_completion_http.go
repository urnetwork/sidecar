//go:build !ios_extension && sidecar_http

// HTTP hosts do not carry the native SDK's verified config follower and cannot open a private local gate.
package sidecar

import "context"

// Keep the original host's approval behavior.
func (self *MailClient) localCompletionGate(ctx context.Context, owner *Sidecar, engine *AclEngine) (*mailNativeGate, error) {
	return nil, nil
}
