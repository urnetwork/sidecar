//go:build ios_extension

package sidecar

import "context"

// The app asks to be let in, never the VPN's extension (identity_member_invite.go).
func (self *Sidecar) followMemberAsk(ctx context.Context) {}
