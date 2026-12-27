//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
)

// Hands the repo's key on to the devices that read it and lack it, and says whether another device holds it then.
func (self *Sidecar) handOnInboxKey(ctx context.Context, repoId Id) (bool, error) {
	client := self.EvsClient()
	if client == nil || client.args == nil {
		return false, ErrGkmUnavailable
	}
	group, ok := client.args.Gkm.(interface {
		HandOnRepoKey(ctx context.Context, repoId Id) (bool, error)
	})
	if !ok {
		return false, ErrGkmUnavailable
	}
	return group.HandOnRepoKey(ctx, repoId)
}

// Whether this device holds the repo's key, asking gkm for a delivery it has not taken yet: nil when it does.
func (self *Sidecar) inboxKeyHeld(ctx context.Context, repoId Id) error {
	client := self.EvsClient()
	if client == nil || client.args == nil || client.args.Gkm == nil {
		return ErrGkmUnavailable
	}
	_, err := client.args.Gkm.CurrentRepoKey(ctx, repoId)
	return err
}
