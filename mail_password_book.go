//go:build !ios_extension && !js

// AN-9's local Book preview, bound to the device working on its member's mailbox.

package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol"
)

// Draws a preview for a consented mailbox owner without opening a vault or writing an entry, within the client's
// MailSettings' Password bounds.
func (self *MailClient) GenerateBookPassword(ctx context.Context, length int, classNames []string) (string, error) {
	settings := self.settings.Password
	if settings == nil {
		settings = DefaultMailPasswordSettings()
	}
	return self.withBookPasswordOwner(ctx, func() (string, error) {
		return GenerateMailPassword(ctx, settings, length, classNames)
	})
}

// Checks the mailbox and consent in one verified state. A rebind, close or change of state
// during the draw withholds the preview, even if the new owner could also request one.
func (self *MailClient) withBookPasswordOwner(ctx context.Context, draw func() (string, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	binding, _, state, err := self.state()
	if err != nil {
		return "", err
	}
	if binding.Engine.sidecarId != self.sidecarId {
		return "", ErrMailUnbound
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok {
		return "", ErrMailNoMailbox
	}
	if !state.ConsentedFor(self.sidecarId, memberId) {
		return "", ErrMailVaultNotConsented
	}
	_, _, found := mailRepoOfKind(state, protocol.RepoKind_REPO_KIND_MAILBOX, func(repo *protocol.AclRepo) bool {
		return mailRepoOwnedBy(repo, memberId)
	})
	if !found {
		return "", ErrMailNoMailbox
	}

	// A host can bind its own MailClient. For the app's component, also require its
	// current identity and standing follower. A cached binding can outlive either.
	var identity *SidecarIdentity
	var follower *SidecarConfigFollower
	if self.sidecar != nil {
		identity = self.sidecar.Identity()
		follower = self.sidecar.ConfigFollower()
		if identity == nil || identity.NetworkId != self.networkId || identity.SidecarId != self.sidecarId || follower == nil {
			return "", ErrMailUnbound
		}
	}
	device := state.sidecarState(self.sidecarId)
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if follower != nil {
			current := self.sidecar.Identity()
			if current == nil || current.NetworkId != self.networkId || current.SidecarId != self.sidecarId ||
				current.ClientId != identity.ClientId || current.Generation != identity.Generation ||
				self.sidecar.ConfigFollower() != follower {
				return ErrMailUnbound
			}
			if engine, _ := follower.StandingPolicy(); engine != binding.Engine {
				return ErrMailUnbound
			}
		}
		if device.hardDeny(self.clock.Now().UnixMilli()) != 0 {
			return ErrMailVaultNotConsented
		}
		self.stateLock.Lock()
		current := !self.closed && self.binding == binding && binding.Engine.State() == state
		self.stateLock.Unlock()
		if !current {
			return ErrMailUnbound
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return "", err
	}
	password, drawErr := draw()
	if err := check(); err != nil {
		return "", err
	}
	if drawErr != nil {
		return "", drawErr
	}
	return password, nil
}
