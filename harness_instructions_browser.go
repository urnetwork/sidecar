//go:build js && !ios_extension && !sidecar_http

// The browser Harness reads and saves standing instructions through the verified
// member replica the page Worker opened for the signed-in identity.

package sidecar

import "context"

// Binds the read to the open browser replica and rechecks its identity and
// authority around the live ACL check. A closed replica supplies no vault data.
func (self *Sidecar) harnessInstructionsReadBinding(ctx context.Context) (*harnessInstructionsReadBinding, error) {
	if self.isClosed() {
		return nil, ErrSidecarClosed
	}
	if self.ctx == nil || self.instance == nil {
		return nil, ErrHarnessConfigUnavailable
	}
	replica := self.MemberReplica()
	if replica == nil || replica.follower == nil {
		return nil, ErrHarnessConfigUnavailable
	}
	instanceState, instanceChanged := self.instance.State()
	followerState, followerChanged := replica.follower.state.Get()
	if instanceState != SidecarInstanceOpen || followerState != SidecarConfigFollowerStanding {
		return nil, ErrHarnessConfigUnavailable
	}
	identity := func() *SidecarIdentity {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.identity == nil || self.networkId == nil || *self.networkId != self.identity.NetworkId {
			return nil
		}
		return self.identity
	}()
	if identity == nil || identity.NetworkId != replica.identity.NetworkId || identity.SidecarId != replica.identity.SidecarId ||
		identity.ClientId != replica.identity.ClientId || identity.Generation != replica.identity.Generation {
		return nil, ErrHarnessConfigUnavailable
	}
	client := replica.Config()
	evs := replica.Evs()
	if client == nil || evs == nil || evs.NetworkId() != identity.NetworkId || client.Fork() != nil {
		return nil, ErrHarnessConfigUnavailable
	}
	state := client.State()
	authority, changes := func() (*ConfigAuthority, uint64) {
		self.authorities.stateLock.Lock()
		defer self.authorities.stateLock.Unlock()
		authority, _ := self.authorities.authority.(*ConfigAuthority)
		return authority, self.authorities.changes
	}()
	if authority == nil || authority.client != client || state == nil || state.NetworkId() != identity.NetworkId {
		return nil, ErrHarnessConfigUnavailable
	}

	readCtx, cancel := self.harnessInstructionsContext(ctx, replica.ctx, instanceChanged, followerChanged)
	checkCurrent := func() error {
		select {
		case <-instanceChanged:
			return ErrHarnessConfigUnavailable
		case <-followerChanged:
			return ErrHarnessConfigUnavailable
		default:
		}
		closed, sameIdentity := func() (bool, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.closed, self.identity == identity && self.networkId != nil && *self.networkId == identity.NetworkId
		}()
		if closed || self.ctx.Err() != nil {
			return ErrSidecarClosed
		}
		if !sameIdentity || self.MemberReplica() != replica || replica.Config() != client || replica.Evs() != evs ||
			client.State() != state || client.Fork() != nil {
			return ErrHarnessConfigUnavailable
		}
		self.authorities.stateLock.Lock()
		defer self.authorities.stateLock.Unlock()
		if self.authorities.authority != authority || self.authorities.changes != changes {
			return ErrHarnessConfigUnavailable
		}
		return readCtx.Err()
	}
	return &harnessInstructionsReadBinding{
		ctx: readCtx, cancel: cancel, sidecarId: identity.SidecarId, state: state, evs: evs,
		check: func(checkRights func() error) error {
			if err := checkCurrent(); err != nil {
				return err
			}
			if err := checkRights(); err != nil {
				return err
			}
			return checkCurrent()
		},
	}, nil
}

// Whoever runs ur.io's page could save what every agent follows, so the person's presence key confirms it.
const harnessSavesInBrowser = true

// Takes the open replica as the owner of one save: the approvals settings' scope, whose identity, config pin, follower
// and authority are the read's, checked again before and after each signature and at each send.
func (self *Sidecar) harnessInstructionsOwner() (*harnessInstructionsOwner, error) {
	scope, err := self.safetyApprovalScope()
	if err != nil {
		return nil, err
	}
	return &harnessInstructionsOwner{scope: scope, check: self.checkSafetyApprovalScope}, nil
}
