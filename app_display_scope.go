//go:build !ios_extension && !sidecar_http

// QD-2179. Whom a display of this device alone belongs to: the signed member and
// the enrollment that this process runs now, on every leg that opens an app's core.
package sidecar

// A generation token names one live local client, including a restart
// with the same credential. It retains no credential or key material.
type computeSavingScope struct {
	done       <-chan struct{}
	network    Id
	member     Id
	device     Id
	generation int64
}

// Bind a local device display to the current signed member and enrollment.
// A process restart invalidates the scope even if it reuses the same keys.
func (self *Sidecar) appDisplayScope(clock Clock) computeSavingScope {
	if self == nil || clock == nil {
		return computeSavingScope{}
	}
	generation := self.runningGeneration()
	identity := self.currentIdentity()
	if generation == nil || generation.ctx == nil || generation.ctx.Err() != nil || identity == nil ||
		identity.Generation <= 0 || generation.generation != identity.Generation || !computeSpendIdentityMatches(identity, generation.identity) {
		return computeSavingScope{}
	}
	state, err := self.verifiedConfigState()
	if err != nil || state == nil || state.NetworkId() != identity.NetworkId || state.Suspended(identity.SidecarId) || state.Parked(identity.SidecarId) {
		return computeSavingScope{}
	}
	row, active := state.standingSidecar(identity.SidecarId, clock.Now().UnixMilli())
	member, ok := configRowMember(row)
	if !ok || !active || !configRowMemberDevice(row) || member == (Id{}) || configRowEnclave(row) {
		return computeSavingScope{}
	}
	return computeSavingScope{done: generation.ctx.Done(), network: identity.NetworkId, member: member, device: identity.SidecarId, generation: identity.Generation}
}

// Reject a cancelled app generation even before its replacement starts.
func (self computeSavingScope) current() bool {
	if self.done == nil || self.generation <= 0 || self.network == (Id{}) || self.member == (Id{}) || self.device == (Id{}) {
		return false
	}
	select {
	case <-self.done:
		return false
	default:
		return true
	}
}

// Whether the identities name the same network, Sidecar, client and generation.
func computeSpendIdentityMatches(expected *SidecarIdentity, current *SidecarIdentity) bool {
	return current != nil && current.NetworkId == expected.NetworkId && current.SidecarId == expected.SidecarId &&
		current.ClientId == expected.ClientId && current.Generation == expected.Generation
}
