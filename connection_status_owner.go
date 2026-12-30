//go:build !ios_extension && !sidecar_http

// Who owns a verified read on this device: its committed enrollment, and the member replica or the generation's
// transport behind it. The connections' status (oauth_daemon.go), a Team read's member scope (member_team_scope.go)
// and the disclosures' reviews sample it before and after a read and publish nothing where it moved. On every compute
// leg, ur.io's page Worker's among them, since a program's export there pins the member scope too (PROG-M13-19).

package sidecar

import (
	"bytes"
	"fmt"
)

// A read that found its owner, its network's state or a lock of theirs moving, and so published nothing: it says
// nothing of who asks, and the next read may answer (see SettledConnectionRead).
var errConnectionReadMoved = fmt.Errorf("%w: its state moved under the read", ErrConnectionRefused)

// The local enrollment and the owner of its verified reads. The transport is relevant only without a member
// replica. The identity's public fields are immutable.
type connectionStatusOwner struct {
	identity   *SidecarIdentity
	replica    *MemberReplica
	generation *sidecarGeneration
}

// Compares owners across a read. An unchanged enrollment can have a fresh in-memory identity copy.
func (self connectionStatusOwner) matches(other connectionStatusOwner) bool {
	return self.replica == other.replica && self.generation == other.generation &&
		connectionStatusIdentityMatches(self.identity, other.identity)
}

// Closes when the owner's member replica retires, never for an owner with none.
func (self connectionStatusOwner) done() <-chan struct{} {
	if self.replica == nil {
		return nil
	}
	return self.replica.ctx.Done()
}

// Whether the owner's member replica retired.
func (self connectionStatusOwner) ended() bool {
	return self.replica != nil && self.replica.ctx.Err() != nil
}

// Compares the actual committed binding, including both public keys.
func connectionStatusIdentityMatches(a, b *SidecarIdentity) bool {
	return a != nil && b != nil && a.NetworkId == b.NetworkId && a.SidecarId == b.SidecarId &&
		a.ClientId == b.ClientId && a.Generation == b.Generation &&
		bytes.Equal(a.IdentityPublicKey, b.IdentityPublicKey) && bytes.Equal(a.ClientPublicKey, b.ClientPublicKey)
}

// Samples the owner without waiting or calling getters under either lock. Replica registration takes
// memberReplicaLock before stateLock, including when it installs a fresh replica.
func (self *Sidecar) connectionStatusOwner() (connectionStatusOwner, error) {
	if !self.memberReplicaLock.TryRLock() {
		return connectionStatusOwner{}, errConnectionReadMoved
	}
	defer self.memberReplicaLock.RUnlock()
	if !self.stateLock.TryLock() {
		return connectionStatusOwner{}, errConnectionReadMoved
	}
	defer self.stateLock.Unlock()
	if self.closed || (self.ctx != nil && self.ctx.Err() != nil) {
		return connectionStatusOwner{}, ErrConnectionRefused
	}
	identity := self.identity
	if identity == nil {
		return connectionStatusOwner{}, ErrSidecarNoIdentity
	}
	if self.networkId == nil || *self.networkId != identity.NetworkId || identity.Generation <= self.endedGeneration {
		return connectionStatusOwner{}, ErrConnectionRefused
	}

	replica, known := self.registeredMemberReplicaWithLock()
	if !known {
		return connectionStatusOwner{}, ErrConnectionRefused
	}
	owner := connectionStatusOwner{identity: identity, replica: replica}
	if replica != nil {
		if replica.ctx.Err() != nil {
			return connectionStatusOwner{}, ErrConnectionRefused
		}
	} else if generation := self.generation; generation != nil {
		if generation.ctx.Err() != nil || generation.generation != identity.Generation ||
			!connectionStatusIdentityMatches(generation.identity, identity) {
			return connectionStatusOwner{}, ErrConnectionRefused
		}
		owner.generation = generation
	}
	return owner, nil
}

// The registered member replica, nil where there is none. A registered value that is no replica is not known, so a
// caller never takes it for none. The caller holds memberReplicaLock, as a reader or alone.
func (self *Sidecar) registeredMemberReplicaWithLock() (*MemberReplica, bool) {
	if self.memberReplica == nil {
		return nil, true
	}
	replica, _ := self.memberReplica.(*MemberReplica)
	return replica, replica != nil
}

// The follower behind owner's verified reads: the member replica's own, or, for a network ur daemon hosts, which opens
// no replica, the config component that follows for it. Nil where neither runs.
func (self *Sidecar) connectionStatusFollower(owner connectionStatusOwner) *SidecarConfigFollower {
	if owner.replica != nil {
		return owner.replica.follower
	}
	return self.ConfigFollower()
}
