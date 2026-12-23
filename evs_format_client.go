//go:build !ios_extension

// Whether this client's network is in §19.11's format2 gate (§11.6's format row, §19.11; EVS2-M10-14): the gate api
// lists among a network's open gates in core's answer, GET /sidecar/sync/core's gates (plan-CORE-core-hint-body #2,
// SidecarConfig.GatesFor), which the client takes as a candidate, never as authority (§5.6). It decides only what this
// client writes: outside the gate every version it writes is versioning 0 and carries no format-2 value, so a format-1
// network never meets VERSIONING from 5c, and evs holds every push to the gate itself.
//
// The answer comes from the core state the composition keeps (SetFormat2Source), which reads the gates of the newest
// core answer it holds; until one is set, or while it holds none, Format2Admitted answers false, which fails closed to
// format 1. A client whose EvsSettings.MaxFormat is 1 answers false whatever the gate says, so it writes, as it reads,
// as a format-1 client does (EVS2-M10-30).
//
// api's gates are of its own stores. A store a device holds, an island or a network's, takes format 2 by its holder's
// choice alone, off until the person who holds it turns it on (storage_format2.go), so while it is off a client writes
// format 1 to one whatever core says: evs there would refuse the first small file with VERSIONING. A device that holds
// the store reads its own choice, and any other the holder's newest answer's, unknown before the first. Its own
// SidecarStorageSettings.Format2 admits it whatever the holder said.
//
// On every leg but ios_extension. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"slices"
)

// The gate's name in core's gates (§19.11).
const EvsFormat2GateName = "format2"

// Whether core's answer lists the format2 gate open for this client's network.
func EvsFormat2AdmittedBy(core *SidecarSyncCore) bool {
	return core != nil && slices.Contains(core.Gates, EvsFormat2GateName)
}

// Sets where Format2Admitted reads the gate: the composition's view of the newest core answer, true only while the
// network is in the format2 gate. nil removes it, which answers false.
func (self *EvsClient) SetFormat2Source(admitted func() bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if admitted == nil {
		self.format2Source = nil
		return
	}
	self.format2Source = func() (bool, bool) {
		// core's gates are the hosted store's alone
		return self.ReachesHostedStore() && admitted(), true
	}
}

// The network's rollout gate. An unknown result cannot establish that a repo has no format-2 history.
// MaxFormat limits this binary's capabilities independently of the network's rollout.
func (self *EvsClient) Format2Gate() (admitted bool, known bool) {
	self.stateLock.Lock()
	source := self.format2Source
	self.stateLock.Unlock()
	if source == nil {
		return false, false
	}
	return source()
}

// Whether this client can write format 2 on its network. Format-1 and unknown-gate writers stay at format 1.
func (self *EvsClient) Format2Admitted() bool {
	if self.settings != nil && self.settings.MaxFormat < 2 {
		return false
	}
	admitted, known := self.Format2Gate()
	return known && admitted
}

// Whether the plan's writes may be of format 2: the client's gate as the plan first asked, for every write of it. The
// gate closes for the moment between a notice of core's and the answer it asks for, so a plan that asked it once a
// write could take the index's files into the push and then write them versioned, which every reader ignores.
func (self *EvsWritePlan) admitsFormat2(client *EvsClient) bool {
	if self.format2 == nil {
		admitted := client.Format2Admitted()
		self.format2 = &admitted
	}
	return *self.format2
}

// Installs the verifying reader and binds rollout to this enrolled host's current, signed membership. The first
// matching host binding also owns the attached client's approval lookups and applies the drops it reads as executed.
// The server enforces each format-2 write.
func (self *Sidecar) BindEvsFormat2(client *EvsClient) {
	client.EnableFormat2Reader()
	matchingIdentity := self.matchesEvsIdentity(client)
	client.stateLock.Lock()
	client.format2Source = func() (bool, bool) {
		return self.evsFormat2Gate(client)
	}
	if client.effectLookupSidecar == nil && matchingIdentity {
		client.effectLookupSidecar = self
	}
	client.stateLock.Unlock()
	if matchingIdentity {
		client.giveDropApplier(func(ctx context.Context, drop *SidecarExecutedDrop) error {
			_, err := self.ApplyExecutedDrop(ctx, drop)
			return err
		})
	}

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.followCoreGates = true
	if self.generation != nil {
		self.generation.startCoreSyncWithLock()
	}
}

// Whether the client and the host identify the same enrolled device.
func (self *Sidecar) matchesEvsIdentity(client *EvsClient) bool {
	hostIdentity, clientIdentity := self.Identity(), client.args.Identity()
	return hostIdentity != nil && clientIdentity != nil && hostIdentity.NetworkId == client.NetworkId() &&
		clientIdentity.NetworkId == hostIdentity.NetworkId && clientIdentity.SidecarId == hostIdentity.SidecarId &&
		bytes.Equal(clientIdentity.IdentityPublicKey, hostIdentity.IdentityPublicKey)
}

// Membership comes from the standing config follower. Core describes only the rollout for its authenticated bearer.
func (self *Sidecar) evsFormat2Gate(client *EvsClient) (bool, bool) {
	generation := self.runningGeneration()
	if generation == nil || generation.ctx.Err() != nil || self.instance.stateError() != nil ||
		generation.networkId != client.NetworkId() || self.lifecycleState() != SidecarStateOnline {
		return false, false
	}
	identity := client.args.Identity()
	if identity == nil || identity.NetworkId != generation.networkId || identity.ClientId != generation.identity.ClientId ||
		identity.SidecarId != generation.identity.SidecarId || identity.Generation != generation.generation ||
		!bytes.Equal(identity.IdentityPublicKey, generation.identity.IdentityPublicKey) {
		return false, false
	}
	follower := self.ConfigFollower()
	if follower == nil {
		return false, false
	}
	config := follower.Client()
	if config == nil {
		return false, false
	}
	state := config.State()
	if state == nil || state.NetworkId() != identity.NetworkId || !bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) ||
		!self.admittedBy(config.Authority()) {
		return false, false
	}
	inUseHeld, reachesHeld := self.storeInUseHeld(), !client.ReachesHostedStore()
	heldAdmits, heldKnown := self.storageSettings().Format2, true
	if inUseHeld && !heldAdmits {
		held, known := self.heldStoreFormat2()
		heldAdmits, heldKnown = held.On, known
	}
	return evsFormat2GateOf(inUseHeld, reachesHeld, heldAdmits, heldKnown, generation.currentCore())
}

// The gate of the store a client writes to and whether it is known: a held store's is its holder's, closed by default,
// and the hosted one's is core's. While the store the device uses and the one the client reaches differ, as before the
// client follows a move, no format 2 is written.
func evsFormat2GateOf(inUseHeld bool, reachesHeld bool, heldAdmits bool, heldKnown bool, core *SidecarSyncCore) (admitted bool, known bool) {
	switch {
	case inUseHeld && reachesHeld:
		return heldAdmits, heldKnown
	case inUseHeld || reachesHeld:
		return false, true
	}
	return EvsFormat2AdmittedBy(core), core != nil
}

// Whether the store this device's clients use now is one a device holds, an island or the network's.
func (self *Sidecar) storeInUseHeld() bool {
	return !storageRefHosted(self.storeRefInUse())
}

// The store this device's clients use now, a copy.
func (self *Sidecar) storeRefInUse() StorageStoreRef {
	tracker := self.storeTracker()
	initialized, inUse := func() (bool, StorageStoreRef) {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		return tracker.initialized, tracker.inUse.clone()
	}()
	if !initialized {
		inUse = self.currentStoreRef()
	}
	return inUse
}
