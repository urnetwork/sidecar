//go:build !ios_extension && !sidecar_http

// A connect generation delivers team hints through its subprotocol.
package sidecar

import "context"

// Registers the network follower for every local client generation.
func (self *Sidecar) attachConfigFollower(follower *SidecarConfigFollower) (func(), error) {
	var witness *pageWitness
	page := false
	if self.settings.Connect != nil {
		_, page = self.settings.Connect.Platform.(*pageConnectPlatform)
	}
	if follower.args.HeadCheckClients != nil && !page && self.PageConnect() == nil {
		witness = newPageWitness(follower.ctx, self, newPageWitnessSources(self), DefaultPageWitnessSettings())
		witness.localOnly = true
		witness.installSealingGuard()
	}
	removeFollower, err := self.AddComponent(follower)
	if err != nil {
		if witness != nil {
			witness.close()
		}
		return nil, err
	}
	if witness == nil {
		return removeFollower, nil
	}
	removeWitness, err := self.AddComponent(&nativeStoreHeadCheck{witness: witness})
	if err != nil {
		witness.close()
		removeFollower()
		return nil, err
	}
	return func() {
		removeWitness()
		removeFollower()
	}, nil
}

// The native Community host uses the same store-bound witness as the page Worker's connect leg.
type nativeStoreHeadCheck struct {
	witness *pageWitness
}

// Names the component.
func (self *nativeStoreHeadCheck) Name() string { return "headcheck" }

// Starts monitoring the selected store on this dispatcher.
func (self *nativeStoreHeadCheck) Attach(env *SidecarEnv) error { return self.witness.attach(env) }

// Joins the attached witness before the follower leaves.
func (self *nativeStoreHeadCheck) Close() { self.witness.close() }

// Begins following this generation's identity and passes team notices until the generation ends.
func (self *SidecarConfigFollower) Attach(env *SidecarEnv) error {
	if err := self.followIdentity(env.Identity); err != nil {
		return err
	}
	if env.Subprotocol != nil {
		if hints := self.args.Hints; hints != nil {
			for _, topic := range []string{PushTopicGkm, PushTopicGkmGroupPrefix} {
				if remove, err := env.Subprotocol.Subscribe(topic, hints.Receive); err == nil {
					context.AfterFunc(env.Ctx, remove)
				}
			}
			hints.Resync()
		}
		if unsubscribe, err := env.Subprotocol.Subscribe(PushTopicTeam, self.receiveNotice); err == nil {
			context.AfterFunc(env.Ctx, unsubscribe)
		}
	}
	return nil
}

// The connect component subscribes at attachment, including while the follower is joining.
// Public reads use Evs only after the enrolled anchor has been checked.
func (self *MemberReplica) EvsComponent() *EvsComponent {
	return NewEvsComponent(self.evs)
}

// Adds the replica's evs component to its Sidecar until the replica closes: what other devices commit is heard, a
// change queued while the store's holder was away is delivered, and copies of erased versions leave the cache.
func (self *MemberReplica) attachEvs() error {
	remove, err := self.running.AddComponent(self.EvsComponent())
	if err != nil {
		return err
	}
	self.removeEvs = remove
	return nil
}

// Native members use the same verified group, sealed generations and temporary
// config-head reader for recovery that they use for ordinary file access.
func (self *MemberReplica) installRecovery(group *GkmGroupClient) {
	self.removeRecovery = self.running.InstallNetworkRecovery(group)
}

// Readies what runs the enrolled device’s record writer, resumes pending erasures and keeps the member's vault made with
// its client generation, and answers what starts it, the team's directory with it. The vault's keeper is made here, before the writer is bound to the
// network: bound first, it could seal for a vault that nobody finished.
func (self *SidecarConfigFollower) attachRecord(record *SidecarRecord, config *ConfigClient, evs *EvsClient) (func() (func(), error), error) {
	vault, err := newRecordVaultMember(record, config, evs, func(ctx context.Context) error {
		_, err := self.WaitStanding(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	vault.filing = self.sidecar.awaitFiling
	return func() (func(), error) {
		component := NewRecordComponent(record).(*recordComponent)
		component.vault = vault
		removeRecord, err := self.sidecar.AddComponent(component)
		if err != nil || !self.args.HostApprovals {
			return removeRecord, err
		}
		// the team's directory acts for its person, as the gate does, so a host with none reads it alone
		removeDirectory, err := self.hostDirectory(record, config, evs)
		if err != nil {
			removeRecord()
			return nil, err
		}
		return func() {
			removeDirectory()
			removeRecord()
		}, nil
	}, nil
}
