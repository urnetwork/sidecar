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
// Every call answers the same component until it closes: each component adds what its client keeps to the storage
// status, so a second would count each change that waits once more.
func (self *MemberReplica) EvsComponent() *EvsComponent {
	self.evsComponentLock.Lock()
	defer self.evsComponentLock.Unlock()
	if component, ok := self.evsComponent.(*EvsComponent); ok && !component.ended() {
		return component
	}
	component := NewEvsComponent(self.evs)
	self.evsComponent = component
	return component
}

// Native members use the same verified group, sealed generations and temporary
// config-head reader for recovery that they use for ordinary file access.
func (self *MemberReplica) installRecovery(group *GkmGroupClient) {
	self.removeRecovery = self.running.InstallNetworkRecovery(group)
}

// Runs the enrolled device’s record writer and resumes pending erasures with its client generation.
func (self *SidecarConfigFollower) attachRecord(record *SidecarRecord) (func(), error) {
	record.SetVaultFiler(self.sidecar.fileMemberVault)
	return self.sidecar.AddComponent(NewRecordComponent(record))
}
