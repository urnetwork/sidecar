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
		witness.native = true
		witness.installSealingGuard()
	}
	removeFollower, err := self.AddComponent(follower)
	if err != nil {
		if witness != nil {
			witness.close()
		}
		return nil, err
	}
	if page && follower.args.HeadCheckClients != nil {
		// a page's replica attaches no evs component, which keeps a native member's hints stream
		_, evs := follower.args.HeadCheckClients()
		removeStoreHints, err := self.AddComponent(&pageStoreHints{client: evs})
		if err != nil {
			removeFollower()
			return nil, err
		}
		return func() {
			removeStoreHints()
			removeFollower()
		}, nil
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

// A native host uses the same store-bound witness as the page Worker's connect leg, for every store.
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
// Each call makes a component, whose client's storage status sources stay until its Close: for a caller that attaches
// it. ComponentEvs answers its client alone.
func (self *MemberReplica) EvsComponent() *EvsComponent {
	return NewEvsComponent(self.evs)
}

// The client EvsComponent attaches, whether or not the enrolled anchor has been checked yet: its own calls wait or
// refuse until then.
func (self *MemberReplica) ComponentEvs() *EvsClient {
	return self.evs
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
