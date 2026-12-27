//go:build !ios_extension && !sidecar_http

// Whose harness config a Sidecar's acknowledgments are read from (DESIGN-COMPUTE §2.8's acknowledgment and
// where-checked rows, §11.4; IC-23, CO-41, CO-43). An agents' enclave is one of its sponsor's devices, so its daemon
// reads the sponsor's compute.disclosures from their vault as their other devices do, and never takes the network's:
//
//	which     the verified row of this Sidecar's own admission says it: an agents' incarnation reads its sponsor's, a
//	          member's device its member's, and a tagged sidecar or the network's indexer enclave no vault at all, so
//	          the network's cover those
//	standing  the admission is judged at every read. One that is revoked, expired or suspended reads nothing, and the
//	          check refuses rather than fall back to the network's
//	read only the sponsor's name is all an enclave is given here. Its row stays no config writer and not
//	          approval-capable, so it acknowledges nothing, and a version it wrote is passed over

package sidecar

import "fmt"

// The store ComputeDisclosureAcks reads and writes through on sidecar.
func newComputeDisclosureStore(sidecar *Sidecar) (func() (*MemberHarnessConfig, error), error) {
	sponsored, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
		Self: func() (Id, error) {
			identity := sidecar.currentIdentity()
			if identity == nil {
				return Id{}, ErrSidecarNoIdentity
			}
			return identity.SidecarId, nil
		},
		Authority: sidecar.enclaveSponsorConfigAuthority,
		Vault: func(repoId Id) MemberHarnessConfigVault {
			client := sidecar.EvsClient()
			if client == nil {
				return nil
			}
			return client.Repo(repoId)
		},
		Alarm: func(alarm *RecordAlarm) {
			logId := alarm.LogId
			sidecar.emitEvent(SidecarEvent{Kind: SidecarEventRecordAlarm, RepoId: &logId, SidecarId: alarm.SidecarId, RecordAlarm: alarm.Reason})
		},
		Clock:    sidecar.clock,
		Settings: sidecar.settings.ModelsKey,
	})
	if err != nil {
		return nil, err
	}
	return func() (*MemberHarnessConfig, error) {
		if sidecar.agentsEnclave() {
			return sponsored, nil
		}
		return sidecar.MemberHarnessConfig()
	}, nil
}

// Whether this Sidecar's own verified row is an agents' enclave's admission, standing or not.
func (self *Sidecar) agentsEnclave() bool {
	identity, follower := self.currentIdentity(), self.ConfigFollower()
	if identity == nil || follower == nil {
		return false
	}
	state := follower.VerifiedState()
	if state == nil {
		return false
	}
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(identity.SidecarId))
	return ok && admission.Agents
}

// The harness config's judgments with this agents' incarnation reading as its sponsor, or ErrHarnessConfigUnavailable
// where its admission does not stand now.
func (self *Sidecar) enclaveSponsorConfigAuthority() (MemberHarnessConfigAuthority, error) {
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	state, err := self.enclaveDaemonState()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessConfigUnavailable, err)
	}
	admission, ok := planEnclaveAdmission(state, identity.SidecarId, self.clock.Now())
	if !ok {
		return nil, fmt.Errorf("%w: this enclave's admission does not stand", ErrHarnessConfigUnavailable)
	}
	authority, err := NewMemberHarnessConfigAuthority(state)
	if err != nil {
		return nil, err
	}
	return &enclaveDaemonSponsorAuthority{MemberHarnessConfigAuthority: authority, sidecarId: identity.SidecarId, sponsorId: admission.MemberId}, nil
}
