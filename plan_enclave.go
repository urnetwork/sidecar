//go:build !ios_extension && !sidecar_http

// The agents' enclave that a person chose as an exit for their models' calls
// (models_egress_enclave.go): it relays bytes between the person's device and
// the company, and holds no login. The choice is in that enclave's settings
// file, which its sponsor signs and the enclave can read but not author.
package sidecar

import (
	"context"
	"strings"
	"time"
)

// Only a known, running agents' incarnation of this enclave. A provider is
// never taken from the requesting peer, a name or an unsigned ask.
func planEnclaveIncarnation(file *EnclaveSettingsFile, tagId Id, device Id) bool {
	if file == nil || file.Role != "agents" || file.EnclaveId == (Id{}) || EnclaveIdTagAtom(file.EnclaveId) != tagId || len(file.Incarnations) == 0 {
		return false
	}
	incarnation := file.Incarnations[len(file.Incarnations)-1]
	return incarnation != nil && incarnation.Step == EnclaveStepRunning && incarnation.SidecarId != nil && *incarnation.SidecarId == device
}

// The sponsor of an agents' enclave which still stands at this config pin.
func planEnclaveAdmission(state *ConfigState, device Id, now time.Time) (*ConfigEnclaveAdmission, bool) {
	if state == nil {
		return nil, false
	}
	row, standing := state.standingSidecar(device, now.UnixMilli())
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || !admission.Agents || state.Suspended(device) {
		return nil, false
	}
	acl, err := state.Acl()
	if err != nil || !acl.EvsMember(device, admission.MemberId, now) {
		return nil, false
	}
	return admission, true
}

// Read the personal vault under its existing writer checks. Only the
// admitted daemon gets the read-only mapping to its sponsor. An indexer
// and an ordinary tagged sidecar get no mapping at all.
func (self *Sidecar) planEnclaveSettings() (*EnclaveSettingsStore, error) {
	identity := self.currentIdentity()
	if identity == nil || self.EvsClient() == nil {
		return nil, ErrPlanEnclave
	}
	device := identity.SidecarId
	return NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{
		Self: func() (Id, error) { return device, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) {
			state, err := self.enclaveDaemonState()
			if err != nil {
				return nil, err
			}
			authority, err := NewMemberHarnessConfigAuthority(state)
			if err != nil {
				return nil, err
			}
			if admission, ok := planEnclaveAdmission(state, device, self.clock.Now()); ok {
				if !self.webFetchEnclave() {
					return nil, ErrPlanEnclave
				}
				return &enclaveDaemonSponsorAuthority{MemberHarnessConfigAuthority: authority, sidecarId: device, sponsorId: admission.MemberId}, nil
			}
			return authority, nil
		},
		Vault: func(id Id) MemberHarnessConfigVault {
			client := self.EvsClient()
			if client == nil {
				return nil
			}
			return client.Repo(id)
		},
		Settings: self.settings.Enclave,
		Alarm: func(alarm *RecordAlarm) {
			logId := alarm.LogId
			self.emitEvent(SidecarEvent{Kind: SidecarEventRecordAlarm, RepoId: &logId, SidecarId: alarm.SidecarId, RecordAlarm: alarm.Reason})
		},
	})
}

// The settings file of the enclave that admission names, nil where the vault lists none.
func (self *Sidecar) planEnclaveFile(ctx context.Context, admission *ConfigEnclaveAdmission) (*EnclaveSettingsFile, error) {
	store, err := self.planEnclaveSettings()
	if err != nil {
		return nil, err
	}
	place, err := store.place()
	if err != nil {
		return nil, err
	}
	id, err := place.planEnclaveListed(ctx, admission)
	if err != nil || id == nil {
		return nil, err
	}
	read, err := store.readAt(ctx, place, *id)
	if err != nil {
		return nil, err
	}
	return read.File, nil
}

// The id of the enclave that admission names, as the vault lists its file now, nil for none. The directory can suggest
// ids, never grant access: only an id that matches the tag in the verified admission is taken, and its file still has to
// name the incarnation. No offline or stale listing authorizes a new login copy.
func (self *enclaveSettingsPlace) planEnclaveListed(ctx context.Context, admission *ConfigEnclaveAdmission) (*Id, error) {
	vault, ok := self.vault.(*EvsRepo)
	if !ok || vault == nil || self.memberId != admission.MemberId {
		return nil, ErrPlanEnclave
	}
	list, err := vault.List(ctx, &EvsReadArgs{Path: strings.TrimSuffix(enclaveSettingsDirectory, "/")})
	if err != nil {
		return nil, err
	}
	if list.Offline != nil {
		return nil, ErrPlanEnclave
	}
	for _, entry := range list.Entries {
		id, err := ParseId(strings.TrimSuffix(string(entry.Name), ".json"))
		if err != nil || EnclaveIdTagAtom(id) != admission.EnclaveTagId || enclaveSettingsDirectory+string(entry.Name) != EnclaveSettingsPath(id) {
			continue
		}
		return &id, nil
	}
	return nil, nil
}
