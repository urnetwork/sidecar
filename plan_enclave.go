//go:build !ios_extension && !sidecar_http

// Personal plans in an agents' enclave (§30.12). A sponsor signs the choice
// in that enclave's settings file. An enclave can read but cannot author the
// file. Its tag, sponsor, current admission and the specific incarnation in
// the file must still agree when a device issues or opens a copy.
package sidecar

import (
	"context"
	"strings"
	"time"
)

// The exact warning shown before enabling each Cathedral enclave (QD-1769).
const PlanCathedralWarning = "So on Cathedral, URnetwork's account key and Cathedral's staff could read the login."

// Only a known, running agents' incarnation of this enclave. A provider is
// never taken from the requesting peer, a name or an unsigned ask.
func planEnclaveIncarnation(file *EnclaveSettingsFile, tagId Id, device Id) bool {
	if file == nil || file.Role != "agents" || file.EnclaveId == (Id{}) || EnclaveIdTagAtom(file.EnclaveId) != tagId || len(file.Incarnations) == 0 {
		return false
	}
	incarnation := file.Incarnations[len(file.Incarnations)-1]
	return incarnation != nil && incarnation.Step == EnclaveStepRunning && incarnation.SidecarId != nil && *incarnation.SidecarId == device
}

// The provider decision is separate from the relay. A missing or unfamiliar
// provider cannot silently acquire a copy under a less restrictive policy.
func planEnclaveCopy(file *EnclaveSettingsFile, tagId Id, device Id) bool {
	if !planEnclaveIncarnation(file, tagId, device) {
		return false
	}
	switch file.Provider {
	case "cathedral":
		return file.CathedralPlanLogins
	case "aws", "gcp", "hippius", "lium", "reference":
		return true
	default:
		return false
	}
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

// The directory can suggest ids, never grant access. Only open a file whose
// id matches the tag in the verified admission. No offline or stale listing
// authorizes a new login copy.
func (self *Sidecar) planEnclaveFile(ctx context.Context, admission *ConfigEnclaveAdmission) (*EnclaveSettingsFile, error) {
	store, err := self.planEnclaveSettings()
	if err != nil {
		return nil, err
	}
	place, err := store.place()
	if err != nil {
		return nil, err
	}
	vault, ok := place.vault.(*EvsRepo)
	if !ok || vault == nil || place.memberId != admission.MemberId {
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
		read, err := store.readAt(ctx, place, id)
		if err != nil {
			return nil, err
		}
		return read.File, nil
	}
	return nil, nil
}

// A plan-only host over the usual repository, identity and key checks.
// Nothing outside the plan store and a parsed plan record gets this host.
type planDeviceSealHost struct {
	*deviceSealSidecarHost
	ctx context.Context
}

// Preserve the sponsor for an agents' admission even on projections where
// tagged subjects have no ordinary member id.
func (self *planDeviceSealHost) self() (*deviceSealSelf, error) {
	me, err := self.deviceSealSidecarHost.self()
	if err != nil {
		return nil, err
	}
	if modelEgressInPage {
		if !self.sidecar.planPageMember(me) {
			return nil, ErrDeviceSealRefused
		}
		me.Platform = DeviceSealPlatformPage
		return me, nil
	}
	if me.MemberId == nil {
		state, err := self.sidecar.enclaveDaemonState()
		if err != nil {
			return nil, err
		}
		if admission, ok := planEnclaveAdmission(state, me.SidecarId, self.sidecar.clock.Now()); ok && self.sidecar.webFetchEnclave() {
			me.MemberId = &admission.MemberId
		}
	}
	return me, nil
}

// Use the ordinary predicate for a member device. A tagged device can only
// qualify through this live, per-enclave check, including for its own copy.
func (self *planDeviceSealHost) consented(device Id, memberId Id) (bool, error) {
	state, err := self.sidecar.enclaveDaemonState()
	if err != nil {
		return false, err
	}
	if !configRowEnclave(state.SidecarRow(device)) {
		return self.deviceSealSidecarHost.consented(device, memberId)
	}
	admission, ok := planEnclaveAdmission(state, device, self.sidecar.clock.Now())
	if !ok || admission.MemberId != memberId {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(self.ctx, self.sidecar.planSettings().CallTimeout)
	defer cancel()
	file, err := self.sidecar.planEnclaveFile(ctx, admission)
	if err != nil {
		return false, err
	}
	if !planEnclaveCopy(file, admission.EnclaveTagId, device) {
		return false, nil
	}
	current, err := self.sidecar.enclaveDaemonState()
	if err != nil {
		return false, err
	}
	fresh, ok := planEnclaveAdmission(current, device, self.sidecar.clock.Now())
	return ok && *fresh == *admission, nil
}

// A scoped view, leaving the shared sealer untouched.
func planSealer(ctx context.Context, base *DeviceSealer) *DeviceSealer {
	host, ok := base.host.(*deviceSealSidecarHost)
	if !ok {
		return base
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sealer := &DeviceSealer{host: &planDeviceSealHost{deviceSealSidecarHost: host, ctx: ctx}, settings: base.settings, clock: base.clock}
	if sidecarEnrolledPageLeg {
		sealer.pagePurpose = planPagePurpose
	}
	return sealer
}

// Keep credential custody registration for this store, just as for the
// ordinary one. Only the plan component gets its reference.
func newPlanConnectionStore(sidecar *Sidecar) (*ConnectionStore, error) {
	store, err := newSidecarConnectionStore(sidecar)
	if err != nil {
		return nil, err
	}
	store.sealer = planSealer(sidecar.ctx, store.sealer)
	return store, nil
}

// The confirmed act is specific to this enclave. A harness, daemon running
// inside an enclave, or read-only peer cannot enable it.
type DaemonPlanEnclaveParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id"`
	On      bool   `json:"on"`
	Warning string `json:"warning,omitempty"`
}

// Switch the sponsor's choice on an existing agents' enclave. The normal
// settings write guards the member, signer and version again on commit.
func (self *Sidecar) SetPlanEnclaveCopy(ctx context.Context, origin SidecarActOrigin, args *DaemonPlanEnclaveParams) error {
	if origin != SidecarActConfirmed || args == nil || args.On && args.Warning != PlanCathedralWarning {
		return ErrPlanSigninRefused
	}
	id, err := ParseId(args.Id)
	if err != nil {
		return ErrPlanSigninRefused
	}
	end, err := self.PlanEnd()
	if err != nil {
		return err
	}
	if _, _, err := end.who(origin); err != nil {
		return err
	}
	store, err := self.planEnclaveSettings()
	if err != nil {
		return err
	}
	read, err := store.Read(ctx, id)
	if err != nil {
		return err
	}
	if read.File == nil || read.File.Role != "agents" || read.File.Provider != "cathedral" {
		return ErrPlanEnclave
	}
	read.File.CathedralPlanLogins = args.On
	if _, err := store.Write(ctx, read, read.File); err != nil {
		return err
	}
	if keeper, err := self.DeviceSealKeeper(); err == nil {
		keeper.Poke()
	}
	return nil
}
