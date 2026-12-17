//go:build !ios_extension && !sidecar_http

// The network indexer's mailing address can be registered before it serves
// (§11.6 and §11.10). The existing key pass still waits for two published
// lifetimes. The Team's notice period and listen authorization apply too.
package sidecar

import (
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The live designation and listen grant of the local indexer incarnation.
// A regular receiver has no additional gate. The grant is checked against
// the same installed policy that originally admitted the listen.
type EnclaveIndexerServingGate struct {
	SidecarId Id
	State     func() (*ConfigState, error)
	Services  MailIndexerServices
	MayListen func() bool
	Storage   func() *SidecarStorageState
	Settings  *EnclaveSettings
}

// Both incarnations may post their own keys during a handoff. Selecting the
// newest already-serving incarnation here would prevent its first listen.
func enclaveMailDesignation(state *ConfigState, sidecarId Id, services MailIndexerServices, nowMs int64, delay time.Duration) (*ConfigEnclaveIndexer, bool) {
	if state == nil || services == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, false
	}
	row, standing := state.standingSidecar(sidecarId, nowMs)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !standing || !ok || admission.Agents {
		return nil, false
	}
	acl, err := state.Acl()
	if err != nil || acl.Suspended(sidecarId) {
		return nil, false
	}
	// In member scopes the enclave may index mail a member shared, but
	// the member's devices alone receive it.
	mode, known := mailTeamMailMode(state)
	if !known || mode == protocol.TeamMailMode_TEAM_MAIL_MODE_MEMBER_SCOPES {
		return nil, false
	}
	designation, ok := state.EnclaveIndexer(nowMs, delay, nil)
	if !ok || admission.EnclaveTagId != EnclaveIdTagAtom(designation.EnclaveId) || !slices.Contains(designation.Incarnations, sidecarId) {
		return nil, false
	}
	offered, opened := services(designation.Indexer())
	if !opened || !slices.Contains(offered, protocol.IndexerService_INDEXER_SERVICE_MAIL) {
		return nil, false
	}
	return designation, true
}

// The signed store designation on Community names the individual holder
// and its persistent disk. It cannot name a stable enclave id. The receiver
// separately checks that this store still holds the mail repos.
func (self *EnclaveIndexerServingGate) eligible(state *ConfigState, now time.Time) (bool, time.Time) {
	if self.Settings == nil || self.Settings.IndexerTeamReceptionDelay <= 0 || state == nil || self.Services == nil {
		return false, time.Time{}
	}
	if self.Storage != nil {
		if storage := self.Storage(); mailCommunityStorage(storage) {
			row, standing := state.standingSidecar(self.SidecarId, now.UnixMilli())
			admission, enclave := ConfigRowEnclaveAdmission(row)
			if !storage.HolderThis || !standing || !enclave || admission.Agents || !state.AuthFeatureOn(AuthFeatureEnclaves) ||
				row.GetCapabilities()&configCapabilityPersistentDisk == 0 || state.teamNetwork() {
				return false, time.Time{}
			}
			store, ok := state.StoreIndexer()
			if !ok || store.SidecarId != self.SidecarId || store.Scope != protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
				return false, time.Time{}
			}
			offered, opened := self.Services(store)
			return opened && slices.Contains(offered, protocol.IndexerService_INDEXER_SERVICE_MAIL), time.Time{}
		}
	}
	indexer, ok := enclaveMailDesignation(state, self.SidecarId, self.Services, now.UnixMilli(), self.Settings.IndexerTeamReceptionDelay)
	if !ok {
		return false, time.Time{}
	}
	if !indexer.Receiving {
		return true, time.UnixMilli(indexer.ReceptionMs)
	}
	return true, time.Time{}
}

// Whether this incarnation may serve under a live key. The second answer
// is the Team's exact earliest reception time when that alone is pending.
func (self *EnclaveIndexerServingGate) receiving(now time.Time) (bool, time.Time) {
	if self == nil {
		return true, time.Time{}
	}
	allowed, at, _ := self.reception(now)
	return allowed, at
}

// An unknown designation denies a stream but proves nothing to the
// keeper. A known pending grant or notice is an explicit negative answer.
func (self *EnclaveIndexerServingGate) reception(now time.Time) (bool, time.Time, error) {
	if self.State == nil || self.MayListen == nil {
		return false, time.Time{}, ErrEnclaveIndexerUnavailable
	}
	state, err := self.State()
	if err != nil {
		return false, time.Time{}, err
	}
	ok, at := self.eligible(state, now)
	if !ok {
		return false, time.Time{}, ErrEnclaveIndexerUnavailable
	}
	// Opening services may have waited for a config key. An intervening
	// revocation or change of mail mode requires a fresh decision.
	current, err := self.State()
	if err != nil {
		return false, time.Time{}, err
	}
	if current == nil || current.n != state.n || current.chain != state.chain {
		return false, time.Time{}, ErrEnclaveSettingsConflict
	}
	if !self.MayListen() {
		return false, time.Time{}, nil
	}
	return at.IsZero(), at, nil
}

// Role readiness starts billing. Reception is a later change within running.
func (self EnclaveReadiness) RoleReady(role protocol.EnclaveRole) bool {
	switch role {
	case protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER:
		return self.MailReceiverUp && self.SearchUp
	case protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS:
		return self.HarnessServing && self.CardsTakenOver
	}
	return false
}
