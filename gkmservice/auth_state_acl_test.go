// The real states' closed directions, on a stand-in gate that holds no loaded state: every answer of AclGkmAuthState
// is Unknown, which gkm answers 503, a network with no loaded state is asked for, and AclGkmReconcilerState gives no
// state and no standing. On a stand-in that answers from what it holds, AclGkmAuthState hands the gate the guard's
// whole right set (QD-975). The answers of a loaded state run on T2 over the real cache and TEAM's log
// (sidecartest/gkm_auth_state_acl_test.go).

package gkmservice

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A gate that holds no loaded state: what it says of every network, and what it was told.
type coldGkmAclGate struct {
	status sidecar.AclGateStatus

	stateLock  sync.Mutex
	changedIds []sidecar.Id
}

func (self *coldGkmAclGate) State(networkId sidecar.Id) (*sidecar.AclGateSnapshot, sidecar.AclGateStatus) {
	return nil, self.status
}

func (self *coldGkmAclGate) Changed(networkId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.changedIds = append(self.changedIds, networkId)
}

func (self *coldGkmAclGate) HonorScope(networkId sidecar.Id, subjectId sidecar.Id, repoId sidecar.Id, scope sidecar.AclEvsRights, audience sidecar.AclTokenAudience, now time.Time) sidecar.AclScopeAnswer {
	if self.status == sidecar.AclGateUnknown {
		self.Changed(networkId)
	}
	return sidecar.AclScopeUnknown
}

func (self *coldGkmAclGate) Networks() []sidecar.Id {
	return []sidecar.Id{}
}

func (self *coldGkmAclGate) SidecarNetwork(sidecarId sidecar.Id) (sidecar.Id, bool) {
	return sidecar.Id{}, false
}

func (self *coldGkmAclGate) AddInstallCallback(callback sidecar.AclGateInstallFunction) func() {
	return func() {}
}

func (self *coldGkmAclGate) changed() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]sidecar.Id{}, self.changedIds...)
}

// Every answer the state would allow or deny from, asked of it.
func coldGkmAclAnswers(state *AclGkmAuthState, principal *sidecar.Principal) map[string]GkmAuthAnswer {
	repoId, sidecarId, now := sidecar.NewId(), sidecar.NewId(), time.UnixMilli(1790000000000)
	pin := &bridge.AuthPin{Version: 1, Chain: make([]byte, 32)}
	answers := map[string]GkmAuthAnswer{}
	_, answers["Sidecar"] = state.Sidecar(principal, sidecarId)
	answers["HonorScope"] = state.HonorScope(principal, repoId, sidecar.AclEvsRead, now)
	answers["Reads"] = state.Reads(principal, repoId, sidecarId, now)
	_, answers["PendingTargets"] = state.PendingTargets(principal, sidecarId, now)
	_, answers["RepoReaders"] = state.RepoReaders(principal, repoId, now)
	_, answers["RepoWriters"] = state.RepoWriters(principal, repoId, now)
	answers["CheckPin"] = state.CheckPin(principal, pin)
	answers["DelegationReads"] = state.DelegationReads(principal, repoId, make([]byte, 32), now)
	_, answers["DelegationKey"] = state.DelegationKey(principal, make([]byte, 32))
	_, answers["LateHolders"] = state.LateHolders(principal, repoId, "s:00", now)
	answers["HoldersDropped"] = state.HoldersDropped(principal, repoId, pin, now, now)
	return answers
}

// Cold state is no pass: with no gate, a network the cache holds nothing of, or one it holds with nothing loaded,
// every answer is Unknown, and the cache is asked for that network and no other, so one it never heard of, one whose
// first load failed and one it evicted all load again.
func TestAclGkmAuthStateAnswersUnknownWithoutALoadedState(t *testing.T) {
	networkId, sidecarId := connect.NewId(), connect.NewId()
	principal := &sidecar.Principal{NetworkId: networkId, ClientId: connect.NewId(), SidecarId: &sidecarId}
	cases := []struct {
		name string
		gate *coldGkmAclGate
	}{
		{name: "no gate"},
		{name: "a network the cache holds nothing of", gate: &coldGkmAclGate{status: sidecar.AclGateUnknown}},
		{name: "a network with nothing loaded", gate: &coldGkmAclGate{status: sidecar.AclGateNotLoaded}},
	}
	for _, c := range cases {
		var state *AclGkmAuthState
		if c.gate == nil {
			state = NewAclGkmAuthState(nil, nil, nil)
		} else {
			state = NewAclGkmAuthState(c.gate, nil, nil)
		}
		for name, answer := range coldGkmAclAnswers(state, principal) {
			if answer != GkmAuthUnknown {
				t.Errorf("%s: %s answered %d", c.name, name, answer)
			}
		}
		for name, answer := range coldGkmAclAnswers(state, nil) {
			if answer != GkmAuthUnknown {
				t.Errorf("%s: %s with no principal answered %d", c.name, name, answer)
			}
		}
		if c.gate == nil {
			continue
		}
		changed := c.gate.changed()
		if len(changed) == 0 {
			t.Errorf("%s: the cache was not asked for the network", c.name)
		}
		for _, changedId := range changed {
			if changedId != sidecar.Id(networkId) {
				t.Errorf("%s: the cache was told of %s", c.name, changedId)
			}
		}
	}
	// no rev/ reader: gkm cannot tell, which is no revocation and no pass
	err := NewAclGkmAuthState(&coldGkmAclGate{}, nil, nil).CheckRevocation(t.Context(), principal)
	if err == nil || errors.Is(err, ErrGkmTokenRevoked) {
		t.Errorf("a state with no rev/ reader: %v", err)
	}
}

// With no loaded state the reconciler is given none: no network, an error for a state, and no sidecar's standing,
// which keeps every object; with no gate at all it takes no watch, so no reconciler starts on it.
func TestAclGkmReconcilerStateGivesNothingWithoutALoadedState(t *testing.T) {
	for _, status := range []sidecar.AclGateStatus{sidecar.AclGateUnknown, sidecar.AclGateNotLoaded} {
		gate := &coldGkmAclGate{status: status}
		state := NewAclGkmReconcilerState(gate)
		if networkIds := state.Networks(); len(networkIds) != 0 {
			t.Errorf("status %d: networks %v", status, networkIds)
		}
		if networkState, err := state.State(t.Context(), sidecar.NewId()); err == nil || networkState != nil {
			t.Errorf("status %d: a state %+v, %v", status, networkState, err)
		}
		if _, revoked, known, err := state.SidecarStanding(t.Context(), sidecar.NewId()); err != nil || known || revoked {
			t.Errorf("status %d: a standing %t, %t, %v", status, revoked, known, err)
		}
		// the reconciler never asks the cache to load: what it reads is what the host's watch loaded
		if changed := gate.changed(); len(changed) != 0 {
			t.Errorf("status %d: the cache was told of %v", status, changed)
		}
		changes := []*GkmStateChange{}
		stop, err := state.Watch(func(change *GkmStateChange) {
			changes = append(changes, change)
		})
		if err != nil {
			t.Fatal(err)
		}
		stop()
		if len(changes) != 1 || changes[0] != nil {
			t.Errorf("status %d: the watch's first changes %v", status, changes)
		}
	}
	none := NewAclGkmReconcilerState(nil)
	if _, err := none.Watch(func(change *GkmStateChange) {}); err == nil {
		t.Error("a state with no gate took a watch")
	}
	if networkIds := none.Networks(); len(networkIds) != 0 {
		t.Errorf("no gate: networks %v", networkIds)
	}
	if _, err := none.State(t.Context(), sidecar.NewId()); err == nil {
		t.Error("no gate: a state")
	}
	if _, _, known, err := none.SidecarStanding(t.Context(), sidecar.NewId()); err != nil || known {
		t.Errorf("no gate: a standing %t, %v", known, err)
	}
}

// One scope question as a stand-in gate was asked it.
type gkmAclGateAsk struct {
	networkId sidecar.Id
	subjectId sidecar.Id
	repoId    sidecar.Id
	scope     sidecar.AclEvsRights
	audience  sidecar.AclTokenAudience
}

// A gate whose state gives every subject held on every repo, honoring a scope only when it holds every right of it, as
// AclGateCache.HonorScope does, and recording each scope it was asked.
type heldGkmAclGate struct {
	held sidecar.AclEvsRights

	stateLock sync.Mutex
	asks      []*gkmAclGateAsk
}

func (self *heldGkmAclGate) State(networkId sidecar.Id) (*sidecar.AclGateSnapshot, sidecar.AclGateStatus) {
	return nil, sidecar.AclGateNotLoaded
}

func (self *heldGkmAclGate) Changed(networkId sidecar.Id) {
}

func (self *heldGkmAclGate) HonorScope(networkId sidecar.Id, subjectId sidecar.Id, repoId sidecar.Id, scope sidecar.AclEvsRights, audience sidecar.AclTokenAudience, now time.Time) sidecar.AclScopeAnswer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asks = append(self.asks, &gkmAclGateAsk{networkId: networkId, subjectId: subjectId, repoId: repoId, scope: scope, audience: audience})
	if scope != 0 && self.held.Has(scope) {
		return sidecar.AclScopeHonored
	}
	return sidecar.AclScopeRefused
}

// The last scope the gate was asked, nil for none.
func (self *heldGkmAclGate) lastAsk() *gkmAclGateAsk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.asks) == 0 {
		return nil
	}
	return self.asks[len(self.asks)-1]
}

// heldGkmAclGate with a loaded state of its own, counting the loads asked for.
type olderGkmAclGate struct {
	heldGkmAclGate
	snapshot    *sidecar.AclGateSnapshot
	changeCount int
}

func (self *olderGkmAclGate) State(networkId sidecar.Id) (*sidecar.AclGateSnapshot, sidecar.AclGateStatus) {
	return self.snapshot, sidecar.AclGateLoaded
}

func (self *olderGkmAclGate) Changed(networkId sidecar.Id) {
	self.changeCount += 1
}

// A state behind the one a token was scoped from, its proj_v, refuses nothing (§7.9's read row): neither a scope it
// does not give yet nor a sidecar it does not hold yet, and the newer state is asked for. As new as the token, it
// refuses both.
func TestAclGkmAuthStateRefusesNothingBehindTheTokensState(t *testing.T) {
	networkId, sidecarId := connect.NewId(), connect.NewId()
	gate := &olderGkmAclGate{snapshot: &sidecar.AclGateSnapshot{Pin: &bridge.AuthPin{Version: 6}, Config: &sidecar.ConfigState{}, Acl: &sidecar.AclState{}}}
	state := NewAclGkmAuthState(gate, nil, nil)
	for _, c := range []struct {
		version     uint64
		want        GkmAuthAnswer
		changeCount int
	}{{version: 6, want: GkmAuthDenied, changeCount: 0}, {version: 7, want: GkmAuthUnknown, changeCount: 2}} {
		principal := &sidecar.Principal{NetworkId: networkId, ClientId: connect.NewId(), SidecarId: &sidecarId, ProjVersion: c.version}
		if answer := state.HonorScope(principal, sidecar.NewId(), sidecar.AclEvsAdmin, time.UnixMilli(1790000000000)); answer != c.want {
			t.Errorf("a scope asked at %d of a state at 6 answered %d, want %d", c.version, answer, c.want)
		}
		if _, answer := state.Sidecar(principal, sidecar.Id(sidecarId)); answer != c.want {
			t.Errorf("a sidecar asked at %d of a state at 6 answered %d, want %d", c.version, answer, c.want)
		}
		if gate.changeCount != c.changeCount {
			t.Errorf("at %d the newer state was asked for %d times, want %d", c.version, gate.changeCount, c.changeCount)
		}
	}
}

// QD-975: the real state hands the guard's whole right set to the gate cache for the gkm audience, unchanged, and
// answers the cache's verdict on it, so a set is honored only whole: a live repo's admin, whom the gate gives admin,
// rw and r, holds the set a read asks of its admin token, while a deleted repo's standing admin, whom it gives admin
// alone (QD-880), is refused that set and honored admin alone. Reads asks r of the sidecar it names.
func TestAclGkmAuthStateHandsTheGateTheWholeSet(t *testing.T) {
	networkId, sidecarId := connect.NewId(), connect.NewId()
	principal := &sidecar.Principal{NetworkId: networkId, ClientId: connect.NewId(), SidecarId: &sidecarId}
	repoId, otherId, now := sidecar.NewId(), sidecar.NewId(), time.UnixMilli(1790000000000)
	set := sidecar.AclEvsAdmin | sidecar.AclEvsWrite | sidecar.AclEvsRead
	cases := []struct {
		name string
		held sidecar.AclEvsRights
		// what the state answers the set, and admin alone
		setAnswer   GkmAuthAnswer
		adminAnswer GkmAuthAnswer
	}{
		{name: "a live repo's admin", held: set, setAnswer: GkmAuthAllowed, adminAnswer: GkmAuthAllowed},
		{name: "a deleted repo's standing admin", held: sidecar.AclEvsAdmin, setAnswer: GkmAuthDenied, adminAnswer: GkmAuthAllowed},
		{name: "a deleted repo's writer", held: 0, setAnswer: GkmAuthDenied, adminAnswer: GkmAuthDenied},
	}
	for _, c := range cases {
		gate := &heldGkmAclGate{held: c.held}
		state := NewAclGkmAuthState(gate, nil, nil)
		for _, ask := range []struct {
			rights sidecar.AclEvsRights
			want   GkmAuthAnswer
		}{{rights: set, want: c.setAnswer}, {rights: sidecar.AclEvsAdmin, want: c.adminAnswer}} {
			if answer := state.HonorScope(principal, repoId, ask.rights, now); answer != ask.want {
				t.Errorf("%s: %04b answered %d, want %d", c.name, ask.rights, answer, ask.want)
			}
			gateAsk := gate.lastAsk()
			if gateAsk == nil || gateAsk.scope != ask.rights || gateAsk.audience != sidecar.AclTokenAudienceGkm ||
				gateAsk.networkId != sidecar.Id(networkId) || gateAsk.subjectId != sidecar.Id(sidecarId) || gateAsk.repoId != repoId {
				t.Errorf("%s: the gate was asked %+v for %04b", c.name, gateAsk, ask.rights)
			}
		}
		state.Reads(principal, repoId, otherId, now)
		if gateAsk := gate.lastAsk(); gateAsk == nil || gateAsk.scope != sidecar.AclEvsRead || gateAsk.subjectId != otherId {
			t.Errorf("%s: Reads asked the gate %+v", c.name, gateAsk)
		}
	}
}
