//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The compile net's documents for the external rule plan tests (listeners_rule_plan_test.go), which judge badges with
// device's own code and so cannot reach the net themselves: a head holding a document, with the listeners feature on,
// planned as a save plans it, and a component whose rules backend plans over it and records what it would save.

package sidecar

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A rules backend over a fixed source: PlanAclSave's real plan, the person's right to edit as set, and each save
// recorded with the error set.
type listenersRulesForTest struct {
	source  *ListenersRuleSource
	mayEdit bool
	saveErr error
	saved   [][]byte
	bases   []ListenersRuleBase
}

// See ListenersRules.
func (self *listenersRulesForTest) Source(ctx context.Context) (*ListenersRuleSource, error) {
	if self.source == nil {
		return nil, ErrListenersNoState
	}
	return self.source, nil
}

// See ListenersRules: the save's own plan over the source's head and state.
func (self *listenersRulesForTest) Plan(ctx context.Context, source *ListenersRuleSource, document []byte) (*AclSavePlan, error) {
	return PlanAclSave(ctx, &AclSaveInput{Policy: document, Head: source.Head, State: source.State,
		Now: time.UnixMilli(source.State.TimeMs()), ResolveScope: source.State.TeamScope})
}

// See ListenersRules.
func (self *listenersRulesForTest) MayEdit() bool {
	return self.mayEdit
}

// See ListenersRules.
func (self *listenersRulesForTest) Save(ctx context.Context, document []byte, base *ListenersRuleBase) error {
	if self.saveErr != nil {
		return self.saveErr
	}
	self.saved = append(self.saved, document)
	self.bases = append(self.bases, *base)
	return nil
}

// Whether running's own device may add the rule on a blocked endpoint, as AddRule asks it.
func ListenersRulesMayEditForTest(running *Sidecar) bool {
	return (&listenersSidecarRules{sidecar: running}).MayEdit()
}

// AddRule's save on running's own device: document in place of what base holds.
func ListenersRulesSaveForTest(ctx context.Context, running *Sidecar, document []byte, base *ListenersRuleBase) error {
	return (&listenersSidecarRules{sidecar: running}).Save(ctx, document, base)
}

// A clock a test moves; its timers are real time's, which nothing here waits on.
type listenersRuleClockForTest struct {
	RealClock
	now time.Time
}

// See Clock.
func (self *listenersRuleClockForTest) Now() time.Time {
	return self.now
}

// The badge net with a document in force, and a component planning rules over it.
type ListenersRuleWorldForTest struct {
	t     *testing.T
	Net   *ListenersBadgeNetForTest
	rules *listenersRulesForTest
	clock *listenersRuleClockForTest
	// the component whose plans the world holds
	component *ListenersComponent
	reach     ListenersReachFunction
}

// A world whose network holds document, with the listeners feature on, planned and compiled as a save does; with
// document "" the network holds none. reach is the hook's own evaluation.
func NewListenersRuleWorldForTest(t *testing.T, document string, reach ListenersReachFunction) *ListenersRuleWorldForTest {
	t.Helper()
	badge := NewListenersBadgeNetForTest(t)
	net := badge.net
	view := net.view()
	state := view.state
	settings := net.sign(net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureListeners)})
	head, err := view.head.WithFile(ConfigHeadServiceSettingsPath, settings)
	if err != nil {
		t.Fatal(err)
	}
	// the ledger's rows open under the config repo's keys, as a follower's RepoKeyAt opens them
	source := &ListenersRuleSource{State: state, Head: head, Acl: view.acl, AclLocal: &AclLocalPolicy{}, RepoKeyAt: testConfigSealKeyAt(net.keys...)}
	if document != "" {
		plan, err := PlanAclSave(context.Background(), &AclSaveInput{Policy: []byte(document), Head: head, State: state,
			Now: time.UnixMilli(state.TimeMs()), ResolveScope: state.TeamScope})
		if err != nil {
			t.Fatal(err)
		}
		if !plan.Tests.Passed() {
			t.Fatalf("the document's tests: %v", plan.Tests.Err())
		}
		acl, err := NewAclState(plan.Rows, state)
		if err != nil {
			t.Fatal(err)
		}
		source.Head, source.Acl, source.AclLocal = plan.Head, acl, plan.Local
	}
	world := &ListenersRuleWorldForTest{t: t, Net: badge, rules: &listenersRulesForTest{source: source},
		clock: &listenersRuleClockForTest{now: time.UnixMilli(state.TimeMs())}, reach: reach}
	world.component, err = NewListenersComponent(&ListenersComponentArgs{
		SidecarId: func() (Id, bool) { return badge.Host, true },
		Clock:     world.clock,
		Rules:     world.rules,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(world.component.Close)
	return world
}

// The plan of the one rule opening host's entry to viewer, the host listing listed, held as PlanRule holds it.
func (self *ListenersRuleWorldForTest) Plan(viewer Id, host Id, entry *protocol.ListenersEntry, listed ...*protocol.ListenersEntry) *ListenersRulePlan {
	self.t.Helper()
	plan, err := self.component.planAndHold(context.Background(), &listenersRuleQuestion{
		viewerId: viewer,
		hostId:   host,
		entry:    entry,
		listed:   ListenersListedSetOf(&protocol.ListenersFile{V: ListenersFileVersion, Entries: listed}, nil),
		reach:    self.reach,
		now:      self.clock.now,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return plan
}

// AddRule on the world's component.
func (self *ListenersRuleWorldForTest) Add(origin SidecarActOrigin, harnessAncestor bool, planId string) (*ListenersRuleResult, error) {
	return self.component.AddRule(context.Background(), origin, harnessAncestor, planId)
}

// Whether this device may edit, and what a save answers.
func (self *ListenersRuleWorldForTest) SetRules(mayEdit bool, saveErr error) {
	self.rules.mayEdit, self.rules.saveErr = mayEdit, saveErr
}

// The documents saved, in order, and the bases each stood on.
func (self *ListenersRuleWorldForTest) Saved() ([][]byte, []ListenersRuleBase) {
	return self.rules.saved, self.rules.bases
}

// The base the world's plans stand on.
func (self *ListenersRuleWorldForTest) Base() ListenersRuleBase {
	base := ListenersRuleBase{Version: self.rules.source.State.Base().GetConfigVersion()}
	copy(base.Chain[:], self.rules.source.State.Base().GetConfigHeadSha256())
	return base
}

// The document the network holds now, nil for none.
func (self *ListenersRuleWorldForTest) Document() []byte {
	self.t.Helper()
	document, err := self.rules.source.Head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		self.t.Fatal(err)
	}
	return document
}

// Moves the world's clock.
func (self *ListenersRuleWorldForTest) Advance(d time.Duration) {
	self.clock.now = self.clock.now.Add(d)
}
