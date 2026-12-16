//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Bridge's blocked endpoint (DESIGN-UI BR4; AN-21 without roles): the one rule that would open an entry, counted over
// hand-worked documents by the hook's own code, and adding it as the person's act on a config writer.

package sidecar_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A document without the listeners rule: a member's devices dial each other, as Team's grant 1 lets them.
const testListenersRuleWithoutRule = `{
  // a member's own devices reach each other
  "grants": [
    { "src": ["autogroup:member", "autogroup:untagged"], "dst": ["autogroup:self"], "allow": ["dial"] },
  ],
}`

// The same with the listeners rule narrowed to members' devices, which leaves tagged servers out (§26.7's narrowing).
const testListenersRuleNarrowed = `{
  "grants": [
    { "src": ["autogroup:member", "autogroup:untagged"], "dst": ["autogroup:self"], "allow": ["dial"] },
    { "src": ["autogroup:member"], "dst": ["listener:*"], "allow": ["dial"] },
  ],
}`

// A socket on port, as a host's file lists it.
func testListenersRuleSocket(port uint32) *protocol.ListenersEntry {
	return &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET,
		Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: port, Bind: "0.0.0.0"}
}

// The opens_also an answer gives, as whose:count words in order.
func testListenersRuleOpens(plan *sidecar.ListenersRulePlan) []string {
	words := []string{}
	for _, opens := range plan.OpensAlso {
		words = append(words, opens.Whose+":"+strings.Repeat("|", opens.Count))
	}
	return words
}

// The network's devices: the owner's device, member m's laptop and desktop, another member's device and a server m
// sponsors under a tag. Without the listeners rule, m's laptop's database on 5432 is open to m's desktop alone, by
// autogroup:self. The rule Team's starting document holds opens it, for another member's device, to the owner's device
// (another member's) and the server (tagged) too, never again to m's desktop, which reaches it already. For m's
// desktop, another member's database opens to m's laptop (its own), the owner's device and the server.
func TestListenersRulePlanCountsWhoElseTheListenersRuleOpens(t *testing.T) {
	world := sidecar.NewListenersRuleWorldForTest(t, testListenersRuleWithoutRule, testListenersDeviceReach)
	net := world.Net
	database := testListenersRuleSocket(5432)
	plan := world.Plan(net.Other, net.Host, database, database)
	if plan.Unplanned != "" || plan.PlanId == "" || plan.Fix != "listeners rule" {
		t.Fatalf("another member's plan: %+v", plan)
	}
	if got := testListenersRuleOpens(plan); !slices.Equal(got, []string{"member:|", "tagged:|"}) {
		t.Errorf("another member's rule opens it to %v", got)
	}
	if !strings.Contains(plan.Rule, `"listener:*"`) || !strings.Contains(plan.Rule, `"autogroup:tagged"`) {
		t.Errorf("the rule %s", plan.Rule)
	}
	plan = world.Plan(net.Peer, net.Other, database, database)
	if plan.Unplanned != "" {
		t.Fatalf("m's desktop's plan: %+v", plan)
	}
	if got := testListenersRuleOpens(plan); !slices.Equal(got, []string{"own:|", "member:|", "tagged:|"}) {
		t.Errorf("m's desktop's rule opens it to %v", got)
	}
	// m's desktop reaches its own laptop already: nothing to plan
	if plan := world.Plan(net.Peer, net.Host, database, database); plan.Unplanned != sidecar.ListenersRuleUnplannedNotBlocked || plan.PlanId != "" {
		t.Errorf("an open entry: %+v", plan)
	}
}

// Past a narrowing, the rule names this device and the entry alone, so it opens it to no one else; a forward takes a
// dial rule on its host, since no listeners rule opens one.
func TestListenersRulePlanOpensNothingMoreForOneDevice(t *testing.T) {
	world := sidecar.NewListenersRuleWorldForTest(t, testListenersRuleNarrowed, testListenersDeviceReach)
	net := world.Net
	database := testListenersRuleSocket(5432)
	plan := world.Plan(net.Server, net.Host, database, database)
	if plan.Unplanned != "" || plan.PlanId == "" || plan.Fix != "narrowed" {
		t.Fatalf("the server's plan: %+v", plan)
	}
	if len(plan.OpensAlso) != 0 {
		t.Errorf("a rule for one device opens it to %v", testListenersRuleOpens(plan))
	}
	for _, word := range []string{`"sidecar:` + net.Server.String() + `"`, `"listener:sidecar:` + net.Host.String() + `"`, `"tcp:5432"`} {
		if !strings.Contains(plan.Rule, word) {
			t.Errorf("the rule %s names no %s", plan.Rule, word)
		}
	}
	forward := &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD,
		Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 15432, Bind: "0.0.0.0", To: "db1:5432"}
	plan = world.Plan(net.Other, net.Host, forward, database, forward)
	if plan.Unplanned != "" || len(plan.OpensAlso) != 0 {
		t.Fatalf("the forward's plan: %+v", plan)
	}
	if !strings.Contains(plan.Rule, `"sidecar:`+net.Host.String()+`"`) || strings.Contains(plan.Rule, "listener:") ||
		!strings.Contains(plan.Rule, `"tcp:15432"`) {
		t.Errorf("the forward's rule %s", plan.Rule)
	}
}

// A network with no document plans nothing: a first one would end the allow-all every untagged device holds.
func TestListenersRulePlanLeavesANetworkWithNoDocument(t *testing.T) {
	world := sidecar.NewListenersRuleWorldForTest(t, "", testListenersDeviceReach)
	net := world.Net
	database := testListenersRuleSocket(5432)
	plan := world.Plan(net.Server, net.Host, database, database)
	if plan.PlanId != "" || (plan.Unplanned != sidecar.ListenersRuleUnplannedNoDocument && plan.Unplanned != sidecar.ListenersRuleUnplannedNetworkAck) {
		t.Errorf("the server's plan with no document: %+v", plan)
	}
	if plan := world.Plan(net.Other, net.Host, database, database); plan.Unplanned != sidecar.ListenersRuleUnplannedNotBlocked {
		t.Errorf("another member's plan under allow-all: %+v", plan)
	}
}

// Only the person's confirmed act adds a rule; a device that may not edit saves nothing; a plan is used once and
// lapses; a policy that moved between the plan and the add saves nothing; and what is saved is the document with the
// rule appended to its grants, on the base the plan stood on.
func TestListenersRuleAddTakesThePersonsActOnAWriter(t *testing.T) {
	world := sidecar.NewListenersRuleWorldForTest(t, testListenersRuleWithoutRule, testListenersDeviceReach)
	net := world.Net
	database := testListenersRuleSocket(5432)
	rule := ""
	plan := func() string {
		t.Helper()
		plan := world.Plan(net.Other, net.Host, database, database)
		if plan.PlanId == "" {
			t.Fatalf("no plan: %+v", plan)
		}
		rule = plan.Rule
		return plan.PlanId
	}
	expect := func(planId string, origin sidecar.SidecarActOrigin, harness bool, want string) {
		t.Helper()
		result, err := world.Add(origin, harness, planId)
		if err != nil || result.Result != want {
			t.Fatalf("add: %+v, %v, want %s", result, err, want)
		}
	}
	world.SetRules(true, nil)
	planId := plan()
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActUnconfirmed, sidecar.SidecarActMcp, sidecar.SidecarActHook} {
		if _, err := world.Add(origin, false, planId); !errors.Is(err, sidecar.ErrListenersActRefused) {
			t.Errorf("origin %v: %v", origin, err)
		}
	}
	if _, err := world.Add(sidecar.SidecarActConfirmed, true, planId); !errors.Is(err, sidecar.ErrListenersActRefused) {
		t.Errorf("under a harness: %v", err)
	}
	world.SetRules(false, nil)
	expect(planId, sidecar.SidecarActConfirmed, false, sidecar.ListenersRuleMayNotEdit)
	world.SetRules(true, nil)
	// a plan is taken at its add, whatever it came to
	expect(planId, sidecar.SidecarActConfirmed, false, sidecar.ListenersRuleStale)
	expect("not a plan", sidecar.SidecarActConfirmed, false, sidecar.ListenersRuleStale)
	planId = plan()
	world.Advance(sidecar.DefaultListenersSettings().RulePlanTimeout)
	expect(planId, sidecar.SidecarActConfirmed, false, sidecar.ListenersRuleStale)
	world.SetRules(true, sidecar.ErrListenersRuleStale)
	expect(plan(), sidecar.SidecarActConfirmed, false, sidecar.ListenersRuleStale)
	world.SetRules(true, nil)
	if saved, _ := world.Saved(); len(saved) != 0 {
		t.Fatalf("%d saves before the person's act", len(saved))
	}
	planId = plan()
	expect(planId, sidecar.SidecarActConfirmed, false, sidecar.ListenersRuleAdded)
	expect(planId, sidecar.SidecarActConfirmed, false, sidecar.ListenersRuleStale)
	saved, bases := world.Saved()
	if len(saved) != 1 || bases[0] != world.Base() {
		t.Fatalf("saves %d, bases %v", len(saved), bases)
	}
	policy, err := sidecar.ParseAclPolicy(saved[0])
	if err != nil || len(policy.Grants) != 2 {
		t.Fatalf("the saved document: %v", err)
	}
	// every byte written stays, comments and trailing commas included: the rule joins after the last grant
	if !bytes.Equal(bytes.Replace(saved[0], []byte(", "+rule), nil, 1), world.Document()) {
		t.Errorf("the saved document rewrote what was written:\n%s", saved[0])
	}
}
