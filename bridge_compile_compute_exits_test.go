//go:build !ios_extension && !sidecar_http

// The compute block's exits in the bridge compile (bridge_compile_rows.go's compute row; DESIGN-COMPUTE §16.4, §22.4's
// Path row; QD-1478): each exit selector of fetch, connect and calendar under exits resolves, as egress resolves a
// spec's exits, to the sidecars advertising an exit route in force, never to one withdrawn and draining, one out of
// force or a suspended one, a tool turned off and a tag no sidecar holds naming none; each is a link beside the entries' and the egress's,
// its target once in LinkTargets however many lists name it; the policy dropping its exits drops them; a host that does
// not ask for them, a VPN component's, holds none; and Sidecar.SignWindowDelegation signs for a compute exit's target
// under its one rule and still refuses a target no list names.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The compute exits fixture: the compile net with approvals that spend, the member's desktop and two agents tagged exit
// each advertising an exit route under a real approval, a third tagged agent whose exit is withdrawn to drain, a fourth
// whose exit is reset and a fifth an admin suspended, each agent bound so a link can name its client.
type testBridgeComputeExitsNet struct {
	*testBridgeCompileNet
	exitTag Id
	// the tagged agents, by label
	agents map[string]testConfigDevice
	// the exit routes in force, by advertiser
	exitRuleIds map[Id][]byte
}

func newTestBridgeComputeExitsNet(t *testing.T) *testBridgeComputeExitsNet {
	exitTag := testConfigId("tag exit")
	net := &testBridgeComputeExitsNet{
		testBridgeCompileNet: newTestBridgeRouteSelfNet(t, exitTag),
		exitTag:              exitTag,
		agents:               map[string]testConfigDevice{},
		exitRuleIds:          map[Id][]byte{},
	}
	net.exitRuleIds[net.peer.sidecarId] = net.approvedRouteInForce(net.peer, net.member, "desktop exit", nil)
	for _, label := range []string{"exit a", "exit b", "draining", "reset", "suspended"} {
		delegation := net.delegate(net.owner, "compute "+label, []Id{exitTag}, 1, net.timeMs+testBridgeDayMs)
		agent := net.device("compute agent "+label, Id{})
		if verdict := net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.agentAdmission(delegation, agent, false, delegation.notAfter)); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
		net.bind(agent, 1)
		net.agents[label] = agent
		ruleId := net.approvedRouteInForce(agent, net.ownerMemberId, "agent exit "+label, nil)
		switch label {
		case "draining":
			net.mustPost(agent, bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, net.bridgeWithdraw(ruleId, bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_DRAIN))
		case "reset":
			net.mustPost(agent, bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, net.bridgeWithdraw(ruleId, bridge.BridgeWithdrawMode_BRIDGE_WITHDRAW_MODE_RESET))
		case "suspended":
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: net.header(), Subject: agent.sidecarId.Bytes(), SuspendId: aclTestSuspendId("compute exit")})
		default:
			net.exitRuleIds[agent.sidecarId] = ruleId
		}
	}
	return net
}

// A compute block whose fetch leaves by fetchExit, connect by connectExit and calendar by calendarExit, each under exits
// where its selector is not nil and on unless off names it; the tags file names tag:exit.
func (self *testBridgeComputeExitsNet) policy(fetchExit *AclSelector, connectExit *AclSelector, calendarExit *AclSelector, off string) *AclLocalPolicy {
	route := func(tool string, exit *AclSelector) *AclComputeRoute {
		route := &AclComputeRoute{Egress: AclComputeEgressAuto}
		if exit != nil {
			route.Egress, route.Exit = AclComputeEgressExits, exit
		}
		if tool == off {
			enabled := false
			route.Enabled = &enabled
		}
		return route
	}
	return &AclLocalPolicy{
		Names: []AclLocalName{{Id: self.exitTag, Text: "tag:exit"}},
		Compute: &AclComputeBlock{
			Fetch:    route("fetch", fetchExit),
			Connect:  &AclComputeConnect{AclComputeRoute: *route("connect", connectExit)},
			Calendar: route("calendar", calendarExit),
		},
	}
}

// The view of the reader's tip under local's compute block, the network still under no document.
func (self *testBridgeComputeExitsNet) viewUnder(local *AclLocalPolicy) *testBridgeCompileView {
	view := self.view()
	view.aclLocal = local
	return view
}

// The host's local facts asking for the compute exits.
func (self *testBridgeComputeExitsNet) computeLocal() *BridgeCompileLocal {
	local := self.local()
	local.LinkComputeExits = true
	return local
}

// The links a compute exit of selector holds, by target, nil for none.
func testBridgeComputeExitLinks(rules *bridge.BridgeRules, selector string) []*bridge.BridgeRuleLink {
	for _, computeExit := range rules.GetComputeExits() {
		if computeExit.GetExit() == selector {
			return computeExit.GetLinks()
		}
	}
	return nil
}

// tag:exit resolves to the tagged agents whose exits are in force, neither the one draining nor the one reset; a sidecar:
// selector to its sidecar's exit in force; the same selector of two tools is one compute exit, and a tool turned off
// names none. Each link names its target's client, the identity key its admission pinned and its exit route, and joins
// LinkTargets once beside the entries' links to the same target.
func TestComputeExitSelectorsLinkExitRoutesInForce(t *testing.T) {
	net := newTestBridgeComputeExitsNet(t)
	tagExit := AclSelector{Kind: AclSelectorTag, Name: "exit"}
	desktop := AclSelector{Kind: AclSelectorSidecar, Id: net.peer.sidecarId}
	draining := AclSelector{Kind: AclSelectorSidecar, Id: net.agents["draining"].sidecarId}
	compiled, rules := testBridgeCompile(t, net.viewUnder(net.policy(&desktop, &tagExit, &draining, "")), net.computeLocal())

	selectors := []string{}
	for _, computeExit := range rules.GetComputeExits() {
		selectors = append(selectors, computeExit.GetExit())
	}
	if !slices.Equal(selectors, []string{desktop.String(), tagExit.String()}) {
		t.Fatalf("the compute exits' selectors %v", selectors)
	}
	tagged := []Id{net.agents["exit a"].sidecarId, net.agents["exit b"].sidecarId}
	slices.SortFunc(tagged, Id.Cmp)
	check := func(selector string, want []Id) {
		links := testBridgeComputeExitLinks(rules, selector)
		got := []Id{}
		for _, link := range links {
			target := Id(link.GetTargetSidecarId())
			got = append(got, target)
			if Id(link.GetTargetClientId()) != testBridgeCompileClientId(testConfigDevice{sidecarId: target}, 1) ||
				!bytes.Equal(link.GetTargetIdentityKeySha256(), testSigningKeyHash(net.log.State().IdentityKey(target))) ||
				!bytes.Equal(link.GetRuleId(), net.exitRuleIds[target]) || link.GetWeight() != 1 || len(link.GetShareId()) != 0 {
				t.Errorf("%s's link to %s: %v", selector, target, link)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s links %v, want %v", selector, got, want)
		}
	}
	check(desktop.String(), []Id{net.peer.sidecarId})
	check(tagExit.String(), tagged)
	if links := testBridgeComputeExitLinks(rules, draining.String()); links != nil {
		t.Errorf("an exit draining is linked: %v", links)
	}

	// the desktop is an entry's link too, as a peer S dials with no document, and every target is named once
	wantTargets := append([]Id{net.peer.sidecarId, net.other.sidecarId}, tagged...)
	slices.SortFunc(wantTargets, Id.Cmp)
	if !slices.Equal(compiled.LinkTargets, wantTargets) {
		t.Errorf("link targets %v, want %v", compiled.LinkTargets, wantTargets)
	}
	for _, target := range []Id{net.agents["draining"].sidecarId, net.agents["reset"].sidecarId, net.agents["suspended"].sidecarId} {
		if slices.Contains(compiled.LinkTargets, target) {
			t.Errorf("a withdrawn or suspended exit %s among the link targets", target)
		}
	}

	// the same selector for two tools is one compute exit, and a tool turned off names none
	_, rules = testBridgeCompile(t, net.viewUnder(net.policy(&tagExit, &tagExit, &desktop, "calendar")), net.computeLocal())
	if len(rules.GetComputeExits()) != 1 || rules.GetComputeExits()[0].GetExit() != tagExit.String() {
		t.Errorf("fetch and connect by tag:exit, calendar off: %v", rules.GetComputeExits())
	}

	// outside git hosts name their own exit, and none where they are turned off
	for _, enabled := range []bool{true, false} {
		policy := net.policy(nil, nil, nil, "")
		policy.Compute.Git = &AclComputeRoute{Enabled: &enabled, Egress: AclComputeEgressExits, Exit: &tagExit}
		_, rules = testBridgeCompile(t, net.viewUnder(policy), net.computeLocal())
		if exits := rules.GetComputeExits(); len(exits) == 1 != enabled || enabled && exits[0].GetExit() != tagExit.String() {
			t.Errorf("git by tag:exit, on %v: %v", enabled, exits)
		}
	}
}

// The policy dropping its exits drops the links, and their targets from LinkTargets but where another list still names
// them; a tag the tags file does not name, the host itself and a host that does not ask for compute exits hold none.
func TestComputeExitsFollowThePolicy(t *testing.T) {
	net := newTestBridgeComputeExitsNet(t)
	tagExit := AclSelector{Kind: AclSelectorTag, Name: "exit"}
	exitA := net.agents["exit a"].sidecarId
	compiled, _ := testBridgeCompile(t, net.viewUnder(net.policy(&tagExit, nil, nil, "")), net.computeLocal())
	if !slices.Contains(compiled.LinkTargets, exitA) {
		t.Fatalf("tag:exit's agent is no link target: %v", compiled.LinkTargets)
	}

	dropped := []struct {
		name  string
		local *AclLocalPolicy
		ask   bool
	}{
		{name: "every tool on auto", local: net.policy(nil, nil, nil, ""), ask: true},
		{name: "fetch off", local: net.policy(&tagExit, nil, nil, "fetch"), ask: true},
		{name: "no compute block", local: &AclLocalPolicy{}, ask: true},
		{name: "no local policy", ask: true},
		{name: "a tag no tags file names", local: net.policy(&AclSelector{Kind: AclSelectorTag, Name: "nowhere"}, nil, nil, ""), ask: true},
		{name: "a VPN component's compile", local: net.policy(&tagExit, nil, nil, ""), ask: false},
	}
	for _, drop := range dropped {
		local := net.local()
		local.LinkComputeExits = drop.ask
		compiled, rules := testBridgeCompile(t, net.viewUnder(drop.local), local)
		if len(rules.GetComputeExits()) != 0 || slices.Contains(compiled.LinkTargets, exitA) {
			t.Errorf("%s: compute exits %v, link targets %v", drop.name, rules.GetComputeExits(), compiled.LinkTargets)
		}
		if !slices.Contains(compiled.LinkTargets, net.peer.sidecarId) {
			t.Errorf("%s: the desktop's entry link left the targets", drop.name)
		}
	}

	// the host never links itself, even advertising an exit the selector names
	net.approvedRouteInForce(net.host, net.member, "laptop exit", nil)
	self := AclSelector{Kind: AclSelectorSidecar, Id: net.host.sidecarId}
	if _, rules := testBridgeCompile(t, net.viewUnder(net.policy(&self, nil, nil, "")), net.computeLocal()); len(rules.GetComputeExits()) != 0 {
		t.Errorf("S links its own exit: %v", rules.GetComputeExits())
	}
}

// Every target a list names, once, ascending: an entry's, the egress's exits and the compute exits', a share link's
// host left out.
func TestLinkTargetsNameEachTargetOnce(t *testing.T) {
	entry, both, computeOnly, shareHost := testConfigId("entry target"), testConfigId("both target"), testConfigId("compute target"), testConfigId("share host")
	link := func(target Id) *bridge.BridgeRuleLink {
		return &bridge.BridgeRuleLink{TargetSidecarId: target.Bytes(), TargetClientId: target.Bytes(), Weight: 1}
	}
	shareLink := link(shareHost)
	shareLink.ShareId = testConfigId("share").Bytes()
	rules := &bridge.BridgeRules{
		Entries: []*bridge.BridgeRuleEntry{{Links: []*bridge.BridgeRuleLink{link(entry), shareLink}}},
		Egress:  &bridge.BridgeRuleEgress{Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, Exits: []*bridge.BridgeRuleLink{link(both)}},
		ComputeExits: []*bridge.BridgeRuleComputeExit{
			{Exit: "sidecar:" + both.String(), Links: []*bridge.BridgeRuleLink{link(both)}},
			{Exit: "tag:exit", Links: []*bridge.BridgeRuleLink{link(both), link(computeOnly)}},
		},
	}
	want := []Id{entry, both, computeOnly}
	slices.SortFunc(want, Id.Cmp)
	if got := bridgeCompileLinkTargets(rules); !slices.Equal(got, want) {
		t.Errorf("link targets %v, want %v", got, want)
	}
}

// SignWindowDelegation under its one target rule (DESIGN-DETAILS 12.2.6): it signs for an exit the compute block names,
// which a host verifies, and refuses an exit withdrawn, one reset and a sidecar no list names, from the same compile.
func TestSignWindowDelegationSignsForAComputeExit(t *testing.T) {
	net := newTestBridgeComputeExitsNet(t)
	tagExit := AclSelector{Kind: AclSelectorTag, Name: "exit"}
	compiled, _ := testBridgeCompile(t, net.viewUnder(net.policy(&tagExit, nil, nil, "")), net.computeLocal())
	seed := sha256.Sum256([]byte("compute exits identity"))
	identityKey := bridgeTestSeamKey(seed[:])
	identity := &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.host.sidecarId, IdentityPublicKey: identityKey.PublicKey()}
	sign := func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return &bridge.Signed{
			Body: body, SignerId: identity.SidecarId.Bytes(), Type: uint32(signedType),
			Signature: identityKey.Sign(purpose, signedType, body),
		}, nil
	}
	clientSeed := sha256.Sum256([]byte("compute exits window client"))
	clientKey := ed25519.NewKeyFromSeed(clientSeed[:]).Public().(ed25519.PublicKey)
	now := time.UnixMilli(net.log.State().TimeMs())
	maxLifetime := DefaultBridgeComponentSettings().WindowDelegationMaxLifetime
	request := func(target Id) *BridgeDelegationRequest {
		return &BridgeDelegationRequest{
			NetworkId: identity.NetworkId, SubjectSidecarId: identity.SidecarId, WindowClientId: testConfigId("compute window client"),
			WindowClientPublicKey: clientKey, TargetSidecarId: target, NotAfter: now.Add(time.Hour),
		}
	}
	exitA := net.agents["exit a"].sidecarId
	signed, err := bridgeSignWindowDelegation(request(exitA), identity, compiled, maxLifetime, now, sign, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bridge.VerifyWindowDelegation(signed, &bridge.WindowDelegationCheck{
		NetworkId: identity.NetworkId.Bytes(), WindowClientId: testConfigId("compute window client").Bytes(), WindowClientPublicKey: clientKey,
		TargetSidecarId: exitA.Bytes(), NowMs: now.UnixMilli(),
		IdentityKey: func(sidecarId []byte) ([]byte, bool) {
			return identity.IdentityPublicKey, Id(sidecarId) == identity.SidecarId
		},
	}); err != nil {
		t.Fatalf("the exit's verify: %v", err)
	}
	for _, target := range []Id{net.agents["draining"].sidecarId, net.agents["reset"].sidecarId, net.agents["suspended"].sidecarId, testConfigId("named by no list")} {
		if _, err := bridgeSignWindowDelegation(request(target), identity, compiled, maxLifetime, now, sign, nil); !errors.Is(err, ErrBridgeDelegationRefused) {
			t.Errorf("a delegation to %s: %v", target, err)
		}
	}
}

// The page and the native device can use only the names in the head the
// current base names. Neither a stale version nor a different chain suffices.
func TestChosenExitNeedsCurrentConfigNames(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: net.peer.sidecarId.Bytes(), Name: "studio"},
	}})
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	device := &Sidecar{}
	device.authorities.authority = &ConfigAuthority{client: client}

	base := net.log.State().Base()
	held := configClientLocalHead{version: base.GetConfigVersion(), head: net.view().Head()}
	if copy(held.chain[:], base.GetConfigHeadSha256()) != len(held.chain) {
		t.Fatal("missing head digest")
	}
	check := func(cached *configClientLocalHead, want bool) {
		t.Helper()
		client.localHead.Store(cached)
		names, err := device.computeConfigSidecarNames(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		id, found := modelExitId(names, "studio")
		if found != want || found && id != net.peer.sidecarId {
			t.Fatalf("resolved %v, found %v, want found %v", id, found, want)
		}
	}
	check(nil, false)
	check(&held, true)
	stale := held
	stale.version++
	check(&stale, false)
	other := held
	other.chain[0] ^= 1
	check(&other, false)
}

// A model exit adds exactly one target under a route to the internet, never
// a device egress or a route entry. Withdrawing permission removes the link.
func TestChosenExitLinkedOnlyWhereAllowed(t *testing.T) {
	net := newTestBridgeComputeExitsNet(t)
	policy := testBridgeCompilePolicy(t, net.log.State(), net.networkId, `{
		"tagOwners":{"tag:exit":["autogroup:admin"]},
		"grants":[{"src":["autogroup:member"],"dst":["autogroup:internet"],"via":["tag:exit"],"allow":["route"]}]
	}`, map[string]Id{"exit": net.exitTag})
	// The policy helper compiles an empty statement set. Carry the
	// suspension this fixture actually signed into the ACL under test.
	policy.rows.Suspensions = slices.Clone(net.log.State().aclRows.GetSuspensions())
	if len(policy.rows.Suspensions) != 1 {
		t.Fatal("the suspended device was not in the compiled ACL")
	}
	local := net.computeLocal()
	_, before := testBridgeCompile(t, net.policyView(policy), local)
	if len(before.GetComputeExits()) != 0 {
		t.Fatal("no choice left a link")
	}
	id := net.agents["exit b"].sidecarId
	local.ModelExitIds = []Id{net.peer.sidecarId, id, id, net.agents["draining"].sidecarId, net.agents["suspended"].sidecarId}
	_, after := testBridgeCompile(t, net.policyView(policy), local)
	selector := AclSelector{Kind: AclSelectorSidecar, Id: id}.String()
	links := testBridgeComputeExitLinks(after, selector)
	if len(after.GetComputeExits()) != 1 || len(links) != 1 || Id(links[0].GetTargetSidecarId()) != id {
		t.Fatalf("chosen exits %v", after.GetComputeExits())
	}
	if !proto.Equal(before.GetEgress(), after.GetEgress()) || !slices.EqualFunc(before.GetEntries(), after.GetEntries(), func(a, b *bridge.BridgeRuleEntry) bool { return proto.Equal(a, b) }) {
		t.Fatal("the model changed a device route")
	}
	policy.local.Compute = &AclComputeBlock{ModelEgress: AclComputeModelEgressDevice}
	_, denied := testBridgeCompile(t, net.policyView(policy), local)
	if len(denied.GetComputeExits()) != 0 {
		t.Fatal("a link after permission was withdrawn")
	}
}

// A local choice is a compile input even if the config head is unchanged.
// Coalesce a burst of updates while preserving the earliest request's clock.
func TestChosenExitChangesWakeTheBridge(t *testing.T) {
	clock := &testModelExitClock{now: time.Unix(100, 0)}
	component := &BridgeComponent{clock: clock, args: &BridgeComponentArgs{ModelExitIds: func(context.Context) []Id { return nil }}, modelExitsChanged: make(chan time.Time, 1)}
	first := clock.Now()
	component.RefreshModelExits()
	clock.now = first.Add(time.Second)
	component.RefreshModelExits()
	if len(component.modelExitsChanged) != 1 || !(<-component.modelExitsChanged).Equal(first) {
		t.Fatal("bridge missed or delayed a selection change")
	}
	component.args.ModelExitIds = nil
	component.RefreshModelExits()
	if len(component.modelExitsChanged) != 0 {
		t.Fatal("a bridge without model traffic took a selection")
	}
}
