// LSTN-M13-06: the listeners rule (DESIGN-COMPUTE §26.6, §26.7; listeners_acl.go): the implicit fragment compiled only
// once the feature is on, the implicit document's golden unchanged; Team's starting document's rule where its head turns
// the feature on; the document's listeners block parsed, narrowing only, compiled under the feature and read by
// ListenersPublish; ListenerReach over a matrix of sources, hosts and narrowed rules, the contract gate's reach counting
// it and MayDial not; and ListenerGrantsReach for an egress-none enclave's tag. Pure, on every leg.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The implicit fragment's rule: autogroup:tagged to listener:*, dial, every port, compiled into a network with no
// document's rows once the head turns listeners on, under its feature rule id, and never before; a document compiles none
// of it; the frozen implicit document's own rows are the same either way.
func TestListenersImplicitRuleCompilesOnlyOnceOn(t *testing.T) {
	world := newAclCompileWorld("listeners implicit")
	input := world.input()
	listenerRule := func(rows *protocol.AclRows) *protocol.AclRule {
		for _, rule := range rows.GetRules() {
			for _, target := range rule.GetTargets() {
				if len(target.GetListener()) != 0 {
					return rule
				}
			}
		}
		return nil
	}
	off, err := CompileAcl(input)
	if err != nil {
		t.Fatal(err)
	}
	if rule := listenerRule(off); rule != nil {
		t.Fatalf("a listener rule with the feature off: %v", rule)
	}
	input.AuthFeatures = AuthFeatureListeners
	on, err := CompileAcl(input)
	if err != nil {
		t.Fatal(err)
	}
	rule := listenerRule(on)
	if rule == nil {
		t.Fatal("no listener rule with the feature on")
	}
	if Id(rule.GetRuleId()) != ListenersImplicitRuleId() || rule.GetPortsLimited() ||
		!slices.Equal(rule.GetActions(), []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)}) ||
		len(rule.GetSrcAtoms()) != 1 || Id(rule.GetSrcAtoms()[0]) != AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED) ||
		len(rule.GetTargets()) != 1 || Id(rule.GetTargets()[0].GetListener()) != AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK) {
		t.Fatalf("the implicit listeners rule: %v", rule)
	}
	// the frozen implicit document's rules are the same with the feature on: only the fragment's rule is added
	withoutFragment := []*protocol.AclRule{}
	for _, onRule := range on.GetRules() {
		if Id(onRule.GetRuleId()) != ListenersImplicitRuleId() {
			withoutFragment = append(withoutFragment, onRule)
		}
	}
	if len(withoutFragment) != len(off.GetRules()) {
		t.Fatalf("%d rules beside the fragment's with the feature on, %d off", len(withoutFragment), len(off.GetRules()))
	}
	for i := range withoutFragment {
		if !bytes.Equal(aclEncodeRule(t, withoutFragment[i]), aclEncodeRule(t, off.GetRules()[i])) {
			t.Fatalf("rule %d moved with the feature on", i)
		}
	}
	// a document names its own rules: none of the fragment's
	documentWorld := newAclCompileWorld("listeners document")
	documentWorld.setPolicy(t, `{"grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"]}]}`)
	documentInput := documentWorld.input()
	documentInput.AuthFeatures = AuthFeatureListeners
	documentRows, err := CompileAcl(documentInput)
	if err != nil {
		t.Fatal(err)
	}
	if rule := listenerRule(documentRows); rule != nil {
		t.Fatalf("a document took the implicit listeners rule: %v", rule)
	}
	if AuthFeaturesImplemented()&AuthFeatureListeners == 0 {
		t.Error("this build does not implement the listeners feature")
	}
}

// One rule's deterministic bytes.
func aclEncodeRule(t *testing.T, rule *protocol.AclRule) []byte {
	t.Helper()
	return testConfigMarshal(t, rule)
}

// Team's starting document holds the listeners rule only where its head turns the feature on: every client to
// listener:*, dial, every port; and with it compiles.
func TestAclTeamStartListenersRule(t *testing.T) {
	off := AclTeamStartDocumentFor(AuthFeatureAgentRepos)
	on := AclTeamStartDocumentFor(AuthFeatureAgentRepos | AuthFeatureListeners)
	if bytes.Contains(off, []byte("listener:")) || !bytes.Contains(on, []byte(`"listener:*"`)) {
		t.Fatal("the listeners rule stands where the feature is off, or not where it is on")
	}
	policy, err := ParseAclPolicy(on)
	if err != nil {
		t.Fatal(err)
	}
	var rule *AclGrant
	for i := range policy.Grants {
		if len(policy.Grants[i].Dst) == 1 && policy.Grants[i].Dst[0].Kind == AclResourceListener {
			rule = &policy.Grants[i]
		}
	}
	if rule == nil {
		t.Fatal("no listeners rule in the starting document")
	}
	sources := []string{}
	for _, src := range rule.Src {
		sources = append(sources, src.String())
	}
	if !slices.Equal(sources, []string{"autogroup:member", "autogroup:untagged", "autogroup:tagged"}) ||
		rule.Dst[0].Subject.Autogroup != protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK || len(rule.Ip) != 0 ||
		!slices.Equal(rule.Allow, []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}) {
		t.Fatalf("the starting document's listeners rule: %+v", rule)
	}
	team := newAclTeamWorld(t, string(on))
	input := team.world.input()
	input.AuthFeatures = AuthFeatureAgentRepos | AuthFeatureListeners
	if _, err := CompileAcl(input); err != nil {
		t.Fatalf("the starting document with listeners on: %v", err)
	}
	input.AuthFeatures = AuthFeatureAgentRepos
	if _, err := CompileAcl(input); !errors.Is(err, ErrAclCompile) {
		t.Fatalf("the starting document's listeners rule with the feature off: %v", err)
	}
}

// The listeners block: publish subjects of this network parsed, an empty list publishing none; another network, the
// public, the internet, a missing publish and an unknown key refused; compiled into the local policy's atoms only under
// the feature, and into no row field.
func TestListenersBlockParseAndCompile(t *testing.T) {
	policy, err := ParseAclPolicy([]byte(`{"tagOwners": {"tag:server": ["autogroup:admin"]},
	  "listeners": {"publish": ["tag:server", "autogroup:member", "user:dana@acme.example"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if policy.Listeners == nil || len(policy.Listeners.Publish) != 3 || policy.Listeners.Publish[0].String() != "tag:server" {
		t.Fatalf("the block: %+v", policy.Listeners)
	}
	if empty, err := ParseAclPolicy([]byte(`{"listeners": {"publish": []}}`)); err != nil || empty.Listeners == nil || len(empty.Listeners.Publish) != 0 {
		t.Fatalf("an empty publish: %+v %v", empty, err)
	}
	if absent, err := ParseAclPolicy([]byte(`{"grants": []}`)); err != nil || absent.Listeners != nil {
		t.Fatalf("no block: %+v %v", absent, err)
	}
	for _, refused := range []string{
		`{"listeners": {"publish": ["network:partner"]}}`,
		`{"listeners": {"publish": ["autogroup:public"]}}`,
		`{"listeners": {"publish": ["autogroup:internet"]}}`,
		`{"listeners": {"publish": ["autogroup:dst-owner"]}}`,
		`{"listeners": {"publish": ["client:0190ee543a3e7a1a8d2f0123456789ac"]}}`,
		`{"listeners": {}}`,
		`{"listeners": {"publish": ["tag:server"], "reach": ["tag:server"]}}`,
		`{"listeners": {"publish": "tag:server"}}`,
	} {
		if _, err := ParseAclPolicy([]byte(refused)); !errors.Is(err, ErrAclPolicyInvalid) {
			t.Errorf("%s: %v", refused, err)
		}
	}

	world := newAclCompileWorld("listeners block")
	owner := world.member("owner@acme.example", bridge.MemberRole_MEMBER_ROLE_OWNER)
	world.member("dana@acme.example", bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.device("owner laptop", owner)
	serverTag := world.tag("server")
	world.setPolicy(t, `{"tagOwners": {"tag:server": ["autogroup:admin"]},
	  "grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"]}],
	  "listeners": {"publish": ["tag:server", "autogroup:member"]}}`)
	input := world.input()
	if _, err := CompileAcl(input); !errors.Is(err, ErrAclCompile) || !strings.Contains(err.Error(), "feature is off") {
		t.Fatalf("the block with the feature off: %v", err)
	}
	input.AuthFeatures = AuthFeatureListeners
	rows, err := CompileAcl(input)
	if err != nil {
		t.Fatal(err)
	}
	local, err := CompileAclLocal(input)
	if err != nil {
		t.Fatal(err)
	}
	if local.Listeners == nil || !slices.Equal(local.Listeners.Publish, []Id{serverTag, AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)}) {
		t.Fatalf("the compiled block: %+v", local.Listeners)
	}
	// the same document without the block compiles the same rows: the block enters none, its subjects' atoms rows
	// already hold
	world.setPolicy(t, `{"tagOwners": {"tag:server": ["autogroup:admin"]},
	  "grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"]}]}`)
	without := world.input()
	without.AuthFeatures = AuthFeatureListeners
	withoutRows, err := CompileAcl(without)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(rows, withoutRows) {
		t.Error("the block changed the rows")
	}
	if withoutLocal, err := CompileAclLocal(without); err != nil || withoutLocal.Listeners != nil {
		t.Errorf("no block's local policy: %+v %v", withoutLocal.Listeners, err)
	}
}

// ListenersPublish: with no block every admitted sidecar publishes; with one, a sidecar holding an atom it names, a
// tagged one by its tag and a member device by autogroup:member; never a revoked one.
func TestListenersPublishNarrows(t *testing.T) {
	fixture := newAclTestFixture()
	owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	laptop := fixture.device(owner)
	serverTag := fixture.tag(owner)
	ciTag := fixture.tag(owner)
	server := fixture.agent(owner, serverTag)
	ci := fixture.agent(owner, ciTag)
	revoked := fixture.device(owner)
	fixture.admission(revoked).Row.RevokedAt = fixture.next()
	state := fixture.state(t)
	cases := []struct {
		name      string
		local     *AclLocalPolicy
		sidecarId Id
		publishes bool
	}{
		{name: "no policy, a member device", sidecarId: laptop, publishes: true},
		{name: "no block, a tagged sidecar", local: &AclLocalPolicy{}, sidecarId: ci, publishes: true},
		{name: "no block, a revoked device", local: &AclLocalPolicy{}, sidecarId: revoked},
		{name: "tag:server, the server", local: &AclLocalPolicy{Listeners: &AclListenersPolicy{Publish: []Id{serverTag}}}, sidecarId: server, publishes: true},
		{name: "tag:server, the ci runner", local: &AclLocalPolicy{Listeners: &AclListenersPolicy{Publish: []Id{serverTag}}}, sidecarId: ci},
		{name: "tag:server, a member device", local: &AclLocalPolicy{Listeners: &AclListenersPolicy{Publish: []Id{serverTag}}}, sidecarId: laptop},
		{name: "autogroup:member, a member device", local: &AclLocalPolicy{Listeners: &AclListenersPolicy{
			Publish: []Id{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)}}}, sidecarId: laptop, publishes: true},
		{name: "none, a member device", local: &AclLocalPolicy{Listeners: &AclListenersPolicy{Publish: []Id{}}}, sidecarId: laptop},
	}
	for _, c := range cases {
		if publishes := state.ListenersPublish(c.local, c.sidecarId, aclTestNow); publishes != c.publishes {
			t.Errorf("%s: %t", c.name, publishes)
		}
	}
}

// A network for the reach matrix: a member and its two devices, another member's device, a server and a ci runner,
// tagged, and an expired, a route-only and a narrowed rule beside the listeners rules a case adds.
type testListenersReachCast struct {
	fixture   *aclTestFixture
	owner     Id
	other     Id
	laptop    Id
	desktop   Id
	otherPc   Id
	server    Id
	ci        Id
	serverTag Id
	ciTag     Id
}

func newTestListenersReachCast() *testListenersReachCast {
	fixture := newAclTestFixture()
	cast := &testListenersReachCast{fixture: fixture}
	cast.owner = fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	cast.other = fixture.member(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	cast.laptop = fixture.device(cast.owner)
	cast.desktop = fixture.device(cast.owner)
	cast.otherPc = fixture.device(cast.other)
	cast.serverTag = fixture.tag(cast.owner)
	cast.ciTag = fixture.tag(cast.owner)
	cast.server = fixture.agent(cast.owner, cast.serverTag)
	cast.ci = fixture.agent(cast.owner, cast.ciTag)
	return cast
}

// Every sidecar of the cast.
func (self *testListenersReachCast) everyone() []Id {
	return []Id{self.laptop, self.desktop, self.otherPc, self.server, self.ci}
}

// A listener target naming atom.
func testListenerTarget(atom Id) []*protocol.AclTarget {
	return []*protocol.AclTarget{{Listener: atom.Bytes()}}
}

// ListenerReach over sources, hosts and narrowed rules: Team's starting rule reaches every host from every source;
// autogroup:member sources reach every host and tagged ones none; listener:tag:server reaches the server alone; a
// rule with ports reads PortsLimited, its ports the device's; autogroup:self reaches the source's owner's hosts; an
// expired rule, a route-only rule and a revoked host reach nothing; and the contract gate counts each rule, MayDial
// none of them.
func TestListenerReachMatrix(t *testing.T) {
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	untagged := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_UNTAGGED)
	tagged := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED)
	everyHost := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK)
	self := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_SELF)
	dial := protocol.AclAction_ACL_ACTION_DIAL
	type pair struct {
		source Id
		host   Id
	}
	// every pair of a source among sources and another host among hosts
	pairsOf := func(sources []Id, hosts []Id) []pair {
		pairs := []pair{}
		for _, source := range sources {
			for _, host := range hosts {
				if source != host {
					pairs = append(pairs, pair{source: source, host: host})
				}
			}
		}
		return pairs
	}
	for _, c := range []struct {
		name string
		// adds the case's rules and returns the pairs that reach and whether their rule limits ports
		rules func(cast *testListenersReachCast) ([]pair, bool)
	}{
		{name: "Team's starting rule", rules: func(cast *testListenersReachCast) ([]pair, bool) {
			cast.fixture.rule([]Id{member, untagged, tagged}, testListenerTarget(everyHost), dial)
			return pairsOf(cast.everyone(), cast.everyone()), false
		}},
		{name: "members' sources alone", rules: func(cast *testListenersReachCast) ([]pair, bool) {
			cast.fixture.rule([]Id{member}, testListenerTarget(everyHost), dial)
			return pairsOf([]Id{cast.laptop, cast.desktop, cast.otherPc}, cast.everyone()), false
		}},
		{name: "listener:tag:server with ports", rules: func(cast *testListenersReachCast) ([]pair, bool) {
			rule := cast.fixture.rule([]Id{member, tagged}, testListenerTarget(cast.serverTag), dial)
			rule.PortsLimited = true
			return pairsOf(cast.everyone(), []Id{cast.server}), true
		}},
		{name: "autogroup:self", rules: func(cast *testListenersReachCast) ([]pair, bool) {
			// the owner's devices reach each other and the tagged sidecars it sponsors; the other member's device none
			cast.fixture.rule([]Id{member}, testListenerTarget(self), dial)
			return pairsOf([]Id{cast.laptop, cast.desktop}, []Id{cast.laptop, cast.desktop, cast.server, cast.ci}), false
		}},
		{name: "an expired rule", rules: func(cast *testListenersReachCast) ([]pair, bool) {
			rule := cast.fixture.rule([]Id{member}, testListenerTarget(everyHost), dial)
			rule.Expires = aclTestNow.UnixMilli()
			return []pair{}, false
		}},
		{name: "a route-only rule", rules: func(cast *testListenersReachCast) ([]pair, bool) {
			cast.fixture.rule([]Id{member}, testListenerTarget(everyHost), protocol.AclAction_ACL_ACTION_ROUTE)
			return []pair{}, false
		}},
	} {
		cast := newTestListenersReachCast()
		reaching, portsLimited := c.rules(cast)
		state := cast.fixture.state(t)
		for _, source := range cast.everyone() {
			for _, host := range cast.everyone() {
				if source == host {
					continue
				}
				want := slices.Contains(reaching, pair{source: source, host: host})
				rules := state.ListenerReach(AclSidecarSubject(source), AclSidecarSubject(host), aclTestNow)
				if (len(rules) == 1) != want || (want && rules[0].PortsLimited != portsLimited) {
					t.Errorf("%s: %s to %s: %+v, want %t", c.name, source, host, rules, want)
				}
				if reach := state.Reach(AclSidecarSubject(source), AclSidecarSubject(host), aclTestNow); reach.Allowed != want {
					t.Errorf("%s: the gate's reach from %s to %s: %+v, want %t", c.name, source, host, reach, want)
				}
				if dial := state.MayDial(AclSidecarSubject(source), AclSidecarSubject(host), aclTestNow); dial.Allowed {
					t.Errorf("%s: a listener rule gave %s a dial to %s", c.name, source, host)
				}
			}
		}
	}

	// a revoked host is reached by nothing
	cast := newTestListenersReachCast()
	cast.fixture.rule([]Id{member, tagged}, testListenerTarget(everyHost), dial)
	cast.fixture.admission(cast.server).Row.RevokedAt = cast.fixture.next()
	state := cast.fixture.state(t)
	if rules := state.ListenerReach(AclSidecarSubject(cast.laptop), AclSidecarSubject(cast.server), aclTestNow); len(rules) != 0 {
		t.Errorf("a revoked host: %+v", rules)
	}
	if reach := state.Reach(AclSidecarSubject(cast.laptop), AclSidecarSubject(cast.server), aclTestNow); reach.Allowed {
		t.Errorf("the gate's reach to a revoked host: %+v", reach)
	}
}

// ListenerGrantsReach for an egress-none enclave's tag (§7.8): a rule naming the tag in its src reaches out where any
// other admitted sidecar is a listener host; the implicit rule's autogroup:tagged does too; a rule whose hosts are the
// enclave's own tag alone, a rule naming other sources, and no other sidecar reach nothing.
func TestListenerGrantsReach(t *testing.T) {
	tagged := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_TAGGED)
	everyHost := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_NETWORK)
	member := AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)
	dial := protocol.AclAction_ACL_ACTION_DIAL
	for _, c := range []struct {
		name    string
		rules   func(cast *testListenersReachCast, enclaveTag Id)
		reaches bool
	}{
		{name: "a rule naming the enclave's tag", reaches: true, rules: func(cast *testListenersReachCast, enclaveTag Id) {
			cast.fixture.rule([]Id{enclaveTag}, testListenerTarget(everyHost), dial)
		}},
		{name: "the implicit rule", reaches: true, rules: func(cast *testListenersReachCast, enclaveTag Id) {
			cast.fixture.rule([]Id{tagged}, testListenerTarget(everyHost), dial)
		}},
		{name: "a rule whose hosts are the enclave alone", rules: func(cast *testListenersReachCast, enclaveTag Id) {
			cast.fixture.rule([]Id{enclaveTag}, testListenerTarget(enclaveTag), dial)
		}},
		{name: "a rule naming members alone", rules: func(cast *testListenersReachCast, enclaveTag Id) {
			cast.fixture.rule([]Id{member}, testListenerTarget(everyHost), dial)
		}},
		{name: "no rule", rules: func(cast *testListenersReachCast, enclaveTag Id) {}},
	} {
		cast := newTestListenersReachCast()
		enclaveTag := cast.fixture.tag(cast.owner)
		enclave := cast.fixture.agent(cast.owner, enclaveTag)
		c.rules(cast, enclaveTag)
		state := cast.fixture.state(t)
		if reaches := state.ListenerGrantsReach(AclSidecarSubject(enclave), aclTestNow); reaches != c.reaches {
			t.Errorf("%s: %t", c.name, reaches)
		}
	}
	// alone in its network, an enclave reaches no other device's services
	fixture := newAclTestFixture()
	owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	enclaveTag := fixture.tag(owner)
	enclave := fixture.agent(owner, enclaveTag)
	fixture.rule([]Id{enclaveTag}, testListenerTarget(everyHost), dial)
	if fixture.state(t).ListenerGrantsReach(AclSidecarSubject(enclave), aclTestNow) {
		t.Error("an enclave alone in its network reaches out")
	}
}
