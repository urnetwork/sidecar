//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The reach function cli and the sdk install (§26.7's badge): device's BridgeListenerReach, the hook's own code, over
// the query's state and listed set.
func testListenersDeviceReach(query *sidecar.ListenersReachQuery) sidecar.ListenersReach {
	listed := []device.BridgeListedPort{}
	for _, port := range query.Listed.Ports() {
		listed = append(listed, device.BridgeListedPort{Protocol: testListenersIpProtocol(port.Protocol), Port: port.Port})
	}
	result := device.BridgeListenerReach(query.State, listed, connect.Id(query.Viewer), testListenersIpProtocol(query.Protocol), query.Port, query.Now, nil)
	switch result.Verdict {
	case device.BridgeListenerReachAllowAll:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachAllowAll}
	case device.BridgeListenerReachListenersRule:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachListenersRule}
	case device.BridgeListenerReachRule:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachRule, RuleId: result.GrantId}
	case device.BridgeListenerReachShared:
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachShared}
	}
	return sidecar.ListenersReach{Verdict: sidecar.ListenersReachBlocked}
}

// A listeners protocol's IP protocol number.
func testListenersIpProtocol(proto protocol.ListenersProtocol) uint32 {
	if proto == protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP {
		return 17
	}
	return 6
}

// The listed set of a file of entries, as a viewer takes it from the host's file.
func testListenersListedOf(entries ...*protocol.ListenersEntry) *sidecar.ListenersListedSet {
	return sidecar.ListenersListedSetOf(&protocol.ListenersFile{V: sidecar.ListenersFileVersion, Entries: entries}, nil)
}

// §26.7's badge over the host's rules as each viewer compiles them, by the hook's own code: the member's other device,
// another member's and a tagged server the member sponsors, under no document, the listeners feature's implicit rule
// before the network's acknowledgment, under it and past its grace's end, Team's starting document, a saved document without the rule and two
// narrowed ones, for a listed socket on 5432 and 8080, a map, a shared socket and a forward. The compile holds the
// viewer's rows alone.
func TestListenersBadgeMatrix(t *testing.T) {
	net := sidecar.NewListenersBadgeNetForTest(t)
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	socket := func(port uint32) *protocol.ListenersEntry {
		return &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: tcp, Port: port, Bind: "0.0.0.0"}
	}
	postgres, node := socket(5432), socket(8080)
	shared := socket(6379)
	shared.Shared = true
	forward := &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD, Proto: tcp, Port: 15432, Bind: "0.0.0.0", To: "db1:5432"}
	listed := testListenersListedOf(postgres, node, shared, forward)
	if !slices.Equal(listed.Ports(), []sidecar.ListenersListedPort{{Protocol: tcp, Port: 5432}, {Protocol: tcp, Port: 8080}}) {
		t.Fatalf("the listed set %v", listed.Ports())
	}
	reachable := func(admits sidecar.ListenersAdmits) sidecar.ListenersBadge {
		return sidecar.ListenersBadge{Kind: sidecar.ListenersBadgeReachable, Admits: admits}
	}
	blocked := func(fix sidecar.ListenersBlockedFix) sidecar.ListenersBadge {
		return sidecar.ListenersBadge{Kind: sidecar.ListenersBadgeBlocked, Fix: fix}
	}
	sharedPort := sidecar.ListenersBadge{Kind: sidecar.ListenersBadgeSharedPort}
	noPolicy, rule := reachable(sidecar.ListenersAdmitsNoPolicy), reachable(sidecar.ListenersAdmitsListenersRule)
	type want struct {
		postgres, node, shared, forward sidecar.ListenersBadge
	}
	every := func(badge sidecar.ListenersBadge) want {
		return want{postgres: badge, node: badge, shared: badge, forward: badge}
	}
	byRule := want{postgres: rule, node: rule, shared: sharedPort, forward: blocked(sidecar.ListenersFixNarrowed)}
	narrowed := want{postgres: blocked(sidecar.ListenersFixNarrowed), node: rule, shared: blocked(sidecar.ListenersFixNarrowed),
		forward: blocked(sidecar.ListenersFixNarrowed)}
	cases := []struct {
		document sidecar.ListenersBadgeDocumentForTest
		// the member's devices' badges, and the tagged server's
		untagged, tagged want
	}{
		// DESIGN's allow-all admits every untagged viewer at every port, a shared one and a forward's among them; a
		// tagged one has no rule
		{document: sidecar.ListenersBadgeNoDocumentForTest, untagged: every(noPolicy), tagged: every(blocked(sidecar.ListenersFixNoListenersRule))},
		// the implicit rule admits a tagged viewer only once the network's acknowledgment stands
		{document: sidecar.ListenersBadgeImplicitForTest, untagged: every(noPolicy), tagged: every(blocked(sidecar.ListenersFixNetworkAck))},
		{document: sidecar.ListenersBadgeImplicitAcknowledgedForTest, untagged: every(noPolicy), tagged: byRule},
		// an acknowledgment that stood only by a grace stands no more at its end
		{document: sidecar.ListenersBadgeImplicitGraceEndedForTest, untagged: every(noPolicy), tagged: every(blocked(sidecar.ListenersFixNetworkAck))},
		{document: sidecar.ListenersBadgeStartingDocumentForTest, untagged: byRule, tagged: byRule},
		{document: sidecar.ListenersBadgeWithoutRuleForTest, untagged: every(blocked(sidecar.ListenersFixNoListenersRule)),
			tagged: every(blocked(sidecar.ListenersFixNoListenersRule))},
		{document: sidecar.ListenersBadgeNarrowedForTest, untagged: narrowed, tagged: narrowed},
		{document: sidecar.ListenersBadgeNarrowedHostsForTest, untagged: every(blocked(sidecar.ListenersFixNarrowed)),
			tagged: every(blocked(sidecar.ListenersFixNarrowed))},
	}
	now := net.Now()
	viewers := []struct {
		name   string
		viewer sidecar.Id
		tagged bool
	}{
		{name: "the member's other device", viewer: net.Peer},
		{name: "another member's device", viewer: net.Other},
		{name: "a tagged server", viewer: net.Server, tagged: true},
	}
	for _, c := range cases {
		for _, v := range viewers {
			state, address, policy := net.HostState(c.document, v.viewer)
			if subjects := sidecar.ListenersStateSubjectsForTest(t, state); slices.ContainsFunc(subjects, func(subject sidecar.Id) bool { return subject != v.viewer }) {
				t.Fatalf("%s, %s: a host state compiled with other subjects %v", c.document, v.name, subjects)
			}
			if !address.IsValid() {
				t.Fatalf("%s, %s: the host's address", c.document, v.name)
			}
			badgeOf := func(entry *protocol.ListenersEntry) sidecar.ListenersBadge {
				return sidecar.ListenersBadgeOf(&sidecar.ListenersBadgeQuestion{
					Entry: entry, HostId: net.Host, Address: address, Overlay: true, State: state, Listed: listed, Viewer: v.viewer,
					Now: now, Reach: testListenersDeviceReach, Policy: policy,
				})
			}
			expected := c.untagged
			if v.tagged {
				expected = c.tagged
			}
			got := want{postgres: badgeOf(postgres), node: badgeOf(node), shared: badgeOf(shared), forward: badgeOf(forward)}
			for _, pair := range []struct {
				entry     string
				got, want sidecar.ListenersBadge
			}{{"postgres", got.postgres, expected.postgres}, {"node", got.node, expected.node}, {"shared", got.shared, expected.shared},
				{"forward", got.forward, expected.forward}} {
				if pair.got.Kind != pair.want.Kind || pair.got.Admits != pair.want.Admits || pair.got.Fix != pair.want.Fix {
					t.Errorf("%s, %s, %s: %+v, want %+v", c.document, v.name, pair.entry, pair.got, pair.want)
				}
			}
		}
	}
}

// What comes before the evaluation: offline, then no address and not from here for the kinds reached at the overlay
// address; sock and tls by their own rules; ssh, and every kind with no reach function or no host rules, unevaluated.
func TestListenersBadgeOrderAndOwnRules(t *testing.T) {
	host := sidecar.NewId()
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	socket := &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, Proto: tcp, Port: 5432, Bind: "0.0.0.0"}
	sock := &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCK, Proto: tcp, Name: "db", Target: "127.0.0.1:5432"}
	tls := func(audience protocol.AclAudience) *protocol.ListenersEntry {
		return &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS, Proto: tcp, Port: 443, Name: "shop", Audience: audience}
	}
	ssh := &protocol.ListenersEntry{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SSH, Proto: tcp, Port: 22}
	allowAll := func(query *sidecar.ListenersReachQuery) sidecar.ListenersReach {
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachAllowAll}
	}
	member := &testListenersBadgePolicy{member: true}
	question := func(entry *protocol.ListenersEntry) *sidecar.ListenersBadgeQuestion {
		return &sidecar.ListenersBadgeQuestion{Entry: entry, HostId: host, Address: netip.MustParseAddr("100.64.0.3"), Overlay: true,
			State: &bridge.BridgeState{}, Viewer: sidecar.NewId(), Now: sidecartest.DefaultClockStart(), Reach: allowAll, Policy: member}
	}
	cases := []struct {
		name     string
		question *sidecar.ListenersBadgeQuestion
		want     sidecar.ListenersBadgeKind
		fix      sidecar.ListenersBlockedFix
	}{
		{name: "evaluated", question: question(socket), want: sidecar.ListenersBadgeReachable},
		{name: "offline first", question: func() *sidecar.ListenersBadgeQuestion {
			q := question(socket)
			q.Offline, q.Overlay, q.Address = true, false, netip.Addr{}
			return q
		}(), want: sidecar.ListenersBadgeOffline},
		{name: "no address before not from here", question: func() *sidecar.ListenersBadgeQuestion {
			q := question(socket)
			q.Overlay, q.Address = false, netip.Addr{}
			return q
		}(), want: sidecar.ListenersBadgeNoAddress},
		{name: "not from here", question: func() *sidecar.ListenersBadgeQuestion {
			q := question(socket)
			q.Overlay = false
			return q
		}(), want: sidecar.ListenersBadgeNotFromHere},
		{name: "no reach function", question: func() *sidecar.ListenersBadgeQuestion {
			q := question(socket)
			q.Reach = nil
			return q
		}(), want: sidecar.ListenersBadgeBlocked, fix: sidecar.ListenersFixUnevaluated},
		{name: "no host rules", question: func() *sidecar.ListenersBadgeQuestion {
			q := question(socket)
			q.State = nil
			return q
		}(), want: sidecar.ListenersBadgeBlocked, fix: sidecar.ListenersFixUnevaluated},
		// a sock or tls entry needs no overlay address and no way into the overlay
		{name: "sock unjudged", question: func() *sidecar.ListenersBadgeQuestion {
			q := question(sock)
			q.Overlay, q.Address = false, netip.Addr{}
			return q
		}(), want: sidecar.ListenersBadgeBlocked, fix: sidecar.ListenersFixUnevaluated},
		{name: "sock dialable", question: func() *sidecar.ListenersBadgeQuestion {
			q := question(sock)
			q.Policy = &testListenersBadgePolicy{member: true, sock: true}
			return q
		}(), want: sidecar.ListenersBadgeReachable},
		{name: "tls public", question: question(tls(protocol.AclAudience_ACL_AUDIENCE_PUBLIC)), want: sidecar.ListenersBadgeReachable},
		{name: "tls members, a member's device", question: question(tls(protocol.AclAudience_ACL_AUDIENCE_MEMBERS)), want: sidecar.ListenersBadgeReachable},
		{name: "tls members-device, a tagged viewer", question: func() *sidecar.ListenersBadgeQuestion {
			q := question(tls(protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE))
			q.Policy = &testListenersBadgePolicy{}
			return q
		}(), want: sidecar.ListenersBadgeBlocked, fix: sidecar.ListenersFixNarrowed},
		{name: "tls link", question: question(tls(protocol.AclAudience_ACL_AUDIENCE_LINK)), want: sidecar.ListenersBadgeBlocked,
			fix: sidecar.ListenersFixUnevaluated},
		{name: "ssh", question: question(ssh), want: sidecar.ListenersBadgeBlocked, fix: sidecar.ListenersFixUnevaluated},
	}
	for _, c := range cases {
		if got := sidecar.ListenersBadgeOf(c.question); got.Kind != c.want || got.Fix != c.fix {
			t.Errorf("%s: %+v, want %s %s", c.name, got, c.want, c.fix)
		}
	}

	// a blocked entry asks where a requests rule lets the viewer
	blockedQuestion := question(socket)
	blockedQuestion.Reach = func(query *sidecar.ListenersReachQuery) sidecar.ListenersReach {
		return sidecar.ListenersReach{Verdict: sidecar.ListenersReachBlocked}
	}
	blockedQuestion.Policy = &testListenersBadgePolicy{rule: true, ask: true}
	if got := sidecar.ListenersBadgeOf(blockedQuestion); got.Kind != sidecar.ListenersBadgeBlocked || got.Fix != sidecar.ListenersFixNarrowed || !got.Ask {
		t.Errorf("ask: %+v", got)
	}
}

// This device's own entries: listed, hidden, and the own-view kinds with "map it" where a map would open one.
func TestListenersOwnBadges(t *testing.T) {
	cases := map[protocol.ListenersOwnView]sidecar.ListenersBadge{
		protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED: {Kind: sidecar.ListenersBadgeListed},
		protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK:    {Kind: sidecar.ListenersBadgeThisDeviceOnly, MapIt: true},
		protocol.ListenersOwnView_LISTENERS_OWN_VIEW_ONE_ADDRESS: {Kind: sidecar.ListenersBadgeMapIt, MapIt: true},
		protocol.ListenersOwnView_LISTENERS_OWN_VIEW_CONTAINER:   {Kind: sidecar.ListenersBadgeMapIt, MapIt: true},
		protocol.ListenersOwnView_LISTENERS_OWN_VIEW_IPV6_ONLY:   {Kind: sidecar.ListenersBadgeNotOverTheOverlay},
		protocol.ListenersOwnView_LISTENERS_OWN_VIEW_DAEMON:      {Kind: sidecar.ListenersBadgeNotOverTheOverlay},
		protocol.ListenersOwnView_LISTENERS_OWN_VIEW_HIDDEN:      {Kind: sidecar.ListenersBadgeHidden},
	}
	for ownView, want := range cases {
		got := sidecar.ListenersOwnBadgeOf(&protocol.ListenersEntry{OwnView: ownView})
		if got.Kind != want.Kind || got.MapIt != want.MapIt {
			t.Errorf("%s: %+v, want %+v", ownView, got, want)
		}
	}
}

// A badge policy a test sets.
type testListenersBadgePolicy struct {
	rule, networkAck, ask, sock, member bool
}

func (self *testListenersBadgePolicy) HasListenersRule(now time.Time) bool { return self.rule }

func (self *testListenersBadgePolicy) WaitsForNetworkAck(now time.Time) bool { return self.networkAck }

func (self *testListenersBadgePolicy) MayAsk(host sidecar.Id, proto protocol.ListenersProtocol, port uint16, now time.Time) bool {
	return self.ask
}

func (self *testListenersBadgePolicy) MayDialSock(host sidecar.Id, name string, now time.Time) (bool, bool) {
	return self.sock, self.sock
}

func (self *testListenersBadgePolicy) MemberDevice() bool { return self.member }
