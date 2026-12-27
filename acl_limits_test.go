package sidecar

// QUOTA-M4-04: §20.7's tls_endpoints row at grant activation, the one table the writer and api's verifier
// both run (AclCheckTlsEndpoints): the 2nd endpoint on Community refused, a Team's custom-domain alias
// counted, the mta-sts system publish uncounted, an expired grant freeing its unit, an endpoint already
// active taking none, a downgrade judging only the next activation, and the writer's check dark while
// enforce_sidecar_limits is off.

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A publish rule for names, ending at expiresMs (0 none).
func testingPublishRule(expiresMs int64, names ...string) *protocol.AclRule {
	rule := &protocol.AclRule{
		RuleId:  NewId().Bytes(),
		Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_PUBLISH)},
		Expires: expiresMs,
	}
	for _, name := range names {
		rule.Targets = append(rule.Targets, &protocol.AclTarget{PublicName: name})
	}
	return rule
}

func testingPublishAsk(names ...string) *AclGrantAsk {
	ask := &AclGrantAsk{Subject: NewId(), Allow: []protocol.AclAction{protocol.AclAction_ACL_ACTION_PUBLISH}}
	for _, name := range names {
		ask.Dst = append(ask.Dst, &protocol.AclTarget{PublicName: name})
	}
	return ask
}

func testingRowsState(rules ...*protocol.AclRule) *AclState {
	return &AclState{rows: &protocol.AclRows{Rules: rules}}
}

func TestAclTlsEndpointsTable(t *testing.T) {
	const nowMs = int64(1_800_000_000_000)
	mxListen := &protocol.AclRule{
		RuleId:  NewId().Bytes(),
		Actions: []uint32{uint32(protocol.AclAction_ACL_ACTION_LISTEN)},
		Targets: []*protocol.AclTarget{{PublicName: "smtp/25/mx"}},
	}
	dial := &AclGrantAsk{Subject: NewId(), Allow: []protocol.AclAction{protocol.AclAction_ACL_ACTION_DIAL}, Dst: []*protocol.AclTarget{{PublicName: "tls/443/c.example"}}}
	cases := []struct {
		name    string
		state   *AclState
		ask     *AclGrantAsk
		limit   int64
		refused bool
		used    int64
	}{
		{name: "the first endpoint on Community", state: testingRowsState(), ask: testingPublishAsk("tls/443/a.example"), limit: 1},
		{name: "the 2nd endpoint on Community", state: testingRowsState(testingPublishRule(0, "tls/443/a.example")), ask: testingPublishAsk("tls/443/b.example"), limit: 1, refused: true, used: 1},
		{name: "another port of one host is another endpoint", state: testingRowsState(testingPublishRule(0, "tls/443/a.example")), ask: testingPublishAsk("tls/8443/a.example"), limit: 1, refused: true, used: 1},
		{name: "an endpoint already active takes no unit", state: testingRowsState(testingPublishRule(0, "tls/443/a.example")), ask: testingPublishAsk("tls/443/a.example"), limit: 1},
		{name: "a Team alias counts", state: testingRowsState(testingPublishRule(0, "tls/443/a.example", "tls/443/shop.customer.example")), ask: testingPublishAsk("tls/443/b.example"), limit: 2, refused: true, used: 2},
		{name: "the mta-sts system publish holds no unit", state: testingRowsState(mxListen), ask: testingPublishAsk("tls/443/a.example"), limit: 1},
		{name: "an expired grant frees its unit", state: testingRowsState(testingPublishRule(nowMs, "tls/443/a.example")), ask: testingPublishAsk("tls/443/b.example"), limit: 1},
		{name: "a grant expiring later still counts", state: testingRowsState(testingPublishRule(nowMs+1, "tls/443/a.example")), ask: testingPublishAsk("tls/443/b.example"), limit: 1, refused: true, used: 1},
		{name: "two new endpoints in one grant", state: testingRowsState(), ask: testingPublishAsk("tls/443/a.example", "tls/443/b.example"), limit: 1, refused: true, used: 0},
		{name: "no limit", state: testingRowsState(testingPublishRule(0, "tls/443/a.example")), ask: testingPublishAsk("tls/443/b.example"), limit: -1},
		{name: "a downgrade to zero refuses the next activation", state: testingRowsState(testingPublishRule(0, "tls/443/a.example")), ask: testingPublishAsk("tls/443/b.example"), limit: 0, refused: true, used: 1},
		{name: "a downgrade judges no grant that publishes nothing", state: testingRowsState(testingPublishRule(0, "tls/443/a.example")), ask: dial, limit: 0},
		{name: "smtp names are no tls endpoint", state: testingRowsState(), ask: testingPublishAsk("smtp/25/mx"), limit: 0},
	}
	for _, c := range cases {
		refusal := AclCheckTlsEndpoints(c.state, c.ask, nowMs, c.limit, true)
		if (refusal != nil) != c.refused {
			t.Errorf("%s: refusal %+v", c.name, refusal)
			continue
		}
		if refusal != nil && (refusal.LimitKey != AclTlsEndpointsLimitKey || refusal.Limit != c.limit || refusal.Used != c.used || !refusal.Upgrade) {
			t.Errorf("%s: refusal %+v", c.name, refusal)
		}
	}
}

// Under a standing's cap a page and the network's own host that leads to it are one, in either order, and a page beside
// another's host is a second (owner decision 1544).
func TestAclTlsEndpointsWithOwnHosts(t *testing.T) {
	const nowMs = int64(1_800_000_000_000)
	page := testingRowsState(testingPublishRule(0, "tls/443/shop"))
	for _, c := range []struct {
		name      string
		state     *AclState
		ask       *AclGrantAsk
		limit     int64
		hostNames []string
		refused   bool
		used      int64
	}{
		{name: "the page that the host leads to", state: testingRowsState(), ask: testingPublishAsk("tls/443/shop"), limit: 1, hostNames: []string{"tls/443/shop"}},
		{name: "a page that it doesn't lead to", state: testingRowsState(), ask: testingPublishAsk("tls/443/blog"), limit: 1, hostNames: []string{"tls/443/shop"}, refused: true, used: 1},
		{name: "a second page beside a page with its host", state: page, ask: testingPublishAsk("tls/443/blog"), limit: 1, hostNames: []string{"tls/443/shop"}, refused: true, used: 1},
		{name: "another port of the page with its host", state: page, ask: testingPublishAsk("tls/8443/shop"), limit: 1, hostNames: []string{"tls/443/shop"}, refused: true, used: 1},
		{name: "two hosts that lead to two names, one of them this page", state: testingRowsState(), ask: testingPublishAsk("tls/443/shop"), limit: 1, hostNames: []string{"tls/443/shop", "tls/443/blog"}, refused: true, used: 2},
		{name: "a page and its host and a second page under a cap of two", state: page, ask: testingPublishAsk("tls/443/blog"), limit: 2, hostNames: []string{"tls/443/shop"}},
		{name: "a page that is active already", state: page, ask: testingPublishAsk("tls/443/shop"), limit: 0, hostNames: []string{"tls/443/shop"}},
	} {
		refusal := AclCheckTlsEndpoints(c.state, c.ask, nowMs, c.limit, false, c.hostNames...)
		if (refusal != nil) != c.refused || refusal != nil && (refusal.Limit != c.limit || refusal.Used != c.used) {
			t.Errorf("%s: refusal %+v", c.name, refusal)
		}
	}
}

// The endpoint that a custom host maps to takes the host's one unit and no second one, published or not, and its owner's
// other ports and names take their own.
func TestAclTlsEndpointsLeaveOutACustomHostsOwner(t *testing.T) {
	const nowMs = int64(1_800_000_000_000)
	const web, other = "tls/443/web", "tls/443/other"
	if refusal := AclCheckTlsEndpoints(testingRowsState(), testingPublishAsk(web), nowMs, 1, true, web); refusal != nil {
		t.Errorf("the owner of a custom host: refusal %+v", refusal)
	}
	active := testingRowsState(testingPublishRule(0, web))
	if refusal := AclCheckTlsEndpoints(active, testingPublishAsk(other), nowMs, 2, true, web); refusal != nil {
		t.Errorf("another endpoint within the limit: refusal %+v", refusal)
	}
	if refusal := AclCheckTlsEndpoints(active, testingPublishAsk(other), nowMs, 1, true, web); refusal == nil || refusal.Used != 1 {
		t.Errorf("another endpoint past the limit: refusal %+v", refusal)
	}
	if refusal := AclCheckTlsEndpoints(active, testingPublishAsk("tls/8443/web"), nowMs, 1, true, web); refusal == nil {
		t.Error("another port of the owner took no unit")
	}
}

// The writer reads its limits from GET /sidecar/limits: tls_endpoints absent reads 0 and refuses, so a limit
// this build does not know fails closed; Team's refusal names no upgrade.
func TestAclCheckGrantActivateQuotaReadsTheWritersLimits(t *testing.T) {
	state := testingRowsState(testingPublishRule(0, "tls/443/a.example"))
	ask := testingPublishAsk("tls/443/b.example")
	const nowMs = int64(1_800_000_000_000)
	refusal := AclCheckTlsEndpoints(state, ask, nowMs, (&QuotaLimits{Tier: "team", Limits: map[string]int64{}}).Limits[AclTlsEndpointsLimitKey], false)
	if refusal == nil || refusal.Limit != 0 || refusal.Upgrade {
		t.Errorf("Team with no tls_endpoints key: refusal %+v", refusal)
	}
	if _, err := AclCheckGrantActivateQuota(state, &protocol.GrantActivate{}, nowMs, nil); err == nil {
		t.Error("a GrantActivate with no canonical action")
	}
}

// The writer applies tls_endpoints only while its limits' enforced is true (owner decision 520): enforced, a
// Community network's second endpoint is refused as api's verifier refuses it; dark, the writer signs what the
// verifier then passes, a key a dark answer lacks refusing nothing either. No answer at all, or an enforced one
// without the key, refuses nothing here, since the verifier counts (owner decision 1496), and an activation whose
// action does not read is an error, whatever the switch.
func TestAclCheckGrantActivateQuotaFollowsEnforced(t *testing.T) {
	state := testingRowsState(testingPublishRule(0, "tls/443/a.example"))
	activate := newAclTestGrant(t, NewId().Bytes(), NewId(), []string{"sock:tls/443/b.example"}, []string{"publish"}, 0).activate()
	const nowMs = int64(1_800_000_000_000)
	community := &QuotaLimits{Tier: "free", Limits: map[string]int64{AclTlsEndpointsLimitKey: 1}, Enforced: true}
	refusal, err := AclCheckGrantActivateQuota(state, activate, nowMs, community)
	if err != nil || refusal == nil || refusal.LimitKey != AclTlsEndpointsLimitKey || refusal.Limit != 1 || refusal.Used != 1 || !refusal.Upgrade {
		t.Fatalf("enforced: refusal %+v, %v", refusal, err)
	}
	community.Enforced = false
	if refusal, err := AclCheckGrantActivateQuota(state, activate, nowMs, community); err != nil || refusal != nil {
		t.Errorf("dark: refusal %+v, %v", refusal, err)
	}
	if refusal, err := AclCheckGrantActivateQuota(state, activate, nowMs, &QuotaLimits{Tier: "team", Limits: map[string]int64{}}); err != nil || refusal != nil {
		t.Errorf("dark with no tls_endpoints key: refusal %+v, %v", refusal, err)
	}
	if refusal, err := AclCheckGrantActivateQuota(state, activate, nowMs, nil); err != nil || refusal != nil {
		t.Errorf("no answer: refusal %+v, %v", refusal, err)
	}
	if refusal, err := AclCheckGrantActivateQuota(state, activate, nowMs, &QuotaLimits{Tier: "free", Limits: map[string]int64{}, Enforced: true}); err != nil || refusal != nil {
		t.Errorf("enforced with no tls_endpoints key: refusal %+v, %v", refusal, err)
	}
	none := &QuotaLimits{Tier: "free", Limits: map[string]int64{AclTlsEndpointsLimitKey: 0}, Enforced: true}
	if refusal, err := AclCheckGrantActivateQuota(state, activate, nowMs, none); err != nil || refusal == nil || refusal.Limit != 0 {
		t.Errorf("a plan with none: refusal %+v, %v", refusal, err)
	}
	for _, limits := range []*QuotaLimits{nil, community, {Tier: "free", Limits: map[string]int64{}, Enforced: true}} {
		if _, err := AclCheckGrantActivateQuota(state, &protocol.GrantActivate{}, nowMs, limits); err == nil {
			t.Errorf("%+v: a GrantActivate with no canonical action", limits)
		}
	}
}
