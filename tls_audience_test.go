//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The production policy's grant binds the endpoint's tls/ name: one host published on two ports under different
// audiences gives each endpoint its own, so 8443's public grant never opens 443's members endpoint.
func TestTlsPublishGrantOfBindsTheListenName(t *testing.T) {
	fixture := newAclTestFixture()
	owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	device := fixture.device(owner)
	atom := fixture.sidecarAtom(device)
	members := fixture.rule([]Id{atom}, []*protocol.AclTarget{{PublicName: "app"}, {PublicName: "tls/443/app"}},
		protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN)
	public := fixture.rule([]Id{atom}, []*protocol.AclTarget{{PublicName: "app"}, {PublicName: "tls/8443/app"}},
		protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN)
	public.Audience = protocol.AclAudience_ACL_AUDIENCE_PUBLIC
	public.Expires = aclTestNow.Add(time.Hour).UnixMilli()
	state := fixture.state(t)
	subject := AclSidecarSubject(device)

	grant := tlsPublishGrantOf(state, subject, "tls/443/app", "app", nil, aclTestNow)
	if grant == nil || grant.Audience != protocol.AclAudience_ACL_AUDIENCE_MEMBERS || grant.AppMode != protocol.AclAppMode_ACL_APP_MODE_HTTP ||
		len(grant.GrantIds) != 1 || !bytes.Equal(grant.GrantIds[0], members.RuleId) || !grant.Expires.IsZero() {
		t.Fatalf("443: %+v", grant)
	}
	grant = tlsPublishGrantOf(state, subject, "tls/8443/app", "app", nil, aclTestNow)
	if grant == nil || grant.Audience != protocol.AclAudience_ACL_AUDIENCE_PUBLIC || !bytes.Equal(grant.GrantIds[0], public.RuleId) ||
		!grant.Expires.Equal(time.UnixMilli(public.Expires)) {
		t.Fatalf("8443: %+v", grant)
	}
	// a rule binding another port's name never stands in, so 8443 past its own rule has none
	if grant := tlsPublishGrantOf(state, subject, "tls/8443/app", "app", nil, aclTestNow.Add(time.Hour)); grant != nil {
		t.Errorf("8443 past its rule's expiry: %+v", grant)
	}
	if grant := tlsPublishGrantOf(state, subject, "tls/8443/app", "app", public.RuleId, aclTestNow); grant == nil || !bytes.Equal(grant.GrantIds[0], public.RuleId) {
		t.Errorf("by rule id: %+v", grant)
	}
	if grant := tlsPublishGrantOf(state, subject, "tls/443/app", "app", public.RuleId, aclTestNow); grant != nil {
		t.Errorf("another port's rule by its id: %+v", grant)
	}
	if grant := tlsPublishGrantOf(state, subject, "tls/443/other", "other", nil, aclTestNow); grant != nil {
		t.Errorf("an unpublished host: %+v", grant)
	}
	if grant := tlsPublishGrantOf(state, AclSidecarSubject(NewId()), "tls/443/app", "app", nil, aclTestNow); grant != nil {
		t.Errorf("an unadmitted sidecar: %+v", grant)
	}
	if grant := tlsPublishGrantOf(nil, subject, "tls/443/app", "app", nil, aclTestNow); grant != nil {
		t.Errorf("no state: %+v", grant)
	}
}

// Host-only publish rules that disagree on audience, mode or pin leave the front nothing to enforce, so none
// passes; ones that agree make one grant of every rule.
func TestTlsPublishGrantOfRefusesDisagreeingRules(t *testing.T) {
	for _, agree := range []bool{true, false} {
		fixture := newAclTestFixture()
		owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
		device := fixture.device(owner)
		atom := fixture.sidecarAtom(device)
		first := fixture.rule([]Id{atom}, []*protocol.AclTarget{{PublicName: "app"}}, protocol.AclAction_ACL_ACTION_PUBLISH)
		second := fixture.rule([]Id{atom}, []*protocol.AclTarget{{PublicName: "*"}}, protocol.AclAction_ACL_ACTION_PUBLISH)
		first.Audience = protocol.AclAudience_ACL_AUDIENCE_LINK
		second.Audience = protocol.AclAudience_ACL_AUDIENCE_LINK
		if !agree {
			second.Audience = protocol.AclAudience_ACL_AUDIENCE_PUBLIC
		}
		grant := tlsPublishGrantOf(fixture.state(t), AclSidecarSubject(device), "tls/443/app", "app", nil, aclTestNow)
		if agree && (grant == nil || len(grant.GrantIds) != 2 || !grant.holds(first.RuleId) || !grant.holds(second.RuleId)) {
			t.Errorf("agreeing rules: %+v", grant)
		}
		if !agree && grant != nil {
			t.Errorf("disagreeing rules: %+v", grant)
		}
	}
}

// §13.9's system publish stands on the receiver's smtp/25/mx listen grant, public and http, and on nothing else.
func TestTlsPublishGrantOfTheSystemPublish(t *testing.T) {
	fixture := newAclTestFixture()
	owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	receiver := fixture.device(owner)
	other := fixture.device(owner)
	listen := fixture.rule([]Id{fixture.sidecarAtom(receiver)}, []*protocol.AclTarget{{PublicName: "smtp/25/mx"}}, protocol.AclAction_ACL_ACTION_LISTEN)
	state := fixture.state(t)
	grant := tlsPublishGrantOf(state, AclSidecarSubject(receiver), tlsSystemPublishName, "mta-sts", nil, aclTestNow)
	if grant == nil || grant.Audience != protocol.AclAudience_ACL_AUDIENCE_PUBLIC || grant.AppMode != protocol.AclAppMode_ACL_APP_MODE_HTTP ||
		!grant.holds(listen.RuleId) {
		t.Fatalf("the receiver: %+v", grant)
	}
	if grant := tlsPublishGrantOf(state, AclSidecarSubject(other), tlsSystemPublishName, "mta-sts", nil, aclTestNow); grant != nil {
		t.Errorf("a sidecar with no listen grant: %+v", grant)
	}
}

// With no verified state every question the policy answers refuses.
func TestTlsFrontConfigPolicyRefusesWithoutState(t *testing.T) {
	policy := NewTlsFrontConfigPolicy(NewId(), func() *ConfigState { return nil })
	now := aclTestNow
	if policy.PublishGrant("tls/443/app", "app", now) != nil || policy.PublishGrantOf(NewId(), NewId().Bytes(), "tls/443/app", "app", now) != nil ||
		policy.MemberActive(NewId(), now) || policy.IdentityKey(NewId()) != nil {
		t.Error("a policy with no state answered")
	}
	if policy.PublishGrantOf(NewId(), nil, "tls/443/app", "app", now) != nil {
		t.Error("a grant of no rule id")
	}
}

// §7.8: the member check repeats on every request against this device's config, so a removal ends a session at the
// next request: a navigation goes back to edge login, anything else is refused, and neither reaches the service.
func TestTlsAudienceRemovedMemberSessionEnds(t *testing.T) {
	memberId := NewId()
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		fixture.policy.members[memberId] = true
	})
	session := fixture.sealSession(t, memberId)
	client := fixture.httpClient(tlsAlpnHttp11)
	request := func() *http.Request {
		request := tlsFrontTestNavigation(t, http.MethodGet, "/private")
		request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: session})
		return request
	}
	if response, body := tlsFrontTestDo(t, client, request()); response.StatusCode != http.StatusOK || body != "backend" {
		t.Fatalf("a member's session: %d", response.StatusCode)
	}
	fixture.backend.nextRequest(t)
	fixture.policy.stateLock.Lock()
	delete(fixture.policy.members, memberId)
	fixture.policy.stateLock.Unlock()
	response, _ := tlsFrontTestDo(t, client, request())
	if response.StatusCode != http.StatusFound || !strings.HasPrefix(response.Header.Get("Location"), tlsFrontTestIssuer+"/oauth/authorize?") {
		t.Errorf("a removed member's navigation: %d to %q", response.StatusCode, response.Header.Get("Location"))
	}
	api, err := http.NewRequest(http.MethodGet, "https://"+tlsFrontTestServerName+"/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	api.Header.Set(tlsHttpHeaderFetchSite, tlsFetchSiteSameOrigin)
	api.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: session})
	if response, _ := tlsFrontTestDo(t, client, api); response.StatusCode != http.StatusUnauthorized {
		t.Errorf("a removed member's fetch: %d", response.StatusCode)
	}
	if dials, _ := fixture.backend.counts(); dials != 1 {
		t.Errorf("%d dials, one before the removal", dials)
	}
}

// A session past its 12 h, or sealed for another host, is no session.
func TestTlsAudienceRefusesAStaleOrForeignSession(t *testing.T) {
	memberId := NewId()
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		fixture.policy.members[memberId] = true
	})
	session := fixture.sealSession(t, memberId)
	foreign, err := fixture.front.sessions.sealSession("https://"+tlsFrontTestOtherName, &tlsSession{
		memberId: memberId, issueTime: fixture.clock.Now(), expireTime: fixture.clock.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	client := fixture.httpClient(tlsAlpnHttp11)
	fetch := func(value string) int {
		request, err := http.NewRequest(http.MethodGet, "https://"+tlsFrontTestServerName+"/api", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set(tlsHttpHeaderFetchSite, tlsFetchSiteSameOrigin)
		request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: value})
		response, _ := tlsFrontTestDo(t, client, request)
		return response.StatusCode
	}
	if status := fetch(foreign); status != http.StatusUnauthorized {
		t.Errorf("another host's session: %d", status)
	}
	fixture.clock.advance(fixture.settings.SessionLifetime)
	if status := fetch(session); status != http.StatusUnauthorized {
		t.Errorf("a session past its life: %d", status)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Errorf("%d dials", dials)
	}
}

// D-TEAM-15's one origin: a session the host's 443 front sealed does not count on an 8443 endpoint of the same host
// and network, though the browser sends it there, since cookies do not tell ports apart.
func TestTlsAudienceSessionCountsOnItsOwnOriginAlone(t *testing.T) {
	memberId := NewId()
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.target.Name = "tls/8443/app"
		fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		fixture.policy.members[memberId] = true
	})
	request, err := http.NewRequest(http.MethodGet, "https://"+tlsFrontTestServerName+":8443/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(tlsHttpHeaderFetchSite, tlsFetchSiteSameOrigin)
	request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: fixture.sealSession(t, memberId)})
	if response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), request); response.StatusCode != http.StatusUnauthorized {
		t.Errorf("443's session on 8443: %d", response.StatusCode)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Errorf("%d dials", dials)
	}
}

// members-device counts no members session, which names no device: a navigation carrying one goes to edge login, and
// any other request is refused, and nothing reaches the service either way (tls_members_device_test.go has the rest).
func TestTlsAudienceMembersDeviceRefusesAMembersSession(t *testing.T) {
	memberId := NewId()
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		fixture.policy.members[memberId] = true
	})
	client := fixture.httpClient(tlsAlpnHttp11)
	request := tlsFrontTestNavigation(t, http.MethodGet, "/")
	request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: fixture.sealSession(t, memberId)})
	response, _ := tlsFrontTestDo(t, client, request)
	if response.StatusCode != http.StatusFound || !strings.HasPrefix(response.Header.Get("Location"), tlsFrontTestIssuer+tlsEdgeLoginAuthorizePath) {
		t.Errorf("a navigation: %d to %q", response.StatusCode, response.Header.Get("Location"))
	}
	request, err := http.NewRequest(http.MethodGet, "https://"+tlsFrontTestServerName+"/api", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(tlsHttpHeaderFetchSite, tlsFetchSiteSameOrigin)
	request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: fixture.sealSession(t, memberId)})
	if response, _ := tlsFrontTestDo(t, client, request); response.StatusCode != http.StatusUnauthorized {
		t.Errorf("a fetch: %d", response.StatusCode)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Errorf("%d dials", dials)
	}
}

// The front's own reading of its grant carries the endpoint's open routes and visitors-pay mode (owner decisions 811,
// 812), off for unspecified; rules that disagree on either leave the front nothing to enforce, so none passes, while
// off written either way agrees; and a grant whose sign-in fields §13.7 gives no meaning under its audience and mode,
// or whose audience or mode this build does not name, is no grant (QD-1510).
func TestTlsPublishGrantOfCarriesTheSignInFields(t *testing.T) {
	members, link := protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_LINK
	accounts, invited := protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED
	unspecified, off := protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED, protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF
	ask, required := protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED
	type ruleFields struct {
		audience    protocol.AclAudience
		appMode     protocol.AclAppMode
		openRoutes  bool
		visitorPays protocol.AclVisitorPays
	}
	cases := []struct {
		name        string
		rules       []ruleFields
		granted     bool
		audience    protocol.AclAudience
		openRoutes  bool
		visitorPays protocol.AclVisitorPays
	}{
		{name: "accounts with open routes, visitors asked", rules: []ruleFields{{audience: accounts, openRoutes: true, visitorPays: ask}},
			granted: true, audience: accounts, openRoutes: true, visitorPays: ask},
		{name: "invited, visitors paying", rules: []ruleFields{{audience: invited, visitorPays: required}},
			granted: true, audience: invited, visitorPays: required},
		{name: "members with neither", rules: []ruleFields{{audience: members}}, granted: true, audience: members, visitorPays: off},
		{name: "off written either way", rules: []ruleFields{{audience: members, visitorPays: unspecified}, {audience: members, visitorPays: off}},
			granted: true, audience: members, visitorPays: off},
		{name: "rules disagreeing on open routes", rules: []ruleFields{{audience: members, openRoutes: true}, {audience: members}}},
		{name: "rules disagreeing on the visitors-pay mode", rules: []ruleFields{{audience: invited, visitorPays: ask}, {audience: invited, visitorPays: required}}},
		{name: "visitors paying under link", rules: []ruleFields{{audience: link, visitorPays: ask}}},
		{name: "open routes under link", rules: []ruleFields{{audience: link, openRoutes: true}}},
		{name: "visitors paying raw", rules: []ruleFields{{audience: protocol.AclAudience_ACL_AUDIENCE_PUBLIC, appMode: protocol.AclAppMode_ACL_APP_MODE_RAW, visitorPays: ask}}},
		{name: "an audience this build does not name", rules: []ruleFields{{audience: protocol.AclAudience(9)}}},
		{name: "a visitors-pay mode this build does not name", rules: []ruleFields{{audience: members, visitorPays: protocol.AclVisitorPays(9)}}},
	}
	for _, c := range cases {
		fixture := newAclTestFixture()
		owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
		device := fixture.device(owner)
		for _, fields := range c.rules {
			rule := fixture.rule([]Id{fixture.sidecarAtom(device)}, []*protocol.AclTarget{{PublicName: "app"}, {PublicName: "tls/443/app"}},
				protocol.AclAction_ACL_ACTION_PUBLISH, protocol.AclAction_ACL_ACTION_LISTEN)
			rule.Audience, rule.AppMode, rule.OpenRoutes, rule.VisitorPays = fields.audience, fields.appMode, fields.openRoutes, fields.visitorPays
		}
		grant := tlsPublishGrantOf(fixture.state(t), AclSidecarSubject(device), "tls/443/app", "app", nil, aclTestNow)
		if (grant != nil) != c.granted {
			t.Errorf("%s: %+v", c.name, grant)
			continue
		}
		if grant != nil && (grant.Audience != c.audience || grant.OpenRoutes != c.openRoutes || grant.VisitorPays != c.visitorPays ||
			len(grant.GrantIds) != len(c.rules)) {
			t.Errorf("%s: audience %s, open routes %t, visitors pay %s, %d rules", c.name, grant.Audience, grant.OpenRoutes, grant.VisitorPays,
				len(grant.GrantIds))
		}
	}
	// the system publish is public, http and off
	fixture := newAclTestFixture()
	owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
	receiver := fixture.device(owner)
	fixture.rule([]Id{fixture.sidecarAtom(receiver)}, []*protocol.AclTarget{{PublicName: "smtp/25/mx"}}, protocol.AclAction_ACL_ACTION_LISTEN)
	system := tlsPublishGrantOf(fixture.state(t), AclSidecarSubject(receiver), tlsSystemPublishName, "mta-sts", nil, aclTestNow)
	if system == nil || system.OpenRoutes || system.VisitorPays != off {
		t.Errorf("the system publish: %+v", system)
	}
}

// Until the front signs visitors of owner decision 811's audiences in (tls-signin-front), a navigation to an accounts or
// invited endpoint is refused, the closed direction, whatever the grant gives, and no byte reaches the service.
func TestTlsAudienceRefusesTheSignInAudiencesForNow(t *testing.T) {
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED} {
		fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
			grant := fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
			grant.OpenRoutes = true
			grant.VisitorPays = protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK
		})
		client := fixture.httpClient(tlsAlpnHttp11)
		if response, _ := tlsFrontTestDo(t, client, tlsFrontTestNavigation(t, http.MethodGet, "/")); response.StatusCode != http.StatusForbidden {
			t.Errorf("%s: a navigation answered %d", audience, response.StatusCode)
		}
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Errorf("%s: the service was dialed %d times", audience, dials)
		}
	}
}
