//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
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

// A counted session for audience on the fixture's front: members' for memberId, members-device's for memberId on
// deviceId, and an account's for userId signed in under accounts or invited.
func tlsAudienceTestSession(t *testing.T, fixture *tlsFrontFixture, audience protocol.AclAudience, memberId Id, deviceId Id, userId Id) string {
	t.Helper()
	now := fixture.clock.Now()
	switch audience {
	case protocol.AclAudience_ACL_AUDIENCE_MEMBERS:
		return fixture.sealSessionOf(t, &tlsSession{kind: tlsSessionKindMembers, memberId: memberId, userId: userId, networkId: fixture.networkId,
			networkName: "home-network", issueTime: now, expireTime: now.Add(fixture.settings.SessionLifetime)})
	case protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE:
		return fixture.sealSessionOf(t, &tlsSession{kind: tlsSessionKindMembersDevice, memberId: memberId, userId: userId, networkId: fixture.networkId,
			deviceSidecarId: deviceId, networkName: "home-network", issueTime: now, expireTime: now.Add(fixture.settings.SessionLifetime)})
	}
	return fixture.sealAccountSession(t, userId, audience)
}

// A request for path on the fixture's endpoint carrying session where it is not "": a top-level navigation, or a
// same-origin fetch, which counts the session as a navigation does but goes to no login.
func tlsAudienceTestRequest(t *testing.T, path string, session string, navigation bool) *http.Request {
	t.Helper()
	request := tlsFrontTestNavigation(t, http.MethodGet, path)
	if !navigation {
		request.Header.Set(tlsHttpHeaderFetchSite, tlsFetchSiteSameOrigin)
		request.Header.Set(tlsHttpHeaderFetchMode, "cors")
		request.Header.Set(tlsHttpHeaderFetchDest, "empty")
	}
	if session != "" {
		request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: session})
	}
	return request
}

// The claims of a TlsVisitorToken in an Authorization header's Bearer, unverified (tls_visitor_token_test.go verifies
// them); nil for a header that carries none.
func tlsAudienceTestTokenClaims(t *testing.T, authorization string) map[string]any {
	t.Helper()
	token, found := strings.CutPrefix(authorization, "Bearer ")
	if !found {
		return nil
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("a token of %d parts", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// §13.7's routes row (owner decision 811) under each of the four sign-in audiences, with open routes: a required route
// sends a navigation without a session to edge login and answers anything else 401, reaching nothing; an optional one
// passes without a session, anonymous, and with one carries the visitor's token; a public one passes either way with no
// token and the visitor's own Authorization as sent; and a counted session reaches a required route with its token.
func TestTlsAudienceEachModeUnderEachAudience(t *testing.T) {
	routes := []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}, {Prefix: "/maybe", Mode: AclTlsRouteModeOptional},
		{Prefix: "/open", Mode: AclTlsRouteModePublic}}
	paths := []struct {
		path string
		mode AclTlsRouteMode
	}{{path: "/private", mode: AclTlsRouteModeRequired}, {path: "/maybe/x", mode: AclTlsRouteModeOptional}, {path: "/open/x", mode: AclTlsRouteModePublic}}
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE,
		protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED} {
		memberId, deviceId, userId := NewId(), NewId(), NewId()
		fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
			grant := fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
			grant.OpenRoutes = true
			fixture.policy.setRules(routes, []string{"ana@example.com"})
			fixture.policy.members[memberId] = true
			fixture.policy.consentedDevices[[2]Id{deviceId, memberId}] = true
		})
		session := tlsAudienceTestSession(t, fixture, audience, memberId, deviceId, userId)
		client := fixture.httpClient(tlsAlpnHttp11)
		for _, c := range paths {
			dials, _ := fixture.backend.counts()
			navigation, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, c.path, "", true))
			fetch, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, c.path, "", false))
			if c.mode == AclTlsRouteModeRequired {
				if navigation.StatusCode != http.StatusFound || !strings.HasPrefix(navigation.Header.Get("Location"), tlsFrontTestIssuer+tlsEdgeLoginAuthorizePath) {
					t.Errorf("%s %s: a navigation with no session: %d to %q", audience, c.path, navigation.StatusCode, navigation.Header.Get("Location"))
				}
				if fetch.StatusCode != http.StatusUnauthorized {
					t.Errorf("%s %s: a fetch with no session: %d", audience, c.path, fetch.StatusCode)
				}
				if after, _ := fixture.backend.counts(); after != dials {
					t.Errorf("%s %s: %d dials with no session", audience, c.path, after-dials)
				}
			} else {
				for _, response := range []*http.Response{navigation, fetch} {
					if response.StatusCode != http.StatusOK {
						t.Errorf("%s %s: with no session: %d", audience, c.path, response.StatusCode)
						continue
					}
					if authorization := fixture.backend.nextRequest(t).header.Values("Authorization"); len(authorization) != 0 {
						t.Errorf("%s %s: an anonymous request carried %q", audience, c.path, authorization)
					}
				}
			}

			request := tlsAudienceTestRequest(t, c.path, session, false)
			request.Header.Set("Authorization", "Basic dmlzaXRvcjpvd24=")
			response, _ := tlsFrontTestDo(t, client, request)
			if response.StatusCode != http.StatusOK {
				t.Errorf("%s %s: with a session: %d", audience, c.path, response.StatusCode)
				continue
			}
			authorization := fixture.backend.nextRequest(t).header.Get("Authorization")
			if c.mode == AclTlsRouteModePublic {
				if authorization != "Basic dmlzaXRvcjpvd24=" {
					t.Errorf("%s %s: a public route carried %q", audience, c.path, authorization)
				}
				continue
			}
			claims := tlsAudienceTestTokenClaims(t, authorization)
			if claims == nil || claims["route"] != c.mode.String() || claims["sub"] != userId.String() {
				t.Errorf("%s %s: the service got %v", audience, c.path, claims)
			}
		}
	}
}

// A grant without open_routes serves every route required (§13.7; the plan's T4 reading), whatever the table says: a
// route the table makes public still sends a navigation to edge login, answers a fetch 401 and reaches nothing.
func TestTlsAudienceRequiredWithoutOpenRoutes(t *testing.T) {
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS,
		protocol.AclAudience_ACL_AUDIENCE_INVITED} {
		fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
			fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
			fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModePublic}}, nil)
		})
		client := fixture.httpClient(tlsAlpnHttp11)
		if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/page", "", true)); response.StatusCode != http.StatusFound {
			t.Errorf("%s: a navigation: %d", audience, response.StatusCode)
		}
		if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/page", "", false)); response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: a fetch: %d", audience, response.StatusCode)
		}
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Errorf("%s: %d dials", audience, dials)
		}
	}
}

// The closed path rules hold at the front (the plan's section 3): under a table whose /pub is public and / required, a
// path that reaches /pub only by an encoded slash, an encoded or sent backslash, a dot segment or an empty segment
// reaches the service only as required, so with no session it reaches nothing; /pub itself passes.
func TestTlsAudienceClosedPathRulesAtTheFront(t *testing.T) {
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.OpenRoutes = true
		fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}, {Prefix: "/pub", Mode: AclTlsRouteModePublic}}, nil)
	})
	for _, target := range []string{"/pub%2F..%2Fadmin", "/pub%2fadmin", "/pub%5Cadmin", "/pub\\admin", "/pub/../admin", "/pub/./x", "/pub//x",
		"//pub/x", "/pub/%2e%2e/admin"} {
		response := fixture.rawRequest("GET " + target + " HTTP/1.1\r\nHost: " + tlsFrontTestServerName + "\r\nSec-Fetch-Site: same-origin\r\n\r\n")
		if response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %d", target, response.StatusCode)
		}
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Fatalf("%d dials for closed paths", dials)
	}
	response := fixture.rawRequest("GET /pub/page HTTP/1.1\r\nHost: " + tlsFrontTestServerName + "\r\nSec-Fetch-Site: same-origin\r\n\r\n")
	if response.StatusCode != http.StatusOK || fixture.backend.nextRequest(t).path != "/pub/page" {
		t.Errorf("/pub/page: %d", response.StatusCode)
	}
}

// Sessions count under their own kind's audiences alone (owner decision 811): a members session never under accounts or
// invited, an account's never under members or members-device, an accounts session not under invited, and an invited
// one under accounts; on a required route a session that does not count is no session.
func TestTlsAudienceSessionKindsDoNotCross(t *testing.T) {
	members, membersDevice := protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE
	accounts, invited := protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED
	cases := []struct {
		session  protocol.AclAudience
		endpoint protocol.AclAudience
		counts   bool
	}{
		{session: members, endpoint: members, counts: true},
		{session: membersDevice, endpoint: members, counts: true},
		{session: members, endpoint: membersDevice},
		{session: members, endpoint: accounts},
		{session: members, endpoint: invited},
		{session: membersDevice, endpoint: accounts},
		{session: accounts, endpoint: members},
		{session: accounts, endpoint: membersDevice},
		{session: accounts, endpoint: accounts, counts: true},
		{session: accounts, endpoint: invited},
		{session: invited, endpoint: accounts, counts: true},
		{session: invited, endpoint: invited, counts: true},
	}
	for _, c := range cases {
		memberId, deviceId, userId := NewId(), NewId(), NewId()
		fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
			fixture.policy.setGrant(c.endpoint, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
			fixture.policy.setRules(nil, []string{"ana@example.com"})
			fixture.policy.members[memberId] = true
			fixture.policy.consentedDevices[[2]Id{deviceId, memberId}] = true
		})
		session := tlsAudienceTestSession(t, fixture, c.session, memberId, deviceId, userId)
		response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), tlsAudienceTestRequest(t, "/", session, false))
		if counted := response.StatusCode == http.StatusOK; counted != c.counts {
			t.Errorf("a %s session under %s: %d", c.session, c.endpoint, response.StatusCode)
		}
	}
}

// An invited session counts against the invite list it signed in against alone: once the list changes, by an invite
// removed or added, it is no session, a navigation goes to edge login again, and the service is not reached.
func TestTlsAudienceInvitedSessionEndsWithItsList(t *testing.T) {
	userId := NewId()
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_INVITED, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		fixture.policy.setRules(nil, []string{"ana@example.com", "bo@example.com"})
	})
	session := fixture.sealAccountSession(t, userId, protocol.AclAudience_ACL_AUDIENCE_INVITED)
	client := fixture.httpClient(tlsAlpnHttp11)
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/", session, true)); response.StatusCode != http.StatusOK {
		t.Fatalf("against its list: %d", response.StatusCode)
	}
	fixture.backend.nextRequest(t)
	for _, invites := range [][]string{{"ana@example.com"}, {"ana@example.com", "bo@example.com", "cy@example.com"}} {
		fixture.policy.setRules(nil, invites)
		response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/", session, true))
		if response.StatusCode != http.StatusFound || !strings.HasPrefix(response.Header.Get("Location"), tlsFrontTestIssuer+tlsEdgeLoginAuthorizePath) {
			t.Errorf("%d invites: %d", len(invites), response.StatusCode)
		}
	}
	if dials, _ := fixture.backend.counts(); dials != 1 {
		t.Errorf("%d dials, one before the list changed", dials)
	}
}

// A target's built-in routes override the policy's table (the seam for a system publish's fixed routes): the policy's
// table makes / public, the target's makes it required and /about public.
func TestTlsAudienceBuiltInRoutesOverrideTheTable(t *testing.T) {
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.OpenRoutes = true
		fixture.policy.setRules([]AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModePublic}}, nil)
		fixture.target.Routes = []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}, {Prefix: "/about", Mode: AclTlsRouteModePublic}}
	})
	client := fixture.httpClient(tlsAlpnHttp11)
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/graph", "", false)); response.StatusCode != http.StatusUnauthorized {
		t.Errorf("/graph: %d", response.StatusCode)
	}
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/about", "", false)); response.StatusCode != http.StatusOK {
		t.Errorf("/about: %d", response.StatusCode)
	}
}

// The production policy answers each endpoint's rules from the local policy it is given, the default before one
// compiled, and NewTlsFrontConfigPolicy, which is given none, the default alone.
func TestTlsFrontConfigPolicyAnswersEndpointRules(t *testing.T) {
	block := &AclTlsBlock{Endpoints: []AclTlsEndpoint{{Name: "tls/443/app", Routes: []AclTlsRoute{{Prefix: "/api", Mode: AclTlsRouteModeOptional}},
		Invites: []string{"ana@example.com"}}}}
	var local *AclLocalPolicy
	policy := NewTlsFrontConfigPolicyWithLocal(NewId(), func() *ConfigState { return nil }, func() *AclLocalPolicy { return local })
	rulesPolicy, ok := policy.(TlsFrontRulesPolicy)
	if !ok {
		t.Fatal("the production policy answers no rules")
	}
	if rules := rulesPolicy.EndpointRules("tls/443/app"); len(rules.Routes) != 1 || rules.Routes[0].Prefix != "/" ||
		rules.Routes[0].Mode != AclTlsRouteModeRequired || len(rules.Invites) != 0 {
		t.Errorf("before a head compiled: %+v", rules)
	}
	local = &AclLocalPolicy{Tls: block}
	rules := rulesPolicy.EndpointRules("tls/443/app")
	if len(rules.Routes) != 2 || TlsRouteMode(rules.Routes, "/api/x") != AclTlsRouteModeOptional || TlsRouteMode(rules.Routes, "/x") != AclTlsRouteModeRequired ||
		len(rules.Invites) != 1 {
		t.Errorf("from the block: %+v", rules)
	}
	if rules := rulesPolicy.EndpointRules("tls/8443/app"); len(rules.Routes) != 1 || len(rules.Invites) != 0 {
		t.Errorf("an endpoint the block does not name: %+v", rules)
	}
	plain := NewTlsFrontConfigPolicy(NewId(), func() *ConfigState { return nil })
	if rules := plain.(TlsFrontRulesPolicy).EndpointRules("tls/443/app"); len(rules.Routes) != 1 || len(rules.Invites) != 0 {
		t.Errorf("a policy given no local: %+v", rules)
	}
}
