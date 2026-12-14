//go:build !ios_extension && !sidecar_http

// A person's own definition (DESIGN-COMPUTE §25.4, Q-CONN-2 as CO-41 answers it; CONN-M13-03): read from the issuer's
// OIDC discovery, else RFC 8414's metadata, through a service egress session to a test HTTPS server; refused for an
// issuer that is not https, offers no S256 PKCE, or is no OpenID provider, RFC 8414's metadata listing no openid
// (QD-1584); its rules the defaults alone; strict without grace until a refresh answers without a new refresh token,
// which makes it none. And its sign-in on computetest.FakeOauthIssuer (newTestConnect's world): by RFC 8414's metadata
// alone, a connection of the (iss, sub) its ID token names; an issuer that is no OpenID provider refused before the
// browser; and one that only claims to be, at its sign-in.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A discovery document's JSON from its members.
func testServiceDiscoveryDocument(t *testing.T, members map[string]any) string {
	t.Helper()
	data, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A session to host through a fake egress, and a fetch of discovery documents over it.
func testServiceDiscoveryFetch(t *testing.T, world *testServiceWorld, hosts ...string) func(ctx context.Context, documentUrl string) ([]byte, error) {
	t.Helper()
	dialer := newTestServiceDialer("device", world.server, world.events, &testServiceExit{clientId: sidecar.NewId()})
	egressHosts := []*sidecar.ServiceEgressHost{}
	for _, host := range hosts {
		egressHosts = append(egressHosts, &sidecar.ServiceEgressHost{Name: host, Port: 443})
	}
	session, err := world.egress(t, dialer, nil, "", nil).Session(&sidecar.ServiceEgressSessionArgs{Policy: testServiceAutoPolicy(), Hosts: egressHosts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return sidecar.ServiceDiscoveryFetch(session, "test", nil)
}

// RFC 8414's metadata where OIDC's is not there; OIDC's where it is, with offline_access and revocation; and the
// refusals: an issuer that is not https, metadata offering no S256 or naming another issuer or an http endpoint, and a
// failure other than a missing document, which tries nothing further.
func TestServiceDefinitionDiscoverOwn(t *testing.T) {
	world := newTestServiceWorld(t)
	const issuer = "https://issuer.service.example/realms/home"
	world.server.answer("/realms/home/.well-known/openid-configuration", http.StatusNotFound, "")
	world.server.answer("/.well-known/oauth-authorization-server/realms/home", http.StatusOK, testServiceDiscoveryDocument(t, map[string]any{
		"issuer":                           issuer,
		"authorization_endpoint":           "https://issuer.service.example/realms/home/authorize",
		"token_endpoint":                   "https://tokens.service.example/realms/home/token",
		"code_challenge_methods_supported": []string{"S256"},
		"scopes_supported":                 []string{"files.read", "openid", "files.write"},
		"grant_types_supported":            []string{"authorization_code", "refresh_token"},
	}))
	definition, err := sidecar.ServiceDefinitionDiscover(context.Background(), &sidecar.ServiceDefinitionDiscoverArgs{
		Issuer:   issuer,
		ClientId: "own-client",
		ApiHosts: []string{"files.service.example", "api.service.example"},
		Scopes:   []string{"files.read", "files.write"},
		Fetch:    testServiceDiscoveryFetch(t, world, "issuer.service.example"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !definition.Own() || definition.Issuer.Discovery != sidecar.ServiceDiscoveryExplicit || definition.Issuer.Url != issuer ||
		definition.Issuer.Endpoints.Token != "https://tokens.service.example/realms/home/token" || definition.Gate != "" ||
		definition.Disclosure != "connect:custom" || definition.ModelRule != sidecar.ServiceModelAny || len(definition.Rules) != 0 ||
		definition.Rotation.Kind != sidecar.ServiceRotationStrict || definition.Rotation.GraceSeconds != 0 ||
		definition.Revocation.Kind != sidecar.ServiceRevocationNone || definition.Offline.Kind != sidecar.ServiceOfflineImplicit {
		t.Errorf("the person's own definition %+v", definition)
	}
	if !slices.Equal(definition.Hosts, []string{"issuer.service.example", "tokens.service.example"}) ||
		!slices.Equal(definition.Identity.Scopes, []string{"openid"}) || definition.Identity.Claim != "sub" {
		t.Errorf("hosts %v, identity %+v", definition.Hosts, definition.Identity)
	}
	if scopes, err := definition.Scopes([]string{"access"}); err != nil || !slices.Equal(scopes, []string{"openid", "files.read", "files.write"}) {
		t.Errorf("a sign-in asks %v, %v", scopes, err)
	}
	if definition.ApiHosts.Default != "files.service.example" || len(definition.Features) != 1 || !slices.Equal(definition.Features[0].Scopes, []string{"files.read", "files.write"}) {
		t.Errorf("API hosts %+v, features %+v", definition.ApiHosts, definition.Features)
	}
	client := definition.Client(sidecar.ServicePlatformDesktop)
	if len(definition.Clients) != 1 || client == nil || client.ClientId != "own-client" || client.ClientSecret != "" || client.Redirect.Path != "/cb/custom" {
		t.Errorf("clients %+v", definition.Clients)
	}
	taken := world.server.taken()
	if len(taken) != 2 || taken[0].path != "/realms/home/.well-known/openid-configuration" || taken[1].path != "/.well-known/oauth-authorization-server/realms/home" {
		t.Fatalf("the issuer was asked %+v, want OIDC's then RFC 8414's", taken)
	}
	if taken[1].userAgent != "ur-connect/test" || taken[1].authorization != "" {
		t.Errorf("discovery sent %+v", taken[1])
	}
	// its rules are the defaults alone: a GET reads, anything else sends
	if classification, err := definition.Classify("GET", "/v1/files"); err != nil || classification.Class != sidecar.ServiceRuleRead {
		t.Errorf("a GET: %+v, %v", classification, err)
	}
	if classification, err := definition.Classify("POST", "/v1/files"); err != nil || classification.Class != sidecar.ServiceRuleSend {
		t.Errorf("a POST: %+v, %v", classification, err)
	}

	// OIDC's metadata, with offline_access and a revocation endpoint
	const sso = "https://sso.service.example"
	world.server.answer("/.well-known/openid-configuration", http.StatusOK, testServiceDiscoveryDocument(t, map[string]any{
		"issuer":                           sso,
		"authorization_endpoint":           sso + "/authorize",
		"token_endpoint":                   sso + "/token",
		"revocation_endpoint":              sso + "/revoke",
		"userinfo_endpoint":                sso + "/userinfo",
		"code_challenge_methods_supported": []string{"plain", "S256"},
		"scopes_supported":                 []string{"openid", "offline_access", "profile"},
	}))
	oidc, err := sidecar.ServiceDefinitionDiscover(context.Background(), &sidecar.ServiceDefinitionDiscoverArgs{
		Issuer:   sso,
		ClientId: "own-client",
		ApiHosts: []string{"api.service.example"},
		Scopes:   []string{"openid", "offline_access", "notes"},
		Fetch:    testServiceDiscoveryFetch(t, world, "sso.service.example"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(oidc.Identity.Scopes, []string{"openid"}) || oidc.Offline.Kind != sidecar.ServiceOfflineScope || oidc.Offline.Scope != "offline_access" ||
		oidc.Revocation.Kind != sidecar.ServiceRevocationRfc7009 || !slices.Equal(oidc.Features[0].Scopes, []string{"notes"}) {
		t.Errorf("the OIDC definition %+v", oidc)
	}
	if scopes, err := oidc.Scopes([]string{"access"}); err != nil || !slices.Equal(scopes, []string{"openid", "offline_access", "notes"}) {
		t.Errorf("a sign-in asks %v, %v", scopes, err)
	}

	refusals := map[string]struct {
		issuer   string
		document map[string]any
		status   int
	}{
		"an issuer over http": {issuer: "http://plain.service.example"},
		"metadata offering no S256": {issuer: "https://nos256.service.example", document: map[string]any{
			"issuer": "https://nos256.service.example", "authorization_endpoint": "https://nos256.service.example/a",
			"token_endpoint": "https://nos256.service.example/t", "code_challenge_methods_supported": []string{"plain"},
		}},
		"metadata listing no PKCE": {issuer: "https://nopkce.service.example", document: map[string]any{
			"issuer": "https://nopkce.service.example", "authorization_endpoint": "https://nopkce.service.example/a",
			"token_endpoint": "https://nopkce.service.example/t",
		}},
		"metadata naming another issuer": {issuer: "https://other.service.example", document: map[string]any{
			"issuer": "https://elsewhere.service.example", "authorization_endpoint": "https://other.service.example/a",
			"token_endpoint": "https://other.service.example/t", "code_challenge_methods_supported": []string{"S256"},
		}},
		"metadata naming an http endpoint": {issuer: "https://insecure.service.example", document: map[string]any{
			"issuer": "https://insecure.service.example", "authorization_endpoint": "https://insecure.service.example/a",
			"token_endpoint": "http://insecure.service.example/t", "code_challenge_methods_supported": []string{"S256"},
		}},
		"a failing issuer": {issuer: "https://failing.service.example", status: http.StatusInternalServerError},
	}
	for name, c := range refusals {
		refusing := newTestServiceWorld(t)
		if c.document != nil {
			refusing.server.answer("/.well-known/openid-configuration", http.StatusOK, testServiceDiscoveryDocument(t, c.document))
		} else if c.status != 0 {
			refusing.server.answer("/.well-known/openid-configuration", c.status, "")
		}
		host := strings.TrimPrefix(strings.TrimPrefix(c.issuer, "https://"), "http://")
		_, err := sidecar.ServiceDefinitionDiscover(context.Background(), &sidecar.ServiceDefinitionDiscoverArgs{
			Issuer:   c.issuer,
			ClientId: "own-client",
			ApiHosts: []string{"api.service.example"},
			Scopes:   []string{"notes"},
			Fetch:    testServiceDiscoveryFetch(t, refusing, host),
		})
		if err == nil {
			t.Errorf("%s: discovered", name)
			continue
		}
		if c.status != 0 && len(refusing.server.taken()) != 1 {
			t.Errorf("%s: asked %+v, want nothing past the failure", name, refusing.server.taken())
		}
		if c.issuer == "http://plain.service.example" && len(refusing.server.taken()) != 0 {
			t.Errorf("%s: fetched", name)
		}
	}
}

// RFC 8414's metadata may be any OAuth server's, and a person's own issuer must be an OpenID provider (QD-1584): one whose
// scopes_supported does not list openid, whatever else it lists and whatever scopes the person typed, is refused once its
// two documents are read, saying so and naming no value; a scope is compared as RFC 6749 section 3.3 has it, case and all.
func TestServiceDefinitionDiscoverOpenIdRequired(t *testing.T) {
	const issuer = "https://forge.service.example"
	refusals := map[string]any{
		"no scopes_supported":     nil,
		"an empty list":           []string{},
		"other scopes":            []string{"files.read", "files.write", "offline_access"},
		"openid in another case":  []string{"OpenID", "OPENID"},
		"scopes that hold openid": []string{"openid.profile", "https://forge.service.example/openid", "openid email"},
	}
	for name, scopes := range refusals {
		world := newTestServiceWorld(t)
		members := map[string]any{
			"issuer":                           issuer,
			"authorization_endpoint":           issuer + "/authorize",
			"token_endpoint":                   issuer + "/token",
			"userinfo_endpoint":                issuer + "/userinfo",
			"code_challenge_methods_supported": []string{"S256"},
		}
		if scopes != nil {
			members["scopes_supported"] = scopes
		}
		world.server.answer("/.well-known/openid-configuration", http.StatusNotFound, "")
		world.server.answer("/.well-known/oauth-authorization-server", http.StatusOK, testServiceDiscoveryDocument(t, members))
		definition, err := sidecar.ServiceDefinitionDiscover(context.Background(), &sidecar.ServiceDefinitionDiscoverArgs{
			Issuer:   issuer,
			ClientId: "own-client",
			ApiHosts: []string{"api.service.example"},
			Scopes:   []string{"openid", "files.read"},
			Fetch:    testServiceDiscoveryFetch(t, world, "forge.service.example"),
		})
		if definition != nil || !errors.Is(err, sidecar.ErrServiceDefinition) {
			t.Errorf("%s: discovered %+v, %v", name, definition, err)
			continue
		}
		if text := err.Error(); !strings.Contains(text, "must be an OpenID provider") || strings.Contains(text, "forge.service.example") || strings.Contains(text, "files.read") {
			t.Errorf("%s: the refusal says %q", name, text)
		}
		taken := []string{}
		for _, request := range world.server.taken() {
			taken = append(taken, request.path)
		}
		if !slices.Equal(taken, []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"}) {
			t.Errorf("%s: the issuer was asked %v, want its two documents alone", name, taken)
		}
	}
}

// An OIDC issuer is unchanged by QD-1584: OIDC's discovery is an OpenID provider's whatever scopes it advertises (OpenID
// Connect Discovery 1.0 section 3 only recommends the list), so its definition asks openid with openid listed, left out or
// with no list at all. And RFC 8414's metadata, openid listed, gives the very definition OIDC's discovery would.
func TestServiceDefinitionDiscoverOidcUnchanged(t *testing.T) {
	const issuer = "https://sso.service.example"
	const oidcPath = "/.well-known/openid-configuration"
	const rfc8414Path = "/.well-known/oauth-authorization-server"
	discover := func(path string, scopes []string) string {
		t.Helper()
		world := newTestServiceWorld(t)
		members := map[string]any{
			"issuer":                           issuer,
			"authorization_endpoint":           issuer + "/authorize",
			"token_endpoint":                   issuer + "/token",
			"revocation_endpoint":              issuer + "/revoke",
			"code_challenge_methods_supported": []string{"S256"},
		}
		if scopes != nil {
			members["scopes_supported"] = scopes
		}
		world.server.answer(oidcPath, http.StatusNotFound, "")
		world.server.answer(path, http.StatusOK, testServiceDiscoveryDocument(t, members))
		definition, err := sidecar.ServiceDefinitionDiscover(context.Background(), &sidecar.ServiceDefinitionDiscoverArgs{
			Issuer:   issuer,
			ClientId: "own-client",
			ApiHosts: []string{"api.service.example"},
			Scopes:   []string{"notes"},
			Fetch:    testServiceDiscoveryFetch(t, world, "sso.service.example"),
		})
		if err != nil {
			t.Fatalf("%s with scopes %v: %v", path, scopes, err)
		}
		data, err := definition.Json()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(definition.Identity.Scopes, []string{"openid"}) || definition.Identity.Claim != "sub" {
			t.Errorf("%s with scopes %v: identity %+v", path, scopes, definition.Identity)
		}
		return string(data)
	}
	want := discover(oidcPath, []string{"openid", "notes"})
	for _, scopes := range [][]string{nil, {}, {"notes"}} {
		if got := discover(oidcPath, scopes); got != want {
			t.Errorf("OIDC's discovery with scopes %v: %s\nwant %s", scopes, got, want)
		}
	}
	if got := discover(rfc8414Path, []string{"openid", "notes"}); got != want {
		t.Errorf("RFC 8414's metadata: %s\nwant %s", got, want)
	}
}

// A person's own definition of issuer, as ur connect --issuer reads it (ServiceDefinitionDiscover), through the world's
// egress; with metadataAlone the issuer answers the document it publishes at RFC 8414's path and none at OIDC's.
func (self *testConnect) discoverOwn(issuer *computetest.FakeOauthIssuer, metadataAlone bool) (*sidecar.ServiceDefinition, error) {
	self.t.Helper()
	host, _, _ := strings.Cut(strings.TrimPrefix(issuer.Issuer(), "https://"), "/")
	session, err := self.egress.Session(&sidecar.ServiceEgressSessionArgs{
		Policy: testServiceAutoPolicy(),
		Hosts:  []*sidecar.ServiceEgressHost{{Name: host, Port: 443}},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	defer session.Close()
	fetch := sidecar.ServiceDiscoveryFetch(session, "", nil)
	return sidecar.ServiceDefinitionDiscover(testConnectContext(self.t), &sidecar.ServiceDefinitionDiscoverArgs{
		Issuer:   issuer.Issuer(),
		ClientId: testConnectOwnClient,
		ApiHosts: []string{"api.own.example"},
		Scopes:   []string{"files.read"},
		Fetch: func(ctx context.Context, documentUrl string) ([]byte, error) {
			if metadataAlone {
				switch documentUrl {
				case issuer.DiscoveryUrl():
					return nil, sidecar.ErrServiceDiscoveryNotFound
				case issuer.MetadataUrl():
					return fetch(ctx, issuer.DiscoveryUrl())
				}
			}
			return fetch(ctx, documentUrl)
		},
	})
}

// An OAuth 2.0 server that is no OpenID provider, beside the world's issuers: RFC 8414's metadata in place of discovery,
// with members in place of its own where a test gives any, no userinfo and no ID token; the test's user and own client.
func (self *testConnect) oauthOnlyIssuer(members map[string]any) *computetest.FakeOauthIssuer {
	self.t.Helper()
	issuer, err := computetest.NewFakeOauthIssuer(&computetest.FakeOauthIssuerArgs{Mode: computetest.FakeOauthIssuerStrict, Clock: self.world.Clock(),
		Seed: "conn", Beside: self.google, Host: "forge.oauth.example", OauthOnly: true, Discovery: members})
	if err != nil {
		self.t.Fatal(err)
	}
	if err := issuer.AddUser(&computetest.FakeOauthUserArgs{Name: testConnectUser}); err != nil {
		self.t.Fatal(err)
	}
	if err := issuer.AddClient(&computetest.FakeOauthClientArgs{Id: testConnectOwnClient, Platform: computetest.FakeOauthPlatformAny,
		RedirectUris: []string{"http://127.0.0.1/cb/custom"}}); err != nil {
		self.t.Fatal(err)
	}
	return issuer
}

// §25.4's fallback stands for an OpenID provider that publishes RFC 8414's metadata alone (QD-1584): the sign-in asks it
// openid with the flow's nonce, and the record holds the issuer and the subject its ID token names.
func TestConnectOwnIssuerByRfc8414Metadata(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	definition, err := connect.discoverOwn(connect.strict, true)
	if err != nil {
		t.Fatal(err)
	}
	const subject = "the-subject-of-the-id-token"
	result, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, OwnDefinition: definition, Features: []string{"access"}, Label: "own"},
		connect.strict, &computetest.FakeOauthConsent{User: testConnectUser, IdTokenClaims: map[string]any{"sub": subject}})
	if err != nil {
		t.Fatalf("connecting an OpenID provider by RFC 8414's metadata: %v", err)
	}
	authorizations := connect.strict.Authorizations()
	if len(authorizations) != 1 || !slices.Equal(authorizations[0].Scopes, []string{"openid", "offline_access", "files.read"}) || authorizations[0].Nonce == "" {
		t.Fatalf("the sign-in asked %+v", authorizations)
	}
	stored := connect.world.Connection(result.Entry.RepoId)
	if stored == nil || stored.Issuer.Iss != connect.strict.Issuer() || stored.Subject != subject || stored.Account.Name != subject {
		t.Fatalf("the record names %+v", stored)
	}
	if len(stored.Tokens) != 1 || stored.Tokens[0].Generation != 1 || !stored.Feature("access").On {
		t.Fatalf("the record's token and feature: %+v", stored)
	}
	// the account came from the ID token alone: no access token was presented, at userinfo or anywhere else
	for _, presentation := range connect.strict.Presentations() {
		if presentation.Kind != computetest.FakeOauthCode {
			t.Fatalf("the sign-in presented %+v", presentation)
		}
	}
}

// An issuer that is no OpenID provider is refused at discovery (QD-1584): its two documents are asked for and nothing
// more, so there is no browser, no code and nothing saved.
func TestConnectOwnIssuerNoOpenIdProviderRefusedAtDiscovery(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	issuer := connect.oauthOnlyIssuer(nil)
	definition, err := connect.discoverOwn(issuer, false)
	if definition != nil || !errors.Is(err, sidecar.ErrServiceDefinition) || !strings.Contains(err.Error(), "must be an OpenID provider") {
		t.Fatalf("an issuer that is no OpenID provider: %+v, %v", definition, err)
	}
	asked := []string{}
	for _, request := range issuer.Requests() {
		asked = append(asked, request.Method+" https://"+request.Host+request.Path)
	}
	if !slices.Equal(asked, []string{"GET " + issuer.DiscoveryUrl(), "GET " + issuer.MetadataUrl()}) {
		t.Fatalf("the issuer was asked %v, want its two documents alone", asked)
	}
	if len(issuer.Authorizations()) != 0 || len(issuer.Presentations()) != 0 {
		t.Fatalf("a refused issuer took %+v and %+v", issuer.Authorizations(), issuer.Presentations())
	}
	if entries, err := desktop.Store.List(testConnectContext(t)); err != nil || len(entries) != 0 {
		t.Fatalf("a refused issuer saved %d connections: %v", len(entries), err)
	}
}

// The second guard (QD-1584): an issuer whose RFC 8414 metadata lists openid and that answers no ID token passes
// discovery and is refused at its sign-in, before anything is saved or any of its tokens presented.
func TestConnectOwnIssuerNoIdTokenRefusedAtSignIn(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	issuer := connect.oauthOnlyIssuer(map[string]any{"scopes_supported": []string{"openid", "profile", "offline_access"}})
	definition, err := connect.discoverOwn(issuer, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(definition.Identity.Scopes, []string{"openid"}) {
		t.Fatalf("its identity %+v", definition.Identity)
	}
	_, err = connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, OwnDefinition: definition, Features: []string{"access"}, Label: "own"},
		issuer, &computetest.FakeOauthConsent{User: testConnectUser})
	if !errors.Is(err, sidecar.ErrConnectIdToken) {
		t.Fatalf("a sign-in with no ID token: %v", err)
	}
	if authorizations := issuer.Authorizations(); len(authorizations) != 1 || !slices.Contains(authorizations[0].Scopes, "openid") {
		t.Fatalf("the sign-in asked %+v", authorizations)
	}
	for _, presentation := range issuer.Presentations() {
		if presentation.Kind != computetest.FakeOauthCode {
			t.Fatalf("a refused sign-in presented %+v", presentation)
		}
	}
	if entries, err := desktop.Store.List(testConnectContext(t)); err != nil || len(entries) != 0 {
		t.Fatalf("a sign-in with no ID token saved %d connections: %v", len(entries), err)
	}
	if files := connect.world.Files(); len(files) != 0 {
		t.Fatalf("a sign-in with no ID token wrote %d files", len(files))
	}
}

// A person's own definition is strict without grace until a refresh answers without a new refresh token, which makes
// it none; a policy definition is left as it is; and its record's form refuses what only a policy definition carries.
func TestServiceDefinitionOwnStrictUntilNoRotation(t *testing.T) {
	world := newTestServiceWorld(t)
	world.server.answer("/.well-known/openid-configuration", http.StatusOK, testServiceDiscoveryDocument(t, map[string]any{
		"issuer":                           "https://sso.service.example",
		"authorization_endpoint":           "https://sso.service.example/authorize",
		"token_endpoint":                   "https://sso.service.example/token",
		"code_challenge_methods_supported": []string{"S256"},
	}))
	own, err := sidecar.ServiceDefinitionDiscover(context.Background(), &sidecar.ServiceDefinitionDiscoverArgs{
		Issuer:   "https://sso.service.example",
		ClientId: "own-client",
		ApiHosts: []string{"api.service.example"},
		Scopes:   []string{"notes"},
		Fetch:    testServiceDiscoveryFetch(t, world, "sso.service.example"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if own.Rotation.Kind != sidecar.ServiceRotationStrict || own.Rotation.Grace() != 0 {
		t.Fatalf("a new own definition rotates %+v", own.Rotation)
	}
	if own.AfterRefresh(true) != own {
		t.Error("a refresh that rotated changed the definition")
	}
	settled := own.AfterRefresh(false)
	if settled == own || settled.Rotation.Kind != sidecar.ServiceRotationNone || own.Rotation.Kind != sidecar.ServiceRotationStrict {
		t.Fatalf("a refresh without a new token: %+v, the original %+v", settled.Rotation, own.Rotation)
	}
	data, err := settled.Json()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := sidecar.ParseServiceOwnDefinition(data, nil); err != nil || again.Rotation.Kind != sidecar.ServiceRotationNone {
		t.Errorf("the settled definition as its record keeps it: %v", err)
	}
	google := testServiceDefinition(t, "google")
	if google.AfterRefresh(false) != google {
		t.Error("a policy definition changed at a refresh")
	}
	if _, err := sidecar.ParseServiceOwnDefinition(testServiceFixture(t, "google"), nil); !errors.Is(err, sidecar.ErrServiceDefinition) {
		t.Errorf("a policy definition read as a person's own: %v", err)
	}

	ownData, err := own.Json()
	if err != nil {
		t.Fatal(err)
	}
	edits := map[string]func(members map[string]any){
		"rotating": func(members map[string]any) {
			members["rotation"] = map[string]any{"kind": "rotating"}
		},
		"strict with a grace": func(members map[string]any) {
			members["rotation"] = map[string]any{"kind": "strict", "grace_seconds": 30}
		},
		"a client secret": func(members map[string]any) {
			members["clients"].([]any)[0].(map[string]any)["client_secret"] = "value-not-in-a-definition"
		},
		"rules": func(members map[string]any) {
			members["rules"] = []any{map[string]any{"class": "write", "path": "/v1/**", "feature": "access"}}
		},
		"limited_use": func(members map[string]any) {
			members["model_rule"] = "limited_use"
		},
		"a gate": func(members map[string]any) {
			members["gate"] = "G-CONN-custom"
		},
		"an ios client": func(members map[string]any) {
			members["clients"] = append(members["clients"].([]any), map[string]any{
				"platform": "ios", "client_id": "own-ios", "redirect": map[string]any{"kind": "ios_callback", "scheme": "test.own.example", "path": "/cb/custom"},
			})
		},
	}
	for name, edit := range edits {
		members := map[string]any{}
		if err := json.Unmarshal(ownData, &members); err != nil {
			t.Fatal(err)
		}
		edit(members)
		raw, err := json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sidecar.ParseServiceOwnDefinition(raw, nil); !errors.Is(err, sidecar.ErrServiceDefinition) {
			t.Errorf("an own definition with %s: %v", name, err)
		} else if strings.Contains(err.Error(), "value-not-in-a-definition") {
			t.Errorf("%s: the refusal names a value: %v", name, err)
		}
	}
}
