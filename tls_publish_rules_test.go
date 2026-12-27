//go:build !sidecar_http && !ios_extension

// Sign-in at the TLS edge's rules (tls_publish_rules.go; owner decisions 811 to 813; D-CORE-13) on a scripted backend
// whose saves edit one source with the tls block's real edits: the state joins the grants, this device's publishes and
// the block; routes and invites are written only on the person's confirmation, every other origin refused before
// anything is read, and on a Sidecar only in the network the call names; a device that is no config writer answers
// not_config_writer and its publish goes on; a publish's open_routes comes from the routes given, or the table, and
// never under an audience that signs no one in.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the sign-in operations run on, scripted.
type tlsSignInTestBackend struct {
	stateLock   sync.Mutex
	names       []*AclPublishedName
	namesErr    error
	localPolicy *AclLocalPolicy
	published   []*TlsPublishResult
	ownOthers   []Id
	writer      bool
	// the source the saves edit, a document's or a block-alone record's; nil for none
	source  []byte
	saveErr error
	saves   int
	origins []SidecarActOrigin
	current time.Time
	// what awaitLocal was asked to wait for, each answered at once
	awaited []func(local *AclLocalPolicy) bool
}

func newTlsSignInTestBackend() *tlsSignInTestBackend {
	return &tlsSignInTestBackend{writer: true, current: time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC)}
}

func (self *tlsSignInTestBackend) publishedNames(now time.Time) ([]*AclPublishedName, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.names, self.namesErr
}

func (self *tlsSignInTestBackend) local() *AclLocalPolicy {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.localPolicy
}

func (self *tlsSignInTestBackend) publishes() []*TlsPublishResult {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.published
}

func (self *tlsSignInTestBackend) ownOther(deviceId Id) bool {
	return slices.Contains(self.ownOthers, deviceId)
}

func (self *tlsSignInTestBackend) mayEditRules() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.writer {
		return nil
	}
	return ErrConfigWriterNotWriter
}

// As Sidecar.SaveTlsBlock: the edit applied to the source, a pin where it changed a byte and none where it did not.
func (self *tlsSignInTestBackend) saveTlsBlock(ctx context.Context, edit func(source []byte) ([]byte, error), origin SidecarActOrigin) (*bridge.AuthPin, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.saves += 1
	self.origins = append(self.origins, origin)
	if self.saveErr != nil {
		return nil, self.saveErr
	}
	edited, err := edit(self.source)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(edited, self.source) {
		return nil, nil
	}
	self.source = edited
	return &bridge.AuthPin{Version: uint64(self.saves)}, nil
}

// Keeps what it is awaited for.
func (self *tlsSignInTestBackend) awaitLocal(ctx context.Context, until func(local *AclLocalPolicy) bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.awaited = append(self.awaited, until)
}

func (self *tlsSignInTestBackend) now() time.Time {
	return self.current
}

// The block the saved source holds.
func (self *tlsSignInTestBackend) savedBlock(t *testing.T) *AclTlsBlock {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	policy, err := ParseAclPolicy(self.source)
	if err != nil {
		t.Fatalf("the saved source %s: %v", self.source, err)
	}
	return policy.Tls
}

// A publish that records what it was asked and answers pending until approved.
type tlsSignInTestPublish struct {
	stateLock  sync.Mutex
	asked      []*TlsPublishSettings
	approved   bool
	approvalId Id
	err        error
}

func (self *tlsSignInTestPublish) publish(ctx context.Context, settings *TlsPublishSettings) (*TlsPublishResult, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *settings
	self.asked = append(self.asked, &copied)
	if self.err != nil {
		return nil, self.err
	}
	if !self.approved {
		return nil, &ApprovalPendingError{ApprovalId: self.approvalId}
	}
	return &TlsPublishResult{Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example", Audience: settings.Audience,
		AppMode: TlsPublishAppModeHttp, OpenRoutes: settings.OpenRoutes, VisitorPays: settings.VisitorPays, Passthrough: TlsPublishPassthrough}, nil
}

// The routes the tests set.
var testTlsSignInRoutes = []TlsSignInRoute{{Prefix: "/", Mode: "required"}, {Prefix: "/api", Mode: "public"}, {Prefix: "/a=b", Mode: "optional"}}

// The state names each of the network's published names once, with its grants' fields, joined with this device's
// publish and the block's rules, the system publish left out, and an endpoint the block alone names listed with no grant.
func TestTlsPublishRulesStateJoinsGrantsPublishesAndTheBlock(t *testing.T) {
	backend := newTlsSignInTestBackend()
	backend.names = []*AclPublishedName{
		{Host: "blog", Port: 443, Agreed: true, Audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, AppMode: protocol.AclAppMode_ACL_APP_MODE_HTTP,
			OpenRoutes: true, VisitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, ExpiresMs: 1234},
		{Host: "db", Port: 5671, Agreed: true, Audience: protocol.AclAudience_ACL_AUDIENCE_LINK, AppMode: protocol.AclAppMode_ACL_APP_MODE_RAW},
		{Host: "mta-sts", Port: 443, Agreed: true, Audience: protocol.AclAudience_ACL_AUDIENCE_PUBLIC, AppMode: protocol.AclAppMode_ACL_APP_MODE_HTTP},
		{Host: "wiki", Port: 8443, Agreed: false, Audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE},
	}
	backend.published = []*TlsPublishResult{{Name: "tls/443/blog", Url: "https://blog.abcdefghij.sidecar.example"}}
	backend.localPolicy = &AclLocalPolicy{Tls: &AclTlsBlock{Endpoints: []AclTlsEndpoint{
		{Name: "tls/443/blog", Routes: []AclTlsRoute{{Prefix: "/api", Mode: AclTlsRouteModePublic}}},
		{Name: "tls/443/team", Invites: []string{"ada@example.com"}},
	}}}
	state, err := tlsSignInStateOf(backend)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"may_edit_rules":true,"endpoints":[` +
		`{"name":"tls/443/blog","host":"blog","port":443,"url":"https://blog.abcdefghij.sidecar.example","published":true,"granted":true,"agreed":true,` +
		`"audience":"accounts","app_mode":"http","open_routes":true,"visitor_pays":"ask","expires_ms":1234,` +
		`"routes":[{"prefix":"/","mode":"required"},{"prefix":"/api","mode":"public"}],"invites":[]},` +
		`{"name":"tls/5671/db","host":"db","port":5671,"published":false,"granted":true,"agreed":true,"audience":"link","app_mode":"raw",` +
		`"open_routes":false,"visitor_pays":"off","routes":[{"prefix":"/","mode":"required"}],"invites":[]},` +
		`{"name":"tls/443/team","host":"team","port":443,"published":false,"granted":false,"agreed":false,"open_routes":false,"visitor_pays":"off",` +
		`"routes":[{"prefix":"/","mode":"required"}],"invites":["ada@example.com"]},` +
		`{"name":"tls/8443/wiki","host":"wiki","port":8443,"published":false,"granted":true,"agreed":false,"audience":"members-device",` +
		`"open_routes":false,"visitor_pays":"off","routes":[{"prefix":"/","mode":"required"}],"invites":[]}]}`
	if string(encoded) != want {
		t.Errorf("the state\n%s\nwant\n%s", encoded, want)
	}
	// the one other device of the person's own that may publish a name is named: nobody else's nor this one, nor one of
	// several, nor where this device publishes it
	other, second := NewId(), NewId()
	backend.ownOthers = []Id{other, second}
	for name, publishers := range map[string][]Id{"one other": {other}, "not theirs": {NewId()}, "several": {other, second}, "none": nil} {
		backend.names[0].Publishers, backend.names[1].Publishers = publishers, publishers
		state, err := tlsSignInStateOf(backend)
		if err != nil {
			t.Fatal(err)
		}
		if publisher := state.Endpoints[1].Publisher; (publisher != nil) != (name == "one other") || publisher != nil && *publisher != other || state.Endpoints[0].Publisher != nil {
			t.Errorf("%s: %v, %v", name, publisher, state.Endpoints[0].Publisher)
		}
	}
	// paying turned off here says so until api ended what visitors agreed to, and only then
	for _, pending := range []bool{true, false} {
		backend.published[0].ChargesToEnd = pending
		state, err := tlsSignInStateOf(backend)
		if err != nil {
			t.Fatal(err)
		}
		if state.Endpoints[0].ChargesPending != pending || state.Endpoints[1].ChargesPending {
			t.Errorf("with charges to end %t: %+v, %+v", pending, state.Endpoints[0], state.Endpoints[1])
		}
	}
	// no compiled head: every endpoint's default, no invite
	backend.localPolicy = nil
	backend.writer = false
	state, err = tlsSignInStateOf(backend)
	if err != nil || state.MayEditRules || len(state.Endpoints) != 3 || len(state.Endpoints[0].Routes) != 1 || state.Endpoints[0].Routes[0].Mode != "required" {
		t.Errorf("with no compiled head: %+v, %v", state, err)
	}
	// with no verified state there are no names to read
	backend.namesErr = ErrAgentPlanNoState
	if _, err := tlsSignInStateOf(backend); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Errorf("with no verified state: %v", err)
	}
}

// Routes and invites are written only on the person's confirmation: MCP, a hook and an unconfirmed call are refused
// before anything is read or saved.
func TestTlsPublishRulesOnlyConfirmed(t *testing.T) {
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed, 0} {
		backend := newTlsSignInTestBackend()
		if _, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", testTlsSignInRoutes, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("routes from %d: %v", origin, err)
		}
		if _, err := tlsSetSignInInvites(t.Context(), backend, "tls/443/blog", []string{"ada@example.com"}, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("invites from %d: %v", origin, err)
		}
		if backend.saves != 0 {
			t.Errorf("%d saves from %d", backend.saves, origin)
		}
	}
	// on a running Sidecar too, before any state is read or the network named is checked
	if _, err := newTestSidecar(t).SetTlsRoutes(t.Context(), NewId(), "tls/443/blog", testTlsSignInRoutes, SidecarActMcp); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("a Sidecar's routes from MCP: %v", err)
	}
	if _, err := newTestSidecar(t).SetTlsInvites(t.Context(), NewId(), "tls/443/blog", nil, SidecarActHook); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("a Sidecar's invites from a hook: %v", err)
	}
}

// A Sidecar's confirmed routes and invites are saved in the network the call names alone: one enrolled in none, or in
// another, answers ErrTlsSignInWrongNetwork before its config is read, where its own network goes on to the save.
func TestTlsPublishRulesOnlyInTheNetworkNamed(t *testing.T) {
	sidecar := newTestSidecar(t)
	networkId, elsewhere := NewId(), NewId()
	// a save that names no network, as the daemon's calls run it, takes whichever the Sidecar acts on, here none, and
	// goes on to find no config
	if _, err := sidecar.SaveTlsBlock(t.Context(), func(source []byte) ([]byte, error) { return source, nil }, SidecarActConfirmed); !errors.Is(err, ErrAgentPlanNoState) {
		t.Errorf("a save naming no network: %v", err)
	}
	for _, label := range []string{"enrolled in no network", "enrolled in another network"} {
		if _, err := sidecar.SetTlsRoutes(t.Context(), elsewhere, "tls/443/blog", testTlsSignInRoutes, SidecarActConfirmed); !errors.Is(err, ErrTlsSignInWrongNetwork) {
			t.Errorf("routes %s: %v", label, err)
		}
		if _, err := sidecar.SetTlsInvites(t.Context(), elsewhere, "tls/443/blog", []string{"ada@example.com"}, SidecarActConfirmed); !errors.Is(err, ErrTlsSignInWrongNetwork) {
			t.Errorf("invites %s: %v", label, err)
		}
		func() {
			sidecar.stateLock.Lock()
			defer sidecar.stateLock.Unlock()
			sidecar.networkId = &networkId
		}()
	}
	// its own network passes to the save, which finds no config here
	if _, err := sidecar.SetTlsRoutes(t.Context(), networkId, "tls/443/blog", testTlsSignInRoutes, SidecarActConfirmed); !errors.Is(err, ErrAgentPlanNoState) {
		t.Errorf("routes in its own network: %v", err)
	}
	if _, err := sidecar.SetTlsInvites(t.Context(), networkId, "tls/443/blog", []string{"ada@example.com"}, SidecarActConfirmed); !errors.Is(err, ErrAgentPlanNoState) {
		t.Errorf("invites in its own network: %v", err)
	}
}

// A confirmed write edits the block in place through the save, the same write again saving nothing; routes that open a
// route the grant does not carry open_routes for answer grant_needed.
func TestTlsPublishRulesConfirmedWriteSaves(t *testing.T) {
	backend := newTlsSignInTestBackend()
	backend.source = []byte("{\n  // the team's policy\n  \"grants\": [],\n}\n")
	result, err := tlsSetSignInRoutes(t.Context(), backend, "TLS/443/Blog", testTlsSignInRoutes, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if result.Rules != TlsSignInRulesSaved || !result.GrantNeeded {
		t.Errorf("the first write: %+v", result)
	}
	block := backend.savedBlock(t)
	endpoint := block.Endpoint("tls/443/blog")
	if endpoint == nil || !slices.Equal(endpoint.Routes, []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired},
		{Prefix: "/api", Mode: AclTlsRouteModePublic}, {Prefix: "/a=b", Mode: AclTlsRouteModeOptional}}) {
		t.Fatalf("the saved block: %+v", block)
	}
	if !bytes.Contains(backend.source, []byte("// the team's policy")) || backend.origins[0] != SidecarActConfirmed {
		t.Errorf("the edit lost the comment, or the save ran from %v:\n%s", backend.origins, backend.source)
	}
	// the same routes again change nothing
	result, err = tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", testTlsSignInRoutes, SidecarActConfirmed)
	if err != nil || result.Rules != TlsSignInRulesUnchanged {
		t.Errorf("the same write again: %+v, %v", result, err)
	}
	// a grant that carries open_routes needs nothing more, and a table that opens nothing never does
	backend.names = []*AclPublishedName{{Host: "blog", Port: 443, Agreed: true, Audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, OpenRoutes: true}}
	if result, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", testTlsSignInRoutes[1:2], SidecarActConfirmed); err != nil || result.GrantNeeded {
		t.Errorf("under a grant with open routes: %+v, %v", result, err)
	}
	backend.names = nil
	if result, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", testTlsSignInRoutes[:1], SidecarActConfirmed); err != nil || result.GrantNeeded {
		t.Errorf("a table that opens nothing: %+v, %v", result, err)
	}
	// invites are lowercased and kept once, and the routes stand beside them
	result, err = tlsSetSignInInvites(t.Context(), backend, "tls/443/blog", []string{"Ada@Example.com", "ada@example.com", "grace@example.org"}, SidecarActConfirmed)
	if err != nil || result.Rules != TlsSignInRulesSaved || result.GrantNeeded {
		t.Fatalf("invites: %+v, %v", result, err)
	}
	endpoint = backend.savedBlock(t).Endpoint("tls/443/blog")
	if !slices.Equal(endpoint.Invites, []string{"ada@example.com", "grace@example.org"}) || len(endpoint.Routes) != 1 {
		t.Errorf("the saved endpoint: %+v", endpoint)
	}
}

// A save answers once this device compiled what it saved, since the person's next publish or change of the switch reads
// the rules from there: each save waits for a policy that holds its own routes or invites, one that changed nothing too.
func TestTlsPublishRulesSaveWaitsForItsCompile(t *testing.T) {
	backend := newTlsSignInTestBackend()
	awaited := func() func(local *AclLocalPolicy) bool {
		t.Helper()
		if len(backend.awaited) != 1 {
			t.Fatalf("the save waited %d times, want once", len(backend.awaited))
		}
		until := backend.awaited[0]
		backend.awaited = nil
		return until
	}
	routes := []TlsSignInRoute{{Prefix: "/health", Mode: "public"}, {Prefix: "/admin", Mode: "required"}}
	if result, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", routes, SidecarActConfirmed); err != nil || result.Rules != TlsSignInRulesSaved {
		t.Fatalf("save the routes: %+v, %v", result, err)
	}
	compiled := func() *AclLocalPolicy { return &AclLocalPolicy{Tls: backend.savedBlock(t)} }
	if until := awaited(); until(nil) || until(&AclLocalPolicy{}) || !until(compiled()) {
		t.Error("the routes' save does not wait for the policy that holds them")
	}
	before := compiled()
	if result, err := tlsSetSignInInvites(t.Context(), backend, "tls/443/blog", []string{"bo@example.com", "Ada@example.com"}, SidecarActConfirmed); err != nil || result.Rules != TlsSignInRulesSaved {
		t.Fatalf("save the invites: %+v, %v", result, err)
	}
	if until := awaited(); until(before) || !until(compiled()) {
		t.Error("the invites' save does not wait for the policy that holds them")
	}
	// what the head holds already may still be compiling here
	if result, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", routes, SidecarActConfirmed); err != nil || result.Rules != TlsSignInRulesUnchanged {
		t.Fatalf("save the same routes: %+v, %v", result, err)
	}
	if until := awaited(); until(nil) || !until(compiled()) {
		t.Error("an unchanged save does not wait for the policy that holds it")
	}
	backend.saveErr = ErrConfigWriterNotWriter
	if _, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", routes, SidecarActConfirmed); err != nil || len(backend.awaited) != 0 {
		t.Errorf("a device that saves nothing waited %d times, %v", len(backend.awaited), err)
	}
}

// That wait goes over the policies as this device installs them, one after another, and ends with its time where none
// holds what was saved.
func TestTlsPublishRulesWaitOverTheInstalledPolicies(t *testing.T) {
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	policies := NewMonitorValue[*AclLocalPolicy](nil)
	settings := DefaultSidecarSettings()
	sidecar := &Sidecar{clock: clock, settings: settings}
	sidecar.configFollower.Store(&SidecarConfigFollower{
		state: NewMonitorValue(SidecarConfigFollowerStanding), aclFollower: &AclFollower{localInstalled: policies},
	})
	saved, seen := &AclLocalPolicy{}, []*AclLocalPolicy{}
	(&sidecarTlsSignInBackend{sidecar: sidecar}).awaitLocal(t.Context(), func(local *AclLocalPolicy) bool {
		seen = append(seen, local)
		// the next is installed while this one is read
		if len(seen) == 1 {
			policies.Set(&AclLocalPolicy{})
		} else if len(seen) == 2 {
			policies.Set(saved)
		}
		return local == saved
	})
	if len(seen) != 3 || seen[2] != saved {
		t.Fatalf("the save answered after %d policies", len(seen))
	}
	(&sidecarTlsSignInBackend{sidecar: sidecar}).awaitLocal(t.Context(), func(local *AclLocalPolicy) bool {
		clock.Advance(settings.Tls.RulesCompileTimeout)
		return false
	})
}

// A device that is no config writer saves nothing and answers not_config_writer with no error; any other failure of
// the save is the caller's error.
func TestTlsPublishRulesOnANonWriter(t *testing.T) {
	backend := newTlsSignInTestBackend()
	backend.saveErr = ErrConfigWriterNotWriter
	result, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", testTlsSignInRoutes, SidecarActConfirmed)
	if err != nil || result.Rules != TlsSignInRulesNotConfigWriter || result.GrantNeeded {
		t.Errorf("routes: %+v, %v", result, err)
	}
	result, err = tlsSetSignInInvites(t.Context(), backend, "tls/443/blog", []string{"ada@example.com"}, SidecarActConfirmed)
	if err != nil || result.Rules != TlsSignInRulesNotConfigWriter || result.RoleRefused {
		t.Errorf("invites: %+v, %v", result, err)
	}
	backend.saveErr = ErrAclPolicyRole
	result, err = tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", testTlsSignInRoutes, SidecarActConfirmed)
	if err != nil || result.Rules != TlsSignInRulesNotConfigWriter || !result.RoleRefused || result.GrantNeeded {
		t.Errorf("routes under a role that sets none: %+v, %v", result, err)
	}
	backend.saveErr = ErrAclSaveStale
	if _, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", testTlsSignInRoutes, SidecarActConfirmed); !errors.Is(err, ErrAclSaveStale) {
		t.Errorf("a stale head: %v", err)
	}
}

// What the block could not hold is refused before anything is saved, by a text that names no route, invite or name.
func TestTlsPublishRulesRefuseWhatTheBlockCannotHold(t *testing.T) {
	backend := newTlsSignInTestBackend()
	for _, name := range []string{"blog", "tls/80/blog", "db/primary", "tls/443/bad_host"} {
		if _, err := tlsSetSignInRoutes(t.Context(), backend, name, testTlsSignInRoutes, SidecarActConfirmed); !errors.Is(err, ErrTlsSignInRulesInvalid) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	for _, routes := range [][]TlsSignInRoute{
		{{Prefix: "api", Mode: "public"}},
		{{Prefix: "/api/", Mode: "public"}},
		{{Prefix: "/a/../b", Mode: "public"}},
		{{Prefix: "/a%2fb", Mode: "public"}},
		{{Prefix: "/api", Mode: "open"}},
		{{Prefix: "/api", Mode: "public"}, {Prefix: "/api", Mode: "required"}},
	} {
		_, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", routes, SidecarActConfirmed)
		if !errors.Is(err, ErrTlsSignInRulesInvalid) || strings.Contains(err.Error(), routes[0].Prefix) {
			t.Errorf("routes %v: %v", routes, err)
		}
	}
	tooMany := []TlsSignInRoute{}
	for i := 0; i <= DefaultAclTlsBlockSettings().RouteMaxCount; i += 1 {
		tooMany = append(tooMany, TlsSignInRoute{Prefix: "/r" + strings.Repeat("x", i), Mode: "public"})
	}
	if _, err := tlsSetSignInRoutes(t.Context(), backend, "tls/443/blog", tooMany, SidecarActConfirmed); !errors.Is(err, ErrTlsSignInRulesInvalid) {
		t.Errorf("more routes than a table holds: %v", err)
	}
	for _, invites := range [][]string{{"not-an-email"}, {""}, {"ada@"}} {
		_, err := tlsSetSignInInvites(t.Context(), backend, "tls/443/blog", invites, SidecarActConfirmed)
		if !errors.Is(err, ErrTlsSignInRulesInvalid) || invites[0] != "" && strings.Contains(err.Error(), invites[0]) {
			t.Errorf("invites %v: %v", invites, err)
		}
	}
	if backend.saves != 0 {
		t.Errorf("%d saves of refused rules", backend.saves)
	}
}

// A publish's routes are saved first, on the confirmation, and its open_routes read from them; the publish answers its
// approval as an id beside what became of the rules.
func TestTlsPublishSignInWritesTheRulesThenPublishes(t *testing.T) {
	backend := newTlsSignInTestBackend()
	publisher := &tlsSignInTestPublish{approvalId: tlsCertTestId("a sign-in approval")}
	settings := &TlsSignInPublishSettings{
		Publish: &TlsPublishSettings{Host: "blog", Target: "8080", SignIn: true, VisitorPays: TlsPublishVisitorPaysAsk},
		Routes:  testTlsSignInRoutes,
		Origin:  SidecarActConfirmed,
	}
	result, err := tlsPublishSignIn(t.Context(), backend, publisher.publish, settings)
	if err != nil {
		t.Fatal(err)
	}
	if result.ApprovalId == nil || *result.ApprovalId != publisher.approvalId || result.Publish != nil || result.Rules != TlsSignInRulesSaved {
		t.Fatalf("before the approval: %+v", result)
	}
	if backend.savedBlock(t).Endpoint("tls/443/blog") == nil || len(publisher.asked) != 1 {
		t.Fatalf("the rules were not saved before the publish")
	}
	asked := publisher.asked[0]
	if !asked.OpenRoutes || !asked.SignIn || asked.VisitorPays != TlsPublishVisitorPaysAsk || asked.Host != "blog" {
		t.Errorf("the publish asked: %+v", asked)
	}
	// the caller's settings are its own
	if settings.Publish.OpenRoutes {
		t.Error("the caller's settings were changed")
	}
	// the same call after the approval saves nothing more and publishes
	publisher.approved = true
	result, err = tlsPublishSignIn(t.Context(), backend, publisher.publish, settings)
	if err != nil || result.Rules != TlsSignInRulesUnchanged || result.Publish == nil || !result.Publish.OpenRoutes || result.ApprovalId != nil {
		t.Fatalf("after the approval: %+v, %v", result, err)
	}
	// a publish naming no rules writes none and reads open_routes from the endpoint's table
	backend.localPolicy = &AclLocalPolicy{Tls: backend.savedBlock(t)}
	saves := backend.saves
	result, err = tlsPublishSignIn(t.Context(), backend, publisher.publish, &TlsSignInPublishSettings{
		Publish: &TlsPublishSettings{Host: "blog", Target: "8080", SignIn: true}, Origin: SidecarActUnconfirmed,
	})
	if err != nil || result.Rules != "" || backend.saves != saves || !publisher.asked[len(publisher.asked)-1].OpenRoutes {
		t.Errorf("from the table: %+v, %v, %d saves", result, err, backend.saves-saves)
	}
	// a table that opens nothing, or none, asks no open routes: every route required
	backend.localPolicy = nil
	if _, err := tlsPublishSignIn(t.Context(), backend, publisher.publish, &TlsSignInPublishSettings{
		Publish: &TlsPublishSettings{Host: "blog", Target: "8080", SignIn: true},
	}); err != nil || publisher.asked[len(publisher.asked)-1].OpenRoutes {
		t.Errorf("with no table: %v", err)
	}
}

// Routes or invites from a call the person did not confirm refuse the whole publish, filing and saving nothing.
func TestTlsPublishSignInUnconfirmedRulesRefuseThePublish(t *testing.T) {
	for _, origin := range []SidecarActOrigin{SidecarActUnconfirmed, SidecarActMcp, SidecarActHook} {
		backend := newTlsSignInTestBackend()
		publisher := &tlsSignInTestPublish{approved: true}
		for _, settings := range []*TlsSignInPublishSettings{
			{Publish: &TlsPublishSettings{Host: "blog", Target: "8080", SignIn: true}, Routes: testTlsSignInRoutes, Origin: origin},
			{Publish: &TlsPublishSettings{Host: "blog", Target: "8080", Audience: TlsPublishAudienceInvited}, Invites: []string{"ada@example.com"}, Origin: origin},
		} {
			if _, err := tlsPublishSignIn(t.Context(), backend, publisher.publish, settings); !errors.Is(err, ErrSidecarActMode) {
				t.Errorf("from %d: %v", origin, err)
			}
		}
		if backend.saves != 0 || len(publisher.asked) != 0 {
			t.Errorf("from %d: %d saves, %d publishes", origin, backend.saves, len(publisher.asked))
		}
	}
}

// On a device that is no config writer the rules are not saved and the publish goes on, its open_routes the routes'
// own, for the admin who approves it to set them.
func TestTlsPublishSignInOnANonWriterPublishes(t *testing.T) {
	backend := newTlsSignInTestBackend()
	backend.saveErr = ErrConfigWriterNotWriter
	publisher := &tlsSignInTestPublish{approved: true}
	result, err := tlsPublishSignIn(t.Context(), backend, publisher.publish, &TlsSignInPublishSettings{
		Publish: &TlsPublishSettings{Host: "blog", Target: "8080", Audience: TlsPublishAudienceInvited},
		Routes:  testTlsSignInRoutes,
		Invites: []string{"ada@example.com"},
		Origin:  SidecarActConfirmed,
	})
	if err != nil || result.Rules != TlsSignInRulesNotConfigWriter || result.Publish == nil || len(publisher.asked) != 1 || !publisher.asked[0].OpenRoutes {
		t.Errorf("a non-writer's publish: %+v, %v", result, err)
	}
	// a save that fails otherwise publishes nothing
	backend.saveErr = ErrAclSaveStale
	if _, err := tlsPublishSignIn(t.Context(), backend, publisher.publish, &TlsSignInPublishSettings{
		Publish: &TlsPublishSettings{Host: "blog", Target: "8080", SignIn: true}, Routes: testTlsSignInRoutes, Origin: SidecarActConfirmed,
	}); !errors.Is(err, ErrAclSaveStale) || len(publisher.asked) != 1 {
		t.Errorf("a stale head: %v, %d publishes", err, len(publisher.asked))
	}
}

// Rules where they mean nothing are refused before anything is saved or filed: routes under --tcp, link or public,
// invites outside invited, and a publish the plan refuses; under link a table's open routes ask nothing.
func TestTlsPublishSignInRefusesRulesWhereTheyMeanNothing(t *testing.T) {
	backend := newTlsSignInTestBackend()
	backend.localPolicy = &AclLocalPolicy{Tls: &AclTlsBlock{Endpoints: []AclTlsEndpoint{
		{Name: "tls/443/blog", Routes: []AclTlsRoute{{Prefix: "/api", Mode: AclTlsRouteModePublic}}},
	}}}
	publisher := &tlsSignInTestPublish{approved: true}
	cases := []struct {
		name     string
		settings *TlsSignInPublishSettings
		want     error
	}{
		{name: "routes under --tcp", want: ErrTlsSignInRulesInvalid, settings: &TlsSignInPublishSettings{
			Publish: &TlsPublishSettings{Host: "blog", Target: "8080", Tcp: true, Audience: TlsPublishAudiencePublic}, Routes: testTlsSignInRoutes[:1]}},
		{name: "routes under link", want: ErrTlsSignInRulesInvalid, settings: &TlsSignInPublishSettings{
			Publish: &TlsPublishSettings{Host: "blog", Target: "8080", Audience: TlsPublishAudienceLink}, Routes: testTlsSignInRoutes}},
		{name: "routes under public", want: ErrTlsSignInRulesInvalid, settings: &TlsSignInPublishSettings{
			Publish: &TlsPublishSettings{Host: "blog", Target: "8080", Audience: TlsPublishAudiencePublic}, Routes: testTlsSignInRoutes}},
		{name: "invites under accounts", want: ErrTlsSignInRulesInvalid, settings: &TlsSignInPublishSettings{
			Publish: &TlsPublishSettings{Host: "blog", Target: "8080", SignIn: true}, Invites: []string{"ada@example.com"}}},
		{name: "a route the block cannot hold", want: ErrTlsSignInRulesInvalid, settings: &TlsSignInPublishSettings{
			Publish: &TlsPublishSettings{Host: "blog", Target: "8080", SignIn: true}, Routes: []TlsSignInRoute{{Prefix: "api", Mode: "public"}}}},
		{name: "visitors pay under public", want: ErrTlsPublishInvalid, settings: &TlsSignInPublishSettings{
			Publish: &TlsPublishSettings{Host: "blog", Target: "8080", Audience: TlsPublishAudiencePublic, VisitorPays: TlsPublishVisitorPaysAsk}}},
		{name: "no publish", want: ErrTlsPublishInvalid, settings: &TlsSignInPublishSettings{}},
	}
	for _, c := range cases {
		c.settings.Origin = SidecarActConfirmed
		if _, err := tlsPublishSignIn(t.Context(), backend, publisher.publish, c.settings); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if backend.saves != 0 || len(publisher.asked) != 0 {
		t.Fatalf("%d saves, %d publishes", backend.saves, len(publisher.asked))
	}
	// under link the table's public route asks no open routes, which the policy check would refuse
	if _, err := tlsPublishSignIn(t.Context(), backend, publisher.publish, &TlsSignInPublishSettings{
		Publish: &TlsPublishSettings{Host: "blog", Target: "8080", Audience: TlsPublishAudienceLink},
	}); err != nil || publisher.asked[0].OpenRoutes {
		t.Errorf("a link publish beside an open table: %v", err)
	}
}

// A running Sidecar's sign-in wiring with no verified config and no tls component: no names to read, no config writer,
// a confirmed write that has no state to plan on refused, not answered as a non-writer, and a publish refused as a
// plain one is, the tls component's absence first, whatever it asks, before any rule is saved.
func TestTlsPublishRulesOnASidecarWithNoConfig(t *testing.T) {
	sidecar := newTestSidecar(t)
	if _, err := sidecar.TlsSignInState(); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Errorf("the state: %v", err)
	}
	if err := (&sidecarTlsSignInBackend{sidecar: sidecar}).mayEditRules(); !errors.Is(err, ErrConfigWriterNotWriter) || errors.Is(err, ErrAclPolicyRole) {
		t.Error("a Sidecar with no config writes rules")
	}
	// in the network it is enrolled in, so the network passes and the missing state answers
	networkId := NewId()
	func() {
		sidecar.stateLock.Lock()
		defer sidecar.stateLock.Unlock()
		sidecar.networkId = &networkId
	}()
	if _, err := sidecar.SetTlsRoutes(t.Context(), networkId, "tls/443/blog", testTlsSignInRoutes, SidecarActConfirmed); !errors.Is(err, ErrAgentPlanNoState) {
		t.Errorf("routes: %v", err)
	}
	for _, settings := range []*TlsSignInPublishSettings{
		{Publish: &TlsPublishSettings{Host: "blog", Target: "8080", SignIn: true}, Routes: testTlsSignInRoutes, Origin: SidecarActConfirmed},
		{Publish: &TlsPublishSettings{Host: "mta-sts", Target: "8080"}},
	} {
		if _, err := sidecar.PublishTlsSignIn(t.Context(), settings); !errors.Is(err, ErrTlsComponentAbsent) {
			t.Errorf("a publish of %s: %v", settings.Publish.Host, err)
		}
	}
}

// A name this device publishes already is refused before its rules are saved, so the refusal leaves the config as it
// was; another name is not.
func TestTlsPublishSignInRefusesANameThisDevicePublishes(t *testing.T) {
	backend := newTlsSignInTestBackend()
	backend.published = []*TlsPublishResult{{Name: "tls/443/blog"}}
	publisher := &tlsSignInTestPublish{approved: true}
	if _, err := tlsPublishSignIn(t.Context(), backend, publisher.publish, &TlsSignInPublishSettings{
		Publish: &TlsPublishSettings{Host: "blog", Target: "8080", SignIn: true}, Routes: testTlsSignInRoutes, Origin: SidecarActConfirmed,
	}); !errors.Is(err, ErrTlsPublishPublished) {
		t.Errorf("a published name: %v", err)
	}
	if backend.saves != 0 || len(publisher.asked) != 0 {
		t.Fatalf("%d saves, %d publishes", backend.saves, len(publisher.asked))
	}
	if _, err := tlsPublishSignIn(t.Context(), backend, publisher.publish, &TlsSignInPublishSettings{
		Publish: &TlsPublishSettings{Host: "blog", Port: 8443, Target: "8080", SignIn: true}, Routes: testTlsSignInRoutes, Origin: SidecarActConfirmed,
	}); err != nil || backend.saves != 1 || len(publisher.asked) != 1 {
		t.Errorf("another port's name: %v, %d saves", err, backend.saves)
	}
}
