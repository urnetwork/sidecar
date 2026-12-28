//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's tls methods: their names, their params held to what each knows, an approval answered as its id, and a
// reply that carries a file's path and never its bytes.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

func daemonTlsMethod(t *testing.T, name string) *DaemonMethod {
	t.Helper()
	for _, method := range DaemonTlsMethods() {
		if method.Name == name {
			return method
		}
	}
	t.Fatalf("no method %s", name)
	return nil
}

func TestDaemonTlsMethodsAreNetworkMethods(t *testing.T) {
	names := []string{}
	for _, method := range DaemonTlsMethods() {
		names = append(names, method.Name)
		// each acts on one network; the publish's approval is the gate's, and the rules and BR5's sign-in change are a
		// person's act (D-CORE-13), so only their methods run from a confirmed control call alone
		confirm := method.Name == DaemonMethodTlsSetRoutes || method.Name == DaemonMethodTlsSetInvites ||
			method.Name == DaemonMethodTlsSetSignIn || method.Name == DaemonMethodTlsChargesEnded
		if !method.Network || method.Confirm != confirm || method.Handler == nil {
			t.Errorf("%s: %+v", method.Name, method)
		}
	}
	if !slices.Equal(names, []string{"tls.publish", "tls.unpublish", "tls.status", "tls.sign_in_state", "tls.set_routes", "tls.set_invites",
		"tls.set_sign_in", "tls.charges_ended", TlsMethodNames, TlsMethodNameChoices, TlsMethodNamePublish, TlsMethodNameStop, TlsMethodNameLink, TlsMethodNameCheck, TlsMethodNameForget}) {
		t.Errorf("methods %v", names)
	}
}

func TestDaemonTlsMethodsOnASidecarWithNoTlsComponent(t *testing.T) {
	sidecar := newTestSidecar(t)
	call := func(params string) *DaemonCall {
		return &DaemonCall{Params: json.RawMessage(params), Sidecar: sidecar}
	}
	// the component's absence answers first, before the host's checks or any rule, whatever the call asks
	for _, params := range []string{
		`{"host":"blog","target":"8080"}`,
		`{"host":"mta-sts","target":"8080"}`,
		`{"host":"blog","target":"8080","sign_in":true,"routes":[{"prefix":"/api","mode":"public"}]}`,
	} {
		if _, err := daemonTlsMethod(t, DaemonMethodTlsPublish).Handler(t.Context(), call(params)); !errors.Is(err, ErrTlsComponentAbsent) {
			t.Errorf("publish %s: %v", params, err)
		}
	}
	if _, err := daemonTlsMethod(t, DaemonMethodTlsUnpublish).Handler(t.Context(), call(`{"host":"blog"}`)); !errors.Is(err, ErrTlsComponentAbsent) {
		t.Errorf("unpublish: %v", err)
	}
	if _, err := daemonTlsMethod(t, DaemonMethodTlsSetSignIn).Handler(t.Context(), call(`{"name":"tls/443/blog","audience":"members"}`)); !errors.Is(err, ErrTlsComponentAbsent) {
		t.Errorf("set_sign_in: %v", err)
	}
	if _, err := daemonTlsMethod(t, DaemonMethodTlsChargesEnded).Handler(t.Context(), call(`{"name":"tls/443/blog","grant_id":"00"}`)); !errors.Is(err, ErrTlsComponentAbsent) {
		t.Errorf("charges_ended: %v", err)
	}
	for _, params := range []string{`{"name":"blog","audience":"members"}`, `{"name":"tls/22/blog","audience":"members"}`} {
		if _, err := daemonTlsMethod(t, DaemonMethodTlsSetSignIn).Handler(t.Context(), call(params)); !errors.Is(err, ErrTlsPublishInvalid) {
			t.Errorf("set_sign_in %s: %v", params, err)
		}
	}
	reply, err := daemonTlsMethod(t, DaemonMethodTlsStatus).Handler(t.Context(), call(``))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(reply)
	if err != nil || string(encoded) != `{"publishes":[],"certificates":[],"ct_watch_degraded":false}` {
		t.Errorf("status %s, %v", encoded, err)
	}
	// params a method does not know are refused, and the refusal names nothing they held
	for _, name := range []string{DaemonMethodTlsPublish, DaemonMethodTlsUnpublish, DaemonMethodTlsStatus, DaemonMethodTlsSignInState,
		DaemonMethodTlsSetRoutes, DaemonMethodTlsSetInvites, DaemonMethodTlsSetSignIn, DaemonMethodTlsChargesEnded} {
		_, err := daemonTlsMethod(t, name).Handler(t.Context(), call(`{"host":"blog","key":"a-secret-value"}`))
		if !errors.Is(err, errDaemonSocketParams) || strings.Contains(err.Error(), "a-secret-value") {
			t.Errorf("%s with an unknown param: %v", name, err)
		}
	}
	// with no verified config there is no state to read
	if _, err := daemonTlsMethod(t, DaemonMethodTlsSignInState).Handler(t.Context(), call(``)); !errors.Is(err, ErrTlsPublishUnavailable) {
		t.Errorf("sign_in_state: %v", err)
	}
}

// The tls methods over a scripted sign-in backend and the running Sidecar's call.
func daemonTlsSignInMethod(t *testing.T, backend tlsSignInBackend, name string) *DaemonMethod {
	t.Helper()
	for _, method := range daemonTlsMethods(func(call *DaemonCall) tlsSignInBackend { return backend }) {
		if method.Name == name {
			return method
		}
	}
	t.Fatalf("no method %s", name)
	return nil
}

// A running Sidecar whose tls component publishes on the scripted publish backend.
func newDaemonTlsSignInSidecar(t *testing.T) (*Sidecar, *tlsPublishTestBackend, string) {
	t.Helper()
	publisher, backend, target := newTlsPublishTest(t)
	running := newTestSidecar(t)
	running.leg = &sidecarConnectLeg{sidecar: running}
	fixture := newTlsCertFixture(t)
	remove, err := running.AddComponent(&TlsComponent{manager: fixture.manager, publisher: publisher})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	return running, backend, target
}

// tls.publish's sign-in params: an unconfirmed call naming routes is refused whole, filing and saving nothing; a
// confirmed one saves the routes and files the publish with its open routes and visitors pay at version 6, answering
// the approval beside the rules, then publishes once approved, the rules unchanged.
func TestDaemonTlsPublishWritesRulesOnlyConfirmedThenFiles(t *testing.T) {
	running, publishBackend, target := newDaemonTlsSignInSidecar(t)
	signIn := newTlsSignInTestBackend()
	method := daemonTlsSignInMethod(t, signIn, DaemonMethodTlsPublish)
	params, err := json.Marshal(&DaemonTlsPublishParams{
		Host: "blog", Target: target, SignIn: true, VisitorsPay: "ask",
		Routes: []TlsSignInRoute{{Prefix: "/", Mode: "required"}, {Prefix: "/api", Mode: "public"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := method.Handler(t.Context(), &DaemonCall{Sidecar: running, Params: params}); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("an unconfirmed call naming routes: %v", err)
	}
	if signIn.saves != 0 || publishBackend.grantCount != 0 || len(publishBackend.authorized) != 0 {
		t.Fatalf("an unconfirmed call saved %d, built %d grants", signIn.saves, publishBackend.grantCount)
	}
	call := &DaemonCall{Sidecar: running, Params: params, Confirmed: true}
	answer, err := method.Handler(t.Context(), call)
	if err != nil {
		t.Fatal(err)
	}
	reply := answer.(*DaemonTlsPublishReply)
	if reply.ApprovalId == nil || *reply.ApprovalId != publishBackend.approvalId || reply.Publish != nil || reply.Rules != TlsSignInRulesSaved {
		t.Fatalf("before approval: %+v", reply)
	}
	if endpoint := signIn.savedBlock(t).Endpoint("tls/443/blog"); endpoint == nil || len(endpoint.Routes) != 2 || signIn.origins[0] != SidecarActConfirmed {
		t.Fatalf("the saved block: %+v from %v", endpoint, signIn.origins)
	}
	action := publishBackend.lastStoredAction.Action
	if action.GetVersion() != canonicalActionVersionTlsSignIn || !action.GetOpenRoutes() || action.GetVisitorPays() != uint32(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK) ||
		action.GetAudience() != uint32(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS) {
		t.Errorf("the filed action %+v", action)
	}
	publishBackend.approve()
	answer, err = method.Handler(t.Context(), call)
	if err != nil {
		t.Fatal(err)
	}
	reply = answer.(*DaemonTlsPublishReply)
	if reply.Publish == nil || reply.ApprovalId != nil || reply.Rules != TlsSignInRulesUnchanged || !reply.Publish.OpenRoutes ||
		reply.Publish.VisitorPays != "ask" || reply.Publish.Audience != "accounts" {
		t.Fatalf("after approval: %+v %+v", reply, reply.Publish)
	}
	encoded, err := json.Marshal(reply)
	if err != nil || !strings.Contains(string(encoded), `"open_routes":true`) || !strings.Contains(string(encoded), `"visitor_pays":"ask"`) ||
		!strings.Contains(string(encoded), `"rules":"unchanged"`) {
		t.Errorf("the reply %s, %v", encoded, err)
	}
}

// On a device that is no config writer the routes and invites are not saved, the reply says so, and the publish goes
// on as asked.
func TestDaemonTlsPublishOnANonWriterGoesOn(t *testing.T) {
	running, publishBackend, target := newDaemonTlsSignInSidecar(t)
	publishBackend.approve()
	signIn := newTlsSignInTestBackend()
	signIn.saveErr = ErrConfigWriterNotWriter
	params, err := json.Marshal(&DaemonTlsPublishParams{
		Host: "team", Target: target, Audience: "invited", Invites: []string{"ada@example.com"},
		Routes: []TlsSignInRoute{{Prefix: "/public", Mode: "public"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := daemonTlsSignInMethod(t, signIn, DaemonMethodTlsPublish).Handler(t.Context(), &DaemonCall{Sidecar: running, Params: params, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	reply := answer.(*DaemonTlsPublishReply)
	if reply.Rules != TlsSignInRulesNotConfigWriter || reply.Publish == nil || reply.Publish.Name != "tls/443/team" || !reply.Publish.OpenRoutes {
		t.Fatalf("a non-writer's publish: %+v", reply)
	}
	if len(publishBackend.endpoints) != 1 || signIn.source != nil {
		t.Errorf("%d endpoints served, the source %s", len(publishBackend.endpoints), signIn.source)
	}
}

// tls.set_routes and tls.set_invites write on a confirmed call, answering the rules and grant_needed; their handlers
// refuse an unconfirmed one too, past the dispatch's own refusal, and answer not_config_writer on a non-writer.
func TestDaemonTlsSetRoutesAndInvites(t *testing.T) {
	signIn := newTlsSignInTestBackend()
	setRoutes := daemonTlsSignInMethod(t, signIn, DaemonMethodTlsSetRoutes)
	setInvites := daemonTlsSignInMethod(t, signIn, DaemonMethodTlsSetInvites)
	routes := json.RawMessage(`{"name":"tls/443/blog","routes":[{"prefix":"/","mode":"required"},{"prefix":"/docs","mode":"optional"}]}`)
	invites := json.RawMessage(`{"name":"tls/443/blog","invites":["Ada@Example.com"]}`)
	for _, method := range []*DaemonMethod{setRoutes, setInvites} {
		params := routes
		if method == setInvites {
			params = invites
		}
		if _, err := method.Handler(t.Context(), &DaemonCall{Params: params}); !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("%s unconfirmed: %v", method.Name, err)
		}
	}
	if signIn.saves != 0 {
		t.Fatalf("%d saves unconfirmed", signIn.saves)
	}
	answer, err := setRoutes.Handler(t.Context(), &DaemonCall{Params: routes, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(answer)
	if err != nil || string(encoded) != `{"rules":"saved","grant_needed":true}` {
		t.Errorf("set_routes %s, %v", encoded, err)
	}
	answer, err = setInvites.Handler(t.Context(), &DaemonCall{Params: invites, Confirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	if encoded, err := json.Marshal(answer); err != nil || string(encoded) != `{"rules":"saved"}` {
		t.Errorf("set_invites %s, %v", encoded, err)
	}
	endpoint := signIn.savedBlock(t).Endpoint("tls/443/blog")
	if endpoint == nil || len(endpoint.Routes) != 2 || !slices.Equal(endpoint.Invites, []string{"ada@example.com"}) {
		t.Errorf("the saved endpoint %+v", endpoint)
	}
	signIn.saveErr = ErrConfigWriterNotWriter
	answer, err = setRoutes.Handler(t.Context(), &DaemonCall{Params: routes, Confirmed: true})
	if encoded, _ := json.Marshal(answer); err != nil || string(encoded) != `{"rules":"not_config_writer"}` {
		t.Errorf("a non-writer's set_routes %s, %v", encoded, err)
	}
	// a route the block cannot hold is refused before any save
	saves := signIn.saves
	if _, err := setRoutes.Handler(t.Context(), &DaemonCall{Params: json.RawMessage(`{"name":"tls/443/blog","routes":[{"prefix":"docs","mode":"public"}]}`), Confirmed: true}); !errors.Is(err, ErrTlsSignInRulesInvalid) || signIn.saves != saves {
		t.Errorf("a bad route: %v", err)
	}
}

// tls.sign_in_state answers the backend's state as the sdk's local backend does, the same JSON.
func TestDaemonTlsSignInStateIsTheCoresState(t *testing.T) {
	signIn := newTlsSignInTestBackend()
	signIn.names = []*AclPublishedName{{Host: "blog", Port: 443, Agreed: true, Audience: protocol.AclAudience_ACL_AUDIENCE_INVITED, AppMode: protocol.AclAppMode_ACL_APP_MODE_HTTP}}
	signIn.localPolicy = &AclLocalPolicy{Tls: &AclTlsBlock{Endpoints: []AclTlsEndpoint{{Name: "tls/443/blog", Invites: []string{"ada@example.com"}}}}}
	answer, err := daemonTlsSignInMethod(t, signIn, DaemonMethodTlsSignInState).Handler(t.Context(), &DaemonCall{Params: json.RawMessage(`{"network":"acme"}`)})
	if err != nil {
		t.Fatal(err)
	}
	fromDaemon, err := json.Marshal(answer)
	if err != nil {
		t.Fatal(err)
	}
	core, err := tlsSignInStateOf(signIn)
	if err != nil {
		t.Fatal(err)
	}
	fromCore, err := json.Marshal(core)
	if err != nil || string(fromDaemon) != string(fromCore) || !strings.Contains(string(fromDaemon), `"invites":["ada@example.com"]`) {
		t.Errorf("the daemon's %s, the core's %s, %v", fromDaemon, fromCore, err)
	}
}

// tls.status gives each publish under an audience that signs visitors in its routes as this device compiled them and
// its invites' count, beside its grant's open routes and visitors pay; a link publish gets none.
func TestDaemonTlsStatusCarriesRoutes(t *testing.T) {
	local := &AclLocalPolicy{Tls: &AclTlsBlock{Endpoints: []AclTlsEndpoint{{
		Name: "tls/443/blog", Routes: []AclTlsRoute{{Prefix: "/api", Mode: AclTlsRouteModePublic}}, Invites: []string{"ada@example.com", "grace@example.org"},
	}}}}
	status := newDaemonTlsPublishStatusWithRules(&TlsPublishResult{
		Name: "tls/443/blog", Audience: TlsPublishAudienceInvited, AppMode: TlsPublishAppModeHttp, OpenRoutes: true, VisitorPays: TlsPublishVisitorPaysRequired,
	}, local)
	if !slices.Equal(status.Routes, []TlsSignInRoute{{Prefix: "/", Mode: "required"}, {Prefix: "/api", Mode: "public"}}) || status.InviteCount != 2 ||
		!status.OpenRoutes || status.VisitorPays != "required" {
		t.Errorf("the status %+v", status)
	}
	encoded, err := json.Marshal(status)
	if err != nil || strings.Contains(string(encoded), "ada@example.com") {
		t.Errorf("the status names an invite: %s, %v", encoded, err)
	}
	// a link publish, or one with no compiled head, carries no routes, and every route reads required without a head
	link := newDaemonTlsPublishStatusWithRules(&TlsPublishResult{Name: "tls/443/blog", Audience: TlsPublishAudienceLink, AppMode: TlsPublishAppModeHttp}, local)
	if link.Routes != nil || link.InviteCount != 0 {
		t.Errorf("a link publish's status %+v", link)
	}
	bare := newDaemonTlsPublishStatusWithRules(&TlsPublishResult{Name: "tls/443/blog", Audience: TlsPublishAudienceMembers, AppMode: TlsPublishAppModeHttp}, nil)
	if !slices.Equal(bare.Routes, []TlsSignInRoute{{Prefix: "/", Mode: "required"}}) {
		t.Errorf("with no head %+v", bare.Routes)
	}
}

func TestDaemonTlsPublishStatusCarriesAPathAndNoKey(t *testing.T) {
	expires := time.Date(2026, time.March, 5, 5, 6, 7, 0, time.UTC)
	status := newDaemonTlsPublishStatus(&TlsPublishResult{
		Name:                  "tls/5671/db",
		Url:                   "db.abcdefghij.sidecar.example:5671",
		ServerNames:           []string{"db.abcdefghij.sidecar.example"},
		GrantId:               []byte{0xab, 0xcd},
		Expires:               expires,
		Audience:              TlsPublishAudienceLink,
		AppMode:               TlsPublishAppModeRaw,
		Passthrough:           TlsPublishPassthrough,
		ClientCertificateFile: "/synthetic/link-5671-db.pem",
		Serving:               true,
	})
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]any{}
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	want := []string{"app_mode", "audience", "client_certificate_file", "expires_ms", "grant_id", "name", "passthrough", "server_names", "serving", "url"}
	got := []string{}
	for field := range fields {
		got = append(got, field)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("fields %v", got)
	}
	if fields["grant_id"] != "abcd" || fields["client_certificate_file"] != "/synthetic/link-5671-db.pem" || int64(fields["expires_ms"].(float64)) != expires.UnixMilli() {
		t.Errorf("status %s", encoded)
	}
	// a standing name has no expiry and no grant of its own
	standing, err := json.Marshal(newDaemonTlsPublishStatus(&TlsPublishResult{Name: "tls/443/blog"}))
	if err != nil || strings.Contains(string(standing), "expires_ms") || strings.Contains(string(standing), "grant_id") {
		t.Errorf("a standing publish %s, %v", standing, err)
	}
	if daemonTlsOrigin(&DaemonCall{Confirmed: true}) != SidecarActConfirmed || daemonTlsOrigin(&DaemonCall{}) != SidecarActUnconfirmed {
		t.Errorf("a call's origin")
	}
}

// The registered daemon handler returns the approval, then serves the local HTTP target with that grant.
func TestDaemonTlsPublishWaitsForApprovalThenServes(t *testing.T) {
	publisher, backend, target := newTlsPublishTest(t)
	running := newTestSidecar(t)
	running.leg = &sidecarConnectLeg{sidecar: running}
	fixture := newTlsCertFixture(t)
	remove, err := running.AddComponent(&TlsComponent{manager: fixture.manager, publisher: publisher})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	params, err := json.Marshal(&DaemonTlsPublishParams{Host: "blog", Target: target})
	if err != nil {
		t.Fatal(err)
	}
	call := &DaemonCall{Sidecar: running, Params: params}
	publish := daemonTlsMethod(t, DaemonMethodTlsPublish)
	pending, err := publish.Handler(t.Context(), call)
	if err != nil {
		t.Fatal(err)
	}
	first := pending.(*DaemonTlsPublishReply)
	if first.ApprovalId == nil || *first.ApprovalId != backend.approvalId || first.Publish != nil || backend.certificates != 0 {
		t.Fatalf("before approval: %+v", first)
	}
	backend.approve()
	accepted, err := publish.Handler(t.Context(), call)
	if err != nil {
		t.Fatal(err)
	}
	second := accepted.(*DaemonTlsPublishReply)
	if second.ApprovalId != nil || second.Publish == nil || !second.Publish.Serving ||
		second.Publish.Name != "tls/443/blog" || second.Publish.GrantId == "" || len(backend.endpoints) != 1 {
		t.Fatalf("after approval: %+v", second)
	}
}

// What isn't known to be the person's own call asks for a month at most, as an agent does: an agent's shell doesn't say
// that it is one. The person's own asks for longer.
func TestDaemonTlsPublishForLongerIsThePersonsAlone(t *testing.T) {
	running, backend, target := newDaemonTlsSignInSidecar(t)
	month := time.Duration(aclRequestMaxExpiryMs) * time.Millisecond
	person := WithPersonStart(t.Context(), SidecarActionPublish)
	for name, c := range map[string]struct {
		ctx     context.Context
		expires time.Duration
		refused bool
	}{
		"a month":            {ctx: t.Context(), expires: month},
		"longer":             {ctx: t.Context(), expires: month + time.Hour, refused: true},
		"no end":             {ctx: t.Context(), expires: AclMaxExpiryNone, refused: true},
		"a program":          {ctx: withSidecarProgramCaller(person), expires: month + time.Hour, refused: true},
		"the person, longer": {ctx: person, expires: month + time.Hour},
		"the person, no end": {ctx: person, expires: AclMaxExpiryNone},
	} {
		params, err := json.Marshal(&DaemonTlsPublishParams{Host: "blog", Target: target, ExpiresMs: c.expires.Milliseconds()})
		if err != nil {
			t.Fatal(err)
		}
		asked := len(backend.authorized)
		reply, err := daemonTlsMethod(t, DaemonMethodTlsPublish).Handler(c.ctx, &DaemonCall{Sidecar: running, Params: params})
		if c.refused {
			if !errors.Is(err, ErrTlsPublishInvalid) || len(backend.authorized) != asked {
				t.Errorf("%s: %+v, %v", name, reply, err)
			}
		} else if err != nil || reply.(*DaemonTlsPublishReply).ApprovalId == nil || len(backend.authorized) != asked+1 {
			t.Errorf("%s: %+v, %v", name, reply, err)
		}
	}
}
