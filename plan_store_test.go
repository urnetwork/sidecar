//go:build !ios_extension && !sidecar_http

// The person's plan logins (DESIGN-COMPUTE §30.6; PLAN-M12-03) on the seal's test world (oauth_seal_test.go): real
// HPKE-XWing seals to each device's ReaderKeys, secret repos held to the version each write read, and each device's
// keeper keeping connection.json, a plan's login among them. The tokens here are canaries: no company is called.

package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The plans a test's store signs in to: the plans line of plan_definition_test.go, at a policy version.
type testPlanDefinitions struct {
	definitions *PlanDefinitions
}

func (self *testPlanDefinitions) PlanDefinitions() (*PlanDefinitions, error) {
	return self.definitions, nil
}

// The test policy's version for plans.
const testPlanPolicyVersion = 9

// A source listing the test line's two plans, each on.
func newTestPlanDefinitions(t testing.TB) *testPlanDefinitions {
	t.Helper()
	definitions, err := ParsePlanDefinitions([]byte(testPlansLine), testPlanPolicyVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &testPlanDefinitions{definitions: definitions}
}

// One device's connections with its plan store over definitions, on an enclave where enclave says.
type testPlanDevice struct {
	*testConnectionDevice
	plans *PlanStore
}

// A device of world with its connection store, keeper and plan store.
func newTestPlanDevice(t testing.TB, world *testDeviceSealWorld, args *testDeviceSealDeviceArgs, definitions PlanDefinitionSource, settings *OauthSettings, enclave bool) *testPlanDevice {
	t.Helper()
	device := newTestConnectionDevice(t, world, args, newTestConnectionDefinitions(t), settings)
	plans, err := newPlanStore(&planStoreArgs{Connections: device.store, Definitions: definitions, Enclave: func() bool { return enclave }})
	if err != nil {
		t.Fatal(err)
	}
	return &testPlanDevice{testConnectionDevice: device, plans: plans}
}

// A member's world with a consented desktop that keeps plan logins.
func newTestPlanWorld(t *testing.T) (*testDeviceSealWorld, Id, *testPlanDefinitions, *testPlanDevice) {
	t.Helper()
	world := newTestDeviceSealWorld(t)
	member := NewId()
	definitions := newTestPlanDefinitions(t)
	desktop := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil, false)
	return world, member, definitions, desktop
}

// A ChatGPT sign-in's save with the tokens given, on the test line's browser plan, from a device whose host id is
// hostId.
func testPlanChatGptSave(refreshToken string, accessToken string, hostId string) *PlanSaveArgs {
	return &PlanSaveArgs{
		Confirmed: true,
		PlanId:    PlanIdChatGpt,
		Iss:       "https://issuer.browser.example",
		Endpoints: &ServiceEndpoints{
			Authorization: "https://issuer.browser.example/authorize",
			Token:         "https://issuer.browser.example/token",
			Revocation:    "https://issuer.browser.example/revoke",
		},
		Account:         &ConnectionAccount{Name: "person@example.com"},
		Subject:         "synthetic-subject-0001",
		Scopes:          []string{"openid", "offline_access"},
		ClientId:        "synthetic-browser-registration",
		RefreshToken:    []byte(refreshToken),
		AccessToken:     []byte(accessToken),
		AccessExpiresAt: time.UnixMilli(1_790_003_600_000),
		HostId:          hostId,
	}
}

// The same on the device-code plan.
func testPlanGrokSave(refreshToken string, accessToken string, hostId string) *PlanSaveArgs {
	args := testPlanChatGptSave(refreshToken, accessToken, hostId)
	args.PlanId = PlanIdGrok
	args.Iss = "https://issuer.device.example"
	args.Endpoints = &ServiceEndpoints{Token: "https://issuer.device.example/token"}
	args.ClientId = "synthetic-device-id"
	return args
}

// The two host ids the tests' devices make.
const (
	testPlanHostIdDesktop = "00112233445566778899aabbccddeeff"
	testPlanHostIdLaptop  = "ffeeddccbbaa99887766554433221100"
)

// A login reaches the person's own consented devices alone: another member's device, as a Team's audit reader that
// holds the repo, reads the record and opens no token; a tagged sidecar and an enclave keep no login; and no token
// stands in the clear.
func TestPlanLoginSealedToOwnDevicesOnly(t *testing.T) {
	world, member, definitions, desktop := newTestPlanWorld(t)
	ctx := t.Context()
	entry, err := desktop.plans.Save(ctx, testPlanChatGptSave("renewal-canary-own", "access-canary-own", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	auditor := NewId()
	audit := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &auditor, consented: true}, definitions, nil, false)
	read, err := audit.store.Read(ctx, entry.RepoId)
	if err != nil || read.Connection.Kind != ConnectionKindPlan || read.Connection.Account.Name != "person@example.com" {
		t.Fatalf("the audit reader's read: %+v %v", read, err)
	}
	if _, _, err := read.Connection.Plan.AccessToken.Open(ctx, audit.sealer, entry.RepoId); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("the audit reader opened the access token: %v", err)
	}
	if _, _, err := read.Connection.Tokens[0].RefreshToken.Open(ctx, audit.sealer, entry.RepoId); !errors.Is(err, ErrDeviceSealRefused) {
		t.Errorf("the audit reader opened the renewal token: %v", err)
	}
	if _, err := audit.plans.openRepo(ctx, entry.RepoId); !errors.Is(err, ErrConnectionRefused) {
		t.Errorf("the audit reader's open: %v", err)
	}
	if _, err := audit.plans.Get(ctx, PlanIdChatGpt); !errors.Is(err, ErrPlanNotConnected) {
		t.Errorf("another member lists the person's login: %v", err)
	}
	tagged := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member}, definitions, nil, false)
	if _, err := tagged.plans.List(ctx); !errors.Is(err, ErrConnectionRefused) {
		t.Errorf("a tagged sidecar lists the person's logins: %v", err)
	}
	if _, err := tagged.plans.openRepo(ctx, entry.RepoId); !errors.Is(err, ErrConnectionRefused) {
		t.Errorf("a tagged sidecar opens the login: %v", err)
	}
	enclave := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil, true)
	if _, err := enclave.plans.List(ctx); !errors.Is(err, ErrPlanEnclave) {
		t.Errorf("an enclave lists the person's logins: %v", err)
	}
	if _, err := enclave.plans.Open(ctx, PlanIdChatGpt); !errors.Is(err, ErrPlanEnclave) {
		t.Errorf("an enclave opens the login: %v", err)
	}
	if _, err := enclave.plans.Save(ctx, testPlanGrokSave("renewal-canary-enclave", "access-canary-enclave", testPlanHostIdLaptop)); !errors.Is(err, ErrPlanEnclave) {
		t.Errorf("an enclave signs in: %v", err)
	}
	for _, content := range world.everything() {
		for _, canary := range []string{"renewal-canary-own", "access-canary-own"} {
			if bytes.Contains(content, []byte(canary)) {
				t.Fatalf("%q stands in the clear", canary)
			}
		}
	}
	opened, err := desktop.plans.Open(ctx, PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Clear()
	if string(opened.AccessToken()) != "access-canary-own" || string(opened.RefreshToken()) != "renewal-canary-own" ||
		string(opened.HostId()) != testPlanHostIdDesktop || opened.ClientId() != "synthetic-browser-registration" {
		t.Fatalf("the person's own desktop opened %q, %q, %q", opened.AccessToken(), opened.RefreshToken(), opened.HostId())
	}
}

// A plan's login counts toward no member's connections: with room for one connection, a service and a plan both save,
// and a second service is still refused.
func TestPlanLoginCountsTowardNoConnectionLimit(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	settings := DefaultOauthSettings()
	settings.ConnectionMaxCount = 1
	desktop := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, newTestPlanDefinitions(t), settings, false)
	ctx := t.Context()
	if _, err := desktop.plans.Save(ctx, testPlanChatGptSave("renewal-1", "access-1", testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("a service's token"))); err != nil {
		t.Fatalf("a plan's login took the member's one connection: %v", err)
	}
	if _, err := desktop.plans.Save(ctx, testPlanGrokSave("renewal-2", "access-2", testPlanHostIdDesktop)); err != nil {
		t.Fatalf("the member's one connection kept a plan out: %v", err)
	}
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "work", []byte("another service's token"))); !errors.Is(err, ErrConnectionMaxCount) {
		t.Fatalf("a second service: %v", err)
	}
}

// A plan is listed by the plan store and never by connections_list's List, and no service path opens, refreshes or
// writes its tokens.
func TestPlanNotInConnectionsList(t *testing.T) {
	_, _, _, desktop := newTestPlanWorld(t)
	ctx := t.Context()
	plan, err := desktop.plans.Save(ctx, testPlanChatGptSave("renewal-1", "access-1", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	service, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "chatgpt", []byte("a service's token")))
	if err != nil {
		t.Fatalf("a service labeled as a plan's id: %v", err)
	}
	connections, err := desktop.store.List(ctx)
	if err != nil || len(connections) != 1 || connections[0].RepoId != service.RepoId {
		t.Fatalf("connections_list's list: %d %v", len(connections), err)
	}
	plans, err := desktop.plans.List(ctx)
	if err != nil || len(plans) != 1 || plans[0].RepoId != plan.RepoId {
		t.Fatalf("the plan store's list: %d %v", len(plans), err)
	}
	if _, err := desktop.store.Open(ctx, plan.RepoId); !errors.Is(err, ErrConnectionNotFound) {
		t.Errorf("a service's open of a plan's login: %v", err)
	}
	if _, err := desktop.store.Definition(plan.Connection); !errors.Is(err, ErrConnectionService) {
		t.Errorf("a plan's login read as a service's: %v", err)
	}
	if _, err := desktop.store.WriteToken(ctx, &ConnectionWriteTokenArgs{RepoId: plan.RepoId, ClientId: "synthetic-browser-registration",
		Generation: 1, Source: ConnectionTokenSignedIn, RefreshToken: []byte("a service's write")}); !errors.Is(err, ErrConnectionService) {
		t.Errorf("a service's token write on a plan's login: %v", err)
	}
	if _, err := desktop.plans.openRepo(ctx, service.RepoId); !errors.Is(err, ErrConnectionNotFound) {
		t.Errorf("the plan store's open of a service: %v", err)
	}
}

// A new device asks by the keeper's file and says it is waiting; once a device that holds the login syncs, it opens
// the same tokens.
func TestPlanNewDeviceAsksAndGetsACopy(t *testing.T) {
	world, member, definitions, desktop := newTestPlanWorld(t)
	ctx := t.Context()
	entry, err := desktop.plans.Save(ctx, testPlanChatGptSave("renewal-shared", "access-shared", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	laptop := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil, false)
	if _, err := laptop.plans.Open(ctx, PlanIdChatGpt); !errors.Is(err, ErrPlanWaitingForDevice) {
		t.Fatalf("a device with no copy: %v", err)
	}
	if !strings.Contains(ErrPlanWaitingForDevice.Error(), "Waiting for another of your devices") {
		t.Fatal("the waiting device's words")
	}
	if laptop.pokes == 0 {
		t.Error("the device with no copy did not poke its keeper to ask")
	}
	laptop.syncConnection(t, entry.RepoId)
	desktop.syncConnection(t, entry.RepoId)
	opened, err := laptop.plans.Open(ctx, PlanIdChatGpt)
	if err != nil {
		t.Fatalf("the laptop after the desktop's sync: %v", err)
	}
	defer opened.Clear()
	if string(opened.AccessToken()) != "access-shared" || string(opened.RefreshToken()) != "renewal-shared" {
		t.Fatalf("the laptop opened %q and %q", opened.AccessToken(), opened.RefreshToken())
	}
	if _, err := laptop.plans.KeepHostId(ctx, entry.RepoId, testPlanHostIdLaptop); err != nil {
		t.Fatal(err)
	}
	read, err := desktop.plans.Get(ctx, PlanIdChatGpt)
	if err != nil || read.Connection.Plan.HostId(laptop.id) != testPlanHostIdLaptop || read.Connection.Plan.HostId(desktop.id) != testPlanHostIdDesktop {
		t.Fatalf("each device's host id: %+v %v", read, err)
	}
	if _, err := laptop.plans.KeepHostId(ctx, entry.RepoId, "short"); !errors.Is(err, ErrConnectionInvalid) {
		t.Fatalf("a host id that is not 16 random bytes: %v", err)
	}
}

// A person holds one account per plan: a second sign-in of the plan is refused while the first stands, another plan
// saves beside it, and two logins of one plan read as the first connected on every device.
func TestPlanOneAccountPerPerson(t *testing.T) {
	world, member, definitions, desktop := newTestPlanWorld(t)
	ctx := t.Context()
	first, err := desktop.plans.Save(ctx, testPlanChatGptSave("renewal-1", "access-1", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	second := testPlanChatGptSave("renewal-2", "access-2", testPlanHostIdDesktop)
	second.Account, second.Subject = &ConnectionAccount{Name: "other@example.com"}, "synthetic-subject-0002"
	if _, err := desktop.plans.Save(ctx, second); !errors.Is(err, ErrPlanLoginStands) {
		t.Fatalf("a second ChatGPT account: %v", err)
	}
	if _, err := desktop.plans.Save(ctx, testPlanGrokSave("renewal-3", "access-3", testPlanHostIdDesktop)); err != nil {
		t.Fatalf("Grok beside ChatGPT: %v", err)
	}
	// a second login of the plan written beside the first, as two devices' sign-ins at once leave them
	laptop := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil, false)
	world.clock.Advance(time.Second)
	draft, err := laptop.plans.draft(second, definitions.definitions.Get(PlanIdChatGpt), testPlanPolicyVersion, &deviceSealSelf{SidecarId: laptop.id})
	if err != nil {
		t.Fatal(err)
	}
	repoId := world.newRepo(member)
	now := world.clock.Now().UnixMilli()
	draft.Saved = &ConnectionSaved{ConnectedBy: laptop.id, ConnectedAtMs: now, WrittenBy: laptop.id, WrittenAtMs: now}
	draft.Tokens[0].IssuedMs = now
	if err := draft.Tokens[0].RefreshToken.Seal(ctx, laptop.sealer, repoId, []byte("renewal-4")); err != nil {
		t.Fatal(err)
	}
	if err := draft.Plan.AccessToken.Seal(ctx, laptop.sealer, repoId, []byte("access-4")); err != nil {
		t.Fatal(err)
	}
	if err := laptop.store.write(ctx, repoId, draft, nil); err != nil {
		t.Fatal(err)
	}
	for _, device := range []*testPlanDevice{desktop, laptop} {
		standing, err := device.plans.Get(ctx, PlanIdChatGpt)
		if err != nil || standing.RepoId != first.RepoId {
			t.Fatalf("%s reads the login %v: %v", device.id, standing, err)
		}
	}
}

// A sign-in is the person's confirmed act on their own writing device, under a plan the newest policy lists on, with
// every endpoint on the plan's signed hosts and a host id of the device's random bytes; and the plan turned off keeps
// its login, unused.
func TestPlanSaveRefusals(t *testing.T) {
	world, member, _, desktop := newTestPlanWorld(t)
	ctx := t.Context()
	unconfirmed := testPlanChatGptSave("renewal", "access", testPlanHostIdDesktop)
	unconfirmed.Confirmed = false
	offHost := testPlanChatGptSave("renewal", "access", testPlanHostIdDesktop)
	offHost.Endpoints.Token = "https://other.example/token"
	shortHost := testPlanChatGptSave("renewal", "access", "0011")
	noAccess := testPlanChatGptSave("renewal", "", testPlanHostIdDesktop)
	unknown := testPlanChatGptSave("renewal", "access", testPlanHostIdDesktop)
	unknown.PlanId = "claude"
	for name, test := range map[string]struct {
		args *PlanSaveArgs
		err  error
	}{
		"unconfirmed":         {args: unconfirmed, err: ErrConnectionUnconfirmed},
		"an endpoint":         {args: offHost, err: ErrConnectionInvalid},
		"a short host id":     {args: shortHost, err: ErrConnectionInvalid},
		"no access token":     {args: noAccess, err: ErrConnectionInvalid},
		"an unlisted plan":    {args: unknown, err: ErrPlanOff},
		"no arguments at all": {args: nil, err: ErrConnectionUnconfirmed},
	} {
		if _, err := desktop.plans.Save(ctx, test.args); !errors.Is(err, test.err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	readOnly := newTestPlanDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true}, newTestPlanDefinitions(t), nil, false)
	if _, err := readOnly.plans.Save(ctx, testPlanChatGptSave("renewal", "access", testPlanHostIdDesktop)); !errors.Is(err, ErrConnectionRefused) {
		t.Errorf("a read_only device: %v", err)
	}
	if entries, err := desktop.plans.List(ctx); err != nil || len(entries) != 0 {
		t.Fatalf("a refused sign-in left %d logins: %v", len(entries), err)
	}
	entry, err := desktop.plans.Save(ctx, testPlanChatGptSave("renewal", "access", testPlanHostIdDesktop))
	if err != nil {
		t.Fatal(err)
	}
	// the policy turns ChatGPT off: sign-in is refused, and the login stays
	line := strings.Replace(testPlansLine, `"on": true,
	"signin": {
		"kind": "browser"`, `"on": false,
	"signin": {
		"kind": "browser"`, 1)
	off, err := ParsePlanDefinitions([]byte(line), testPlanPolicyVersion+1, nil)
	if err != nil || off.Get(PlanIdChatGpt) != nil {
		t.Fatalf("the line with ChatGPT off: %v", err)
	}
	desktop.plans.definitions = &testPlanDefinitions{definitions: off}
	if _, _, err := desktop.plans.Definition(PlanIdChatGpt); !errors.Is(err, ErrPlanOff) {
		t.Fatalf("ChatGPT off: %v", err)
	}
	if standing, err := desktop.plans.Get(ctx, PlanIdChatGpt); err != nil || standing.RepoId != entry.RepoId {
		t.Fatalf("the login did not stay: %v", err)
	}
}

// No token or host id reaches a file in the clear or a refusal's text; while a call holds the login opened, both tokens
// and the host id are in the daemon's secret matcher, and none is once it clears them.
func TestPlanTokensInNoLogRecordOrToolResult(t *testing.T) {
	world, _, _, desktop := newTestPlanWorld(t)
	ctx := t.Context()
	canaries := []string{"renewal-canary-7f3a", "access-canary-91bc"}
	if _, err := desktop.plans.Save(ctx, testPlanChatGptSave(canaries[0], canaries[1], testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	for _, content := range world.everything() {
		for _, canary := range canaries {
			if bytes.Contains(content, []byte(canary)) {
				t.Fatalf("%q stands in the clear", canary)
			}
		}
	}
	offHost := testPlanGrokSave(canaries[0], canaries[1], testPlanHostIdDesktop)
	offHost.Endpoints.Token = "https://other.example/token"
	if _, err := desktop.plans.Save(ctx, offHost); err == nil || strings.Contains(err.Error(), "canary") || strings.Contains(err.Error(), "other.example") {
		t.Fatalf("a refusal named a value: %v", err)
	}
	opened, err := desktop.plans.Open(ctx, PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	held, err := desktop.store.CustodyCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{canaries[0], canaries[1], testPlanHostIdDesktop} {
		if !slices.ContainsFunc(held, func(credential []byte) bool { return string(credential) == value }) {
			t.Errorf("the matcher does not hold %q while the login is opened", value)
		}
	}
	opened.Clear()
	if held, err := desktop.store.CustodyCredentials(ctx); err != nil || len(held) != 0 {
		t.Fatalf("the matcher holds %d credentials after the clear: %v", len(held), err)
	}
	if opened.AccessToken() != nil || opened.RefreshToken() != nil {
		t.Fatal("a cleared login still holds its tokens")
	}
}

// On Community each island keeps its own login (R-PLAN-10, owner decision 816): a login on one island's store is not on
// another's, and the person signs in there too.
func TestPlanIslandKeepsItsOwnLogin(t *testing.T) {
	_, _, _, first := newTestPlanWorld(t)
	_, _, _, second := newTestPlanWorld(t)
	ctx := t.Context()
	if _, err := first.plans.Save(ctx, testPlanChatGptSave("renewal-island-1", "access-island-1", testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	if _, err := second.plans.Get(ctx, PlanIdChatGpt); !errors.Is(err, ErrPlanNotConnected) {
		t.Fatalf("another island reads the first island's login: %v", err)
	}
	if _, err := second.plans.Save(ctx, testPlanChatGptSave("renewal-island-2", "access-island-2", testPlanHostIdDesktop)); err != nil {
		t.Fatalf("the second island's own sign-in: %v", err)
	}
	opened, err := first.plans.Open(ctx, PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Clear()
	if string(opened.AccessToken()) != "access-island-1" {
		t.Fatalf("the first island's login became %q", opened.AccessToken())
	}
}

// The strict code's seam for a plan changes nothing for a service: an attempt with no client or service definition, a
// plan's, keeps, reads and forgets its note as a service's does (the services' own strict tests, TestStrictRefresh*,
// run unchanged beside this one).
func TestStrictServiceRenewalUnchanged(t *testing.T) {
	notes := newSearchMemoryStore()
	attempt := &ConnectionRefreshAttempt{notes: notes, repoId: NewId(),
		Refresh: &ConnectionRefresh{AttemptId: []byte("0123456789abcdef"), ClientId: "client", Generation: 1}}
	note := &connectionStrictNote{Format: connectionStrictNoteFormat, RepoId: attempt.repoId, AttemptId: attempt.Refresh.AttemptId,
		ClientId: "client", Generation: 1}
	if err := attempt.writeNote(note); err != nil {
		t.Fatal(err)
	}
	if read, err := attempt.readNote(); err != nil || read == nil || read.Generation != 1 {
		t.Fatalf("a plan's note read back as %+v: %v", read, err)
	}
	attempt.forget()
	if read, err := attempt.readNote(); err != nil || read != nil {
		t.Fatalf("a plan's note stays after it is forgotten: %+v %v", read, err)
	}
	attempt.forget()
}
