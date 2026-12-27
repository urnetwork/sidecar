//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Connections in the person's enclave (DESIGN-COMPUTE §25.7's An enclave's incarnation row, §25.9, §7.8; CONN-M14-01): an
// incarnation is a device of its sponsor's on the seal's test world, its Harness run in the enclave profile. ENC's reference
// provider, CACL's consent of a bit-3 row, HARN's crossings and its container are not wired here: the world consents the
// incarnation as the rules will, HARN's crossing rule is a test's, and the container is its plan, its socket's methods and
// what the run hands out.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A read of a Microsoft connection's notes.
const testEnclaveRead = `{"connection":"work","method":"GET","path":"/v1.0/me/notes/1"}`

// A member's desktop with a Microsoft and a Google connection, and their enclave's incarnation, each token's entry sealed to
// it, with a Harness run in the enclave profile.
type testEnclaveCalls struct {
	*testServiceCalls
	incarnation *sidecar.ConnectDeviceForTest
	enclave     *sidecar.ServiceWorldForTest
	// The connections' repos: Microsoft's and Google's.
	work     sidecar.Id
	personal sidecar.Id
}

// The world, its enclave's run as args say.
func newTestEnclaveCalls(t *testing.T, args *sidecar.ServiceWorldArgsForTest) *testEnclaveCalls {
	t.Helper()
	calls := &testEnclaveCalls{testServiceCalls: newTestServiceCalls(t, nil)}
	ctx := testConnectContext(t)
	calls.personal = calls.connectGoogle(calls.desktop, "personal").Entry.RepoId
	entries, err := calls.desktop.Store.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Connection.Label == "work" {
			calls.work = entry.RepoId
		}
	}
	calls.incarnation = calls.testConnect.world.Device(&sidecar.ConnectDeviceArgsForTest{NotApprovalCapable: true})
	calls.share(calls.work, calls.desktop, calls.incarnation)
	calls.share(calls.personal, calls.desktop, calls.incarnation)
	if args == nil {
		args = &sidecar.ServiceWorldArgsForTest{}
	}
	args.Profile = sidecar.HarnessProfileEnclave
	if args.Log == nil {
		args.Log = calls.log
	}
	calls.enclave = sidecar.NewServiceWorldForTest(t, calls.incarnation, args)
	return calls
}

// connections_list and service_call serve the enclave profile beside the local one, from one registration each, and a spec
// of any other name is left as it is. In the enclave each use gives the run the private mark before anything of the person's
// is read: a list, and a read and a write before their requests leave; a read taints as anywhere, and a write files nothing
// in an untainted run.
func TestEnclaveServiceCallMarksPrivate(t *testing.T) {
	for _, name := range []string{sidecar.ServiceToolConnectionsList, sidecar.ServiceToolCall} {
		if profiles := sidecar.HarnessToolProfilesForTest(name); !slices.Equal(profiles, []sidecar.HarnessProfile{sidecar.HarnessProfileLocal, sidecar.HarnessProfileEnclave}) {
			t.Errorf("%s serves %v", name, profiles)
		}
	}
	local := []sidecar.HarnessProfile{sidecar.HarnessProfileLocal}
	added := sidecar.ConnectionEnclaveTools(&sidecar.HarnessToolSpec{Name: sidecar.ServiceToolCall, Profiles: local})
	if !slices.Equal(local, []sidecar.HarnessProfile{sidecar.HarnessProfileLocal}) || len(added.Profiles) != 2 || len(sidecar.ConnectionEnclaveTools(added).Profiles) != 2 {
		t.Errorf("the profiles %v, the caller's %v", added.Profiles, local)
	}
	if other := sidecar.ConnectionEnclaveTools(&sidecar.HarnessToolSpec{Name: "synthetic", Profiles: local}); len(other.Profiles) != 1 || sidecar.ConnectionEnclaveTools(nil) != nil {
		t.Errorf("another tool's profiles %v", other.Profiles)
	}

	calls := newTestEnclaveCalls(t, nil)
	ctx := testConnectContext(t)
	marksAtRequest := make(chan []string, 1)
	calls.api.handle(func(w http.ResponseWriter, r *http.Request) {
		marksAtRequest <- calls.enclave.Marks()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"1","title":"synthetic note"}`)
	})
	if _, err := calls.enclave.Call(ctx, sidecar.ServiceToolConnectionsList, `{}`); err != nil {
		t.Fatalf("a list in the enclave: %v", err)
	}
	if marks := calls.enclave.Marks(); !slices.Equal(marks, []string{"private"}) || calls.enclave.Tainted() {
		t.Fatalf("a list's marks: %v, tainted %v", marks, calls.enclave.Tainted())
	}
	calls.enclave.NewRun()
	if _, err := calls.enclave.Call(ctx, sidecar.ServiceToolCall, `{"connection":"work","method":"POST","path":"/v1.0/me/notes","body":{"title":"buy milk"}}`); err != nil {
		t.Fatalf("a write in the enclave: %v", err)
	}
	if marks := <-marksAtRequest; !slices.Equal(marks, []string{"private"}) || calls.enclave.Tainted() || len(calls.enclave.Gate.Actions()) != 0 {
		t.Fatalf("a write's marks at its request: %v", marks)
	}
	calls.enclave.NewRun()
	result, err := calls.enclave.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead)
	if err != nil {
		t.Fatalf("a read in the enclave: %v", err)
	}
	if marks := <-marksAtRequest; !slices.Equal(marks, []string{"private"}) || !calls.enclave.Tainted() || result.Trust != sidecar.HarnessToolUntrusted {
		t.Fatalf("a read's marks at its request: %v, tainted %v", marks, calls.enclave.Tainted())
	}
	// a marked run goes on, since it calls no tool of the container
	if _, err := calls.enclave.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead); err != nil {
		t.Fatalf("a marked run's second read: %v", err)
	}
	<-marksAtRequest

	// a run whose file cannot say so reads nothing
	backend, setFailing := sidecar.NewServiceFailingBackendForTest()
	failing := newTestEnclaveCalls(t, &sidecar.ServiceWorldArgsForTest{Backend: backend})
	setFailing(true)
	if _, err := failing.enclave.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead); err == nil || len(failing.api.taken()) != 0 {
		t.Fatalf("a read left a run whose file could not say so: %v", err)
	}
}

// In the enclave profile a run that may have used the container, tainted and without the private mark, reads no connection:
// private_container, nothing marked, nothing sent; the local profile and an untainted run go on. HARN's rule, once
// registered, decides instead, the run's own call before it.
func TestEnclaveContainerRunRefusedConnections(t *testing.T) {
	calls := newTestEnclaveCalls(t, nil)
	ctx := testConnectContext(t)
	calls.enclave.Taint()
	for _, use := range []struct {
		tool string
		args string
	}{{tool: sidecar.ServiceToolConnectionsList, args: `{}`}, {tool: sidecar.ServiceToolCall, args: testEnclaveRead}} {
		_, err := calls.enclave.Call(ctx, use.tool, use.args)
		if !errors.Is(err, sidecar.ErrConnectionPrivateContainer) || !strings.HasPrefix(err.Error(), "private_container") {
			t.Fatalf("%s by a run that may have used the container: %v", use.tool, err)
		}
	}
	if marks := calls.enclave.Marks(); len(marks) != 0 || len(calls.api.taken()) != 0 {
		t.Fatalf("a refused read marked the run %v and sent %d requests", marks, len(calls.api.taken()))
	}
	calls.world.Taint()
	if _, err := calls.world.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead); err != nil {
		t.Fatalf("a tainted run on a device: %v", err)
	}

	asked := 0
	crossed := false
	sidecar.RegisterConnectionEnclaveCrossingForTest(t, func(ctx context.Context, call *sidecar.HarnessCall) error {
		asked += 1
		if call.Profile() != sidecar.HarnessProfileEnclave || call.Run() == nil {
			t.Error("the rule was asked of another call")
		}
		if crossed {
			return nil
		}
		return sidecar.ErrConnectionPrivateContainer
	})
	if _, err := calls.enclave.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead); !errors.Is(err, sidecar.ErrConnectionPrivateContainer) || asked != 1 {
		t.Fatalf("the rule's refusal: %v after %d asks", err, asked)
	}
	crossed = true
	if _, err := calls.enclave.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead); err != nil || asked != 2 {
		t.Fatalf("the person's crossing: %v after %d asks", err, asked)
	}
}

// The agents' container gets no token while the daemon holds them: none is in what a run's results, its events, its
// records and its approvals hand out; the container's plan mounts ur, its socket and its resolver and nothing of the daemon's
// state, and starts with none; the socket lets no connection method through; and a call that comes through it is refused
// before anything of the person's is read. The request the daemon makes carries the token, from its own memory.
func TestEnclaveContainerHoldsNoToken(t *testing.T) {
	backend := sidecar.NewSidecarMemoryBackend()
	calls := newTestEnclaveCalls(t, &sidecar.ServiceWorldArgsForTest{Backend: backend})
	ctx := testConnectContext(t)
	calls.api.answer(http.StatusOK, "application/json", `{"id":"1","title":"synthetic note"}`)
	outside := [][]byte{}
	for _, use := range []struct {
		tool string
		args string
	}{
		{tool: sidecar.ServiceToolConnectionsList, args: `{}`},
		{tool: sidecar.ServiceToolCall, args: `{"connection":"work","method":"POST","path":"/v1.0/me/notes","body":{"title":"buy milk"}}`},
		{tool: sidecar.ServiceToolCall, args: testEnclaveRead},
		{tool: sidecar.ServiceToolCall, args: `{"connection":"personal","method":"GET","path":"/drive/v3/files"}`},
		{tool: sidecar.ServiceToolCall, args: `{"connection":"nothing","method":"GET","path":"/v1.0/me/notes/1"}`},
	} {
		result, err := calls.enclave.Call(ctx, use.tool, use.args)
		if err != nil {
			outside = append(outside, []byte(err.Error()))
			continue
		}
		content, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		outside = append(outside, content, []byte(result.Text), result.Details)
	}

	// what the daemon holds now, in its own memory
	held, err := calls.incarnation.Client.CustodyCredentials(ctx)
	if err != nil || len(held) != 2 {
		t.Fatalf("the daemon holds %d access tokens: %v", len(held), err)
	}
	secrets := slices.Clone(held)
	for _, issuer := range []*computetest.FakeOauthIssuer{calls.google, calls.microsoft} {
		for _, grant := range issuer.Grants() {
			secrets = append(secrets, []byte(grant.RefreshToken))
		}
	}
	bearers := 0
	for _, request := range calls.api.taken() {
		if slices.ContainsFunc(held, func(token []byte) bool { return request.header.Get("Authorization") == "Bearer "+string(token) }) {
			bearers += 1
		}
	}
	if bearers != 3 {
		t.Fatalf("%d of the requests carried a token the daemon holds", bearers)
	}

	outside = append(outside, calls.enclave.Events()...)
	for _, action := range calls.enclave.Gate.Actions() {
		outside = append(outside, action.Bytes)
	}
	settings := sidecar.DefaultEnclaveContainerSettings()
	plan, err := sidecar.NewEnclaveContainerPlan(settings, sidecar.EnclaveContainerRoleAgents, "")
	if err != nil {
		t.Fatal(err)
	}
	targets := []string{}
	for _, mount := range plan.Mounts {
		targets = append(targets, mount.Target)
		if !mount.ReadOnly {
			t.Errorf("the container writes %s", mount.Target)
		}
	}
	slices.Sort(targets)
	// ur twice, as itself and as the seccomp shim, its resolver and the container socket's directory: nothing of the daemon's
	want := []string{"/etc/resolv.conf", path.Dir(settings.Socket.MountPath), settings.UrMountPath, settings.SeccompShimMountPath}
	slices.Sort(want)
	if !slices.Equal(targets, want) {
		t.Errorf("the container's mounts: %v", targets)
	}
	for path, content := range plan.Files {
		outside = append(outside, []byte(path), content)
	}
	for _, argument := range append(slices.Clone(plan.InitArgv), plan.ScopeProperties...) {
		outside = append(outside, []byte(argument))
	}
	for mode, methods := range sidecar.EnclaveContainerSocketMethodsForTest() {
		for _, method := range methods {
			if strings.HasPrefix(method, "connect") || strings.HasPrefix(method, "service") {
				t.Errorf("the container socket lets %s through in %s mode", method, mode)
			}
		}
	}
	for _, content := range outside {
		for _, secret := range secrets {
			if len(secret) != 0 && bytes.Contains(content, secret) {
				t.Fatalf("a token is handed out: %s", content)
			}
		}
	}

	// a call of the container's own, as its socket's MCP session would make it
	calls.enclave.NewRun()
	requests := len(calls.api.taken())
	env := calls.enclave.Env()
	env.Container = true
	if _, err := calls.enclave.Component.Call(ctx, env, []byte(testEnclaveRead)); !errors.Is(err, sidecar.ErrConnectionPrivateContainer) {
		t.Fatalf("a container's service_call: %v", err)
	}
	if _, err := calls.enclave.Component.Connections(ctx, env, []byte(`{}`)); !errors.Is(err, sidecar.ErrConnectionPrivateContainer) {
		t.Fatalf("a container's connections_list: %v", err)
	}
	if len(calls.api.taken()) != requests || len(calls.enclave.Marks()) != 0 {
		t.Fatal("a container's refused call read something")
	}
	// a run the socket tainted, as MCP's session through it is
	env = calls.world.Env()
	env.TaintReasons = func() []sidecar.RunTaintReason { return []sidecar.RunTaintReason{sidecar.RunTaintEnclaveContainer} }
	if _, err := calls.world.Component.Call(ctx, env, []byte(testEnclaveRead)); !errors.Is(err, sidecar.ErrConnectionPrivateContainer) || len(calls.api.taken()) != requests {
		t.Fatalf("a run the container socket tainted: %v", err)
	}
	if !sidecar.ConnectionContainerTaintIsTheSocketsForTest() {
		t.Fatal("the container's taint reason is not the socket's")
	}
}

// A new incarnation holds no entry and asks for its entries as a new device does: it takes Google's desktop token and
// Microsoft's one token once a device that holds them syncs, refreshes for itself and calls; it holds a connection only an
// iPhone made as every device of the member does (QD-1659), but uses only what a desktop uses, so that connection answers
// connect_on_device at once, no one asked, since no one makes a connection usable on an enclave; and it signs in,
// disconnects and replaces nothing.
func TestEnclaveIncarnationAsksEntry(t *testing.T) {
	asked := 0
	calls := newTestEnclaveCalls(t, &sidecar.ServiceWorldArgsForTest{Ask: func(ctx context.Context, request *sidecar.HarnessUiRequest) (*sidecar.HarnessUiResponse, error) {
		asked += 1
		return &sidecar.HarnessUiResponse{Cancelled: true}, nil
	}})
	ctx := testConnectContext(t)
	calls.api.answer(http.StatusOK, "application/json", `{}`)
	next := calls.testConnect.world.Device(&sidecar.ConnectDeviceArgsForTest{NotApprovalCapable: true})
	world := sidecar.NewServiceWorldForTest(t, next, &sidecar.ServiceWorldArgsForTest{Profile: sidecar.HarnessProfileEnclave})
	if _, err := world.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead); sidecar.ServiceToolErrorCodeForTest(err) != sidecar.ServiceCodeConnectOnDevice {
		t.Fatalf("a new incarnation before its entry: %v", err)
	}
	for _, repoId := range []sidecar.Id{calls.work, calls.personal} {
		next.Sync(repoId)
		if holders := calls.testConnect.world.Connection(repoId).Tokens[0].RefreshToken.Holders(); slices.Contains(holders, next.Id) {
			t.Fatal("an entry before a device that holds it synced")
		}
		calls.desktop.Sync(repoId)
		if holders := calls.testConnect.world.Connection(repoId).Tokens[0].RefreshToken.Holders(); !slices.Contains(holders, next.Id) {
			t.Fatalf("the incarnation's ask went unanswered: %v", holders)
		}
	}
	world.NewRun()
	refreshes := testConnectRefreshCount(calls.microsoft)
	if _, err := world.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead); err != nil {
		t.Fatalf("the incarnation once sealed to: %v", err)
	}
	if testConnectRefreshCount(calls.microsoft) != refreshes+1 {
		t.Fatal("the incarnation did not refresh for itself")
	}
	if _, err := world.Call(ctx, sidecar.ServiceToolCall, `{"connection":"personal","method":"GET","path":"/drive/v3/files"}`); err != nil {
		t.Fatalf("the incarnation's Google call: %v", err)
	}

	phone := calls.testConnect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	phoneOnly, err := calls.connectOnIphoneAs(phone, "phone", testConnectOtherUser)
	if err != nil {
		t.Fatal(err)
	}
	calls.incarnation.Sync(phoneOnly)
	phone.Sync(phoneOnly)
	if holders := calls.testConnect.world.Connection(phoneOnly).Tokens[0].RefreshToken.Holders(); len(holders) != 4 ||
		!slices.Contains(holders, phone.Id) || !slices.Contains(holders, calls.incarnation.Id) || !slices.Contains(holders, calls.desktop.Id) || !slices.Contains(holders, next.Id) {
		t.Fatalf("an iPhone's token is sealed to %v", holders)
	}
	if _, err := calls.enclave.Call(ctx, sidecar.ServiceToolCall, `{"connection":"phone","method":"GET","path":"/drive/v3/files"}`); sidecar.ServiceToolErrorCodeForTest(err) != sidecar.ServiceCodeConnectOnDevice || asked != 0 {
		t.Fatalf("an iPhone's connection in the enclave: %v, %d asks", err, asked)
	}
	if _, err := calls.incarnation.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: phoneOnly}); !errors.Is(err, sidecar.ErrConnectRefused) {
		t.Fatalf("Use on this device on an enclave: %v", err)
	}
	if _, err := calls.incarnation.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}}); !errors.Is(err, sidecar.ErrConnectRefused) {
		t.Fatalf("a sign-in on an enclave: %v", err)
	}
}

// An enclave reads connections under its sponsor's acknowledgment alone: the network's, a tagged sidecar's, covers nothing
// there and asks no one, and a tagged sidecar that is no enclave keeps it.
func TestEnclaveConnectionsUnderTheSponsorsAck(t *testing.T) {
	network := &testEnclaveDisclosures{scope: sidecar.ComputeDisclosureScopeNetwork}
	asked := 0
	ask := func(ctx context.Context, request *sidecar.HarnessUiRequest) (*sidecar.HarnessUiResponse, error) {
		asked += 1
		return &sidecar.HarnessUiResponse{Acknowledged: true}, nil
	}
	calls := newTestEnclaveCalls(t, &sidecar.ServiceWorldArgsForTest{Disclosures: sidecar.NewConnectEnclaveDisclosuresForTest(network, true), Ask: ask})
	ctx := testConnectContext(t)
	calls.api.answer(http.StatusOK, "application/json", `{}`)
	if _, err := calls.enclave.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead); sidecar.ServiceToolErrorCodeForTest(err) != sidecar.ServiceCodeDisclosureRequired || len(calls.api.taken()) != 0 {
		t.Fatalf("an enclave under the network's acknowledgment: %v, %d requests", err, len(calls.api.taken()))
	}
	if err := sidecar.NewConnectEnclaveDisclosuresForTest(network, true).Require(ctx, "connect:microsoft", ""); !errors.Is(err, sidecar.ErrDisclosureRequired) {
		t.Fatalf("an enclave's requirement under the network's acknowledgment: %v", err)
	}
	tagged := sidecar.NewConnectEnclaveDisclosuresForTest(network, false)
	if verdict, err := tagged.Check(ctx, "connect:microsoft"); err != nil || !verdict.Covered || verdict.Scope != sidecar.ComputeDisclosureScopeNetwork {
		t.Fatalf("a tagged sidecar under the network's acknowledgment: %+v %v", verdict, err)
	}
	if err := tagged.Require(ctx, "connect:microsoft", ""); err != nil {
		t.Fatalf("a tagged sidecar's requirement: %v", err)
	}
	// the sponsor's, read from their vault
	network.scope = sidecar.ComputeDisclosureScopePerson
	calls.enclave.NewRun()
	if _, err := calls.enclave.Call(ctx, sidecar.ServiceToolCall, testEnclaveRead); err != nil {
		t.Fatalf("an enclave under its sponsor's acknowledgment: %v", err)
	}
}

// CTRUST's check as an acknowledgment of one scope, covered at version 1.
type testEnclaveDisclosures struct {
	scope sidecar.ComputeDisclosureScope
}

// See sidecar.ConnectDisclosureSource.
func (self *testEnclaveDisclosures) Check(ctx context.Context, id string) (*sidecar.ComputeDisclosureVerdict, error) {
	return &sidecar.ComputeDisclosureVerdict{Id: id, Version: 1, Asks: true, Scope: self.scope, Acknowledged: 1, Covered: true}, nil
}

// See sidecar.ConnectDisclosureSource.
func (self *testEnclaveDisclosures) Require(ctx context.Context, id string, locale string) error {
	return nil
}

// An incarnation's stop or loss revokes it: the next generation of each token is sealed without it, its copies open for no
// one, and no one is asked to replace anything.
func TestEnclaveStopAsksNoReplace(t *testing.T) {
	calls := newTestEnclaveCalls(t, nil)
	ctx := testConnectContext(t)
	lifecycle := calls.desktop.Lifecycle()
	lifecycle.SyncAll(ctx)
	lifecycle.Step(ctx)
	calls.testConnect.world.Revoke(calls.incarnation, &sidecar.ConnectRevokeArgsForTest{Enclave: true, KeepEntries: true})
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 0 || len(lifecycle.Events()) != 0 {
		t.Fatalf("a stop asked to replace %v, with %v", offers, lifecycle.Events())
	}
	if len(testRevocationRequests(calls.google)) != 0 {
		t.Fatal("a stop ended a token at its provider")
	}
	if _, err := calls.incarnation.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: calls.work}); err == nil {
		t.Fatal("a stopped incarnation still opens its sponsor's connection")
	}
	// the next token written is sealed without it: here the person connects again
	if _, err := calls.connectDesktop(calls.desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, Purpose: sidecar.ConnectPurposeReconnect, RepoId: calls.work},
		calls.microsoft, &computetest.FakeOauthConsent{User: testConnectUser}); err != nil {
		t.Fatal(err)
	}
	if holders := calls.testConnect.world.Connection(calls.work).Tokens[0].RefreshToken.Holders(); !slices.Equal(holders, []sidecar.Id{calls.desktop.Id}) {
		t.Fatalf("the next generation is sealed to %v", holders)
	}
}

// A compromise revocation of an incarnation lists every connection it could read and offers each to be replaced on each of
// the member's approval-capable devices: those whose entries it held, and one only an iPhone made that stood while it was
// admitted, since an enclave holds every token (QD-1659). A replacement seals nothing to it again.
func TestEnclaveCompromiseOffersReplace(t *testing.T) {
	calls := newTestEnclaveCalls(t, nil)
	ctx := testConnectContext(t)
	phone := calls.testConnect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	// the iPhone connects before it reads the incarnation's admission, so that token holds no entry of its
	calls.testConnect.world.Unseen(calls.incarnation)
	if _, err := calls.connectOnIphoneAs(phone, "phone", testConnectOtherUser); err != nil {
		t.Fatal(err)
	}
	calls.testConnect.world.Seen(calls.incarnation)
	desktop, mobile := calls.desktop.Lifecycle(), phone.Lifecycle()
	calls.testConnect.world.Revoke(calls.incarnation, &sidecar.ConnectRevokeArgsForTest{Enclave: true, Compromise: true, KeepEntries: true})
	for _, lifecycle := range []*sidecar.ConnectionLifecycleForTest{desktop, mobile} {
		lifecycle.Step(ctx)
		if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, []string{"personal held", "phone stood", "work held"}) {
			t.Fatalf("a compromised incarnation offers %v", offers)
		}
		if events := lifecycle.Events(); len(events) != 3 {
			t.Fatalf("its events: %v", events)
		}
	}
	replacing, result, err := calls.replace(desktop, calls.personal, calls.google, testConnectUser)
	if err != nil || len(replacing.Revoked) != 1 || replacing.Revoked[0].Outcome != sidecar.ConnectionRevokeEnded || result.Event.Kind != sidecar.ConnectionEventReplaced {
		t.Fatalf("replacing after a compromise: %+v %v", replacing, err)
	}
	if holders := result.Entry.Connection.Tokens[0].RefreshToken.Holders(); slices.Contains(holders, calls.incarnation.Id) {
		t.Fatalf("the new token is sealed to %v", holders)
	}
	if offers := testOffers(t, ctx, desktop); !slices.Equal(offers, []string{"phone stood", "work held"}) {
		t.Fatalf("after a replacement: %v", offers)
	}
}

// No tool of the enclave profile asks for a connection: connection_request is registered for it by no one, and
// ConnectionEnclaveTools would not add it.
func TestEnclaveHasNoConnectionRequest(t *testing.T) {
	if profiles := sidecar.HarnessToolProfilesForTest("connection_request"); slices.Contains(profiles, sidecar.HarnessProfileEnclave) {
		t.Fatalf("connection_request serves %v", profiles)
	}
	request := sidecar.ConnectionEnclaveTools(&sidecar.HarnessToolSpec{Name: "connection_request", Profiles: []sidecar.HarnessProfile{sidecar.HarnessProfileLocal}})
	if !slices.Equal(request.Profiles, []sidecar.HarnessProfile{sidecar.HarnessProfileLocal}) {
		t.Fatalf("connection_request was given %v", request.Profiles)
	}
}

// An iPhone's Google connection labeled label as user, its repo.
func (self *testServiceCalls) connectOnIphoneAs(phone *sidecar.ConnectDeviceForTest, label string, user string) (sidecar.Id, error) {
	self.t.Helper()
	ctx := testConnectContext(self.t)
	flow, err := phone.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}, Label: label})
	if err != nil {
		return sidecar.Id{}, err
	}
	defer flow.Close()
	redirect, err := self.google.SignIn(ctx, flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: user})
	if err != nil {
		return sidecar.Id{}, err
	}
	result, err := flow.Complete(ctx, redirect.Url)
	if err != nil {
		return sidecar.Id{}, err
	}
	return result.Entry.RepoId, nil
}
