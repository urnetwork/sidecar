//go:build !ios_extension && !sidecar_http

// A plan's renewal (DESIGN-COMPUTE §30.6; PLAN-M12-04) on computetest's fake device-code plan issuer (CTEST-M12-08),
// strict, consuming each renewal token at its first presentation, on the world's clock: three devices renew once, a
// lost answer asks the person to sign in again, a late answer after a sign-in is dropped, a crash before the note
// renews then, an idle plan is not renewed, a tier not let in asks nothing, the shared token serves its life, and the
// policy's plans line governs each renewal. The login comes from a recorded device-code exchange on the fake; no
// company is called.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The fake's person, and the policy version of the test's plans line.
const (
	testPlanPerson        = "plan-person"
	testPlanPolicyVersion = 11
)

// The test's plans line: Grok on the fake issuer's synthetic hosts, its device client, and the fake's words.
func testPlanLine(issuerHost string, clientId string, on bool) []byte {
	definition := map[string]any{
		"id": "grok", "name": "Grok", "on": on,
		"signin": map[string]any{
			"kind": "device_code", "client_id": clientId, "scopes": []string{"openid", "offline_access", "fixture_plan"},
			"referrer": "urnetwork-test",
		},
		"hosts": map[string]any{"issuer": "https://" + issuerHost, "api": "https://api.grok.plan.example"},
		"api": map[string]any{
			"responses": map[string]any{"method": "POST", "path": "/v1/responses"},
			"models":    map[string]any{"method": "GET", "path": "/v1/models"},
			"store":     false, "stream": true,
		},
		"renewal":    map[string]any{"kind": "strict", "grace_seconds": 0},
		"errors":     map[string]any{"limit": []string{"plan_limit"}, "not_allowed": []string{"plan_not_allowed"}, "revoked": []string{"refresh_token_reused"}},
		"disclosure": "plan:grok",
	}
	line, err := json.Marshal([]any{definition})
	if err != nil {
		panic(err)
	}
	return line
}

// The fake issuer's transport, counting the renewals that reach it, and holding or losing one where a test says.
type testPlanTransport struct {
	base http.RoundTripper

	stateLock sync.Mutex
	renewals  int
	hold      bool
	held      chan struct{}
	release   chan struct{}
	lose      bool
	down      bool
}

// See http.RoundTripper.
func (self *testPlanTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	renewal := false
	if request.Method == http.MethodPost && request.Body != nil {
		body, err := io.ReadAll(request.Body)
		request.Body.Close()
		if err != nil {
			return nil, err
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		form, err := url.ParseQuery(string(body))
		renewal = err == nil && form.Get("grant_type") == "refresh_token"
	}
	if !renewal {
		return self.base.RoundTrip(request)
	}
	down := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.down
	}
	// as net/http meets a company or an exit that takes no connection
	unreached := &http.Transport{DialTLSContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
		return nil, errors.New("test: the connection was refused")
	}}
	if down() {
		return unreached.RoundTrip(request)
	}
	hold, held, release, lose := func() (bool, chan struct{}, chan struct{}, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.renewals += 1
		hold, lose := self.hold, self.lose
		self.hold, self.lose = false, false
		return hold, self.held, self.release, lose
	}()
	if hold {
		held <- struct{}{}
		<-release
		if down() {
			return unreached.RoundTrip(request)
		}
	}
	if lose {
		// applied at the company, and the answer lost on the way back
		response, err := self.base.RoundTrip(request)
		if err == nil {
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
		}
		return nil, errors.New("test: the connection broke before the answer arrived")
	}
	return self.base.RoundTrip(request)
}

// The renewals that reached the issuer.
func (self *testPlanTransport) Renewals() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.renewals
}

// Holds the next renewal before it leaves: its held channel says it is held, and closing its release lets it go.
func (self *testPlanTransport) HoldNext() (chan struct{}, chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hold, self.held, self.release = true, make(chan struct{}, 1), make(chan struct{})
	return self.held, self.release
}

// Has the company take no renewal's connection while down holds.
func (self *testPlanTransport) SetDown(down bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.down = down
}

// Loses the next renewal's answer after the company applied it.
func (self *testPlanTransport) LoseNext() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lose = true
}

// A person's world with the fake Grok issuer and the plans line naming it.
type testPlanFixture struct {
	t           *testing.T
	world       *sidecar.ConnectWorldForTest
	issuer      *computetest.FakePlanIssuer
	transport   *testPlanTransport
	definitions *sidecar.PlanDefinitionsForTest
}

func newTestPlanFixture(t *testing.T) *testPlanFixture {
	t.Helper()
	world := sidecar.NewConnectWorldForTest(t, nil)
	issuer, err := computetest.NewFakePlanIssuer(&computetest.FakePlanIssuerArgs{Kind: computetest.FakePlanGrok, Clock: world.Clock(), Seed: "plan-renew-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(issuer.Close)
	if err := issuer.AddPerson(testPlanPerson); err != nil {
		t.Fatal(err)
	}
	base := issuer.HttpClient()
	t.Cleanup(base.CloseIdleConnections)
	definitions, err := sidecar.NewPlanDefinitionsForTest(testPlanLine(testPlanIssuerHost(t, issuer), issuer.DeviceClientId(), true), testPlanPolicyVersion)
	if err != nil {
		t.Fatal(err)
	}
	return &testPlanFixture{t: t, world: world, issuer: issuer, transport: &testPlanTransport{base: base.Transport}, definitions: definitions}
}

// The issuer's host, from its token endpoint.
func testPlanIssuerHost(t *testing.T, issuer *computetest.FakePlanIssuer) string {
	t.Helper()
	parsed, err := url.Parse(issuer.TokenEndpoint())
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Host
}

// The client every renewal leaves by: the fake's transport through the counting one.
func (self *testPlanFixture) client() (*http.Client, error) {
	return &http.Client{Transport: self.transport}, nil
}

// A new device of the person with its plans.
func (self *testPlanFixture) device(args *sidecar.ConnectDeviceArgsForTest) *sidecar.PlanDeviceForTest {
	return self.world.Device(args).PlanDevice(self.definitions, self.client)
}

// Posts form to address on the fake and reads its JSON answer into result.
func (self *testPlanFixture) post(address string, form url.Values, result any) int {
	self.t.Helper()
	client, _ := self.client()
	response, err := client.PostForm(address, form)
	if err != nil {
		self.t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		self.t.Fatal(err)
	}
	if result != nil && 0 < len(body) {
		if err := json.Unmarshal(body, result); err != nil {
			self.t.Fatalf("the fake's answer %s: %v", body, err)
		}
	}
	return response.StatusCode
}

// The person's Grok sign-in on device, as a recorded device-code exchange with the fake, saved to the plan store: the
// sign-in itself is PLAN-M12-06's.
func (self *testPlanFixture) signIn(device *sidecar.PlanDeviceForTest, hostId string) *sidecar.ConnectionEntry {
	self.t.Helper()
	code := struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		Verify     string `json:"verification_uri"`
		Interval   int64  `json:"interval"`
	}{}
	scope := "openid offline_access fixture_plan"
	if status := self.post(self.issuer.DeviceCodeEndpoint(), url.Values{"client_id": {self.issuer.DeviceClientId()}, "scope": {scope}}, &code); status != http.StatusOK {
		self.t.Fatalf("the device code: %d", status)
	}
	if status := self.post(code.Verify, url.Values{"user_code": {code.UserCode}, "person": {testPlanPerson}, "decision": {"approve"}}, nil); status != http.StatusNoContent {
		self.t.Fatalf("the person's answer: %d", status)
	}
	self.world.Advance(time.Duration(code.Interval) * time.Second)
	tokens := struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Expiry  int64  `json:"expires_in"`
	}{}
	if status := self.post(self.issuer.TokenEndpoint(), url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"},
		"client_id": {self.issuer.DeviceClientId()}, "device_code": {code.DeviceCode}}, &tokens); status != http.StatusOK || tokens.Refresh == "" {
		self.t.Fatalf("the device code's tokens: %d", status)
	}
	entry, err := device.Plans.Save(self.t.Context(), &sidecar.PlanSaveArgs{
		Confirmed:       true,
		PlanId:          sidecar.PlanIdGrok,
		Iss:             "https://" + testPlanIssuerHost(self.t, self.issuer),
		Endpoints:       &sidecar.ServiceEndpoints{Token: self.issuer.TokenEndpoint()},
		Account:         &sidecar.ConnectionAccount{Name: testPlanPerson + "@example.com"},
		Subject:         "synthetic-plan-subject",
		Scopes:          strings.Fields(scope),
		ClientId:        self.issuer.DeviceClientId(),
		RefreshToken:    []byte(tokens.Refresh),
		AccessToken:     []byte(tokens.Access),
		AccessExpiresAt: self.world.Clock().Now().Add(time.Duration(tokens.Expiry) * time.Second),
		HostId:          hostId,
	})
	if err != nil {
		self.t.Fatalf("saving the sign-in: %v", err)
	}
	return entry
}

// The code of err's PlanRefusal; empty for none.
func testPlanRefusalCode(err error) sidecar.PlanRefusalCode {
	var refusal *sidecar.PlanRefusal
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

// One PlanToken's outcome.
type testPlanAccess struct {
	token []byte
	fresh bool
	err   error
}

// device's PlanToken for Grok, its token copied and the access cleared.
func testPlanToken(ctx context.Context, device *sidecar.PlanDeviceForTest) testPlanAccess {
	access, err := device.Renewal.PlanToken(ctx, sidecar.PlanIdGrok)
	if err != nil {
		return testPlanAccess{err: err}
	}
	defer access.Clear()
	return testPlanAccess{token: bytes.Clone(access.AccessToken()), fresh: access.Fresh}
}

// The two host ids of the tests' devices.
const (
	testPlanHostIdA = "0123456789abcdef0123456789abcdef"
	testPlanHostIdB = "fedcba9876543210fedcba9876543210"
)

// Three devices call as the shared token lapses, the first's renewal held in flight: the other two wait for its write
// and use its token, so the issuer sees one renewal, and every device holds the token it brought.
func TestPlanThreeDevicesRenewOnce(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	laptop := fixture.device(nil)
	phone := fixture.device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	entry := fixture.signIn(desktop, testPlanHostIdA)
	laptop.Device.Sync(entry.RepoId)
	phone.Device.Sync(entry.RepoId)
	desktop.Device.Sync(entry.RepoId)
	fixture.world.Advance(6 * time.Hour)
	ctx := t.Context()

	held, release := fixture.transport.HoldNext()
	results := make(chan testPlanAccess, 3)
	go func() { results <- testPlanToken(ctx, desktop) }()
	<-held
	watching := fixture.world.WatchCount(entry.RepoId)
	for _, device := range []*sidecar.PlanDeviceForTest{laptop, phone} {
		go func() { results <- testPlanToken(ctx, device) }()
	}
	// both wait on the desktop's attempt before its answer comes
	for fixture.world.WatchCount(entry.RepoId) < watching+2 {
		runtime.Gosched()
	}
	close(release)
	tokens := [][]byte{}
	fresh := 0
	for range 3 {
		result := <-results
		if result.err != nil {
			t.Fatalf("a device's call: %v", result.err)
		}
		tokens = append(tokens, result.token)
		if result.fresh {
			fresh += 1
		}
	}
	if renewals := fixture.transport.Renewals(); renewals != 1 {
		t.Fatalf("the issuer saw %d renewals", renewals)
	}
	if fresh != 1 || !bytes.Equal(tokens[0], tokens[1]) || !bytes.Equal(tokens[1], tokens[2]) || !fixture.issuer.CheckAccessToken(string(tokens[0])) {
		t.Fatal("the devices did not share the one renewal's token")
	}
	connection := fixture.world.Connection(entry.RepoId)
	if connection.Tokens[0].Generation != 2 || connection.Plan.AccessGeneration != 2 || connection.Refresh != nil {
		t.Fatalf("the login after the renewal: generation %d, access %d", connection.Tokens[0].Generation, connection.Plan.AccessGeneration)
	}
}

// A renewal's answer lost after the company applied it ends the login everywhere: the device that presented it and
// every other device ask the person to sign in again, and nothing presents the token again.
func TestPlanLostAnswerAsksToSignIn(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	laptop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	laptop.Device.Sync(entry.RepoId)
	desktop.Device.Sync(entry.RepoId)
	fixture.world.Advance(6 * time.Hour)
	ctx := t.Context()
	fixture.transport.LoseNext()
	if result := testPlanToken(ctx, desktop); testPlanRefusalCode(result.err) != sidecar.PlanCodeSignInRequired {
		t.Fatalf("the lost answer: %v", result.err)
	}
	connection := fixture.world.Connection(entry.RepoId)
	if connection.State != sidecar.ConnectionStateRejected || connection.Reason != sidecar.ConnectionReasonRefreshLost || connection.Refresh == nil {
		t.Fatalf("the login after a lost answer: %s %s", connection.State, connection.Reason)
	}
	for _, device := range []*sidecar.PlanDeviceForTest{desktop, laptop} {
		if result := testPlanToken(ctx, device); testPlanRefusalCode(result.err) != sidecar.PlanCodeSignInRequired {
			t.Fatalf("a device after the lost answer: %v", result.err)
		}
	}
	if renewals := fixture.transport.Renewals(); renewals != 1 {
		t.Fatalf("the token was presented %d times", renewals)
	}
}

// A renewal while the company, or the exit to it, takes no connection ends no login: its token never left the device, and
// the next call presents it, once.
func TestPlanUnreachedCompanyKeepsTheLogin(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	fixture.world.Advance(6 * time.Hour)
	ctx := t.Context()
	fixture.transport.SetDown(true)
	for range 2 {
		if result := testPlanToken(ctx, desktop); testPlanRefusalCode(result.err) != sidecar.PlanCodeUnreachable {
			t.Fatalf("a renewal with the company down: %v", result.err)
		}
		if connection := fixture.world.Connection(entry.RepoId); connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil {
			t.Fatalf("the login: %s %s %+v", connection.State, connection.Reason, connection.Refresh)
		}
	}
	fixture.transport.SetDown(false)
	if result := testPlanToken(ctx, desktop); result.err != nil || !result.fresh || fixture.transport.Renewals() != 1 {
		t.Fatalf("the company answers again: %v, %d renewals", result.err, fixture.transport.Renewals())
	}
}

// A renewal held longer than another device waits for it: that device gives the login up, and once the renewal turns out
// never to have left, the login serves again on both.
func TestPlanRenewalThatNeverLeftRestoresTheLogin(t *testing.T) {
	fixture := newTestPlanFixture(t)
	settings := sidecar.DefaultOauthSettings()
	// the held request outlasts the test's moves of the clock
	settings.TokenRequestTimeout = 2 * time.Hour
	desktop := fixture.device(&sidecar.ConnectDeviceArgsForTest{Settings: settings})
	laptop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	laptop.Device.Sync(entry.RepoId)
	desktop.Device.Sync(entry.RepoId)
	fixture.world.Advance(6 * time.Hour)
	ctx := t.Context()
	held, release := fixture.transport.HoldNext()
	results := make(chan testPlanAccess, 1)
	go func() { results <- testPlanToken(ctx, desktop) }()
	<-held
	fixture.world.Advance(31 * time.Second)
	if result := testPlanToken(ctx, laptop); testPlanRefusalCode(result.err) != sidecar.PlanCodeSignInRequired {
		t.Fatalf("the laptop past 30 s: %v", result.err)
	}
	fixture.transport.SetDown(true)
	close(release)
	if result := <-results; testPlanRefusalCode(result.err) != sidecar.PlanCodeUnreachable {
		t.Fatalf("the renewal that never left: %v", result.err)
	}
	if connection := fixture.world.Connection(entry.RepoId); connection.State != sidecar.ConnectionStateActive || connection.Reason != "" || connection.Refresh != nil {
		t.Fatalf("the login: %s %s %+v", connection.State, connection.Reason, connection.Refresh)
	}
	fixture.transport.SetDown(false)
	if result := testPlanToken(ctx, laptop); result.err != nil || !result.fresh {
		t.Fatalf("the laptop once the company answers: %v", result.err)
	}
	if connection := fixture.world.Connection(entry.RepoId); connection.Tokens[0].Generation != 2 {
		t.Fatalf("the login's generation: %d", connection.Tokens[0].Generation)
	}
}

// A person who stops a run while its call renews their plan is not signed out: the call ends at once, the renewal goes on
// to its answer's write, and the next call takes the token it brought.
func TestPlanRenewalOutlivesItsCall(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	fixture.world.Advance(6 * time.Hour)
	held, release := fixture.transport.HoldNext()
	ctx, stopRun := context.WithCancel(t.Context())
	defer stopRun()
	stopped := make(chan testPlanAccess, 1)
	go func() { stopped <- testPlanToken(ctx, desktop) }()
	<-held
	stopRun()
	if result := <-stopped; !errors.Is(result.err, context.Canceled) {
		t.Fatalf("the stopped run's call: %v", result.err)
	}
	next := make(chan testPlanAccess, 1)
	go func() { next <- testPlanToken(t.Context(), desktop) }()
	close(release)
	if result := <-next; result.err != nil || result.fresh || len(result.token) == 0 {
		t.Fatalf("the next call: %v, fresh %v", result.err, result.fresh)
	}
	connection := fixture.world.Connection(entry.RepoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil || connection.Tokens[0].Generation != 2 || fixture.transport.Renewals() != 1 {
		t.Fatalf("the login: %s %s generation %d, %d renewals", connection.State, connection.Reason, connection.Tokens[0].Generation, fixture.transport.Renewals())
	}
}

// A renewal's answer that comes after the person signed in again is dropped: the call uses the new sign-in's token,
// and the login keeps the sign-in's generation.
func TestPlanLateAnswerAfterReconnectDropped(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	laptop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	laptop.Device.Sync(entry.RepoId)
	desktop.Device.Sync(entry.RepoId)
	fixture.world.Advance(6 * time.Hour)
	ctx := t.Context()
	held, release := fixture.transport.HoldNext()
	results := make(chan testPlanAccess, 1)
	go func() { results <- testPlanToken(ctx, desktop) }()
	<-held
	expires := fixture.world.Clock().Now().Add(6 * time.Hour).UnixMilli()
	if err := laptop.SignInAgainForTest(ctx, entry.RepoId, []byte("renewal-signed-in-again"), []byte("access-signed-in-again"), expires); err != nil {
		t.Fatal(err)
	}
	close(release)
	result := <-results
	if result.err != nil || string(result.token) != "access-signed-in-again" || result.fresh {
		t.Fatalf("the call after the sign-in: %q %v", result.token, result.err)
	}
	connection := fixture.world.Connection(entry.RepoId)
	if connection.Tokens[0].Generation != 2 || connection.Plan.AccessGeneration != 2 || connection.Refresh != nil ||
		connection.State != sidecar.ConnectionStateActive {
		t.Fatalf("the late answer was written: generation %d", connection.Tokens[0].Generation)
	}
}

// A device that stops after writing its attempt and before its note never presented the token: its next call, after
// a restart, notes it and presents it once.
func TestPlanCrashBeforeNoteRenewsThen(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	fixture.world.Advance(6 * time.Hour)
	ctx := t.Context()
	desktop.Device.Notes.FailNoteWrites(1)
	if result := testPlanToken(ctx, desktop); result.err == nil {
		t.Fatal("the call went on with no note")
	}
	if connection := fixture.world.Connection(entry.RepoId); connection.Refresh == nil || fixture.transport.Renewals() != 0 {
		t.Fatalf("after the crash: the attempt %v, %d renewals", connection.Refresh, fixture.transport.Renewals())
	}
	desktop.Restart()
	result := testPlanToken(ctx, desktop)
	if result.err != nil || !result.fresh || fixture.transport.Renewals() != 1 {
		t.Fatalf("the call after the restart: %v, %d renewals", result.err, fixture.transport.Renewals())
	}
	if connection := fixture.world.Connection(entry.RepoId); connection.Refresh != nil || connection.Tokens[0].Generation != 2 {
		t.Fatal("the attempt did not resolve")
	}
}

// A device whose clock runs hours ahead stops with its attempt written. Another device's call waits for that attempt the
// 30 s it waits for any, and not until its own clock has come that far, a call that never ended.
func TestPlanAttemptDatedAheadIsGivenUpInTime(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop, laptop := fixture.device(nil), fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	laptop.Device.Sync(entry.RepoId)
	desktop.Device.Sync(entry.RepoId)
	fixture.world.Advance(6 * time.Hour)
	desktop.Device.Notes.FailNoteWrites(1)
	if result := testPlanToken(t.Context(), desktop); result.err == nil {
		t.Fatal("the call went on with no note")
	}
	if _, err := desktop.Plans.Update(t.Context(), entry.RepoId, func(connection *sidecar.Connection) (*sidecar.Connection, error) {
		connection.Refresh.AtMs += (6 * time.Hour).Milliseconds()
		return connection, nil
	}); err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultOauthSettings()
	waits := fixture.world.WaitCount()
	results := make(chan testPlanAccess, 1)
	go func() { results <- testPlanToken(t.Context(), laptop) }()
	for waited := time.Duration(0); ; {
		due, set := fixture.world.WaitDue(waits, settings.StrictAttemptPollInterval)
		if !due {
			select {
			case <-set:
			case result := <-results:
				if testPlanRefusalCode(result.err) != sidecar.PlanCodeSignInRequired {
					t.Fatalf("the laptop after %v: %v", waited, result.err)
				}
				return
			}
			continue
		}
		if settings.StrictAttemptWait < waited {
			t.Fatalf("the laptop still waits after %v", waited)
		}
		waits = fixture.world.WaitCount()
		fixture.world.Advance(settings.StrictAttemptPollInterval)
		waited += settings.StrictAttemptPollInterval
	}
}

// Nothing renews a plan no call is using: a day passes with no call and the issuer sees nothing; the next call renews
// once.
func TestPlanIdleNotRenewed(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	for range 24 {
		fixture.world.Advance(time.Hour)
	}
	if renewals := fixture.transport.Renewals(); renewals != 0 || fixture.world.Connection(entry.RepoId).Tokens[0].Generation != 1 {
		t.Fatalf("an idle plan renewed %d times", renewals)
	}
	if result := testPlanToken(t.Context(), desktop); result.err != nil || fixture.transport.Renewals() != 1 {
		t.Fatalf("the first call after a day: %v", result.err)
	}
}

// A 403 at renewal means the account's tier is not let in: the login turns off, every call says plan_not_allowed, and
// no one is asked to sign in again or presents anything more.
func TestPlanTierNotAllowedAsksNothing(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	if err := fixture.issuer.SetTierAllowed(testPlanPerson, false); err != nil {
		t.Fatal(err)
	}
	fixture.world.Advance(6 * time.Hour)
	ctx := t.Context()
	for range 2 {
		if result := testPlanToken(ctx, desktop); testPlanRefusalCode(result.err) != sidecar.PlanCodeNotAllowed {
			t.Fatalf("a call of a tier not let in: %v", result.err)
		}
	}
	connection := fixture.world.Connection(entry.RepoId)
	if connection.State != sidecar.ConnectionStateOff || connection.Reason != sidecar.ConnectionReasonNotAllowed || connection.Refresh != nil {
		t.Fatalf("the login after the 403: %s %s", connection.State, connection.Reason)
	}
	if renewals := fixture.transport.Renewals(); renewals != 1 {
		t.Fatalf("%d renewals", renewals)
	}
}

// Every device uses the shared access token for its life, renewing only near its end, and a renewal by one is the
// others' too; a 401 with the shared token makes it stale, so the next call renews once, and a 401 with a token the
// call's own renewal brought ends the login.
func TestPlanSharedTokenUsedForItsLife(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	laptop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	laptop.Device.Sync(entry.RepoId)
	desktop.Device.Sync(entry.RepoId)
	ctx := t.Context()
	first := testPlanToken(ctx, desktop)
	if first.err != nil || first.fresh {
		t.Fatalf("the signed-in token: %v", first.err)
	}
	fixture.world.Advance(6*time.Hour - 3*time.Minute)
	for _, device := range []*sidecar.PlanDeviceForTest{desktop, laptop} {
		if result := testPlanToken(ctx, device); result.err != nil || !bytes.Equal(result.token, first.token) {
			t.Fatalf("a device within the token's life: %v", result.err)
		}
	}
	if renewals := fixture.transport.Renewals(); renewals != 0 {
		t.Fatalf("%d renewals within the token's life", renewals)
	}
	fixture.world.Advance(2 * time.Minute)
	renewed := testPlanToken(ctx, laptop)
	if renewed.err != nil || !renewed.fresh || bytes.Equal(renewed.token, first.token) {
		t.Fatalf("the laptop near the token's end: %v", renewed.err)
	}
	if result := testPlanToken(ctx, desktop); result.err != nil || !bytes.Equal(result.token, renewed.token) || fixture.transport.Renewals() != 1 {
		t.Fatalf("the desktop after the laptop's renewal: %v", result.err)
	}

	shared, err := desktop.Renewal.PlanToken(ctx, sidecar.PlanIdGrok)
	if err != nil {
		t.Fatal(err)
	}
	if err := desktop.Renewal.PlanUnauthorized(ctx, shared); err != nil {
		t.Fatalf("a 401 with the shared token: %v", err)
	}
	shared.Clear()
	fresh, err := laptop.Renewal.PlanToken(ctx, sidecar.PlanIdGrok)
	if err != nil || !fresh.Fresh || fixture.transport.Renewals() != 2 {
		t.Fatalf("the call after a stale token: %v", err)
	}
	if err := laptop.Renewal.PlanUnauthorized(ctx, fresh); testPlanRefusalCode(err) != sidecar.PlanCodeSignInRequired {
		t.Fatalf("a 401 with a fresh token: %v", err)
	}
	fresh.Clear()
	if connection := fixture.world.Connection(entry.RepoId); connection.State != sidecar.ConnectionStateRejected ||
		connection.Reason != sidecar.ConnectionReasonUnauthorized {
		t.Fatalf("the login after a fresh token's 401: %s %s", connection.State, connection.Reason)
	}
}

// Devices the company refuses at one time say so once: only the first writes the login, so none of them spends its
// writes against the others' and the renewal's, and one renewal serves them all (MODEL-7).
func TestPlanRefusedTogetherMarksStaleOnce(t *testing.T) {
	fixture := newTestPlanFixture(t)
	devices := []*sidecar.PlanDeviceForTest{fixture.device(nil), fixture.device(nil), fixture.device(nil), fixture.device(nil)}
	entry := fixture.signIn(devices[0], testPlanHostIdA)
	// the others ask, then the device that signed in seals its login to them
	for _, device := range append(slices.Clone(devices[1:]), devices[0]) {
		device.Device.Sync(entry.RepoId)
	}
	ctx := t.Context()
	refused := []*sidecar.PlanAccess{}
	for _, device := range devices {
		access, err := device.Renewal.PlanToken(ctx, sidecar.PlanIdGrok)
		if err != nil || access.Fresh {
			t.Fatalf("the shared token: %v", err)
		}
		refused = append(refused, access)
	}
	version := func() uint64 {
		t.Helper()
		standing, err := devices[0].Plans.Get(ctx, sidecar.PlanIdGrok)
		if err != nil {
			t.Fatal(err)
		}
		return standing.Version
	}
	before, marked := version(), uint64(0)
	for i, access := range refused {
		if err := devices[i].Renewal.PlanUnauthorized(ctx, access); err != nil {
			t.Fatalf("device %d's 401 with the shared token: %v", i, err)
		}
		access.Clear()
		if i == 0 {
			marked = version()
		}
	}
	if marked == before || version() != marked {
		t.Fatalf("the login went from version %d to %d at the first refusal, and is at %d after the others", before, marked, version())
	}
	renewed := testPlanToken(ctx, devices[3])
	if renewed.err != nil || !renewed.fresh {
		t.Fatalf("the call after the refusals: %v", renewed.err)
	}
	for i, device := range devices[:3] {
		if result := testPlanToken(ctx, device); result.err != nil || !bytes.Equal(result.token, renewed.token) {
			t.Fatalf("device %d after the renewal: %v", i, result.err)
		}
	}
	if renewals := fixture.transport.Renewals(); renewals != 1 {
		t.Fatalf("%d renewals for one refused token", renewals)
	}
}

// The newest policy governs each renewal on every device (DEC-10): a plan turned off is refused before anything
// leaves, and a token endpoint the line no longer lists gets no token.
func TestPlanRenewalFollowsThePolicy(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	fixture.signIn(desktop, testPlanHostIdA)
	fixture.world.Advance(6 * time.Hour)
	ctx := t.Context()
	host := testPlanIssuerHost(t, fixture.issuer)
	if err := fixture.definitions.Set(testPlanLine(host, fixture.issuer.DeviceClientId(), false), testPlanPolicyVersion+1); err != nil {
		t.Fatal(err)
	}
	if result := testPlanToken(ctx, desktop); testPlanRefusalCode(result.err) != sidecar.PlanCodeOff {
		t.Fatalf("a plan turned off: %v", result.err)
	}
	if err := fixture.definitions.Set(testPlanLine("auth.moved.plan.example", fixture.issuer.DeviceClientId(), true), testPlanPolicyVersion+2); err != nil {
		t.Fatal(err)
	}
	if result := testPlanToken(ctx, desktop); testPlanRefusalCode(result.err) != sidecar.PlanCodeUnreachable {
		t.Fatalf("a token endpoint off the plan's hosts: %v", result.err)
	}
	if renewals := fixture.transport.Renewals(); renewals != 0 {
		t.Fatalf("%d renewals left against the policy", renewals)
	}
	if err := fixture.definitions.Set(testPlanLine(host, fixture.issuer.DeviceClientId(), true), testPlanPolicyVersion+3); err != nil {
		t.Fatal(err)
	}
	if result := testPlanToken(ctx, desktop); result.err != nil || !result.fresh {
		t.Fatalf("the plan back on: %v", result.err)
	}
}

// Another device's synced selection takes effect even when a shared access
// token needs no renewal. A route change never reuses the previous pin.
func TestModelEgressPlanChoiceFollowsThePerson(t *testing.T) {
	fixture := newTestPlanFixture(t)
	first, second := fixture.device(nil), fixture.device(nil)
	login := fixture.signIn(first, testPlanHostIdA)
	second.Device.Sync(login.RepoId)
	first.Device.Sync(login.RepoId)
	id := sidecar.NewId()
	if _, err := first.Plans.Update(t.Context(), login.RepoId, func(connection *sidecar.Connection) (*sidecar.Connection, error) {
		connection.Plan.Egress = "auto:ca"
		connection.Exit = &sidecar.ServiceExit{ClientId: id, Country: "ca", ChosenMs: fixture.world.Clock().Now().UnixMilli()}
		return connection, nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, choice := range []sidecar.ModelEgress{"auto:ca", "exit:home"} {
		second.SetModelChoiceForTest(choice)
		access, err := second.Renewal.PlanToken(t.Context(), sidecar.PlanIdGrok)
		if err != nil {
			t.Fatal(err)
		}
		access.Clear()
		if access.Egress != choice || fixture.transport.Renewals() != 0 {
			t.Fatal("the shared token did not follow the choice")
		}
		current, err := first.Plans.Get(t.Context(), sidecar.PlanIdGrok)
		if err != nil {
			t.Fatal(err)
		}
		pin := current.Connection.Exit
		if choice == "auto:ca" && (pin == nil || pin.ClientId != id) || choice == "exit:home" && pin != nil {
			t.Fatalf("incorrect pin after choosing %s", choice)
		}
	}
}

// The ways out one device's plan calls took. An automatic one is a new exit each time, unless the login names its own.
type testPlanWays struct {
	taken []*sidecar.ServiceEgressDialArgs
	exits []sidecar.Id
}

// See sidecar.ServiceEgressDialer.
func (self *testPlanWays) Session(_ context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	window := &testPlanWindow{}
	if args.Egress == sidecar.AclComputeEgressAuto {
		window.exit = sidecar.NewId()
		if args.ClientId != nil {
			window.exit = *args.ClientId
		}
	}
	self.taken, self.exits = append(self.taken, args), append(self.exits, window.exit)
	return window, nil
}

// A window that resolves no name, so nothing leaves by it.
type testPlanWindow struct {
	sidecar.ServiceEgressDialSession
	exit sidecar.Id
}

// See sidecar.ServiceEgressDialSession.
func (self *testPlanWindow) Exit() (sidecar.Id, string) { return self.exit, "ca" }

// See sidecar.ServiceEgressDialSession.
func (self *testPlanWindow) Resolve(context.Context, string) ([]netip.Addr, error) {
	return nil, sidecar.ErrServiceEgressUnavailable
}

// See sidecar.ServiceEgressDialSession.
func (self *testPlanWindow) Close() error { return nil }

// With nothing chosen a laptop's plan calls leave by its own address and ur.io's by URnetwork (§30.8). Calling side by
// side, neither changes the login under the other, and ur.io keeps one exit.
func TestModelEgressPlanPageAndDeviceShareALogin(t *testing.T) {
	fixture := newTestPlanFixture(t)
	laptop, page := fixture.device(nil), fixture.device(nil)
	login := fixture.signIn(laptop, testPlanHostIdA)
	page.Device.Sync(login.RepoId)
	laptop.Device.Sync(login.RepoId)
	laptopWays, pageWays := &testPlanWays{}, &testPlanWays{}
	laptop.LeaveForTest(sidecar.ModelEgressDevice, false, laptopWays)
	page.LeaveForTest(sidecar.ModelEgressDevice, true, pageWays)
	ready := func(device *sidecar.PlanDeviceForTest, want sidecar.ModelEgress) *http.Client {
		t.Helper()
		access, err := device.Renewal.PlanToken(t.Context(), sidecar.PlanIdGrok)
		if err != nil {
			t.Fatal(err)
		}
		access.Clear()
		if access.Egress != want {
			t.Fatalf("a call leaves by %s, want %s", access.Egress, want)
		}
		client, err := device.ClientForTest(t.Context(), sidecar.PlanIdGrok, access.Egress)
		if err != nil {
			t.Fatalf("a call by %s: %v", want, err)
		}
		return client
	}
	var version uint64
	const rounds = 3
	for round := range rounds {
		for _, client := range []*http.Client{ready(laptop, sidecar.ModelEgressDevice), ready(page, sidecar.ModelEgressAuto)} {
			if _, err := client.Get(fixture.issuer.TokenEndpoint()); !errors.Is(err, sidecar.ErrPlanRefused) {
				t.Fatalf("a window that resolves nothing: %v", err)
			}
		}
		kept, err := laptop.Plans.Get(t.Context(), sidecar.PlanIdGrok)
		if err != nil {
			t.Fatal(err)
		}
		if exit := kept.Connection.Exit; kept.Connection.Plan.Egress != sidecar.ModelEgressDevice || exit == nil || exit.ClientId != pageWays.exits[0] {
			t.Fatalf("round %d left the login by %s with the exit %+v", round, kept.Connection.Plan.Egress, exit)
		}
		if round == 0 {
			version = kept.Version
		} else if kept.Version != version {
			t.Fatalf("round %d wrote the login again", round)
		}
	}
	if len(laptopWays.taken) != rounds || len(pageWays.taken) != rounds {
		t.Fatalf("the laptop opened %d windows and the page %d", len(laptopWays.taken), len(pageWays.taken))
	}
	for i := range rounds {
		if laptopWays.taken[i].Egress != sidecar.AclComputeEgressDirect || pageWays.taken[i].Egress != sidecar.AclComputeEgressAuto || pageWays.exits[i] != pageWays.exits[0] {
			t.Fatalf("round %d left by %+v and %+v", i, laptopWays.taken[i], pageWays.taken[i])
		}
	}
}

// Recovery after a crash before the note still claims the old attempt
// exactly once when the person selected a different exit meanwhile.
func TestModelEgressPlanChangesBeforeRenewalRecovery(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	fixture.world.Advance(6 * time.Hour)
	desktop.Device.Notes.FailNoteWrites(1)
	if result := testPlanToken(t.Context(), desktop); result.err == nil || fixture.world.Connection(entry.RepoId).Refresh == nil {
		t.Fatal("attempt missing")
	}
	desktop.Restart()
	desktop.SetModelChoiceForTest("auto:ca")
	result := testPlanToken(t.Context(), desktop)
	connection := fixture.world.Connection(entry.RepoId)
	if result.err != nil || !result.fresh || fixture.transport.Renewals() != 1 || connection.Refresh != nil || connection.Plan.Egress != "auto:ca" {
		t.Fatalf("recovery after changing exit: %v", result.err)
	}
}

// A person who stops an answer while its call is renewing the login is let go at once, and stays signed in: the company
// takes a renewal token once, so the renewal goes on without the call and its token serves the next one.
func TestPlanCanceledCallKeepsItsRenewal(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	fixture.world.Advance(6 * time.Hour)
	held, release := fixture.transport.HoldNext()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	results := make(chan testPlanAccess, 1)
	go func() { results <- testPlanToken(ctx, desktop) }()
	<-held
	cancel()
	if result := <-results; !errors.Is(result.err, context.Canceled) {
		t.Fatalf("the stopped call: %v", result.err)
	}
	close(release)
	result := testPlanToken(t.Context(), desktop)
	if result.err != nil || result.fresh || !fixture.issuer.CheckAccessToken(string(result.token)) || fixture.transport.Renewals() != 1 {
		t.Fatalf("the call after the stopped one: %v, %d renewals", result.err, fixture.transport.Renewals())
	}
	connection := fixture.world.Connection(entry.RepoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil || connection.Tokens[0].Generation != 2 {
		t.Fatalf("the login after a stopped call: %s, generation %d", connection.State, connection.Tokens[0].Generation)
	}
}

// The login's repo does not take a renewal's answer at first. The company has ended the token before it, so the device
// writes the answer again instead of dropping it and signing the person out.
func TestPlanRenewalAnswerWrittenAgain(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop, laptop := fixture.device(nil), fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	laptop.Device.Sync(entry.RepoId)
	desktop.Device.Sync(entry.RepoId)
	fixture.world.Advance(6 * time.Hour)
	held, release := fixture.transport.HoldNext()
	results := make(chan testPlanAccess, 1)
	go func() { results <- testPlanToken(t.Context(), desktop) }()
	<-held
	// another device's write lands before each of this device's, once more than one write is tried again
	var lost atomic.Int64
	fixture.world.HoldWrites(func(repoId sidecar.Id, writer sidecar.Id) {
		if repoId != entry.RepoId || writer != desktop.Device.Id || lost.Add(1) > int64(sidecar.DefaultOauthSettings().ConnectionWriteRetryCount)+1 {
			return
		}
		if _, err := laptop.Plans.Update(t.Context(), repoId, func(connection *sidecar.Connection) (*sidecar.Connection, error) {
			connection.Plan.WaitAtLimit = !connection.Plan.WaitAtLimit
			return connection, nil
		}); err != nil {
			t.Error(err)
		}
	})
	waits := fixture.world.WaitCount()
	close(release)
	interval := sidecar.DefaultOauthSettings().StrictAttemptPollInterval
	for due, set := fixture.world.WaitDue(waits, interval); !due; due, set = fixture.world.WaitDue(waits, interval) {
		select {
		case <-set:
		case result := <-results:
			t.Fatalf("the answer was dropped: %v", result.err)
		}
	}
	fixture.world.Advance(interval)
	if result := <-results; result.err != nil || !result.fresh || !fixture.issuer.CheckAccessToken(string(result.token)) {
		t.Fatalf("the call whose answer was not taken at first: %v", result.err)
	}
	connection := fixture.world.Connection(entry.RepoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil || connection.Tokens[0].Generation != 2 || fixture.transport.Renewals() != 1 {
		t.Fatalf("the login: %s, generation %d after %d renewals", connection.State, connection.Tokens[0].Generation, fixture.transport.Renewals())
	}
}

// A way out that finds the company's address and reaches nothing there.
type testPlanDeadWays struct{}

// See sidecar.ServiceEgressDialer.
func (self *testPlanDeadWays) Session(context.Context, *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	return &testPlanDeadWindow{}, nil
}

// The window of testPlanDeadWays.
type testPlanDeadWindow struct{ testPlanWindow }

// See sidecar.ServiceEgressDialSession.
func (self *testPlanDeadWindow) Resolve(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

// See sidecar.ServiceEgressDialSession.
func (self *testPlanDeadWindow) DialPinned(context.Context, string, uint16, []netip.Addr) (net.Conn, error) {
	return nil, errors.New("test: the network is unreachable")
}

// A network that reaches no company costs the person nothing: the renewal token never left, so the login stands and the
// first call after the network is back renews it.
func TestPlanRenewalNeverSentKeepsTheLogin(t *testing.T) {
	fixture := newTestPlanFixture(t)
	desktop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	fixture.world.Advance(6 * time.Hour)
	desktop.LeaveForTest(sidecar.ModelEgressDevice, false, &testPlanDeadWays{})
	if result := testPlanToken(t.Context(), desktop); testPlanRefusalCode(result.err) != sidecar.PlanCodeUnreachable {
		t.Fatalf("a renewal that never left: %v", result.err)
	}
	if connection := fixture.world.Connection(entry.RepoId); connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil {
		t.Fatalf("the login after a renewal that never left: %s %s", connection.State, connection.Reason)
	}
	desktop.Restart()
	if result := testPlanToken(t.Context(), desktop); result.err != nil || !result.fresh || fixture.transport.Renewals() != 1 {
		t.Fatalf("the call after the network came back: %v, %d renewals", result.err, fixture.transport.Renewals())
	}
}

// A device that loses its network during a renewal loses the store with the company, so nobody hears that the renewal never
// left, and another device gives the login up. Back on the network the device puts the login back at its next call, the
// token presented once: nobody signs in again.
func TestPlanRenewalThatNeverLeftIsPutBackOnceOnline(t *testing.T) {
	fixture := newTestPlanFixture(t)
	settings := sidecar.DefaultOauthSettings()
	// the held request outlasts the test's moves of the clock
	settings.TokenRequestTimeout = 2 * time.Hour
	desktop := fixture.device(&sidecar.ConnectDeviceArgsForTest{Settings: settings})
	laptop := fixture.device(nil)
	entry := fixture.signIn(desktop, testPlanHostIdA)
	laptop.Device.Sync(entry.RepoId)
	desktop.Device.Sync(entry.RepoId)
	fixture.world.Advance(6 * time.Hour)
	ctx := t.Context()
	held, release := fixture.transport.HoldNext()
	results := make(chan testPlanAccess, 1)
	go func() { results <- testPlanToken(ctx, desktop) }()
	<-held
	desktop.Device.FailWrites(errors.New("no network"))
	fixture.transport.SetDown(true)
	close(release)
	if result := <-results; testPlanRefusalCode(result.err) != sidecar.PlanCodeUnreachable {
		t.Fatalf("the renewal that never left: %v", result.err)
	}
	fixture.world.Advance(31 * time.Second)
	if result := testPlanToken(ctx, laptop); testPlanRefusalCode(result.err) != sidecar.PlanCodeSignInRequired {
		t.Fatalf("the laptop past 30 s: %v", result.err)
	}
	// still no store: not yet, and never that the person must sign in again
	if result := testPlanToken(ctx, desktop); testPlanRefusalCode(result.err) != sidecar.PlanCodeUnreachable {
		t.Errorf("the desktop with no store: %v", result.err)
	}
	desktop.Device.FailWrites(nil)
	fixture.transport.SetDown(false)
	if result := testPlanToken(ctx, desktop); result.err != nil || !result.fresh {
		t.Fatalf("the desktop back on the network: %v", result.err)
	}
	connection := fixture.world.Connection(entry.RepoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Reason != "" || connection.Refresh != nil || connection.Tokens[0].Generation != 2 {
		t.Errorf("the login: %s %s %+v generation %d", connection.State, connection.Reason, connection.Refresh, connection.Tokens[0].Generation)
	}
	if result := testPlanToken(ctx, laptop); result.err != nil {
		t.Errorf("the laptop after it: %v", result.err)
	}
}
