//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !ios_extension && !sidecar_http && !sidecar_page

// A desktop app's sign-in to Google Cloud through ur daemon (§11.3; DESIGN-UI CL2; decided 2026-12-23): cloud.sign_in
// over the daemon's own socket, on sidecartest.FakeGcp. The daemon takes the redirect on its loopback and keeps the
// token; its caller gets the page to open, the projects, and the end.

package sidecar_test

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The first path's world hosted by a real daemon, with the fake cloud behind it.
type testDaemonCloud struct {
	t            *testing.T
	fake         *sidecartest.FakeGcp
	world        *sidecar.CloudGcpDaemonWorldForTest
	daemon       *sidecar.ConnectDaemonForTest
	underHarness atomic.Bool
}

func newTestDaemonCloud(t *testing.T, clientId string) *testDaemonCloud {
	t.Helper()
	clock := &testCloudGcpLateClock{}
	self := &testDaemonCloud{t: t, fake: sidecartest.NewFakeGcp(&sidecartest.FakeGcpArgs{
		Project: testCloudGcpProject, ProjectNumber: testCloudGcpProjectNumber, OauthClientId: testCloudGcpClientId, Clock: clock,
	})}
	gcp := sidecar.DefaultCloudGcpSettings()
	gcp.OauthClientId, gcp.OauthIssuer = clientId, sidecartest.FakeGcpOauthIssuer
	// a build that names an image, so that a sign-in client is all it may lack
	gcp.KindImages = map[string]string{sidecar.CloudKindIndexer: "projects/synthetic/global/images/family/ur-indexer"}
	// no app callback: the device's loopback takes the redirect, as ur's adapter has it
	self.world = sidecar.NewCloudGcpDaemonWorldForTest(t, gcp, self.fake.EndpointUrls(), self.fake.Transport(), self.fake.MtlsTransport, "")
	clock.clock = self.world.Clock()
	self.daemon = self.world.Daemon(t, func() bool { return self.underHarness.Load() })
	return self
}

// One sign-in a test's app asked, whose page and end it waits for.
type testDaemonCloudSignIn struct {
	t     *testing.T
	pages chan string
	ended chan error
	raw   json.RawMessage
}

func (self *testDaemonCloud) params() *sidecar.DaemonCloudSignInParams {
	memberId := self.world.MemberId()
	return &sidecar.DaemonCloudSignInParams{Cloud: sidecar.CloudGcp, ExpectedMemberId: &memberId}
}

func (self *testDaemonCloud) signIn(client *sidecar.DaemonClient, params *sidecar.DaemonCloudSignInParams, confirmed bool) *testDaemonCloudSignIn {
	self.t.Helper()
	signIn := &testDaemonCloudSignIn{t: self.t, pages: make(chan string, 4), ended: make(chan error, 1)}
	ctx := testConnectContext(self.t)
	go func() {
		signIn.ended <- client.CallNotified(ctx, sidecar.DaemonMethodCloudSignIn, params, confirmed, &signIn.raw, func(method string, params json.RawMessage) {
			page := &sidecar.DaemonCloudSignInPage{}
			if method == sidecar.DaemonNotifyCloudSignInPage && json.Unmarshal(params, page) == nil {
				signIn.pages <- page.Url
			}
		})
	}()
	return signIn
}

func (self *testDaemonCloudSignIn) page() string {
	self.t.Helper()
	select {
	case page := <-self.pages:
		return page
	case err := <-self.ended:
		self.t.Fatalf("the sign-in ended before its page: %s %v", self.raw, err)
	}
	return ""
}

func (self *testDaemonCloudSignIn) end() error {
	self.t.Helper()
	select {
	case err := <-self.ended:
		return err
	case <-time.After(sidecar.ScaledForTest(time.Minute)):
		self.t.Fatal("the sign-in did not end")
	}
	return nil
}

// The projects it answered.
func (self *testDaemonCloudSignIn) signedIn() *sidecar.DaemonCloudSignedIn {
	self.t.Helper()
	signedIn := &sidecar.DaemonCloudSignedIn{}
	if err := self.end(); err != nil || json.Unmarshal(self.raw, signedIn) != nil {
		self.t.Fatalf("the sign-in ended %s %v", self.raw, err)
	}
	if signedIn.SignInId == (sidecar.Id{}) || len(signedIn.Projects) != 1 || signedIn.Projects[0].Id != testCloudGcpProject {
		self.t.Fatalf("the projects: %s", self.raw)
	}
	return signedIn
}

// Follows redirect as the person's browser does.
func (self *testDaemonCloud) browse(redirect string, err error) {
	self.t.Helper()
	if err != nil {
		self.t.Fatal(err)
	}
	response, err := http.Get(redirect)
	if err != nil {
		self.t.Fatal(err)
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, response.Body); err != nil || response.StatusCode != http.StatusOK {
		self.t.Fatalf("the redirect: %s %v", response.Status, err)
	}
}

// Fails the test unless nothing listens at the return address of page.
func (self *testDaemonCloud) requirePortClosed(page string) {
	self.t.Helper()
	asked, err := url.Parse(page)
	if err != nil {
		self.t.Fatal(err)
	}
	back, err := url.Parse(asked.Query().Get("redirect_uri"))
	if err != nil || !strings.HasPrefix(back.Host, "127.0.0.1:") {
		self.t.Fatalf("the return address %v: %v", back, err)
	}
	if connection, err := net.Dial("tcp4", back.Host); err == nil {
		connection.Close()
		self.t.Fatal("the sign-in's port still answers")
	}
}

// Waits until the device holds no sign-in: no port and no token of one.
func (self *testDaemonCloud) awaitNoneOpen() {
	self.t.Helper()
	ctx := testConnectContext(self.t)
	for {
		wizard, adapter := self.world.OpenSignIns()
		if wizard == 0 && adapter == 0 {
			return
		}
		select {
		case <-ctx.Done():
			self.t.Fatalf("%d sign-ins and %d of the adapter's still stand", wizard, adapter)
		default:
			runtime.Gosched()
		}
	}
}

func testCloudPick(signInId sidecar.Id) *sidecar.DaemonCloudSignInEndParams {
	return &sidecar.DaemonCloudSignInEndParams{SignInId: signInId, Answer: `{"project":"` + testCloudGcpProject + `"}`}
}

// The person signs in from an app and picks a project: the app gets the page on the cloud's own host, then the projects,
// and never the code, the verifier or the token. The pick is the asking connection's alone.
func TestDaemonCloudSignInListsProjectsAndPicksOne(t *testing.T) {
	cloud := newTestDaemonCloud(t, testCloudGcpClientId)
	client := cloud.daemon.Dial(sidecar.DaemonModeControl, "")
	signIn := cloud.signIn(client, cloud.params(), true)
	page := signIn.page()
	if !strings.HasPrefix(page, "https://accounts.gcp.example/o/oauth2/v2/auth?") {
		t.Fatalf("the page: %s", page)
	}
	cloud.browse(cloud.fake.Approve(page))
	signedIn := signIn.signedIn()
	cloud.requirePortClosed(page)
	for _, token := range cloud.fake.IssuedTokens() {
		if token != "" && strings.Contains(string(signIn.raw), token) {
			t.Error("the answer holds the token")
		}
	}

	other := cloud.daemon.Dial(sidecar.DaemonModeControl, "")
	if err := other.Call(t.Context(), sidecar.DaemonMethodCloudSignInEnd, testCloudPick(signedIn.SignInId), false, nil); testCloudGcpRpcCode(err) != sidecar.CloudCodeSignIn {
		t.Errorf("another connection's pick: %v", err)
	}
	projects := &sidecar.DaemonCloudProjectsParams{SignInId: signedIn.SignInId}
	if err := other.Call(t.Context(), sidecar.DaemonMethodCloudProjects, projects, false, nil); testCloudGcpRpcCode(err) != sidecar.CloudCodeSignIn {
		t.Errorf("another connection's list: %v", err)
	}
	if err := client.Call(t.Context(), sidecar.DaemonMethodCloudProjects, projects, false, nil); err != nil {
		t.Errorf("its own connection's list: %v", err)
	}
	credential := &sidecar.CloudCredential{}
	if err := client.Call(t.Context(), sidecar.DaemonMethodCloudSignInEnd, testCloudPick(signedIn.SignInId), false, credential); err != nil || credential.Account != testCloudGcpProject {
		t.Fatalf("the pick: %+v, %v", credential, err)
	}
	cloud.awaitNoneOpen()
	if err := client.Call(t.Context(), sidecar.DaemonMethodCloudSignInEnd, testCloudPick(signedIn.SignInId), false, nil); testCloudGcpRpcCode(err) != sidecar.CloudCodeSignIn {
		t.Errorf("a second pick: %v", err)
	}
}

// Everyone but the person's own app or ur, at their act and as this device's member, is refused before a page is made.
func TestDaemonCloudSignInIsThePersonsAlone(t *testing.T) {
	cloud := newTestDaemonCloud(t, testCloudGcpClientId)
	person := cloud.daemon.Dial(sidecar.DaemonModeControl, "")
	refuse := func(name string, client *sidecar.DaemonClient, params *sidecar.DaemonCloudSignInParams, confirmed bool, want string) {
		t.Helper()
		signIn := cloud.signIn(client, params, confirmed)
		if err := signIn.end(); err == nil || !strings.Contains(err.Error(), want) || len(signIn.pages) != 0 {
			t.Errorf("%s: %v, %d pages, want %q", name, err, len(signIn.pages), want)
		}
	}
	refuse("unconfirmed", person, cloud.params(), false, "-32001")
	refuse("a hook's session", cloud.daemon.Dial(sidecar.DaemonModeHook, ""), cloud.params(), true, "-32001")
	refuse("an agent's session", cloud.daemon.Dial(sidecar.DaemonModeControl, "claude"), cloud.params(), true, sidecar.ErrDaemonCloudSignInPersonOnly.Error())
	cloud.underHarness.Store(true)
	refuse("a harness's process", person, cloud.params(), true, sidecar.ErrDaemonCloudSignInPersonOnly.Error())
	for _, method := range []string{sidecar.DaemonMethodCloudSignInBegin, sidecar.DaemonMethodCloudProjects, sidecar.DaemonMethodCloudSignInEnd} {
		if err := person.Call(t.Context(), method, &sidecar.DaemonCloudStackParams{}, true, nil); err == nil || !strings.Contains(err.Error(), sidecar.ErrDaemonCloudSignInPersonOnly.Error()) {
			t.Errorf("a harness's process on %s: %v", method, err)
		}
	}
	cloud.underHarness.Store(false)
	another := cloud.params()
	*another.ExpectedMemberId = sidecar.NewId()
	refuse("another member's app", person, another, true, sidecar.CloudCodeOtherMember)
	neither := cloud.params()
	neither.Cloud = ""
	refuse("no cloud", person, neither, true, sidecar.CloudCodeInvalid)
	if wizard, adapter := cloud.world.OpenSignIns(); wizard != 0 || adapter != 0 || len(cloud.fake.Calls()) != 0 {
		t.Errorf("a refused sign-in left %d and %d open, %d calls", wizard, adapter, len(cloud.fake.Calls()))
	}
}

// A release that names no sign-in client doesn't offer the cloud, and a sign-in that is asked all the same is refused.
func TestDaemonCloudOffersNoSignInWithoutAClient(t *testing.T) {
	for _, clientId := range []string{"", testCloudGcpClientId} {
		cloud := newTestDaemonCloud(t, clientId)
		client := cloud.daemon.Dial(sidecar.DaemonModeControl, "")
		offers := []*sidecar.CloudOffer{}
		if err := client.Call(t.Context(), sidecar.DaemonMethodCloudClouds, &sidecar.DaemonCloudStackParams{}, false, &offers); err != nil ||
			(len(offers) == 1 && offers[0].SignIn) != (clientId != "") || clientId == "" && len(offers) != 0 {
			t.Errorf("the offers with client %q: %+v, %v", clientId, offers, err)
		}
		if clientId != "" {
			continue
		}
		if err := cloud.signIn(client, cloud.params(), true).end(); testCloudGcpRpcCode(err) != sidecar.CloudCodeNotOffered {
			t.Errorf("with no client: %v", err)
		}
	}
}

// Each way a sign-in ends without a project says why, closes its port and leaves nothing on the device.
func TestDaemonCloudSignInEndings(t *testing.T) {
	cloud := newTestDaemonCloud(t, testCloudGcpClientId)
	client := cloud.daemon.Dial(sidecar.DaemonModeControl, "")

	declined := cloud.signIn(client, cloud.params(), true)
	page := declined.page()
	cloud.browse(cloud.fake.Deny(page))
	if err := declined.end(); testCloudGcpRpcCode(err) != sidecar.CloudCodeSignIn {
		t.Errorf("declined: %v", err)
	}
	cloud.requirePortClosed(page)
	cloud.awaitNoneOpen()

	first := cloud.signIn(client, cloud.params(), true)
	firstPage := first.page()
	second := cloud.daemon.Dial(sidecar.DaemonModeControl, "")
	replacing := cloud.signIn(second, cloud.params(), true)
	secondPage := replacing.page()
	if err := first.end(); testCloudGcpRpcCode(err) != sidecar.CloudCodeReplaced {
		t.Errorf("replaced: %v", err)
	}
	cloud.requirePortClosed(firstPage)
	cloud.browse(cloud.fake.Approve(secondPage))
	replacing.signedIn()
	// the app closes with the projects shown: the token it could still have used goes with it
	second.Close()
	cloud.awaitNoneOpen()

	leaving := cloud.daemon.Dial(sidecar.DaemonModeControl, "")
	left := cloud.signIn(leaving, cloud.params(), true)
	leftPage := left.page()
	leaving.Close()
	cloud.awaitNoneOpen()
	cloud.requirePortClosed(leftPage)

	// nothing of the ones that ended stands in a new one's way
	again := cloud.signIn(client, cloud.params(), true)
	cloud.browse(cloud.fake.Approve(again.page()))
	again.signedIn()
}

// A sign-in that nobody answers ends at its limit, and its port with it.
func TestCloudGcpLoopbackClosesAtTheLimit(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	adapter, err := sidecar.NewCloudGcpAdapter(&sidecar.CloudGcpAdapterArgs{
		Keyring: device.keyring, Credentials: device.credentials,
		SidecarId:     func() (sidecar.Id, error) { return device.sidecarId, nil },
		Clock:         world.clock,
		HttpClient:    &http.Client{Transport: world.fake.Transport()},
		MtlsTransport: world.fake.MtlsTransport,
		Settings:      world.cloudSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	start, err := adapter.BeginSignIn(t.Context(), &sidecar.CloudSignInBeginArgs{Cloud: sidecar.CloudGcp})
	if err != nil {
		t.Fatal(err)
	}
	sidecar.HoldCloudSignInForTest(start, sidecar.Id{}, world.clock.Now().Add(sidecar.DefaultOauthSettings().FlowLifetime))
	world.clock.Advance(sidecar.DefaultOauthSettings().FlowLifetime)
	if _, err := adapter.SignInProjects(t.Context(), start, ""); sidecar.CloudErrorCode(err) != sidecar.CloudCodeSignIn {
		t.Errorf("past its limit: %v", err)
	}
	(&testDaemonCloud{t: t}).requirePortClosed(start.Url)
}
