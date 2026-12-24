//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// A plan's sign-in through ur daemon (DESIGN-COMPUTE §30.5): plan.replace over the daemon's own socket, on a member's
// desktop that has the login already, since a first sign-in also reads the member's choice of exit, which the fixture has
// none of. Both begin, show and end a page by the same calls.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// One plan sign-in a test's app asked, whose page and end it waits for.
type testDaemonPlan struct {
	t     *testing.T
	pages chan *sidecar.PlanPresentation
	ended chan error
}

func startTestDaemonPlan(t *testing.T, client *sidecar.DaemonClient, params *sidecar.DaemonPlanParams) *testDaemonPlan {
	t.Helper()
	self := &testDaemonPlan{t: t, pages: make(chan *sidecar.PlanPresentation, 4), ended: make(chan error, 1)}
	ctx := testConnectContext(t)
	go func() {
		self.ended <- client.CallNotified(ctx, sidecar.DaemonMethodPlanReplace, params, true, &struct{}{}, func(method string, params json.RawMessage) {
			page := &sidecar.PlanPresentation{}
			if method == sidecar.DaemonNotifyPlanSignin && json.Unmarshal(params, page) == nil {
				self.pages <- page
			}
		})
	}()
	return self
}

// The company's page, as the connection tests' helpers read one.
func (self *testDaemonPlan) page() *sidecar.DaemonConnectionBrowser {
	self.t.Helper()
	select {
	case page := <-self.pages:
		return &sidecar.DaemonConnectionBrowser{Url: page.Url, RedirectUri: page.RedirectUri, ExpiresAtMs: page.ExpiresAtMs}
	case err := <-self.ended:
		self.t.Fatalf("the sign-in ended before its page: %v", err)
	}
	return nil
}

// Fails the test unless it ended with want, nil for a login saved.
func (self *testDaemonPlan) endedWith(want error) {
	self.t.Helper()
	select {
	case err := <-self.ended:
		if want == nil && err != nil || want != nil && (err == nil || !strings.Contains(err.Error(), want.Error())) {
			self.t.Fatalf("the sign-in ended %v, want %v", err, want)
		}
	case <-time.After(sidecar.ScaledForTest(time.Minute)):
		self.t.Fatal("the sign-in did not end")
	}
}

func TestDaemonPlanSignInIsItsPersonsAlone(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.connect()
	daemon := fixture.deviceA.Daemon(t, fixture.end)
	member, other := fixture.world.Member, sidecar.NewId()
	paramsOf := func(memberId sidecar.Id) *sidecar.DaemonPlanParams {
		return &sidecar.DaemonPlanParams{Id: sidecar.PlanIdChatGpt, ExpectedMemberId: &memberId}
	}
	count := len(fixture.browser.Requests())
	startTestDaemonPlan(t, daemon.Dial(sidecar.DaemonModeControl, ""), paramsOf(other)).endedWith(sidecar.ErrSidecarOtherMember)
	startTestDaemonPlan(t, daemon.Dial(sidecar.DaemonModeControl, "coder"), paramsOf(member)).endedWith(sidecar.ErrPlanSigninRefused)
	if requests := len(fixture.browser.Requests()); requests != count {
		t.Fatalf("%d requests reached the company", requests-count)
	}

	// a second sign-in ends the first and closes its port, and is the one that connects
	first := startTestDaemonPlan(t, daemon.Dial(sidecar.DaemonModeControl, ""), paramsOf(member))
	firstPage := first.page()
	second := startTestDaemonPlan(t, daemon.Dial(sidecar.DaemonModeControl, ""), paramsOf(member))
	page := second.page()
	first.endedWith(sidecar.ErrConnectReplaced)
	requireTestPortClosed(t, firstPage)
	redirect, err := fixture.browser.SignIn(testConnectContext(t), page.Url, &computetest.FakeOauthConsent{User: testPlanPerson})
	if err != nil || redirect.Code == "" {
		t.Fatalf("the person's browser: %v", err)
	}
	request, err := http.NewRequestWithContext(testConnectContext(t), http.MethodGet, redirect.Url, nil)
	if err != nil || !strings.HasPrefix(redirect.Url, page.RedirectUri+"?") {
		t.Fatalf("the redirect goes to %s: %v", redirect.Url, err)
	}
	browser := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	response, err := browser.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	second.endedWith(nil)
	requireTestPortClosed(t, page)
	entry, err := fixture.deviceA.Plans.Get(t.Context(), sidecar.PlanIdChatGpt)
	if err != nil || entry.Connection.State != sidecar.ConnectionStateActive {
		t.Fatalf("the login after it: %v %v", entry, err)
	}
}

// Leaving while the login is written leaves a whole one, and leaving once the standing login is being ended still saves
// the one that takes its place: a person is never left with half a login, or with none.
func TestPlanSaveIsNeverHalf(t *testing.T) {
	fixture := newTestSigninWorld(t)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	flow := fixture.begin(fixture.signin)
	redirect := fixture.authorize(flow, nil)
	fixture.world.HoldWrites(func(repoId sidecar.Id, writer sidecar.Id) { leave() })
	result, err := flow.Complete(ctx, redirect)
	fixture.world.HoldWrites(nil)
	if err != nil || ctx.Err() == nil {
		t.Fatalf("a login whose person left as it was written: %v", err)
	}
	if repos := fixture.world.Repos(); len(repos) != 1 || !repos[result.Entry.RepoId] {
		t.Fatalf("after the save: %v", repos)
	}

	fixture.route.person = testPlanSecondPerson
	flow = fixture.begin(fixture.signin)
	var asks *sidecar.PlanSecondAccountError
	if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); !errors.As(err, &asks) {
		t.Fatal(err)
	}
	ctx, leave = context.WithCancel(t.Context())
	fixture.route.beforeRevoke = leave
	replaced, err := flow.ConfirmReplace(ctx, sidecar.SidecarActConfirmed)
	if err != nil || ctx.Err() == nil || replaced.How != sidecar.PlanSigninReplaced {
		t.Fatalf("a replacement whose person left as the old login was ended: %v", err)
	}
	repos := fixture.world.Repos()
	if len(repos) != 1 || !repos[replaced.Entry.RepoId] {
		t.Fatalf("after the replacement: %v", repos)
	}
	if account := replaced.Entry.Connection.Account.Name; account != asks.New {
		t.Fatalf("the login that stands is %s", account)
	}
}
