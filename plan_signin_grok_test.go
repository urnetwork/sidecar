//go:build !ios_extension && !sidecar_http && !js

// Device-code sign-in with the fixture's issuer and a clock that advances only at a scripted poll.
package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The person saw the notice and continued.
func testPlanCodeArgs() *sidecar.PlanSigninArgs {
	return &sidecar.PlanSigninArgs{Origin: sidecar.SidecarActConfirmed, PlanId: sidecar.PlanIdGrok, NoticeAccepted: true}
}

// The device's code and the person's separate browser response.
func (self *testSigninWorld) code(decision string) *sidecar.PlanSigninDeviceCode {
	self.t.Helper()
	self.clock.polling = true
	flow, err := self.signin.BeginDeviceCode(self.t.Context(), testPlanCodeArgs())
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(flow.Close)
	if decision != "" {
		self.decide(flow, decision)
	}
	return flow
}

// The person types the code at the company's page and decides.
func (self *testSigninWorld) decide(flow *sidecar.PlanSigninDeviceCode, decision string) {
	self.t.Helper()
	status := self.post(flow.VerificationUri(), url.Values{"user_code": {flow.UserCode()}, "person": {testPlanPerson}, "decision": {decision}}, nil)
	if status != http.StatusNoContent {
		self.t.Fatal(status)
	}
}

// The warning must be shown even before the plan's disclosure.
func TestGrokNoticeBeforeAnyRequest(t *testing.T) {
	fixture := newTestSigninWorld(t)
	args := testPlanCodeArgs()
	args.NoticeAccepted = false
	var notice *sidecar.PlanNoticeRequiredError
	_, err := fixture.signin.BeginDeviceCode(t.Context(), args)
	if !errors.As(err, &notice) || notice.Text != sidecar.PlanGrokNotice || len(fixture.issuer.Requests()) != 0 || fixture.world.Disclosures().CheckCount() != 0 {
		t.Fatal(err)
	}
}

// The referrer accompanies every request from the application. The person's browser is independent.
func TestGrokEachRequestNamesUrnetwork(t *testing.T) {
	fixture := newTestSigninWorld(t)
	flow := fixture.code("approve")
	if _, err := flow.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, request := range fixture.issuer.Requests() {
		if "https://"+request.Host+request.Path == flow.VerificationUri() {
			continue
		}
		count++
		if request.Header.Get("Referer") != "urnetwork-test" {
			t.Fatalf("missing referrer at %s", request.Path)
		}
	}
	// the metadata, the code, one poll and the signing keys
	if count != 4 {
		t.Fatalf("saw %d application requests", count)
	}
}

// The person types the code a while after it was shown: the polls until then are their time, and none of the work the daemon
// and its caller bound (DESIGN.md §5.8).
func TestGrokCodeWaitsForItsPersonPastTheRequestTimeout(t *testing.T) {
	fixture := newTestSigninWorld(t)
	flow := fixture.code("")
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	timeout := sidecar.DefaultSidecarSettings().LocalSettings.RequestTimeout
	ctx, cancel := sidecar.WithRequestTimeout(t.Context(), clock, timeout)
	defer cancel()
	var taken time.Duration
	approved := false
	fixture.clock.waited = func(wait time.Duration) {
		clock.Advance(wait)
		if taken += wait; 2*timeout <= taken && !approved {
			approved = true
			fixture.decide(flow, "approve")
		}
	}
	result, err := flow.Wait(ctx)
	if err != nil || !approved || result == nil || result.How != sidecar.PlanSigninNew {
		t.Fatalf("a code typed after %s, %s into its sign-in: %+v, %v", 2*timeout, taken, result, err)
	}
	// what the request does after the person answered is its own work again
	clock.Advance(timeout)
	if err := ctx.Err(); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the request goes on past its timeout after the wait: %v", err)
	}
}

// No poll after expiry and no saved login, even if the company would keep waiting.
func TestGrokCodeLapses(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.settings.DeviceCodeWaitMax = 12 * time.Second
	flow := fixture.code("")
	if _, err := flow.Wait(t.Context()); !errors.Is(err, sidecar.ErrPlanSigninLapsed) || !fixture.clock.Now().Equal(flow.Deadline()) {
		t.Fatal(err)
	}
	if _, err := fixture.deviceA.Plans.Get(t.Context(), sidecar.PlanIdGrok); !errors.Is(err, sidecar.ErrPlanNotConnected) {
		t.Fatal(err)
	}
	if _, err := flow.Wait(t.Context()); !errors.Is(err, sidecar.ErrPlanSigninSpent) {
		t.Fatal(err)
	}
}

// An early poll receives slow_down and the subsequent poll honors the increased interval.
func TestGrokSlowDownObeyed(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.clock.early = true
	if _, err := fixture.code("approve").Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fixture.clock.waits, []time.Duration{5 * time.Second, 10 * time.Second}) {
		t.Fatal(fixture.clock.waits)
	}
}

// A denied request creates no record.
func TestGrokDeniedEndsClean(t *testing.T) {
	fixture := newTestSigninWorld(t)
	if _, err := fixture.code("deny").Wait(t.Context()); !errors.Is(err, sidecar.ErrPlanSigninDenied) {
		t.Fatal(err)
	}
	if _, err := fixture.deviceA.Plans.Get(t.Context(), sidecar.PlanIdGrok); !errors.Is(err, sidecar.ErrPlanNotConnected) {
		t.Fatal(err)
	}
}

// Change the policy's client. The fixture refuses it and no built-in client is tried.
func TestGrokClientFromPolicyOnly(t *testing.T) {
	fixture := newTestSigninWorld(t)
	const otherClient = "synthetic-new-client"
	line := testPlanLine(testPlanIssuerHost(t, fixture.issuer), otherClient, true)
	if err := fixture.definitions.Set(line, testPlanPolicyVersion+1); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.signin.BeginDeviceCode(t.Context(), testPlanCodeArgs()); err == nil {
		t.Fatal("unexpected device code")
	}
	requests := fixture.issuer.Requests()
	if len(requests) != 2 {
		t.Fatal(len(requests))
	}
	form, err := url.ParseQuery(string(requests[1].Body))
	if err != nil || form.Get("client_id") != otherClient {
		t.Fatal("did not use the policy client")
	}
}

// A code works on a device without a browser or a listener.
func TestGrokHeadless(t *testing.T) {
	fixture := newTestSigninWorld(t)
	flow := fixture.code("approve")
	if flow.UserCode() == "" || flow.VerificationUri() == "" || flow.Deadline().Sub(fixture.clock.Now()) != 15*time.Minute {
		t.Fatal("invalid device-code prompt")
	}
	result, err := flow.Wait(t.Context())
	if err != nil || result.Entry.Connection.Plan.Id != sidecar.PlanIdGrok || result.How != sidecar.PlanSigninNew {
		t.Fatal(err)
	}
}
