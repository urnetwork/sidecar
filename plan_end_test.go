//go:build !ios_extension && !sidecar_http && !js

// The real connection lifecycle and the synthetic company's view of the login.
package sidecar_test

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The person's confirmed action.
func testPlanEndArgs() *sidecar.PlanEndArgs {
	return &sidecar.PlanEndArgs{Origin: sidecar.SidecarActConfirmed, PlanId: sidecar.PlanIdChatGpt}
}

// A disconnected login stops serving before revocation. Delete only after the answer.
func TestPlanDisconnectRevokesThenDeletes(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	held, err := fixture.deviceA.Plans.Open(t.Context(), sidecar.PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Clear()
	saw := false
	fixture.route.beforeRevoke = func() {
		saw = true
		if fixture.deviceA.Login(id) == nil || fixture.deviceA.Login(id).State != sidecar.ConnectionStateRemoved {
			t.Error("wrong revocation order")
		}
	}
	result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if err != nil || !saw || !result.Revoked || !result.Deleted || fixture.deviceA.Login(id) != nil || fixture.browser.CheckAccessToken(string(held.AccessToken())) {
		t.Fatal("login still active", err)
	}
}

// Ending the login on one device leaves the person's other devices signed in, each with its own login at the company.
func TestPlanDisconnectEndsThisDeviceAlone(t *testing.T) {
	fixture := newTestSigninWorld(t)
	other := fixture.device(nil)
	signin, _ := other.TestSignin(fixture.settings, fixture.clock, false)
	flow := fixture.begin(signin)
	if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); err != nil {
		t.Fatal(err)
	}
	fixture.connect()
	if _, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs()); err != nil {
		t.Fatal(err)
	}
	if fixture.deviceA.LoginCount() != 0 {
		t.Fatal("the login stayed")
	}
	access, err := other.Renewal.PlanToken(t.Context(), sidecar.PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer access.Clear()
	if !fixture.browser.CheckAccessToken(string(access.AccessToken())) {
		t.Fatal("the other device's login ended with it")
	}
}

// Leaving from the connections entry point includes plans without exposing them as services.
func TestPlanLeaveDisconnectsEachPlan(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.connect()
	if _, err := fixture.code("approve").Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	leave := fixture.deviceA.Device.Lifecycle().Leave()
	plan, err := leave.Plan(t.Context())
	if err != nil || len(plan.Connections) != 0 || len(plan.Plans) != 2 {
		t.Fatal(err)
	}
	ended, err := leave.Leave(t.Context(), &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed})
	if err != nil || len(ended.Plans) != 2 || !ended.Plans[0].Revoked || ended.Plans[1].How != sidecar.PlanEndPage {
		t.Fatal(err)
	}
	for _, result := range ended.Plans {
		if fixture.deviceA.Login(result.RepoId) != nil {
			t.Fatal("login remained after leave")
		}
	}
}

// Removal by another member is not the person's own Leave.
func TestPlanRemovedEndsNothing(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	count := len(fixture.browser.Requests())
	lifecycle := fixture.deviceA.Device.Lifecycle()
	lifecycle.RemoveMember()
	lifecycle.Step(t.Context())
	if fixture.deviceA.Login(id) == nil || count != len(fixture.browser.Requests()) {
		t.Fatal("ended the login on removal")
	}
}

// Manual removal is a page action, never a claimed remote revocation.
func TestPlanGrokOpensRemovalPage(t *testing.T) {
	fixture := newTestSigninWorld(t)
	if _, err := fixture.code("approve").Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	plan, err := fixture.end.Plan(t.Context(), sidecar.PlanIdGrok)
	if err != nil || plan.How != sidecar.PlanEndPage {
		t.Fatal(err)
	}
	count := len(fixture.issuer.Requests())
	ended, err := fixture.end.Disconnect(t.Context(), &sidecar.PlanEndArgs{PlanId: sidecar.PlanIdGrok, Origin: sidecar.SidecarActConfirmed})
	if err != nil || ended.Revoked || ended.How != sidecar.PlanEndPage || !ended.Deleted || count != len(fixture.issuer.Requests()) {
		t.Fatal(err)
	}
}

// A device that never signed in has nothing to end, and ends nothing of another's.
func TestPlanEndWithNoLoginRefuses(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	count := len(fixture.browser.Requests())
	_, other := fixture.device(nil).TestSignin(fixture.settings, fixture.clock, false)
	if _, err := other.Disconnect(t.Context(), testPlanEndArgs()); !errors.Is(err, sidecar.ErrPlanNotConnected) || fixture.deviceA.Login(id) == nil || len(fixture.browser.Requests()) != count {
		t.Fatal(err)
	}
}

// Preserve a failed revocation for the person's retry without allowing more calls.
func TestPlanRevocationFailsKeepsRecord(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	fixture.route.refuseRevocation = true
	result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if !errors.Is(err, sidecar.ErrPlanNotRevoked) || result.Revoked || fixture.deviceA.Login(id) == nil || fixture.deviceA.Login(id).State != sidecar.ConnectionStateRemoved {
		t.Fatal(err)
	}
	fixture.route.refuseRevocation = false
	result, err = fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if err != nil || !result.Revoked || !result.Deleted {
		t.Fatal(err)
	}
}

// A person who goes on though the company could not be told has the login gone from here, said so.
func TestPlanDisconnectAnyway(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	fixture.route.refuseRevocation = true
	args := testPlanEndArgs()
	args.Anyway = true
	if result, err := fixture.end.Disconnect(t.Context(), args); result == nil || result.Revoked || !result.Deleted || fixture.deviceA.Login(id) != nil {
		t.Fatalf("going on without the company: %+v %v", result, err)
	}
}

// A renewal whose answer was lost leaves its attempt with the login: the person can still end the login, and sign in anew.
func TestPlanDisconnectAfterALostRenewal(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	fixture.world.Advance(time.Hour)
	fixture.transport.LoseNext()
	if _, err := fixture.deviceA.Renewal.PlanToken(t.Context(), sidecar.PlanIdChatGpt); testPlanRefusalCode(err) != sidecar.PlanCodeSignInRequired {
		t.Fatalf("a lost renewal: %v", err)
	}
	if login := fixture.deviceA.Login(id); login.Refresh == nil || login.State != sidecar.ConnectionStateRejected {
		t.Fatalf("the login after it: %s", login.State)
	}
	if result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs()); err != nil || !result.Deleted || fixture.deviceA.Login(id) != nil {
		t.Fatalf("ending it: %+v %v", result, err)
	}
	fixture.connect()
}
