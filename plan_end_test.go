//go:build !ios_extension && !sidecar_http && !js

// The real connection lifecycle and the synthetic company's view of the login.
package sidecar_test

import (
	"errors"
	"slices"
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

// A confirmation ends what it showed and nothing else: a plan signed in to since, or a connection made since, refuses the
// Leave before anything ends, and a caller that lists none is held to none.
func TestPlanLeaveRefusesALoginNotShown(t *testing.T) {
	fixture := newTestSigninWorld(t)
	shown := fixture.connect().Entry.RepoId
	leave := fixture.deviceA.Device.Lifecycle().Leave()
	plan, err := leave.Plan(t.Context())
	if err != nil || !slices.Equal(plan.RepoIds(), []sidecar.Id{shown}) || len(plan.LinkRepoIds()) != 0 {
		t.Fatalf("the plan: %+v, %v", plan, err)
	}
	if _, err := fixture.code("approve").Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	requests := len(fixture.browser.Requests())
	for _, listed := range [][]sidecar.Id{plan.RepoIds(), {}} {
		left, err := leave.Leave(t.Context(), &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, RepoIds: listed})
		if !errors.Is(err, sidecar.ErrConnectionDisconnectChanged) || left != nil {
			t.Fatalf("a login the confirmation did not show: %+v, %v", left, err)
		}
	}
	if len(fixture.browser.Requests()) != requests || fixture.deviceA.Login(shown) == nil || fixture.deviceA.Login(shown).State != sidecar.ConnectionStateActive {
		t.Fatal("a refused Leave ended a login")
	}
	if plan, err = leave.Plan(t.Context()); err != nil || len(plan.RepoIds()) != 2 {
		t.Fatalf("the plan shown again: %+v, %v", plan, err)
	}
	left, err := leave.Leave(t.Context(), &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, RepoIds: plan.RepoIds()})
	if err != nil || len(left.Plans) != 2 || fixture.deviceA.Login(shown) != nil {
		t.Fatalf("the Leave of what was shown: %+v, %v", left, err)
	}
}

// A login made while the act was ending others stands, and is named as one the person was not shown.
func TestPlanLeaveEndsNoLoginMadeMeanwhile(t *testing.T) {
	for name, leave := range map[string]func(fixture *testSigninWorld, shown sidecar.Id, signIn func()) ([]*sidecar.PlanEnded, error){
		"the logins' own end": func(fixture *testSigninWorld, shown sidecar.Id, signIn func()) ([]*sidecar.PlanEnded, error) {
			signIn()
			return fixture.end.Leave(t.Context(), sidecar.SidecarActConfirmed, []sidecar.Id{shown}, false)
		},
		"the member's Leave": func(fixture *testSigninWorld, shown sidecar.Id, signIn func()) ([]*sidecar.PlanEnded, error) {
			fixture.deviceA.AfterLeaveCheckForTest(signIn)
			left, err := fixture.deviceA.Device.Lifecycle().Leave().Leave(t.Context(), &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, RepoIds: []sidecar.Id{shown}})
			if left == nil {
				return nil, err
			}
			return left.Plans, err
		},
	} {
		fixture := newTestSigninWorld(t)
		shown := fixture.connect().Entry.RepoId
		var made sidecar.Id
		ended, err := leave(fixture, shown, func() {
			result, err := fixture.code("approve").Wait(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			made = result.Entry.RepoId
		})
		if !errors.Is(err, sidecar.ErrConnectionDisconnectChanged) || len(ended) != 1 || ended[0].RepoId != shown {
			t.Fatalf("%s ended %+v, %v", name, ended, err)
		}
		if fixture.deviceA.Login(shown) != nil || fixture.deviceA.Login(made) == nil || fixture.deviceA.Login(made).State != sidecar.ConnectionStateActive {
			t.Errorf("%s ended a login the person was not shown", name)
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

// Leaves an attempt to renew id's login standing, as a device that stopped in the middle of it does. A lost one is a
// login that is not renewed any more.
func (self *testSigninWorld) abandonRenewal(id sidecar.Id, lost bool) {
	self.t.Helper()
	if _, err := self.deviceA.Plans.Update(self.t.Context(), id, func(connection *sidecar.Connection) (*sidecar.Connection, error) {
		token := connection.Tokens[0]
		connection.Refresh = &sidecar.ConnectionRefresh{AttemptId: make([]byte, sidecar.DefaultOauthSettings().RefreshAttemptIdByteCount),
			SidecarId: self.deviceA.Device.Id, ClientId: token.ClientId, Generation: token.Generation, AtMs: self.world.Clock().Now().UnixMilli()}
		if lost {
			connection.State, connection.Reason = sidecar.ConnectionStateRejected, sidecar.ConnectionReasonRefreshLost
		}
		return connection, nil
	}); err != nil {
		self.t.Fatal(err)
	}
}

// A renewal whose answer was lost asks the person to sign in again, and stops them from neither disconnecting nor leaving.
func TestPlanEndsAfterALostRenewal(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	fixture.abandonRenewal(id, true)
	result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if err != nil || !result.Revoked || !result.Deleted || fixture.deviceA.Login(id) != nil {
		t.Fatalf("a login whose renewal was lost stays: %+v, %v", result, err)
	}
	id = fixture.connect().Entry.RepoId
	fixture.abandonRenewal(id, true)
	left, err := fixture.deviceA.Device.Lifecycle().Leave().Leave(t.Context(), &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed})
	if err != nil || len(left.Plans) != 1 || fixture.deviceA.Login(id) != nil {
		t.Fatalf("a lost renewal stops the person from leaving: %+v, %v", left, err)
	}
}

// While a call of the device renews the login nothing ends it, and nothing is asked of the company, since the new token is
// that call's alone. A device that stopped in the middle holds the person up for the attempt's wait and no longer.
func TestPlanEndWaitsForARenewalInFlightOnly(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	fixture.abandonRenewal(id, false)
	requests := len(fixture.browser.Requests())
	if _, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs()); !errors.Is(err, sidecar.ErrConnectionDisconnectChanged) {
		t.Fatalf("a login being renewed was disconnected: %v", err)
	}
	if asked := len(fixture.browser.Requests()) - requests; asked != 0 || fixture.deviceA.Login(id).State != sidecar.ConnectionStateActive {
		t.Fatalf("a refused end asked the company %d times", asked)
	}
	fixture.world.Advance(sidecar.DefaultOauthSettings().StrictAttemptWait)
	result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if err != nil || !result.Deleted || fixture.deviceA.Login(id) != nil {
		t.Fatalf("a device that stopped in its renewal still holds the login: %+v, %v", result, err)
	}
}

// A device whose clock ran hours ahead stopped in its renewal and was set right: the person ends the login now, not once
// the clock has come that far again.
func TestPlanEndWaitsForNoRenewalDatedAhead(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	fixture.abandonRenewal(id, false)
	if _, err := fixture.deviceA.Plans.Update(t.Context(), id, func(connection *sidecar.Connection) (*sidecar.Connection, error) {
		connection.Refresh.AtMs += (6 * time.Hour).Milliseconds()
		return connection, nil
	}); err != nil {
		t.Fatal(err)
	}
	result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if err != nil || !result.Deleted || fixture.deviceA.Login(id) != nil {
		t.Fatalf("an attempt dated ahead holds the login: %+v, %v", result, err)
	}
}
