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

// A disconnected login stops serving every device before revocation. Delete only after the answer.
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
		if fixture.world.Deleted(id) || fixture.world.Connection(id).State != sidecar.ConnectionStateRemoved {
			t.Error("wrong revocation order")
		}
	}
	result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if err != nil || !saw || !result.Revoked || !result.Deleted || !fixture.world.Deleted(id) || fixture.browser.CheckAccessToken(string(held.AccessToken())) {
		t.Fatal("login still active", err)
	}
}

// The old token no longer works and the new grant is shared under the same repo.
func TestPlanReplaceEndsEveryDevice(t *testing.T) {
	fixture := newTestSigninWorld(t)
	other := fixture.device(nil)
	id := fixture.connect().Entry.RepoId
	other.Device.Sync(id)
	fixture.deviceA.Device.Sync(id)
	held, err := other.Plans.Open(t.Context(), sidecar.PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Clear()
	replacing, err := fixture.end.Replace(t.Context(), &sidecar.PlanReplaceArgs{Origin: sidecar.SidecarActConfirmed, PlanId: sidecar.PlanIdChatGpt})
	if err != nil {
		t.Fatal(err)
	}
	defer replacing.Browser.Close()
	if !replacing.Ended.Revoked || fixture.browser.CheckAccessToken(string(held.AccessToken())) || fixture.world.Connection(id).State != sidecar.ConnectionStateRejected {
		t.Fatal("old account still active")
	}
	if _, err := other.Renewal.PlanToken(t.Context(), sidecar.PlanIdChatGpt); err == nil {
		t.Fatal("other device used rejected login")
	}
	fresh, err := replacing.Browser.Complete(t.Context(), fixture.authorize(replacing.Browser, nil))
	if err != nil || fresh.Entry.RepoId != id || fresh.Entry.Connection.Plan.AccessGeneration != 2 {
		t.Fatal(err)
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
		if !fixture.world.Deleted(result.RepoId) {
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
	if len(fixture.browser.Requests()) != requests || fixture.world.Deleted(shown) || fixture.world.Connection(shown).State != sidecar.ConnectionStateActive {
		t.Fatal("a refused Leave ended a login")
	}
	if plan, err = leave.Plan(t.Context()); err != nil || len(plan.RepoIds()) != 2 {
		t.Fatalf("the plan shown again: %+v, %v", plan, err)
	}
	left, err := leave.Leave(t.Context(), &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, RepoIds: plan.RepoIds()})
	if err != nil || len(left.Plans) != 2 || !fixture.world.Deleted(shown) {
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
		if !fixture.world.Deleted(shown) || fixture.world.Deleted(made) || fixture.world.Connection(made).State != sidecar.ConnectionStateActive {
			t.Errorf("%s ended a login the person was not shown", name)
		}
	}
}

// A device without a copy of a login ends none of it, whatever the person answers, and says which login another of their
// devices has to end.
func TestPlanLeaveNamesALoginWithNoCopy(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	other := fixture.device(nil)
	other.TestSignin(fixture.settings, fixture.clock, false)
	left, err := other.Device.Lifecycle().Leave().Leave(t.Context(), &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, RepoIds: []sidecar.Id{id}, Anyway: true})
	if !errors.Is(err, sidecar.ErrPlanEndNoCopy) || left == nil || len(left.Plans) != 1 || !left.Plans[0].NoCopy || left.Plans[0].RepoId != id ||
		left.Plans[0].Revoked || left.Plans[0].Deleted || fixture.world.Deleted(id) || fixture.world.Connection(id).State != sidecar.ConnectionStateActive {
		t.Fatalf("a Leave with no copy: %+v, %v", left, err)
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
	if fixture.world.Deleted(id) || count != len(fixture.browser.Requests()) {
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

// A new device without a sealed copy names a holder and leaves the login untouched.
func TestPlanEndWithNoCopyRefuses(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	_, other := fixture.device(nil).TestSignin(fixture.settings, fixture.clock, false)
	var refusal *sidecar.PlanEndNoCopyError
	if _, err := other.Disconnect(t.Context(), testPlanEndArgs()); !errors.As(err, &refusal) || !slices.Contains(refusal.Devices, fixture.deviceA.Device.Id) || fixture.world.Deleted(id) {
		t.Fatal(err)
	}
}

// Preserve a failed revocation for the person's retry without allowing more calls.
func TestPlanRevocationFailsKeepsRecord(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	fixture.route.refuseRevocation = true
	result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if !errors.Is(err, sidecar.ErrPlanNotRevoked) || result.Revoked || fixture.world.Deleted(id) || fixture.world.Connection(id).State != sidecar.ConnectionStateRemoved {
		t.Fatal(err)
	}
	fixture.route.refuseRevocation = false
	result, err = fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if err != nil || !result.Revoked || !result.Deleted {
		t.Fatal(err)
	}
}

// Revocation of another device offers replacement without revoking at the company.
func TestPlanLostDeviceOffersReplace(t *testing.T) {
	fixture := newTestSigninWorld(t)
	other := fixture.device(nil)
	id := fixture.connect().Entry.RepoId
	lifecycle := fixture.deviceA.Device.Lifecycle()
	fixture.world.Revoke(other.Device, &sidecar.ConnectRevokeArgsForTest{})
	lifecycle.Step(t.Context())
	if !slices.Contains(lifecycle.Events(), "plan_replace "+id.String()) || fixture.world.Deleted(id) {
		t.Fatal(lifecycle.Events())
	}
}

// The listing goes again by itself while it fails. The person hears of a login to replace once for each device they lost,
// however many tries another list of the same device or the next lost device's takes.
func TestPlanLostDevicesOfferReplaceOnceThroughFailedTries(t *testing.T) {
	fixture := newTestSigninWorld(t)
	first, second := fixture.device(nil), fixture.device(nil)
	id := fixture.connect().Entry.RepoId
	lifecycle := fixture.deviceA.Device.Lifecycle()
	offered := func() int {
		count := 0
		for _, event := range lifecycle.Events() {
			if event == "plan_replace "+id.String() {
				count += 1
			}
		}
		return count
	}
	tries := func(what string, want int) {
		t.Helper()
		for range 3 {
			lifecycle.Step(t.Context())
		}
		if count := offered(); count != want {
			t.Errorf("%s: the login offered %d times, want %d", what, count, want)
		}
	}
	away := errors.New("the calendar's store is away")
	for _, device := range []*sidecar.ConnectDeviceForTest{first.Device, second.Device} {
		lifecycle.FailCalendar(device, away)
		fixture.world.Revoke(device, &sidecar.ConnectRevokeArgsForTest{KeepEntries: true})
	}
	tries("while the first device's calendar links do not list", 0)
	lifecycle.FailCalendar(first.Device, nil)
	tries("while the second's do not", 1)
	lifecycle.FailCalendar(second.Device, nil)
	tries("once all lists", 2)
	if calendars := lifecycle.CalendarRevoked(); len(calendars) != 2 {
		t.Errorf("the calendar links listed %d times for two devices", len(calendars))
	}
	// taken again by a compromise's cascade: a new position, and a new offer
	fixture.world.Revoke(first.Device, &sidecar.ConnectRevokeArgsForTest{KeepEntries: true, Compromise: true})
	tries("after the first device is found compromised", 3)
}

// Leaves an attempt to renew id's login standing, as a device that stopped in the middle of it does. A lost one is a
// login no device renews any more.
func (self *testSigninWorld) abandonRenewal(id sidecar.Id, lost bool) {
	self.t.Helper()
	if _, err := self.deviceA.Plans.Update(self.t.Context(), id, func(connection *sidecar.Connection) (*sidecar.Connection, error) {
		token := connection.Tokens[0]
		connection.Refresh = &sidecar.ConnectionRefresh{AttemptId: make([]byte, sidecar.DefaultOauthSettings().RefreshAttemptIdByteCount),
			SidecarId: sidecar.NewId(), ClientId: token.ClientId, Generation: token.Generation, AtMs: self.world.Clock().Now().UnixMilli()}
		if lost {
			connection.State, connection.Reason = sidecar.ConnectionStateRejected, sidecar.ConnectionReasonRefreshLost
		}
		return connection, nil
	}); err != nil {
		self.t.Fatal(err)
	}
}

// A renewal whose answer was lost asks the person to sign in again, and stops them from neither disconnecting nor leaving.
func TestPlanDisconnectAfterALostRenewal(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	fixture.abandonRenewal(id, true)
	result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if err != nil || !result.Revoked || !result.Deleted || !fixture.world.Deleted(id) {
		t.Fatalf("a login whose renewal was lost stays: %+v, %v", result, err)
	}
	id = fixture.connect().Entry.RepoId
	fixture.abandonRenewal(id, true)
	left, err := fixture.deviceA.Device.Lifecycle().Leave().Leave(t.Context(), &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed})
	if err != nil || len(left.Plans) != 1 || !fixture.world.Deleted(id) {
		t.Fatalf("a lost renewal stops the person from leaving: %+v, %v", left, err)
	}
	id = fixture.connect().Entry.RepoId
	fixture.abandonRenewal(id, true)
	replacing, err := fixture.end.Replace(t.Context(), &sidecar.PlanReplaceArgs{Origin: sidecar.SidecarActConfirmed, PlanId: sidecar.PlanIdChatGpt})
	if err != nil {
		t.Fatalf("a lost renewal keeps the login from being replaced: %v", err)
	}
	replacing.Browser.Close()
	if !replacing.Ended.Revoked || fixture.world.Connection(id).State != sidecar.ConnectionStateRejected {
		t.Fatalf("the replaced login stands: %+v", replacing.Ended)
	}
}

// While a device is renewing a login no other ends it, and nothing is asked of the company, since the new token is that
// device's alone. A device that stopped in the middle holds the person up for the attempt's wait and no longer.
func TestPlanEndWaitsForARenewalInFlightOnly(t *testing.T) {
	fixture := newTestSigninWorld(t)
	id := fixture.connect().Entry.RepoId
	fixture.abandonRenewal(id, false)
	requests := len(fixture.browser.Requests())
	if _, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs()); !errors.Is(err, sidecar.ErrConnectionDisconnectChanged) {
		t.Fatalf("a login being renewed was disconnected: %v", err)
	}
	if _, err := fixture.end.Replace(t.Context(), &sidecar.PlanReplaceArgs{Origin: sidecar.SidecarActConfirmed, PlanId: sidecar.PlanIdChatGpt}); !errors.Is(err, sidecar.ErrConnectionDisconnectChanged) {
		t.Fatalf("a login being renewed was replaced: %v", err)
	}
	if asked := len(fixture.browser.Requests()) - requests; asked != 0 || fixture.world.Connection(id).State != sidecar.ConnectionStateActive {
		t.Fatalf("a refused end asked the company %d times", asked)
	}
	fixture.world.Advance(sidecar.DefaultOauthSettings().StrictAttemptWait)
	result, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs())
	if err != nil || !result.Deleted || !fixture.world.Deleted(id) {
		t.Fatalf("a device that stopped in its renewal still holds the login: %+v, %v", result, err)
	}
}

// A device whose clock runs hours ahead stopped in its renewal: the person ends the login now, not once their own clock
// has come that far.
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
	if err != nil || !result.Deleted || !fixture.world.Deleted(id) {
		t.Fatalf("a device whose clock runs ahead holds the login: %+v, %v", result, err)
	}
}
