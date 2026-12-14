//go:build !ios_extension && !sidecar_http

// Strict rotation (DESIGN-COMPUTE §25.7's Strict rotation row; R2-13's acceptance; CONN-M13-06) on a clock-controlled
// strict computetest.FakeOauthIssuer, which consumes each refresh token at its first presentation, ends the grant at a
// consumed one presented past its grace, and holds or drops an answer it has applied (StopAfterApplying): a person's
// own definition, strict without grace, at one; a policy's with Okta's 30 s grace at another. No device ever presents
// a generation twice but within the grace, by the attempt's own device, once.

package sidecar_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A desktop's connection to a person's own strict issuer, without grace, as the test user.
func (self *testConnect) connectOwn(device *sidecar.ConnectDeviceForTest) *sidecar.ConnectResult {
	self.t.Helper()
	result, err := self.connectDesktop(device, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, OwnDefinition: self.ownDefinition(),
		Features: []string{"access"}, Label: "own"}, self.strict, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		self.t.Fatalf("connecting a person's own issuer: %v", err)
	}
	return result
}

// The other device's entry of repoId's token: it asks at its sync, and from seals it one at its own.
func (self *testConnect) share(repoId sidecar.Id, from *sidecar.ConnectDeviceForTest, to *sidecar.ConnectDeviceForTest) {
	self.t.Helper()
	to.Sync(repoId)
	from.Sync(repoId)
}

// The refresh token issuer holds as its grant's current one: the one a device should present next.
func testConnectCurrentToken(t *testing.T, issuer *computetest.FakeOauthIssuer, grantIndex int) string {
	t.Helper()
	grants := issuer.Grants()
	if len(grants) <= grantIndex {
		t.Fatalf("the issuer holds %d grants", len(grants))
	}
	return grants[grantIndex].RefreshToken
}

// A token call run apart, its answer read later.
type testConnectTokenCall struct {
	done   chan struct{}
	access *sidecar.ConnectionAccess
	err    error
}

// Starts a token call of device's for repoId on ctx.
func testConnectTokenAsync(ctx context.Context, device *sidecar.ConnectDeviceForTest, repoId sidecar.Id) *testConnectTokenCall {
	call := &testConnectTokenCall{done: make(chan struct{})}
	go func() {
		defer close(call.done)
		call.access, call.err = device.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	}()
	return call
}

// The call's answer, failing the test past the guard.
func (self *testConnectTokenCall) wait(t *testing.T) (*sidecar.ConnectionAccess, error) {
	t.Helper()
	select {
	case <-self.done:
		return self.access, self.err
	case <-time.After(sidecar.ScaledForTest(time.Minute)):
		t.Fatal("the token call did not end")
		return nil, nil
	}
}

// Waits for a stop to hold a request, failing the test past the guard.
func testConnectReached(t *testing.T, stop *computetest.FakeOauthStop) {
	t.Helper()
	select {
	case <-stop.Reached():
	case <-time.After(sidecar.ScaledForTest(time.Minute)):
		t.Fatal("no refresh reached the issuer")
	}
}

// The issuer consumes the desktop's token and its answer is lost with the desktop's process; past 30 s a second device
// finds the attempt and marks the connection rejected; the desktop, restarted, finds its own attempt noted as
// presented. No device presents that token again.
func TestStrictRefreshLostAnswerNoResubmit(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	laptop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	connect.share(repoId, desktop, laptop)
	token := testConnectCurrentToken(t, connect.strict, 0)
	stop := connect.strict.StopAfterApplying(&computetest.FakeOauthStopMatch{GrantType: computetest.FakeOauthGrantRefreshToken})

	ctx, crash := context.WithCancel(testConnectContext(t))
	call := testConnectTokenAsync(ctx, desktop, repoId)
	testConnectReached(t, stop)
	// the desktop's process ends with its request held: the issuer applied it, and its answer is lost
	crash()
	if _, err := call.wait(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("the desktop's call: %v", err)
	}
	stop.Drop()
	if refresh := connect.world.Connection(repoId).Refresh; refresh == nil || refresh.SidecarId != desktop.Id {
		t.Fatalf("the record's attempt: %+v", refresh)
	}

	connect.world.Advance(31 * time.Second)
	if _, err := laptop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("the laptop past 30 s: %v", err)
	}
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateRejected || connection.Reason != sidecar.ConnectionReasonRefreshLost || connection.Refresh == nil {
		t.Fatalf("the record after the laptop: %s %s %+v", connection.State, connection.Reason, connection.Refresh)
	}
	desktop.Restart()
	if _, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("the restarted desktop: %v", err)
	}
	if count := connect.strict.PresentationCount(token); count != 1 {
		t.Fatalf("the consumed token was presented %d times", count)
	}
	if repeated := connect.strict.RepeatedPresentations(); len(repeated) != 0 {
		t.Fatalf("tokens presented twice: %d", len(repeated))
	}
	if grants := connect.strict.Grants(); grants[0].Ended {
		t.Fatalf("the grant ended: %s", grants[0].EndReason)
	}
}

// With Okta's 30 s grace, an answer lost to a broken connection is recovered: the attempt's own device notes the
// retry, presents the same token once more within the grace, and takes the same successor.
func TestStrictRefreshRecoversWithinGrace(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	result, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "okta", Features: []string{"files"}},
		connect.grace, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	repoId := result.Entry.RepoId
	token := testConnectCurrentToken(t, connect.grace, 0)
	stop := connect.grace.StopAfterApplying(&computetest.FakeOauthStopMatch{GrantType: computetest.FakeOauthGrantRefreshToken})
	call := testConnectTokenAsync(testConnectContext(t), desktop, repoId)
	testConnectReached(t, stop)
	stop.Drop()
	access, err := call.wait(t)
	if err != nil {
		t.Fatalf("the recovered refresh: %v", err)
	}
	defer access.Clear()
	if !access.Fresh || len(access.AccessToken()) == 0 {
		t.Fatal("the recovered refresh holds no fresh token")
	}
	if count := connect.grace.PresentationCount(token); count != 2 {
		t.Fatalf("the token was presented %d times, not once and once more within the grace", count)
	}
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil || connection.Tokens[0].Generation != 2 {
		t.Fatalf("the record: %s %+v generation %d", connection.State, connection.Refresh, connection.Tokens[0].Generation)
	}
	if grants := connect.grace.Grants(); grants[0].Ended {
		t.Fatalf("the grant ended: %s", grants[0].EndReason)
	}
}

// With no grace, an answer lost is not recovered: the attempt's own device marks the connection rejected for a lost
// refresh, keeping the attempt, emits the event with its reason, and presents nothing more.
func TestStrictRefreshRejectedWithReasonWithoutGrace(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	events := make(chan *sidecar.ConnectionEvent, 4)
	remove := desktop.Connector.AddConnectionListener(func(event *sidecar.ConnectionEvent) { events <- event })
	defer remove()
	token := testConnectCurrentToken(t, connect.strict, 0)
	stop := connect.strict.StopAfterApplying(&computetest.FakeOauthStopMatch{GrantType: computetest.FakeOauthGrantRefreshToken})
	call := testConnectTokenAsync(testConnectContext(t), desktop, repoId)
	testConnectReached(t, stop)
	stop.Drop()
	if _, err := call.wait(t); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("the lost refresh: %v", err)
	}
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateRejected || connection.Reason != sidecar.ConnectionReasonRefreshLost ||
		connection.Refresh == nil || connection.Refresh.SidecarId != desktop.Id {
		t.Fatalf("the record: %s %s %+v", connection.State, connection.Reason, connection.Refresh)
	}
	select {
	case event := <-events:
		if event.Kind != sidecar.ConnectionEventRejected || event.Reason != sidecar.ConnectionReasonRefreshLost || event.Label != "own" {
			t.Fatalf("the event: %+v", event)
		}
	default:
		t.Fatal("no event for the rejection")
	}
	if _, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("a later call: %v", err)
	}
	if count := connect.strict.PresentationCount(token); count != 1 {
		t.Fatalf("the token was presented %d times", count)
	}
}

// A device whose answer is held while another marks the connection rejected and the person connects again: the answer,
// once it comes, is late, its tokens dropped unused, and the device refreshes from the new generation.
func TestStrictRefreshLateAnswerAfterReconnectDropped(t *testing.T) {
	connect := newTestConnect(t, nil)
	settings := sidecar.DefaultOauthSettings()
	// the held request outlasts the test's moves of the clock
	settings.TokenRequestTimeout = 2 * time.Hour
	desktop := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Settings: settings})
	laptop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	connect.share(repoId, desktop, laptop)
	stop := connect.strict.StopAfterApplying(&computetest.FakeOauthStopMatch{GrantType: computetest.FakeOauthGrantRefreshToken})
	call := testConnectTokenAsync(testConnectContext(t), desktop, repoId)
	testConnectReached(t, stop)

	connect.world.Advance(31 * time.Second)
	if _, err := laptop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("the laptop past 30 s: %v", err)
	}
	reconnected, err := connect.connectDesktop(laptop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, Purpose: sidecar.ConnectPurposeReconnect, RepoId: repoId},
		connect.strict, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatalf("connecting again: %v", err)
	}
	if connection := reconnected.Entry.Connection; connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil ||
		connection.Tokens[0].Generation != 2 || reconnected.Event.Kind != sidecar.ConnectionEventReconnected {
		t.Fatalf("after connecting again: %s %+v generation %d", connection.State, connection.Refresh, connection.Tokens[0].Generation)
	}
	late := testConnectCurrentToken(t, connect.strict, 0)
	stop.Release()
	access, err := call.wait(t)
	if err != nil {
		t.Fatalf("the desktop after its late answer: %v", err)
	}
	access.Clear()
	if count := connect.strict.PresentationCount(late); count != 0 {
		t.Fatalf("the late answer's token was presented %d times", count)
	}
	if repeated := connect.strict.RepeatedPresentations(); len(repeated) != 0 {
		t.Fatalf("tokens presented twice: %d", len(repeated))
	}
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Tokens[0].Generation != 3 {
		t.Fatalf("the record: %s generation %d", connection.State, connection.Tokens[0].Generation)
	}
	for _, grant := range connect.strict.Grants() {
		if grant.Ended {
			t.Fatalf("a grant ended: %s", grant.EndReason)
		}
	}
}

// A device whose answer is held past 30 s while another marks the connection rejected for a lost refresh: the answer,
// its attempt still the record's, restores the connection.
func TestStrictRefreshLateAnswerRestores(t *testing.T) {
	connect := newTestConnect(t, nil)
	settings := sidecar.DefaultOauthSettings()
	settings.TokenRequestTimeout = 2 * time.Hour
	desktop := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Settings: settings})
	laptop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	connect.share(repoId, desktop, laptop)
	stop := connect.strict.StopAfterApplying(&computetest.FakeOauthStopMatch{GrantType: computetest.FakeOauthGrantRefreshToken})
	call := testConnectTokenAsync(testConnectContext(t), desktop, repoId)
	testConnectReached(t, stop)
	connect.world.Advance(31 * time.Second)
	if _, err := laptop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("the laptop past 30 s: %v", err)
	}
	stop.Release()
	access, err := call.wait(t)
	if err != nil {
		t.Fatalf("the late answer: %v", err)
	}
	access.Clear()
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Reason != "" || connection.Refresh != nil || connection.Tokens[0].Generation != 2 {
		t.Fatalf("the restored record: %s %s %+v generation %d", connection.State, connection.Reason, connection.Refresh, connection.Tokens[0].Generation)
	}
	if repeated := connect.strict.RepeatedPresentations(); len(repeated) != 0 {
		t.Fatalf("tokens presented twice: %d", len(repeated))
	}
}

// A device that stops between its attempt's write and its note never presented the token: its next call, after a
// restart, finds its own attempt with no note, notes it and presents it then, once.
func TestStrictRefreshCrashBeforeNote(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	token := testConnectCurrentToken(t, connect.strict, 0)
	desktop.Notes.FailNoteWrites(1)
	if _, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); err == nil {
		t.Fatal("a refresh whose note was not written went on")
	}
	if refresh := connect.world.Connection(repoId).Refresh; refresh == nil || refresh.SidecarId != desktop.Id {
		t.Fatalf("the attempt stands: %+v", refresh)
	}
	if count := connect.strict.PresentationCount(token); count != 0 {
		t.Fatalf("the token was presented %d times before its note", count)
	}
	desktop.Restart()
	access, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("after the restart: %v", err)
	}
	access.Clear()
	if count := connect.strict.PresentationCount(token); count != 1 {
		t.Fatalf("the token was presented %d times", count)
	}
	connection := connect.world.Connection(repoId)
	if connection.Refresh != nil || connection.Tokens[0].Generation != 2 || connection.State != sidecar.ConnectionStateActive {
		t.Fatalf("the record: %+v generation %d %s", connection.Refresh, connection.Tokens[0].Generation, connection.State)
	}
}

// Two devices that need a refresh at once, each held between its read and its write: the first's attempt lands and its
// token goes; the second's write loses, it finds the first's attempt, presents nothing for that generation, waits for
// its write and refreshes from the next. The grant stands, and no token is presented twice.
func TestStrictRefreshTwoDevicesRaceKeepGrant(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	laptop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	connect.share(repoId, desktop, laptop)
	first := testConnectCurrentToken(t, connect.strict, 0)

	arrived := make(chan sidecar.Id, 2)
	releases := map[sidecar.Id]chan struct{}{desktop.Id: make(chan struct{}), laptop.Id: make(chan struct{})}
	held := map[sidecar.Id]bool{}
	heldLock := sync.Mutex{}
	connect.world.HoldWrites(func(writeRepoId sidecar.Id, writer sidecar.Id) {
		hold := func() bool {
			heldLock.Lock()
			defer heldLock.Unlock()
			if writeRepoId != repoId || held[writer] {
				return false
			}
			held[writer] = true
			return true
		}()
		if hold {
			arrived <- writer
			<-releases[writer]
		}
	})
	defer connect.world.HoldWrites(nil)
	conflicted := make(chan struct{}, 1)
	connect.world.AfterWrites(func(writeRepoId sidecar.Id, writer sidecar.Id, err error) {
		if writer == laptop.Id && err != nil {
			select {
			case conflicted <- struct{}{}:
			default:
			}
		}
	})
	defer connect.world.AfterWrites(nil)
	stop := connect.strict.StopAfterApplying(&computetest.FakeOauthStopMatch{GrantType: computetest.FakeOauthGrantRefreshToken, Token: first})

	ctx := testConnectContext(t)
	desktopCall := testConnectTokenAsync(ctx, desktop, repoId)
	laptopCall := testConnectTokenAsync(ctx, laptop, repoId)
	for range 2 {
		select {
		case <-arrived:
		case <-time.After(sidecar.ScaledForTest(time.Minute)):
			t.Fatal("the devices did not reach their attempts' writes")
		}
	}
	// the desktop's attempt lands and its token reaches the issuer, which holds its answer
	close(releases[desktop.Id])
	testConnectReached(t, stop)
	// the laptop's attempt loses to it
	close(releases[laptop.Id])
	select {
	case <-conflicted:
	case <-time.After(sidecar.ScaledForTest(time.Minute)):
		t.Fatal("the laptop's attempt did not lose its race")
	}
	if count := connect.strict.PresentationCount(first); count != 1 {
		t.Fatalf("the first generation was presented %d times", count)
	}
	stop.Release()
	for _, call := range []*testConnectTokenCall{desktopCall, laptopCall} {
		access, err := call.wait(t)
		if err != nil {
			t.Fatalf("a device's refresh: %v", err)
		}
		access.Clear()
	}
	if count := connect.strict.PresentationCount(first); count != 1 {
		t.Fatalf("the first generation was presented %d times", count)
	}
	if repeated := connect.strict.RepeatedPresentations(); len(repeated) != 0 {
		t.Fatalf("tokens presented twice: %d", len(repeated))
	}
	if grants := connect.strict.Grants(); grants[0].Ended {
		t.Fatalf("the grant ended: %s", grants[0].EndReason)
	}
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil || connection.Tokens[0].Generation != 3 {
		t.Fatalf("the record: %s %+v generation %d", connection.State, connection.Refresh, connection.Tokens[0].Generation)
	}
}
