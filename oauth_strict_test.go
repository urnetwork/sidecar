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
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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
	events := make(chan *sidecar.ConnectionEvent, 4)
	defer desktop.Connector.AddConnectionListener(func(event *sidecar.ConnectionEvent) { events <- event })()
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
	// a screen that read the connection rejected reads it again
	testConnectRestored(t, events)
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

// The fakes' egress with its way out cut while out holds: a window opens and names resolve, and no connection does.
type testConnectOutage struct {
	sidecar.ServiceEgressDialer
	out atomic.Bool
	// opening a window makes a request of its own, as the write of the exit it chose is one
	writes atomic.Bool
	// a dial during the outage says on it that it waits, then fails once the test receives from it again; nil fails at once
	waits atomic.Pointer[chan struct{}]
	// one that waited goes through in place of failing
	passes atomic.Bool
}

// See sidecar.ServiceEgressDialer.
func (self *testConnectOutage) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	if self.writes.Load() {
		if err := sidecar.DialsOwnRequestForTest(ctx); err != nil {
			return nil, err
		}
	}
	session, err := self.ServiceEgressDialer.Session(ctx, args)
	if err != nil {
		return nil, err
	}
	return &testConnectOutageSession{ServiceEgressDialSession: session, outage: self}, nil
}

// One window of a testConnectOutage.
type testConnectOutageSession struct {
	sidecar.ServiceEgressDialSession
	outage *testConnectOutage
}

// See sidecar.ServiceEgressDialSession.
func (self *testConnectOutageSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	if self.outage.out.Load() {
		if waits := self.outage.waits.Load(); waits != nil {
			*waits <- struct{}{}
			*waits <- struct{}{}
		}
		if !self.outage.passes.Load() {
			return nil, errors.New("the service refused the connection")
		}
	}
	return self.ServiceEgressDialSession.DialPinned(ctx, host, port, addrs)
}

// Puts an outage before the egress of connect's world.
func (self *testConnect) outage() *testConnectOutage {
	self.t.Helper()
	outage := &testConnectOutage{ServiceEgressDialer: self.google.Egress()}
	egress, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{Dialer: outage, RootCAs: self.google.RootCAs(), Clock: self.world.Clock()})
	if err != nil {
		self.t.Fatal(err)
	}
	self.world.SetEgress(egress)
	return outage
}

// A strict provider that is down is not a lost answer: the refresh's request never left, so the connection stands as it
// was, holding no other device, and is refreshed once the provider answers, its token presented then for the first time.
func TestStrictRefreshOfAnUnreachedProviderKeepsTheConnection(t *testing.T) {
	connect := newTestConnect(t, nil)
	outage := connect.outage()
	desktop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	token := testConnectCurrentToken(t, connect.strict, 0)
	outage.out.Store(true)
	for range 2 {
		if _, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable {
			t.Fatalf("a refresh with the provider down: %v", err)
		}
		if connection := connect.world.Connection(repoId); connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil {
			t.Fatalf("the record: %s %s %+v", connection.State, connection.Reason, connection.Refresh)
		}
	}
	outage.out.Store(false)
	access, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("the provider answers again: %v", err)
	}
	access.Clear()
	if count := connect.strict.PresentationCount(token); count != 1 {
		t.Fatalf("the token was presented %d times", count)
	}
	if notes := desktop.Notes.Everything(); len(notes) != 0 {
		t.Fatalf("%d notes of resolved attempts stay", len(notes))
	}
}

// A strict provider that is down while the refresh's exit is chosen anew: the exit's own write reached its store, the
// refresh's request reached nobody, and the connection stands.
func TestStrictRefreshThatOnlyChoseAnExitKeepsTheConnection(t *testing.T) {
	connect := newTestConnect(t, nil)
	outage := connect.outage()
	desktop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	outage.writes.Store(true)
	outage.out.Store(true)
	if _, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable {
		t.Fatalf("a refresh with the provider down: %v", err)
	}
	if connection := connect.world.Connection(repoId); connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil {
		t.Fatalf("the record: %s %s %+v", connection.State, connection.Reason, connection.Refresh)
	}
}

// A strict provider that takes no connection for longer than another device waits: that device gives the answer up, and once
// the request turns out never to have left, the connection serves again, its token never presented.
func TestStrictRefreshThatNeverLeftRestoresTheConnection(t *testing.T) {
	connect := newTestConnect(t, nil)
	outage := connect.outage()
	settings := sidecar.DefaultOauthSettings()
	// the held request outlasts the test's moves of the clock
	settings.TokenRequestTimeout = 2 * time.Hour
	desktop := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Settings: settings})
	laptop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	connect.share(repoId, desktop, laptop)
	token := testConnectCurrentToken(t, connect.strict, 0)
	waits := make(chan struct{})
	outage.waits.Store(&waits)
	outage.out.Store(true)
	call := testConnectTokenAsync(testConnectContext(t), desktop, repoId)
	next := func() {
		t.Helper()
		select {
		case <-waits:
		case <-time.After(sidecar.ScaledForTest(time.Minute)):
			t.Fatal("no refresh dialed the provider")
		}
	}
	next()
	connect.world.Advance(31 * time.Second)
	if _, err := laptop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("the laptop past 30 s: %v", err)
	}
	next()
	if _, err := call.wait(t); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable {
		t.Fatalf("the refresh that never left: %v", err)
	}
	if connection := connect.world.Connection(repoId); connection.State != sidecar.ConnectionStateActive || connection.Reason != "" || connection.Refresh != nil {
		t.Fatalf("the record: %s %s %+v", connection.State, connection.Reason, connection.Refresh)
	}
	outage.out.Store(false)
	access, err := laptop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("the laptop once the provider answers: %v", err)
	}
	access.Clear()
	if count := connect.strict.PresentationCount(token); count != 1 {
		t.Fatalf("the token was presented %d times", count)
	}
}

// A provider that offers a grace: the first answer lost and the retry never sent, the retry is still to come, once, within
// the grace, and past it the connection is rejected with nothing presented.
func TestStrictRetryThatNeverLeftIsStillToCome(t *testing.T) {
	for _, past := range []bool{false, true} {
		connect := newTestConnect(t, nil)
		outage := connect.outage()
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
		outage.out.Store(true)
		stop.Drop()
		if _, err := call.wait(t); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable {
			t.Fatalf("the retry with the provider down: %v", err)
		}
		outage.out.Store(false)
		if past {
			connect.world.Advance(31 * time.Second)
		}
		access, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId})
		presented := 2
		if past {
			presented = 1
			if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
				t.Fatalf("past the grace: %v", err)
			}
		} else {
			if err != nil {
				t.Fatalf("within the grace: %v", err)
			}
			access.Clear()
		}
		if count := connect.grace.PresentationCount(token); count != presented {
			t.Fatalf("past %v: the token was presented %d times, want %d", past, count, presented)
		}
		if grants := connect.grace.Grants(); grants[0].Ended {
			t.Fatalf("past %v: the grant ended: %s", past, grants[0].EndReason)
		}
	}
}

// A person who stops a run while its call refreshes a strict connection keeps the connection: the call ends at once, the
// presentation goes on to its answer's write, and the next call, which waits for it, takes the token it brought.
func TestStrictRefreshOutlivesItsCall(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	token := testConnectCurrentToken(t, connect.strict, 0)
	stop := connect.strict.StopAfterApplying(&computetest.FakeOauthStopMatch{GrantType: computetest.FakeOauthGrantRefreshToken})
	ctx, stopRun := context.WithCancel(testConnectContext(t))
	defer stopRun()
	stopped := testConnectTokenAsync(ctx, desktop, repoId)
	testConnectReached(t, stop)
	stopRun()
	if _, err := stopped.wait(t); !errors.Is(err, context.Canceled) {
		t.Fatalf("the stopped run's call: %v", err)
	}
	next := testConnectTokenAsync(testConnectContext(t), desktop, repoId)
	stop.Release()
	access, err := next.wait(t)
	if err != nil {
		t.Fatalf("the next call: %v", err)
	}
	if access.Fresh || len(access.AccessToken()) == 0 {
		t.Fatal("the next call did not take the token the first one's refresh brought")
	}
	access.Clear()
	if count := connect.strict.PresentationCount(token); count != 1 {
		t.Fatalf("the token was presented %d times", count)
	}
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil || connection.Tokens[0].Generation != 2 {
		t.Fatalf("the record: %s %s %+v generation %d", connection.State, connection.Reason, connection.Refresh, connection.Tokens[0].Generation)
	}
}

// A strict answer the store does not take at once is offered to it again: the token it holds is the only one the provider
// takes now.
func TestStrictAnswerWaitsForTheStore(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	stop := connect.strict.StopAfterApplying(&computetest.FakeOauthStopMatch{GrantType: computetest.FakeOauthGrantRefreshToken})
	call := testConnectTokenAsync(testConnectContext(t), desktop, repoId)
	testConnectReached(t, stop)
	desktop.FailWrites(errors.New("evs does not answer"))
	waits := connect.world.WaitCount()
	stop.Release()
	poll := sidecar.DefaultOauthSettings().StrictAttemptPollInterval
	due := make(chan struct{})
	go func() {
		defer close(due)
		connect.world.AwaitWaitDue(waits, poll)
	}()
	select {
	case <-due:
	case <-call.done:
		t.Fatalf("the refresh ended with its answer unwritten: %v", call.err)
	}
	desktop.FailWrites(nil)
	connect.world.Advance(poll)
	access, err := call.wait(t)
	if err != nil {
		t.Fatalf("the refresh whose answer waited: %v", err)
	}
	access.Clear()
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Refresh != nil || connection.Tokens[0].Generation != 2 {
		t.Fatalf("the record: %s %+v generation %d", connection.State, connection.Refresh, connection.Tokens[0].Generation)
	}
}

// The one event events holds: the connection serves again.
func testConnectRestored(t *testing.T, events chan *sidecar.ConnectionEvent) {
	t.Helper()
	select {
	case event := <-events:
		if event.Kind != sidecar.ConnectionEventReconnected || event.State != sidecar.ConnectionStateActive || event.Reason != "" || event.Label != "own" {
			t.Errorf("the event: %+v", event)
		}
	default:
		t.Error("no event for the connection that serves again")
	}
	if len(events) != 0 {
		t.Errorf("%d events more", len(events))
	}
}

// Has device's refresh of repoId's connection spend nothing while its store takes no write, as a device that lost its
// network has: its request never leaves or, refused, the provider answers it with a refusal that leaves the token
// unspent. The laptop then gives the answer up past its wait.
func (self *testConnect) giveUpUnspent(desktop *sidecar.ConnectDeviceForTest, laptop *sidecar.ConnectDeviceForTest, repoId sidecar.Id, refused bool) {
	self.t.Helper()
	outage := self.outage()
	waits := make(chan struct{})
	outage.waits.Store(&waits)
	outage.out.Store(true)
	outage.passes.Store(refused)
	if refused {
		self.strict.FailNext(&computetest.FakeOauthFailure{GrantType: computetest.FakeOauthGrantRefreshToken, Status: 400,
			Refusal: &computetest.FakeOauthRefusal{Error: "temporarily_unavailable"}})
	}
	call := testConnectTokenAsync(testConnectContext(self.t), desktop, repoId)
	for held := range 2 {
		if held == 1 {
			// the attempt and its note stand by now; a dial after this one does not wait
			desktop.FailWrites(errors.New("no network"))
			outage.waits.Store(nil)
		}
		select {
		case <-waits:
		case <-call.done:
			self.t.Fatalf("the refresh ended before it dialed: %v", call.err)
		case <-time.After(sidecar.ScaledForTest(time.Minute)):
			self.t.Fatal("no refresh dialed the provider")
		}
	}
	if _, err := call.wait(self.t); err == nil {
		self.t.Fatal("a refresh with no network answered")
	}
	if connection := self.world.Connection(repoId); connection.State != sidecar.ConnectionStateActive || connection.Refresh == nil {
		self.t.Fatalf("the record while the store takes nothing: %s %+v", connection.State, connection.Refresh)
	}
	self.world.Advance(31 * time.Second)
	if _, err := laptop.Client.Token(testConnectContext(self.t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		self.t.Fatalf("the laptop past 30 s: %v", err)
	}
	outage.out.Store(false)
}

// A device that loses its network loses the store with the provider, so nobody hears that its refresh spent nothing, and
// another device gives the answer up. Back on the network, after a restart too, the device puts the connection back at its
// next call and tells its screens: nobody has to connect again.
func TestStrictRefreshThatSpentNothingIsPutBackOnceOnline(t *testing.T) {
	for _, refused := range []bool{false, true} {
		for _, restarts := range []bool{false, true} {
			connect := newTestConnect(t, nil)
			desktop, laptop := connect.world.Device(nil), connect.world.Device(nil)
			repoId := connect.connectOwn(desktop).Entry.RepoId
			connect.share(repoId, desktop, laptop)
			token := testConnectCurrentToken(t, connect.strict, 0)
			connect.giveUpUnspent(desktop, laptop, repoId, refused)
			if restarts {
				desktop.Restart()
			}
			events := make(chan *sidecar.ConnectionEvent, 4)
			desktop.Connector.AddConnectionListener(func(event *sidecar.ConnectionEvent) { events <- event })
			// still no store: not yet, and never that the person must connect again
			if _, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable {
				t.Errorf("refused %t, restarts %t: with no store: %v", refused, restarts, err)
			}
			desktop.FailWrites(nil)
			presentedBefore := connect.strict.PresentationCount(token)
			access, err := desktop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId})
			if err != nil {
				t.Fatalf("refused %t, restarts %t: back on the network: %v", refused, restarts, err)
			}
			access.Clear()
			testConnectRestored(t, events)
			connection := connect.world.Connection(repoId)
			if connection.State != sidecar.ConnectionStateActive || connection.Reason != "" || connection.Refresh != nil || connection.Tokens[0].Generation != 2 {
				t.Errorf("refused %t, restarts %t: the record: %s %s %+v generation %d", refused, restarts,
					connection.State, connection.Reason, connection.Refresh, connection.Tokens[0].Generation)
			}
			if count := connect.strict.PresentationCount(token); count != presentedBefore+1 || connect.strict.Grants()[0].Ended {
				t.Errorf("refused %t, restarts %t: the token was presented %d times after %d", refused, restarts, count, presentedBefore)
			}
			if notes := desktop.Notes.Everything(); len(notes) != 0 {
				t.Errorf("refused %t, restarts %t: %d notes of resolved attempts stay", refused, restarts, len(notes))
			}
		}
	}
}

// The other device, which knows nothing of the attempt, keeps saying that the person must connect again until the
// attempt's own device is back: it presents nothing meanwhile.
func TestStrictRefreshGivenUpIsItsOwnDevicesToPutBack(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop, laptop := connect.world.Device(nil), connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	connect.share(repoId, desktop, laptop)
	token := testConnectCurrentToken(t, connect.strict, 0)
	connect.giveUpUnspent(desktop, laptop, repoId, false)
	if _, err := laptop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Errorf("the laptop once the provider answers: %v", err)
	}
	if count := connect.strict.PresentationCount(token); count != 0 {
		t.Errorf("the token was presented %d times", count)
	}
}

// A provider that keeps the token it was shown, its answer held while another device gives it up: the answer restores the
// connection as one with a new token does, also where the store does not take it at once.
func TestStrictAnswerWithoutANewTokenRestores(t *testing.T) {
	connect := newTestConnect(t, &testConnectArgs{strictRotation: computetest.FakeOauthRotationNone})
	settings := sidecar.DefaultOauthSettings()
	settings.TokenRequestTimeout = 2 * time.Hour
	desktop := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Settings: settings})
	laptop := connect.world.Device(nil)
	repoId := connect.connectOwn(desktop).Entry.RepoId
	connect.share(repoId, desktop, laptop)
	events := make(chan *sidecar.ConnectionEvent, 4)
	defer desktop.Connector.AddConnectionListener(func(event *sidecar.ConnectionEvent) { events <- event })()
	stop := connect.strict.StopAfterApplying(&computetest.FakeOauthStopMatch{GrantType: computetest.FakeOauthGrantRefreshToken})
	call := testConnectTokenAsync(testConnectContext(t), desktop, repoId)
	testConnectReached(t, stop)
	connect.world.Advance(31 * time.Second)
	if _, err := laptop.Client.Token(testConnectContext(t), &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("the laptop past 30 s: %v", err)
	}
	desktop.FailWrites(errors.New("evs does not answer"))
	waits := connect.world.WaitCount()
	stop.Release()
	poll := settings.StrictAttemptPollInterval
	due := make(chan struct{})
	go func() {
		defer close(due)
		connect.world.AwaitWaitDue(waits, poll)
	}()
	select {
	case <-due:
	case <-call.done:
		t.Fatalf("the refresh ended with its answer unwritten: %v", call.err)
	}
	desktop.FailWrites(nil)
	connect.world.Advance(poll)
	access, err := call.wait(t)
	if err != nil {
		t.Fatalf("the late answer: %v", err)
	}
	access.Clear()
	testConnectRestored(t, events)
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateActive || connection.Reason != "" || connection.Refresh != nil || connection.Tokens[0].Generation != 1 {
		t.Fatalf("the record: %s %s %+v generation %d", connection.State, connection.Reason, connection.Refresh, connection.Tokens[0].Generation)
	}
}
