//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/connect"
)

// A Sidecar that runs mail, with an evs client and a config follower whose state the test sets.
type startingTestWorld struct {
	sidecar  *Sidecar
	mail     *MailClient
	follower *SidecarConfigFollower
	clock    *testConfigClock
}

func newStartingTestWorld(t *testing.T) *startingTestWorld {
	t.Helper()
	local, _, _, clock := openForegroundTestSidecar(t, SidecarForegroundSettings{})
	awaitSidecarStatus(t, local, atStatus(SidecarStateOnline, 1))
	// a zone that is read already, so that mail's passes ask no server
	dns, err := local.Dns()
	if err != nil {
		t.Fatal(err)
	}
	func() {
		dns.stateLock.Lock()
		defer dns.stateLock.Unlock()
		dns.zone = &DnsZone{NetworkId: *local.knownNetworkId(), Label: "mail", Root: "example.org"}
		dns.fetchTime = clock.Now()
	}()
	// a time that nothing else waits for
	settings := DefaultMailSettings()
	settings.UnboundCheckInterval = 7*time.Second + 123*time.Millisecond
	if _, err := local.MailWith(settings); err != nil {
		t.Fatal(err)
	}
	mail, err := local.StartMail()
	if err != nil {
		t.Fatal(err)
	}
	return &startingTestWorld{sidecar: local, mail: mail, clock: clock}
}

// The network's log is followed from here on, as far as state says.
func (self *startingTestWorld) follow(state SidecarConfigFollowerState, reason string) {
	if self.follower == nil {
		ctx, cancel := context.WithCancel(context.Background())
		self.follower = &SidecarConfigFollower{sidecar: self.sidecar, clock: self.clock, ctx: ctx, cancel: cancel,
			state: NewMonitorValue(state), client: &ConfigClient{}}
		self.sidecar.configFollower.Store(self.follower)
	}
	self.follower.stateLock.Lock()
	defer self.follower.stateLock.Unlock()
	self.follower.reason = reason
	self.follower.state.Set(state)
}

// An evs client and a verified state, as mail's pass binds them.
func (self *startingTestWorld) mailBinding(t *testing.T) *MailBinding {
	t.Helper()
	engine := NewAclEngine(NewId(), nil, nil, nil)
	if err := engine.Install(&AclState{pin: aclTestEnginePin(1, "starting")}, nil); err != nil {
		t.Fatal(err)
	}
	return &MailBinding{Evs: &EvsClient{args: &EvsClientArgs{}}, Engine: engine}
}

// What a read that began at start and failed with failure is answered as: "", "runs" or "waits".
func startingTestAnswer(t *testing.T, start *SidecarStart, failure error) string {
	t.Helper()
	err := start.Failure(failure)
	if !errors.Is(err, failure) || err.Error() != failure.Error() {
		t.Fatalf("%v is answered as %v", failure, err)
	}
	starting := (*SidecarStartingError)(nil)
	switch {
	case !errors.As(err, &starting):
		return ""
	case starting.Waits:
		return DaemonStartWaits
	}
	return DaemonStartRuns
}

// A read fails for want of the start from an unlock until the log stands, and never once it does, for whatever reason.
func TestReadFailsForTheStartWhileItRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newStartingTestWorld(t)
		synctest.Wait()
		require := func(step string, want string) {
			t.Helper()
			for _, failure := range []error{
				ErrMailUnbound, ErrRecordVaultNotReady, ErrCalendarLinkRefused, context.DeadlineExceeded, errors.New("anything"),
			} {
				if got := startingTestAnswer(t, world.sidecar.StartOf(), failure); got != want {
					t.Errorf("%s: %v is told as %q, want %q", step, failure, got, want)
				}
			}
		}
		require("nothing follows the log yet", DaemonStartRuns)
		world.follow(SidecarConfigFollowerWaiting, "")
		require("the follower waits for its generation", DaemonStartRuns)
		world.follow(SidecarConfigFollowerAnchoring, "")
		require("the anchor is read", DaemonStartRuns)
		world.follow(SidecarConfigFollowerAnchoring, "api serves no genesis")
		require("the network is only being set up", DaemonStartRuns)
		world.follow(SidecarConfigFollowerCatchingUp, "")
		require("the log is read", DaemonStartRuns)

		// with no connection there is nothing to wait for in silence
		world.follower.client.followFailed.Store(true)
		require("one read of the log failed", DaemonStartRuns)
		setState := func(state SidecarState) {
			world.sidecar.stateLock.Lock()
			defer world.sidecar.stateLock.Unlock()
			world.sidecar.lifecycle.state = state
		}
		setState(SidecarStateOffline)
		require("no connection to read the log by", DaemonStartWaits)
		setState(SidecarStateOnline)
		world.follower.client.followFailed.Store(false)

		// neither the server's answer nor a refusal nor a storage that moves comes of it
		start := world.sidecar.StartOf()
		for _, failure := range []error{
			&connect.HttpStatusError{StatusCode: http.StatusForbidden}, ErrSidecarActRefused, &StorageSwitchingError{},
		} {
			if err := start.Failure(failure); err != failure {
				t.Errorf("%v is answered as %#v", failure, err)
			}
		}
		if err := start.Failure(nil); err != nil {
			t.Error(err)
		}

		// a read that began before the log stood may answer now, one that begins after has failed
		world.follow(SidecarConfigFollowerStanding, "")
		if got := startingTestAnswer(t, start, ErrMailUnbound); got != DaemonStartRuns {
			t.Errorf("a read across the end of the start is told as %q", got)
		}
		require("the device stands", "")

		// its mail has all that it binds, and is not bound yet
		binding := world.mailBinding(t)
		leg := world.sidecar.leg.(*sidecarConnectLeg)
		setComponents := func(change func(components []SidecarComponent) []SidecarComponent) {
			leg.stateLock.Lock()
			defer leg.stateLock.Unlock()
			leg.components = change(leg.components)
		}
		evs := &EvsComponent{client: binding.Evs}
		setComponents(func(components []SidecarComponent) []SidecarComponent { return append(components, evs) })
		defer setComponents(func(components []SidecarComponent) []SidecarComponent {
			return slices.DeleteFunc(components, func(component SidecarComponent) bool { return component == evs })
		})
		require("mail is not bound yet", DaemonStartRuns)
		setBinding := func(binding *MailBinding) {
			world.mail.stateLock.Lock()
			defer world.mail.stateLock.Unlock()
			world.mail.binding = binding
		}
		setBinding(binding)
		require("mail is bound", "")
		setBinding(nil)

		world.follow(SidecarConfigFollowerRefused, "another chain")
		require("the log is refused", "")
	})
}

// A start with nothing to show for is a failure after 30 s. One that says how far it is takes as long as it needs.
func TestStartThatTakesTooLongIsAFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newStartingTestWorld(t)
		synctest.Wait()
		world.follow(SidecarConfigFollowerCatchingUp, "")
		require := func(step string, want string) {
			t.Helper()
			if got := startingTestAnswer(t, world.sidecar.StartOf(), ErrMailUnbound); got != want {
				t.Errorf("%s: told as %q, want %q", step, got, want)
			}
		}
		require("at once", DaemonStartRuns)
		world.clock.Advance(sidecarStartTimeout - time.Second)
		require("before its time", DaemonStartRuns)
		world.clock.Advance(time.Second)
		require("after its time", DaemonStartWaits)
		for done := range uint64(4) {
			world.follower.client.noteStartProgress(done, 4)
			require(fmt.Sprintf("%d of 4 checked", done), DaemonStartRuns)
			world.clock.Advance(sidecarStartTimeout - time.Second)
			require(fmt.Sprintf("%d of 4 checked, a while ago", done), DaemonStartRuns)
		}
		world.clock.Advance(time.Second)
		require("a check that stands still", DaemonStartWaits)
	})
}

// A device that stands may read before another device handed it the keys: the read is made again quietly for as long as a
// start takes, and then while its failure is shown. A device that is revoked waits for no key.
func TestReadWaitsForAKeyOnItsWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newStartingTestWorld(t)
		synctest.Wait()
		missing := fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, ErrGkmKeyMissing)
		require := func(step string, failure error, want string) {
			t.Helper()
			if got := startingTestAnswer(t, world.sidecar.StartOf(), failure); got != want {
				t.Errorf("%s: %v is told as %q, want %q", step, failure, got, want)
			}
		}
		world.follow(SidecarConfigFollowerCatchingUp, "")
		require("the log is read", missing, DaemonStartRuns)
		world.follow(SidecarConfigFollowerStanding, "")
		require("the device stands", missing, DaemonStartRuns)
		require("the device stands", ErrGkmUnavailable, "")
		require("the vault says itself that it waits", fmt.Errorf("%w: %w", ErrRecordVaultKeyWaiting, missing), DaemonStartWaits)
		world.clock.Advance(sidecarStartTimeout - time.Second)
		require("before its time", missing, DaemonStartRuns)
		world.clock.Advance(time.Second)
		require("after its time", missing, DaemonStartWaits)

		// it starts again, as after a lock
		world.follow(SidecarConfigFollowerCatchingUp, "")
		require("it starts again", missing, DaemonStartRuns)
		world.follow(SidecarConfigFollowerStanding, "")
		require("it stands again", missing, DaemonStartRuns)

		world.sidecar.stateLock.Lock()
		world.sidecar.lifecycle.state = SidecarStateRevoked
		world.sidecar.stateLock.Unlock()
		require("the device is revoked", missing, "")
	})
}

// Acknowledgments that do not read while the device starts leave the list without whose they are, and it says where the
// start is, so a screen reads it again and names nobody as the one to acknowledge.
func TestDisclosuresSayThatTheDeviceStarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world, disclosures := newStartingTestWorld(t), newTestDisclosureAckWorld(t)
		synctest.Wait()
		component := &computeDisclosureComponent{
			sidecar: world.sidecar, settings: disclosures.registry.Settings(), registry: disclosures.registry,
			acks: disclosures.acks, marks: disclosures.marks, check: disclosures.check,
		}
		require := func(step string, start string, scope ComputeDisclosureScope) {
			t.Helper()
			list, err := component.list(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			if got := list.Disclosures[0].Scope; list.Start != start || got != scope {
				t.Errorf("%s: start %q and scope %q, want %q and %q", step, list.Start, got, start, scope)
			}
		}
		world.follow(SidecarConfigFollowerCatchingUp, "")
		require("the log is read, and the acknowledgments too", "", ComputeDisclosureScopePerson)
		disclosures.config.vault.historyErr = errors.New("no session yet")
		require("the log is read", DaemonStartRuns, "")
		world.clock.Advance(sidecarStartTimeout)
		require("the start takes too long", DaemonStartWaits, "")
		world.follow(SidecarConfigFollowerStanding, "")
		require("the device stands", "", "")
		disclosures.config.vault.historyErr = nil
		require("the acknowledgments read", "", ComputeDisclosureScopePerson)
	})
}

// Mail binds as soon as the Sidecar tells that its log or its replica stands, with no wait for the next check, and what
// waits for the mail hears that it is bound.
func TestMailBindsAsTheSidecarStands(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		world := newStartingTestWorld(t)
		synctest.Wait()
		passes := func() int {
			count := 0
			for {
				select {
				case timeout := <-world.clock.armed:
					if timeout == world.mail.settings.UnboundCheckInterval {
						count++
					}
				default:
					return count
				}
			}
		}
		if passes() == 0 {
			t.Fatal("mail does not wait to be bound")
		}
		synctest.Wait()
		if count := passes(); count != 0 {
			t.Fatalf("%d more passes with nothing told", count)
		}
		world.sidecar.memberReplicaChanged()
		synctest.Wait()
		if count := passes(); count != 1 {
			t.Fatalf("%d passes as the Sidecar told of a change, want one", count)
		}

		_, changed := world.sidecar.WatchMemberReplica()
		world.mail.Bind(world.mailBinding(t))
		select {
		case <-changed:
		default:
			t.Fatal("nothing told that mail is bound")
		}
	})
}

// The daemon's answer names the start beside the reason, which an older client reads alone.
func TestDaemonTellsOfItsStart(t *testing.T) {
	for _, test := range []struct {
		err    error
		reason string
		start  string
	}{
		{err: ErrMailUnbound},
		{err: &SidecarStartingError{cause: ErrMailUnbound}, start: DaemonStartRuns},
		{err: &SidecarStartingError{cause: ErrMailUnbound, Waits: true}, start: DaemonStartWaits},
		{err: &SidecarStartingError{cause: ErrRecordVaultNotReady}, reason: RecordVaultWaitingNotReady, start: DaemonStartRuns},
		{err: ErrRecordVaultNotReady, reason: RecordVaultWaitingNotReady},
	} {
		data := newDaemonRpcErrorData(test.err)
		if test.reason == "" && test.start == "" {
			if data != nil {
				t.Errorf("%v: %+v", test.err, data)
			}
			continue
		}
		if data == nil || data.Reason != test.reason || data.Start != test.start {
			t.Errorf("%v: %+v", test.err, data)
		}
	}
}
