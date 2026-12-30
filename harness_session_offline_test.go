//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// A session without its store (DESIGN-COMPUTE 7.10, 24.7): only silence lets the person's own session go on, and every answer but the
// claim itself stops its turn.

package sidecar

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a device reaches its store through, which a test can cut, delay or answer for.
type testClaimLink struct {
	http.RoundTripper
	stateLock sync.Mutex
	fault     func(request *http.Request) (*http.Response, error)
	// each request's method and the end of its route: "POST push"
	asked []string
}

func (self *testClaimLink) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	fault := self.fault
	names := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
	if 1 < len(names) && names[len(names)-2] == "segments" {
		names = names[:len(names)-1]
	}
	self.asked = append(self.asked, request.Method+" "+names[len(names)-1])
	self.stateLock.Unlock()
	if fault != nil {
		if response, err := fault(request); response != nil || err != nil {
			return response, err
		}
	}
	return self.RoundTripper.RoundTrip(request)
}

// Nil serves again.
func (self *testClaimLink) set(fault func(request *http.Request) (*http.Response, error)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fault = fault
}

func (self *testClaimLink) requests() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.asked)
}

// The requests after the first count ones.
func (self *testClaimLink) askedAfter(count int) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asked[count:])
}

var errTestNoRoute = &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}

func testLinkFails(err error) func(request *http.Request) (*http.Response, error) {
	return func(request *http.Request) (*http.Response, error) { return nil, err }
}

func testLinkRefuses(t *testing.T, status int, code protocol.EvsRefusalCode) func(request *http.Request) (*http.Response, error) {
	server := &evsTestTransport{handler: evsRefusingHandler(t, status, &protocol.EvsRefusalReply{Code: code}, nil)}
	return server.RoundTrip
}

// Holds each request until release is closed, which then goes on, or until its caller gives up.
func testLinkHolds(release <-chan struct{}) func(request *http.Request) (*http.Response, error) {
	return func(request *http.Request) (*http.Response, error) {
		select {
		case <-release:
			return nil, nil
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}
}

// The first device of testSessionClaimPair, its link in the test's hands.
type testOfflineSession struct {
	writer        *evsTestWriter
	first, second *harnessSessionClaims
	link          *testClaimLink
	clock         *harnessTestClock
	runId         Id
}

func newTestOfflineSession(t *testing.T, runId Id) *testOfflineSession {
	t.Helper()
	writer, first, second := testSessionClaimPair(t, runId)
	link := &testClaimLink{RoundTripper: writer.test.client.http.transport}
	writer.test.client.http.transport = link
	first.silence = &storeSilence{}
	return &testOfflineSession{writer: writer, first: first, second: second, link: link, clock: first.clock.(*harnessTestClock), runId: runId}
}

func (self *testOfflineSession) own(t *testing.T) *harnessSessionLease {
	t.Helper()
	lease, err := self.first.acquireOwn(t.Context(), self.runId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.release)
	return lease
}

// Waits until done, and moves the device's clock on by a second whenever lease waits for the time at which it asks again: never while it
// asks, whose limit is on the same clock.
func testAwaitLease(t *testing.T, what string, clock *harnessTestClock, lease *harnessSessionLease, done func() bool) {
	t.Helper()
	evsTestAwait(t, what, func() bool {
		if done() {
			return true
		}
		if clock.isAwaitedAt(testAsksAgainAt(lease)) {
			clock.Advance(time.Second)
		}
		return false
	})
	if !done() {
		t.FailNow()
	}
}

// When lease.keep asks the next time, or gives the session up.
func testAsksAgainAt(lease *harnessSessionLease) time.Time {
	lease.stateLock.Lock()
	defer lease.stateLock.Unlock()
	settings := lease.claims.settings
	next := lease.start.Add(settings.SessionClaimRenewAfter)
	if lease.standing != sessionHeld {
		next = lease.askedAt.Add(settings.SessionClaimAskAgainAfter)
	}
	if restAt, mayRest := lease.restAtWithLock(); mayRest && restAt.Before(next) {
		return restAt
	}
	return next
}

// Waits until done, and moves clock on by every whenever a loop that steps that often has set its next step.
func testAwaitSteps(t *testing.T, what string, clock *harnessTestClock, every time.Duration, done func() bool) {
	t.Helper()
	evsTestAwait(t, what, func() bool {
		if done() {
			return true
		}
		if clock.isAwaitedAt(clock.Now().Add(every)) {
			clock.Advance(every)
		}
		return false
	})
	if !done() {
		t.FailNow()
	}
}

func (self *testOfflineSession) await(t *testing.T, what string, lease *harnessSessionLease, done func() bool) {
	t.Helper()
	testAwaitLease(t, what, self.clock, lease, done)
}

func testStanding(lease *harnessSessionLease) sessionStanding {
	lease.stateLock.Lock()
	defer lease.stateLock.Unlock()
	return lease.standing
}

// Rule 8. The same session with each kind of silence and each kind of answer.
func TestSessionOfflineIsOnlySilence(t *testing.T) {
	oldEntry := func(session *testOfflineSession, on bool) {
		world := session.writer.world
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		if on {
			world.serveVersion[sessionClaimPath(session.runId)] = 1
		} else {
			delete(world.serveVersion, sessionClaimPath(session.runId))
		}
	}
	forged := func(session *testOfflineSession, on bool) {
		world := session.writer.world
		tokens := world.tokens(sessionClaimPath(session.runId))
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.mutatePath = nil
		if on {
			world.mutatePath = func(reply *protocol.EvsReadPathReply) {
				if path, err := ParseEvsChangedTokenPath(reply.GetTokenPath()); err == nil && path.Equal(tokens) && reply.GetVersion() != nil {
					entry := append([]byte{}, reply.Version.EntryVersion...)
					entry[len(entry)-1] ^= 1
					reply.Version.EntryVersion = entry
				}
			}
		}
	}
	otherSigner := func(session *testOfflineSession, on bool) {
		config, signer := session.writer.world.config, session.writer.world.signer
		config.stateLock.Lock()
		config.identityKeys[signer.sidecarId] = signer.publicKey()
		if on {
			config.identityKeys[signer.sidecarId] = newEvsTestSigner("somebody else").publicKey()
		}
		config.stateLock.Unlock()
		if on {
			session.writer.world.push(&evsTestChange{path: "notes.txt", content: []byte("not signed by a device of the person")})
		}
	}
	for _, c := range []struct {
		name  string
		fault func(request *http.Request) (*http.Response, error)
		lie   func(session *testOfflineSession, on bool)
		want  error
	}{
		{name: "no route", fault: testLinkFails(errTestNoRoute)},
		{name: "no name", fault: testLinkFails(&net.DNSError{Err: "no such host", IsNotFound: true})},
		{name: "the connection broke", fault: testLinkFails(&net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")})},
		{name: "the holder is away", fault: testLinkFails(&EvsHolderOfflineError{Err: ErrStorageHolderOffline})},

		{name: "revoked", fault: testLinkRefuses(t, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE), want: ErrSessionUnconfirmed},
		{name: "token refused", fault: testLinkRefuses(t, http.StatusUnauthorized, 0), want: ErrSessionUnconfirmed},
		{name: "unavailable", fault: testLinkRefuses(t, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE), want: ErrSessionUnconfirmed},
		{name: "a gateway's page", fault: testLinkRefuses(t, http.StatusBadGateway, 0), want: ErrSessionUnconfirmed},
		{name: "the holder denies this device", want: ErrSessionUnconfirmed,
			fault: testLinkFails(&EvsHolderOfflineError{Err: &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketDenied}}})},
		{name: "a certificate nobody vouches for", want: ErrSessionConnectionUnsafe,
			fault: testLinkFails(&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}})},
		{name: "an old version of the claim", lie: oldEntry, want: ErrSessionUnconfirmed},
		{name: "a claim that was changed", lie: forged, want: ErrSessionUnconfirmed},
		{name: "a wrong signature", lie: otherSigner, want: ErrSessionUnconfirmed},
	} {
		func() {
			t.Log(c.name)
			session := newTestOfflineSession(t, NewId())
			lease := session.own(t)
			// a second version of the claim, so that an old one can be served
			if standing, err := lease.noted(t.Context(), sessionHeld, nil); standing != sessionHeld || err != nil {
				t.Fatal(standing, err)
			}
			if standing, err := lease.take(t.Context(), time.Second, true); standing != sessionHeld || err != nil {
				t.Fatal(standing, err)
			}
			if err := lease.work(t.Context()); err != nil || !lease.live() {
				t.Fatal("the session wasn't held to begin with", err)
			}
			session.link.set(c.fault)
			if c.lie != nil {
				c.lie(session, true)
			}
			proof := lease.proved()
			if err := lease.work(t.Context()); !errors.Is(err, c.want) || (err == nil) != (c.want == nil) {
				t.Fatalf("the turn's next step: %v, want %v", err, c.want)
			}
			if !lease.open() {
				t.Fatal("the session was closed")
			}
			if lease.live() || proof.Err() == nil {
				t.Error("the claim still counts as proved, though nobody confirmed it")
			}
			if c.want == nil && lease.admitsAction(t.Context()) {
				t.Error("an outward action was let through")
			}
			if waiting, err := session.writer.test.client.QueueWaiting(true); err != nil || len(waiting) != 0 {
				t.Error("a claim waits in the queue", err)
			}

			session.link.set(nil)
			if c.lie != nil {
				c.lie(session, false)
			}
			session.await(t, "the claim, once the store answers again", lease, lease.live)
			if err := lease.work(t.Context()); err != nil || !lease.admitsAction(t.Context()) {
				t.Fatal("the session didn't go on", err)
			}
		}()
	}
}

// A run that begins without its store takes its claim once the store is there. No step before that asks and waits again.
func TestSessionBeginsOffline(t *testing.T) {
	session := newTestOfflineSession(t, NewId())
	session.link.set(testLinkFails(errTestNoRoute))
	lease := session.own(t)
	asked := session.link.requests()
	for range 5 {
		if err := lease.work(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if session.link.requests() != asked || lease.live() || !lease.open() {
		t.Fatal("a step asked again, or the claim counts as proved")
	}
	session.link.set(nil)
	session.await(t, "the claim", lease, lease.live)
	vault, _ := session.second.open()
	claim, _, err := vault.read(t.Context(), session.runId, session.second.settings)
	if err != nil || claim == nil || *claim != lease.claim {
		t.Fatal("the other device doesn't see the claim", claim, err)
	}
	if _, err := session.second.acquireOwn(t.Context(), session.runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("two devices have the session", err)
	}
}

// Another device took the session meanwhile: the one that comes back closes its own and writes nothing over the other's claim.
func TestSessionTakenWhileOffline(t *testing.T) {
	for _, startsOffline := range []bool{false, true} {
		func() {
			t.Log(fmt.Sprintf("began offline %t", startsOffline))
			session := newTestOfflineSession(t, NewId())
			var lease *harnessSessionLease
			if startsOffline {
				session.link.set(testLinkFails(errTestNoRoute))
				lease = session.own(t)
			} else {
				lease = session.own(t)
				if _, err := session.second.acquireOwn(t.Context(), session.runId); !errors.Is(err, ErrSessionClaimHeld) {
					t.Fatal(err)
				}
				session.link.set(testLinkFails(errTestNoRoute))
				// its own term passes, and the other device's wait for it
				session.await(t, "the end of the proof", lease, func() bool { return !lease.live() })
				session.second.clock.(*harnessTestClock).Advance(session.first.settings.SessionClaimDuration + time.Second)
			}
			if err := lease.work(t.Context()); err != nil || !lease.open() {
				t.Fatal("the session didn't go on offline", err)
			}
			successor, err := session.second.acquireOwn(t.Context(), session.runId)
			if err != nil {
				t.Fatal(err)
			}
			defer successor.release()
			if err := lease.work(t.Context()); err != nil {
				t.Fatal("silence counted as an answer", err)
			}
			session.link.set(nil)
			session.await(t, "the end of the session here", lease, func() bool { return !lease.open() })
			if err := lease.work(t.Context()); !errors.Is(err, ErrSessionClaimUnavailable) || errors.Is(err, ErrSessionUnconfirmed) {
				t.Fatal("a lost session took a step", err)
			}
			if !successor.verify(t.Context()) {
				t.Fatal("the device that came back wrote over the other's claim")
			}
		}()
	}
}

// The claim was written and its answer was lost: the device finds its own claim and keeps the session.
func TestSessionClaimAnswerLost(t *testing.T) {
	session := newTestOfflineSession(t, NewId())
	var lost sync.Once
	session.link.set(func(request *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(request.URL.Path, "/push") {
			return nil, nil
		}
		response, err := session.link.RoundTripper.RoundTrip(request)
		if err != nil || response.StatusCode != http.StatusOK {
			return response, err
		}
		lost.Do(func() {
			response.Body.Close()
			response, err = nil, &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
			// and nothing more is heard
			session.link.set(testLinkFails(errTestNoRoute))
		})
		return response, err
	})
	lease := session.own(t)
	if lease.live() || !lease.open() {
		t.Fatal("a claim without an answer counts as proved")
	}
	vault, _ := session.second.open()
	if claim, _, err := vault.read(t.Context(), session.runId, session.second.settings); err != nil || claim == nil || *claim != lease.claim {
		t.Fatal("the write didn't arrive, so this tests nothing", claim, err)
	}
	session.link.set(nil)
	session.await(t, "the claim", lease, lease.live)
}

// An answer that is only slow: within the turn's wait it is the answer, after it the turn goes on and the lease waits longer.
func TestSessionSlowAnswer(t *testing.T) {
	for _, delay := range []time.Duration{2 * time.Second, 20 * time.Second} {
		func() {
			t.Log(delay.String())
			session := newTestOfflineSession(t, NewId())
			lease := session.own(t)
			release := make(chan struct{})
			held := make(chan struct{}, 100)
			hold := testLinkHolds(release)
			session.link.set(func(request *http.Request) (*http.Response, error) {
				held <- struct{}{}
				return hold(request)
			})
			step := make(chan error, 1)
			go func() { step <- lease.work(t.Context()) }()
			<-held
			waited := min(delay, session.first.settings.SessionClaimOfflineAfter)
			session.clock.Advance(waited)
			if delay < session.first.settings.SessionClaimOfflineAfter {
				close(release)
			}
			if err := <-step; err != nil {
				t.Fatal(err)
			}
			if want := delay < session.first.settings.SessionClaimOfflineAfter; lease.live() != want {
				t.Fatalf("proved %t, want %t", lease.live(), want)
			}
			if waited == delay {
				return
			}
			for at := waited; at < delay; at += time.Second {
				if err := lease.work(t.Context()); err != nil {
					t.Fatal(err)
				}
				session.clock.Advance(time.Second)
			}
			close(release)
			session.await(t, "the claim", lease, lease.live)
		}()
	}
}

// A refusal that the store's client waits after and asks again: our own limit ends it, and the turn still stops.
func TestSessionRefusalUnderTheLimit(t *testing.T) {
	session := newTestOfflineSession(t, NewId())
	lease := session.own(t)
	refuse := testLinkRefuses(t, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	hold := testLinkHolds(nil)
	again := make(chan struct{}, 100)
	first := true
	session.link.set(func(request *http.Request) (*http.Response, error) {
		if first {
			first = false
			return refuse(request)
		}
		again <- struct{}{}
		return hold(request)
	})
	step := make(chan error, 1)
	go func() { step <- lease.work(t.Context()) }()
	<-again
	session.clock.Advance(session.first.settings.SessionClaimOfflineAfter)
	if err := <-step; !errors.Is(err, ErrSessionUnconfirmed) {
		t.Fatal("a store that asked to wait counts as no store", err)
	}
	if !lease.open() || lease.live() {
		t.Fatal("open and not proved, that is what it is")
	}
}

// A store with too many writes at once asks to come again in 5 s. The start and the turn wait for that longer than for a store that says
// nothing, and go on once the claim is there. They don't go on without it, and neither waits for ever.
func TestSessionWaitsForABusyStore(t *testing.T) {
	refuse := func() func(request *http.Request) (*http.Response, error) {
		server := &evsTestTransport{handler: evsRefusingHandler(t, http.StatusTooManyRequests,
			&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED, RetryAfterMs: 5000}, nil)}
		return server.RoundTrip
	}()
	for _, c := range []struct {
		name string
		// the route that the store has no room for
		route string
		start bool
		// the store takes the second request
		isServed bool
	}{
		{name: "a start", route: "push", start: true, isServed: true},
		{name: "a start at a store that stays busy", route: "push", start: true},
		{name: "a turn", isServed: true},
		{name: "a turn at a store that stays busy"},
	} {
		func() {
			t.Log(c.name)
			session := newTestOfflineSession(t, NewId())
			var lease *harnessSessionLease
			if !c.start {
				lease = session.own(t)
			}
			release := make(chan struct{})
			hold := testLinkHolds(release)
			again := make(chan struct{}, 100)
			var asked atomic.Int64
			session.link.set(func(request *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(request.URL.Path, c.route) {
					return nil, nil
				}
				if asked.Add(1) == 1 {
					return refuse(request)
				}
				again <- struct{}{}
				return hold(request)
			})
			step := make(chan error, 1)
			go func() {
				if !c.start {
					step <- lease.work(t.Context())
					return
				}
				started, err := session.first.acquireOwn(t.Context(), session.runId)
				if err == nil {
					lease = started
					t.Cleanup(started.release)
				}
				step <- err
			}()
			<-again
			settings := session.first.settings
			session.clock.Advance(settings.SessionClaimOfflineAfter)
			if c.isServed {
				close(release)
				if err := <-step; err != nil {
					t.Fatal("the store's wait counted as its refusal", err)
				}
				if !lease.live() {
					t.Fatal("it went on without the claim")
				}
				return
			}
			session.clock.Advance(settings.SessionClaimTimeout - settings.SessionClaimOfflineAfter)
			if err := <-step; !errors.Is(err, ErrSessionUnconfirmed) {
				t.Fatal("it went on without the claim", err)
			}
			if !c.start && (!lease.open() || lease.live()) {
				t.Fatal("open and not proved, that is what it is")
			}
		}()
	}
}

// The turn's own end isn't an answer, and it changes nothing for the session.
func TestSessionStepGivenUp(t *testing.T) {
	session := newTestOfflineSession(t, NewId())
	lease := session.own(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := lease.work(ctx); err == nil {
		t.Fatal("a step of a turn that ended")
	}
	if !lease.live() || testStanding(lease) != sessionHeld {
		t.Fatal("the session paid for it")
	}
}

// In a Community network the store is a device. Away is away; what it answers is an answer. The person's own session goes on
// without its claim's proof. Any other keeps its claim, which no other device can take while the store's device is away, and
// its step asks nothing of the store.
func TestSessionOfflineCommunityHolder(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	runId, otherId := NewId(), NewId()
	writer.server.know(sessionClaimPath(runId), sessionClaimPath(otherId))
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_VAULT
	vault := &sessionClaimVault{repo: writer.repo, device: writer.world.signer.sidecarId, swapped: writer.test.client.http.endpointSwapped(),
		admitted: func(bool) bool { return true }}
	clock := newHarnessTestClock()
	claims := &harnessSessionClaims{settings: DefaultHarnessSettings(), clock: clock, open: func() (*sessionClaimVault, error) { return vault, nil }}
	own, err := claims.acquireOwn(t.Context(), runId)
	if err != nil {
		t.Fatal(err)
	}
	defer own.release()
	other, err := claims.acquire(t.Context(), otherId)
	if err != nil {
		t.Fatal(err)
	}
	defer other.release()
	writer.holder.goAway()
	if err := other.work(t.Context()); err != nil || !other.verify(t.Context()) || !other.live() {
		t.Fatal("a lease that isn't the person's own waited for the store, or ended with its holder away", err)
	}
	if err := own.work(t.Context()); err != nil || !own.open() || own.live() {
		t.Fatal("the person's own session stopped", err)
	}
	if waiting, err := writer.test.client.QueueWaiting(true); err != nil || len(waiting) != 0 {
		t.Fatal("a claim went into the offline queue", err)
	}
	writer.holder.comeBack()
	testAwaitLease(t, "the claim, taken again", clock, own, own.live)
}

// An agent on this device whose session has its claim in the synthetic store, reopened as the app does at its start.
func newTestOfflineAgent(t *testing.T, approval *harnessApprovalWorld, tools map[string]*HarnessToolSpec) (*testOfflineSession, *harnessTestWorld, *harnessAgent) {
	t.Helper()
	args := &HarnessArgs{}
	if approval != nil {
		args.Gate, args.Approvals = approval.gate, approval.approvals
	}
	session, world, agent := newTestOfflineAgentOn(t, args, tools)
	if approval != nil {
		approval.gate.runs = world.runs
	}
	return session, world, agent
}

// newTestOfflineAgent, with the gate and the approvals of args.
func newTestOfflineAgentOn(t *testing.T, args *HarnessArgs, tools map[string]*HarnessToolSpec) (*testOfflineSession, *harnessTestWorld, *harnessAgent) {
	t.Helper()
	registry := newHarnessTestOpenRuns()
	args.OpenRuns = registry
	world := newHarnessTestWorld(t, nil, tools, args)
	if tools == nil {
		tools = map[string]*HarnessToolSpec{}
	}
	session := newTestOfflineSession(t, world.agent(t, &HarnessAgentSpec{Name: "registered"}).Run().Id())
	harness, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs, RunBudgets: world.runBudgets,
		Clock: session.clock, Tools: tools, TurnHooks: map[string]HarnessTurnHook{}, Gate: args.Gate, Approvals: args.Approvals,
		Network: world.harness.network, WorkspaceParent: t.TempDir(), OpenRuns: registry, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(harness.Close)
	harness.reviewSettings = harnessTestSingleWorkerSettings
	harness.sessionClaims = session.first
	opened, err := harness.Reopen(t.Context())
	if err != nil || len(opened) != 1 {
		t.Fatal("could not reopen the registered run", err)
	}
	agent := opened[0].(*harnessAgent)
	if !agent.lease.goesOn || !agent.lease.live() {
		t.Fatal("the person's own session doesn't have its claim")
	}
	return session, world, agent
}

// A skill whose registration of an agent fails with err.
type testUnregisteredSkill struct {
	HarnessSkill
	err error
}

// Registers nobody.
func (self *testUnregisteredSkill) Register(ctx context.Context, registration *HarnessAgentRegistration) (string, error) {
	return "", self.err
}

// The first claim of the person's own session may wait for the store, its agent's card may not: the start says that the store is
// silent and names no request. A holder that is away and a refusal keep their own words.
func TestAgentStartsOnlyOnceTheStoreAnswers(t *testing.T) {
	silent := fmt.Errorf("evs %s: %w", "POST /evs/v1/repos/{repo_id}/read", storeTransportFailure{error: errTestNoRoute})
	away := &EvsHolderOfflineError{}
	refused := &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}
	for _, test := range []struct {
		name string
		err  error
		// what the person reads, empty for err's own words
		want string
	}{
		{name: "silent", err: silent, want: errSessionStartUnanswered.Error()},
		{name: "the holder is away", err: away},
		{name: "refused", err: refused},
	} {
		world := newHarnessTestWorld(t, nil, nil, nil)
		world.harness.skill = &testUnregisteredSkill{HarnessSkill: world.skill, err: test.err}
		agent, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: "sam", Model: harnessTestModel})
		if agent != nil || !errors.Is(err, test.err) {
			t.Fatalf("%s: the start ended with %v, %v", test.name, agent, err)
		}
		want := test.want
		if want == "" {
			want = test.err.Error()
		}
		if err.Error() != want || errors.Is(err, ErrSessionClaimUnavailable) != (test.want != "") {
			t.Fatalf("%s: the start says %q, want %q", test.name, err, want)
		}
		if len(world.harness.Agents()) != 0 {
			t.Fatalf("%s: an agent stands that did not start", test.name)
		}
	}
}

// Turns of an open agent: silence lets them run, an answer that isn't the claim stops them with its reason and leaves the agent open.
func TestSessionTurnsWithoutTheStore(t *testing.T) {
	session, world, agent := newTestOfflineAgent(t, nil, nil)
	log := harnessCollect(t, agent)
	for _, step := range []struct {
		name  string
		fault func(request *http.Request) (*http.Response, error)
		want  string
	}{
		{name: "online", fault: nil, want: HarnessStopEnded},
		{name: "offline", fault: testLinkFails(errTestNoRoute), want: HarnessStopEnded},
		{name: "offline still", fault: testLinkFails(errTestNoRoute), want: HarnessStopEnded},
		{name: "online again", fault: nil, want: HarnessStopEnded},
		{name: "revoked", fault: testLinkRefuses(t, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE), want: HarnessStopSessionUnconfirmed},
		{name: "a sign-in page", fault: testLinkFails(&tls.CertificateVerificationError{Err: x509.HostnameError{Host: "evs.example", Certificate: &x509.Certificate{}}}), want: HarnessStopConnectionUnsafe},
		{name: "at home", fault: nil, want: HarnessStopEnded},
	} {
		session.link.set(step.fault)
		if step.fault == nil {
			session.await(t, "the claim", agent.lease, agent.lease.live)
		}
		before := len(world.router.made())
		if step.want == HarnessStopEnded {
			world.router.script(harnessTextCall("Here."))
		}
		harnessPromptIdle(t, agent, "Hello.")
		events := log.until(t, HarnessEventAgentSettled)
		if reason := harnessStopReason(events[len(events)-1]); reason != step.want {
			t.Fatalf("%s: the turn ended with %q, want %q", step.name, reason, step.want)
		}
		made := len(world.router.made()) - before
		if want := step.want == HarnessStopEnded; want != (made == 1) || !want && made != 0 {
			t.Fatalf("%s: %d model calls", step.name, made)
		}
	}
	if len(agent.harness.Agents()) != 1 {
		t.Fatal("the agent was closed")
	}
}

// A turn that the person stops while the store is away says nothing of the session's claim: the session goes on without its proof.
func TestSessionStoppedOffline(t *testing.T) {
	session, world, agent := newTestOfflineAgent(t, nil, nil)
	log := harnessCollect(t, agent)
	session.link.set(testLinkFails(errTestNoRoute))
	call := harnessTextCall("Here.")
	call.release = make(chan struct{})
	world.router.script(call)
	harnessPromptIdle(t, agent, "Hello.")
	harnessAwait(t, "the model's call", world.router.called)
	if agent.lease.live() || !agent.lease.open() {
		t.Fatal("the session isn't open offline, so this tests nothing")
	}
	agent.Abort()
	events := log.until(t, HarnessEventAgentSettled)
	var shown string
	events[len(events)-1].Decode("errorMessage", &shown)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopAborted || shown != "" {
		t.Fatalf("the stopped turn ended %q and says %q", reason, shown)
	}
}

// An outward action needs the claim, offline too where nobody has to approve it: it says so, and nothing runs. These approvals can't say
// where the person gave one, so nobody is asked either (harness_session_approved_here_test.go has those that can).
func TestSessionOutwardActionWaitsForTheClaim(t *testing.T) {
	session := newTestOfflineSession(t, NewId())
	lease := session.own(t)
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	gate := &harnessTestGate{approvals: newHarnessTestApprovals(), runs: runs, approvalId: NewId(), presented: make(chan struct{}, 64)}
	world := &harnessApprovalWorld{runs: runs, approvals: gate.approvals, gate: gate, effect: &harnessTestEffect{}, emitter: newHarnessUiTestEmitter()}
	world.run = newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: gate, Approvals: gate.approvals, Emit: world.emitter.emit, lease: lease})

	session.link.set(testLinkFails(errTestNoRoute))
	if err := lease.work(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-world.authorizeAsync(t); !errors.Is(err, ErrSessionActionWaits) {
		t.Fatal("offline:", err)
	}
	if presentations, _ := gate.counts(); presentations != 0 || world.effect.count() != 0 {
		t.Fatal("the action reached the gate, or ran")
	}
	session.link.set(nil)
	session.await(t, "the claim", lease, lease.live)
	done := world.authorizeAsync(t)
	world.awaitPresentations(t, 1)
	select {
	case err := <-done:
		t.Fatal("no approval was asked for:", err)
	default:
	}
}

// A parked action that is approved while the network is away waits for the claim, as a wait of its own that the run shows. It runs
// once, when the network is back, and never after its approval's end.
func TestSessionParkedActionWaitsForTheClaim(t *testing.T) {
	for name, isBack := range map[string]bool{"the network comes back": true, "the approval ends first": false} {
		func() {
			t.Log(name)
			approval := newHarnessApprovalWorld(t, nil)
			request := approval.request(t)
			spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
				outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
			session, world, agent := newTestOfflineAgent(t, approval, map[string]*HarnessToolSpec{spec.Name: spec})
			log := harnessCollect(t, agent)
			thread := agent.harness.threadLog()
			world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("Waiting."), harnessTextCall("Done."))
			harnessPromptIdle(t, agent, "Send a note.")
			parked := log.until(t, HarnessEventCallParked)
			view := parked[len(parked)-1].ParkedCall()
			log.until(t, HarnessEventAgentSettled)

			session.link.set(testLinkFails(errTestNoRoute))
			session.await(t, "the end of the claim's proof", agent.lease, func() bool { return !agent.lease.live() })
			approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
			waits := func() bool {
				return slices.ContainsFunc(agent.harness.RunWaits(agent.run.Id()).Open, func(wait *HarnessWaitRecord) bool {
					return wait.Row == "K-144" && wait.CallId == "send" && wait.Deadline.Equal(view.Expires)
				})
			}
			evsTestAwait(t, "the wait for the claim", waits)
			if presentations, reserves := approval.gate.counts(); presentations != 1 || reserves != 0 || approval.effect.count() != 0 {
				t.Fatalf("while the network is away: %d presentations, %d reserves, %d effects", presentations, reserves, approval.effect.count())
			}

			effects, outcome := 0, HarnessParkedExpired
			if isBack {
				effects, outcome = 1, HarnessParkedRan
				session.link.set(nil)
				session.await(t, "the claim, with the call waiting", agent.lease, agent.lease.live)
			} else {
				session.clock.Advance(view.Expires.Sub(session.clock.Now()))
			}
			evsTestAwait(t, "the end of the wait", func() bool { return !waits() })
			ended := log.until(t, HarnessEventCallResumed)
			if event := ended[len(ended)-1].ParkedCall(); event == nil || event.Outcome != outcome || approval.effect.count() != effects {
				t.Fatalf("%d effects, and the call ended as %+v", approval.effect.count(), event)
			}
			session.link.set(nil)
			session.await(t, "the claim", agent.lease, agent.lease.live)
			agent.parkedWorkers.Wait()
			if approval.effect.count() != effects {
				t.Fatal("the action ran later")
			}
			if thread.waits(agent.id) {
				t.Fatal("a thread opened after the call's end still shows an approval to answer")
			}
		}()
	}
}

// The app ends as a parked action is approved: the call ends unrun, though this device still has its claim, and doesn't ask for the claim
// over and over until its agent is closed.
func TestSessionParkedActionEndsAsTheAppEnds(t *testing.T) {
	approval := newHarnessApprovalWorld(t, nil)
	request := approval.request(t)
	spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
	session, world, agent := newTestOfflineAgent(t, approval, map[string]*HarnessToolSpec{spec.Name: spec})
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("Waiting."))
	harnessPromptIdle(t, agent, "Send a note.")
	parked := log.until(t, HarnessEventCallParked)
	view := parked[len(parked)-1].ParkedCall()
	log.until(t, HarnessEventAgentSettled)

	session.first.seal()
	approval.approvals.decide(view.ApprovalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		agent.parkedWorkers.Wait()
	}()
	evsTestAwait(t, "the end of the call", func() bool {
		select {
		case <-ended:
			return true
		default:
			return false
		}
	})
	if !agent.lease.live() || agent.isClosed() {
		t.Fatal("the claim or the agent ended first, so this tests nothing")
	}
	if _, reserves := approval.gate.counts(); reserves != 0 || approval.effect.count() != 0 {
		t.Fatalf("%d reserves, %d effects", reserves, approval.effect.count())
	}
}

// What a device wrote while it was cut off is judged by the network's log and never by the device: the entry comes in as long as the
// log lets the device write when it is sent, whichever head the device wrote it under. Of one that was revoked meanwhile nothing does.
func TestSessionEntriesAfterTheDeviceWasRevoked(t *testing.T) {
	world := NewDirectoryAuthTestNetwork(t)
	device := world.net.device("directory revoked", world.MemberId)
	if device.sidecarId != world.Revoked {
		t.Fatal("not the revoked device")
	}
	// the head that the device was cut off at
	held := world.PinAt(world.VaultAt)
	encoded, err := proto.Marshal(&protocol.RecordHeader{
		EntryId: NewId().Bytes(), LogId: world.VaultId.Bytes(), WriterSidecarId: device.sidecarId.Bytes(), Seq: 1,
		PrevSha256: make([]byte, sha256.Size), RunId: NewId().Bytes(), TimeMillis: world.net.statesAt[world.VaultAt].TimeMs(),
		Kind: uint32(RecordKindSessionEntry), Source: uint32(RecordSourceObserved), BodyCommitment: make([]byte, sha256.Size),
		PolicyVersion: held.GetVersion(),
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{
		Type: uint32(bridge.SignedType_SIGNED_RECORD_HEADER), SignerId: device.sidecarId.Bytes(), Body: encoded,
		Signature: device.signingKey().Sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, encoded),
	})
	if err != nil {
		t.Fatal(err)
	}
	auth := NewRecordAuthView(world.net.log.State())
	verify := func(pin *bridge.AuthPin) error {
		_, err := VerifyRecordEntry(auth, world.VaultId, signed, &RecordEntryArrival{StreamSidecarId: device.sidecarId, PushPin: pin})
		return err
	}
	if err := verify(held); err != nil {
		t.Fatal("sent while the device may write:", err)
	}
	if world.RevokedAt <= world.VaultAt {
		t.Fatalf("revoked at %d, cut off at %d", world.RevokedAt, world.VaultAt)
	}
	for _, position := range []uint64{world.RevokedAt, world.Tip()} {
		if err := verify(world.PinAt(position)); !errors.Is(err, ErrRecordEntryRefused) {
			t.Fatalf("sent at %d, revoked at %d: %v", position, world.RevokedAt, err)
		}
	}
}
