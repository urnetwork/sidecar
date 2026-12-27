//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A store of claims that turns requests away for a while, as one with too many at once, which says nothing of any claim.
type attachedBusyTestStore struct {
	handler http.Handler

	stateLock sync.Mutex
	// the claim reads it still answers, then those it turns away; it answers every one after them
	answers, refusals int
}

func (self *attachedBusyTestStore) ServeHTTP(answer http.ResponseWriter, request *http.Request) {
	refused := func() bool {
		if !evsTestIsRead(request) {
			return false
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if 0 < self.answers {
			self.answers -= 1
			return false
		}
		if 0 < self.refusals {
			self.refusals -= 1
			return true
		}
		return false
	}()
	if refused {
		answer.WriteHeader(http.StatusTooManyRequests)
		return
	}
	self.handler.ServeHTTP(answer, request)
}

// More reads than any test here makes.
const attachedBusyTestReads = 1 << 20

// Names the reads to come and answers those that were left of the ones named before.
func (self *attachedBusyTestStore) set(answers int, refusals int) (int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	leftAnswers, leftRefusals := self.answers, self.refusals
	self.answers, self.refusals = answers, refusals
	return leftAnswers, leftRefusals
}

// A device whose open session's claim is in such a store, and another of the person's that sends it work.
type testAttachedBusy struct {
	store *attachedBusyTestStore
	host  *testAttachedClaimHolder
	peer  *testAttachedClaimHolder
	clock *harnessTestClock
	row   *attachedHostSession
	// the reads of one check of the claim that is answered, and of one that is not
	checkReads, refusedReads int
}

func newTestAttachedBusy(t *testing.T, change func(host *testAttachedClaimHolder)) *testAttachedBusy {
	t.Helper()
	writer, host, peer := testAttachedClaimPair(t)
	store := &attachedBusyTestStore{handler: writer.server}
	writer.test.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: store})
	clock := newHarnessTestClock()
	clock.now = host.host.clock.Now()
	host.host.clock = clock
	change(host)
	if err := host.host.Observe(t.Context(), host.relay, host.hook); err != nil {
		t.Fatal(err)
	}
	busy := &testAttachedBusy{store: store, host: host, peer: peer, clock: clock, row: host.host.sessions["session"]}
	// events after the session's start only change it
	host.hook.Start = false
	store.set(attachedBusyTestReads, 0)
	if !host.host.holdsRegistration(t.Context(), host.vault, busy.row) {
		t.Fatal("the open session has no claim")
	}
	left, _ := store.set(0, attachedBusyTestReads)
	busy.checkReads = attachedBusyTestReads - left
	if host.host.holdsRegistration(t.Context(), host.vault, busy.row) {
		t.Fatal("a store that turned the check away proved the claim")
	}
	_, left = store.set(0, 0)
	busy.refusedReads = attachedBusyTestReads - left
	if busy.checkReads == 0 || busy.refusedReads == 0 {
		t.Fatal("the claim was not read at the store")
	}
	return busy
}

// Has the store turn one check of the claim away, once it has answered count of them.
func (self *testAttachedBusy) refuseAfter(count int) {
	self.store.set(count*self.checkReads, self.refusedReads)
}

// Fails the test where the store turned no check away since.
func (self *testAttachedBusy) turnedAway(t *testing.T, at string) {
	t.Helper()
	if _, left := self.store.set(0, 0); left != 0 {
		t.Fatalf("%s: the claim was not read there", at)
	}
}

// Fails the test where the session's registration ended.
func (self *testAttachedBusy) stands(t *testing.T, at string) {
	t.Helper()
	host := self.host.host
	host.stateLock.Lock()
	defer host.stateLock.Unlock()
	row := host.sessions["session"]
	if row == nil || row.claim != self.row.claim || row.registration != self.row.registration || !row.claim.lease.live() {
		t.Fatalf("%s: a store that did not answer for its claim ended the open session", at)
	}
}

// Sends the session work from the person's other device.
func (self *testAttachedBusy) send(t *testing.T, change func(request *AgentAttachedRun)) *AgentSendResult {
	t.Helper()
	model := self.row.session.Models[0]
	request := &AgentAttachedRun{Op: "request", Offer: agentCardIdText(self.host.vault.place.sidecarId) + "/session",
		Model: "harness/claude/" + model.Id, Effort: model.Efforts[0], Task: "read the project", WhenBusy: "queue"}
	change(request)
	sent, err := self.peer.vault.postPerson(t.Context(), "fix", nil, request)
	if err != nil {
		t.Fatal(err)
	}
	return sent
}

// What that device reads of the work.
func (self *testAttachedBusy) card(t *testing.T, sent *AgentSendResult) *attachedCard {
	t.Helper()
	thread, err := self.peer.vault.agents.Thread(t.Context(), sent.RepoId, sent.Message.Thread)
	if err != nil {
		t.Fatal(err)
	}
	card, err := self.peer.vault.card(t.Context(), thread, nil)
	if err != nil {
		t.Fatal(err)
	}
	return card
}

// Offers the device's sessions again, as each change of one does.
func (self *testAttachedBusy) publish(t *testing.T) error {
	t.Helper()
	host := self.host.host
	host.stateLock.Lock()
	defer host.stateLock.Unlock()
	return host.publish(t.Context())
}

// QD-2094, QD-2166. A store that does not answer for an open session's claim says nothing of the session: it stays open,
// what its harness reports still counts, and it is offered as it is then once the store answers. It was forgotten, its
// claim given up and its work refused, though no other device had taken it.
func TestAttachedSessionStaysOfferedPastABusyStore(t *testing.T) {
	for _, at := range []string{"an offer", "an event"} {
		busy := newTestAttachedBusy(t, func(*testAttachedClaimHolder) {})
		busy.store.set(0, attachedBusyTestReads)
		if at == "an offer" {
			if err := busy.publish(t); !errors.Is(err, errAttachedStale) {
				t.Fatalf("a session whose claim is unproven was offered: %v", err)
			}
		} else {
			busy.host.hook.Idle = false
			if err := busy.host.host.Observe(t.Context(), busy.host.relay, busy.host.hook); !errors.Is(err, errAttachedStale) {
				t.Fatalf("a session whose claim is unproven was offered: %v", err)
			}
		}
		busy.stands(t, at)
		busy.store.set(0, 0)
		busy.clock.Advance(busy.host.vault.agents.settings.WatchRetryWait)
		busy.stands(t, at)
		offers, err := busy.peer.vault.offers(t.Context())
		if err != nil || len(offers) != 1 || offers[0].stale || offers[0].session.Session != "session" || offers[0].session.Idle != (at == "an offer") {
			t.Fatalf("%s: the session is offered as %+v: %v", at, offers, err)
		}
		if next := busy.clock.Now().Add(busy.host.vault.agents.settings.Attached.OfferRefresh); !busy.host.host.next.Equal(next) {
			t.Fatalf("%s: the device offers its sessions next at %v, not %v", at, busy.host.host.next, next)
		}
	}
}

// The same as work reaches the session: at the check of the session itself, as the request is taken in, and as it starts.
// It waits and starts with the next pass. It was refused as sent to a session that is gone.
func TestAttachedTaskWaitsPastABusyStore(t *testing.T) {
	for checks, at := range []string{"the session's check", "the request's check", "the start's check"} {
		busy := newTestAttachedBusy(t, func(host *testAttachedClaimHolder) {
			if err := host.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
				t.Fatal(err)
			}
		})
		sent := busy.send(t, func(*AgentAttachedRun) {})
		busy.refuseAfter(checks)
		if task, err := busy.host.host.Next(t.Context(), busy.host.relay, "session", "hook", true); task != nil || !errors.Is(err, errAttachedStale) {
			t.Fatalf("%s: a session whose claim is unproven took %+v: %v", at, task, err)
		}
		busy.turnedAway(t, at)
		busy.stands(t, at)
		if card := busy.card(t, sent); card.finished() || card.started {
			t.Fatalf("%s: the work reads %+v", at, card)
		}
		if task, err := busy.host.host.Next(t.Context(), busy.host.relay, "session", "hook", true); err != nil || task == nil || task.Text != "read the project" {
			t.Fatalf("%s: the session then took %+v: %v", at, task, err)
		}
	}
}

// The same for work that gets a session of its own, before the harness opens that and once it has.
func TestAttachedNewSessionWaitsPastABusyStore(t *testing.T) {
	for opened, at := range []string{"before it opens", "once it is open"} {
		starter := &testAttachedStarter{ability: AttachedSessionAbility{Start: true, Prompt: true, ReadOnly: true}}
		busy := newTestAttachedBusy(t, func(host *testAttachedClaimHolder) {
			if err := host.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
				t.Fatal(err)
			}
			for _, path := range host.vault.paths.Paths {
				if path.Binary == "claude" && path.Path == AttachedNewSessionPath {
					path.State = "pass"
				}
			}
			folder, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			host.hook.Directory, host.hook.Starter, host.hook.Idle = folder, starter, false
		})
		sent := busy.send(t, func(request *AgentAttachedRun) { request.WhenBusy, request.ReadOnly = "auto", true })
		if task, err := busy.host.host.Next(t.Context(), busy.host.relay, "session", "hook", false); task != nil || err != nil {
			t.Fatalf("a busy session took %+v: %v", task, err)
		}
		busy.refuseAfter(opened)
		busy.host.host.pollNewSessions(t.Context(), busy.row)
		busy.turnedAway(t, at)
		busy.stands(t, at)
		if card := busy.card(t, sent); card.finished() || card.started || len(starter.opened) != opened {
			t.Fatalf("%s: the work reads %+v, and the harness opened %d sessions", at, card, len(starter.opened))
		}
		busy.host.host.pollNewSessions(t.Context(), busy.row)
		if card := busy.card(t, sent); card.State != "started" || len(starter.opened) != 1 || !slices.Equal(starter.opened[0].submitted, []string{"read the project"}) {
			t.Fatalf("%s: the work then reads %+v, and the harness opened %d sessions", at, card, len(starter.opened))
		}
	}
}

// The same as a model policy closes the session to new work: the session stays, and what waits is refused for the policy.
func TestAttachedPolicyRefusesPastABusyStore(t *testing.T) {
	for i, at := range []string{"as the session closes to work", "as the work is refused"} {
		busy := newTestAttachedBusy(t, func(host *testAttachedClaimHolder) {
			if err := host.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
				t.Fatal(err)
			}
		})
		sent := busy.send(t, func(*AgentAttachedRun) {})
		if task, err := busy.host.host.Next(t.Context(), busy.host.relay, "session", "hook", false); task != nil || err != nil {
			t.Fatalf("a busy session took %+v: %v", task, err)
		}
		func() {
			host := busy.host.host
			host.stateLock.Lock()
			defer host.stateLock.Unlock()
			host.eligible = func(_ context.Context, _ *attachedVault, relay *AttachedHarnessRelay) error {
				return NewComputeModelGate(nil, &HarnessModelsKeyRead{Key: &HarnessModelsKey{TeeOnly: true}}, nil).allowsAttached(relay.Binary)
			}
		}()
		busy.refuseAfter(1 + i)
		busy.publish(t)
		busy.turnedAway(t, at)
		busy.stands(t, at)
		if err := busy.publish(t); err != nil {
			t.Fatalf("%s: %v", at, err)
		}
		busy.stands(t, at)
		if card := busy.card(t, sent); card.State != "failed" || !strings.HasPrefix(card.Reason, "model_refused: Not private is off") {
			t.Fatalf("%s: the work reads %+v", at, card)
		}
	}
}
