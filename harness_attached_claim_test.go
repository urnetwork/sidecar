//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !sidecar_page

// Check session ownership at dispatch, renewal and receipt delivery.
package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Fixed representation independent of device, caller and registration.
func TestAttachedSessionClaimKey(t *testing.T) {
	var network, vault Id
	for i := range network {
		network[i], vault[i] = byte(i), byte(i+16)
	}
	key, err := attachedSessionClaimId(network, vault, "claude", "session")
	if err != nil || hex.EncodeToString(key[:]) != "6bdab3362baf49a5c9b2bf7e140333f2" {
		t.Fatal("attached session key changed")
	}
	for _, input := range []struct {
		network, vault  Id
		binary, session string
		valid           bool
	}{
		{network: vault, vault: vault, binary: "claude", session: "session", valid: true},
		{network: network, vault: network, binary: "claude", session: "session", valid: true},
		{network: network, vault: vault, binary: "codex", session: "session", valid: true},
		{network: network, vault: vault, binary: "claude", session: "Session", valid: true},
		{vault: vault, binary: "claude", session: "session"},
		{network: network, binary: "claude", session: "session"},
		{network: network, vault: vault, binary: "unknown", session: "session"},
		{network: network, vault: vault, binary: "claude", session: "s/ession"},
		{network: network, vault: vault, binary: "claude"},
		{network: network, vault: vault, binary: "claude", session: "\xff"},
	} {
		other, err := attachedSessionClaimId(input.network, input.vault, input.binary, input.session)
		if input.valid != (err == nil) || other == key {
			t.Fatal("a different or invalid binding aliased this session")
		}
	}
}

// Real signed EVS clients and two independent synthetic process tables.
// Only an in-memory release manifest admits these fixture versions.
type testAttachedClaimHolder struct {
	host  *AttachedHarnessHost
	relay *AttachedHarnessRelay
	hook  *AttachedHarnessHook
	vault *attachedVault
	live  atomic.Bool
	calls int
}

// The registered cards and the sealed claim use the same verified device ids.
func testAttachedClaimPair(t *testing.T) (*evsTestWriter, *testAttachedClaimHolder, *testAttachedClaimHolder) {
	t.Helper()
	writer, first, second := testSessionClaimPair(t, NewId())
	id, err := attachedSessionClaimId(testNetworkId, writer.world.repoId, "claude", "session")
	if err != nil {
		t.Fatal(err)
	}
	writer.server.know("session-claims/attached/" + id.String())
	writer.server.know(sessionClaimPath(id))
	world := newTestAgentCardsWorld(t)
	holder := func(claims *harnessSessionClaims, name string, pid int) *testAttachedClaimHolder {
		v, err := claims.openCurrent()
		if err != nil {
			t.Fatal(err)
		}
		world.members[v.device] = world.member
		world.consented[v.device] = true
		client := world.client(v.device)
		if _, err := client.RegisterMe(t.Context(), &AgentRegisterMeArgs{Harness: "ur 1.0"}); err != nil {
			t.Fatal(err)
		}
		fix, err := client.Register(t.Context(), &AgentRegisterArgs{Name: name, Harness: "claude", Model: "opus"})
		if err != nil {
			t.Fatal(err)
		}
		h := &testAttachedClaimHolder{vault: testAttachedVault(t, client)}
		h.vault.vaultId = writer.world.repoId
		h.live.Store(true)
		h.relay = &AttachedHarnessRelay{NetworkId: testNetworkId, Binary: "claude", Client: "claude-code", Version: "2.1.334", Agent: name,
			Process: ProcessIdentity{Pid: pid, StartMillis: 5}, Current: h.live.Load}
		h.hook = &AttachedHarnessHook{NetworkId: testNetworkId, Binary: h.relay.Binary, Session: "session", Version: h.relay.Version, Process: h.relay.Process,
			Project: "project", Model: "opus", Effort: "max", Permission: "ask", Paths: []string{"hook"}, Start: true, Idle: true, RecordStart: func(context.Context, AttachedTaskOrigin) error { return nil }}
		h.host = &AttachedHarnessHost{sessions: map[string]*attachedHostSession{}, clock: world.clock, claims: claims,
			vault: func() (*attachedVault, error) { return h.vault, nil },
			register: func(context.Context, *attachedVault, *AttachedHarnessRelay, *AttachedHarnessHook) (AgentName, error) {
				h.calls++
				return fix.Name, nil
			},
			eligible: func(context.Context, *attachedVault, *AttachedHarnessRelay) error { return nil },
			consent:  func(context.Context, string) error { return nil },
		}
		t.Cleanup(func() { h.host.CloseRelay(context.Background(), h.relay) })
		return h
	}
	return writer, holder(first, "fix", 10), holder(second, "boss", 20)
}

// Advance past the original deadline, then lose the renewing device.
// A takeover waits the full unchanged observed term. Neither registration
// id nor a stale cleanup can substitute for the holder's signed version.
func TestAttachedSessionClaimTakeover(t *testing.T) {
	ctx := t.Context()
	writer, first, second := testAttachedClaimPair(t)
	acquire := func(h *testAttachedClaimHolder) (*attachedSessionClaim, error) {
		return h.host.claimSession(ctx, h.vault, h.relay, h.hook.Session, NewId())
	}
	first.host.claims.settings.SessionClaimRenewAfter = 89 * time.Second
	held, err := acquire(first)
	if err != nil {
		t.Fatal(err)
	}
	defer held.lease.release()
	testSessionClaimSealed(t, writer, held.lease.claim)
	if path := held.lease.vault.path(held.lease.claim.RunId); path == sessionClaimPath(held.lease.claim.RunId) || !strings.HasPrefix(path, "session-claims/attached/") || strings.HasSuffix(path, "/session") {
		t.Fatal("private adapter label or native namespace")
	}
	// A native run with identical id bytes still has its own path.
	native, err := second.host.claims.acquire(ctx, held.lease.claim.RunId)
	if err != nil {
		t.Fatal(err)
	}
	native.release()
	refused := func() {
		t.Helper()
		claim, err := acquire(second)
		var busy *SessionClaimHeldError
		if claim != nil || !errors.As(err, &busy) || busy.Holder != first.vault.place.sidecarId || strings.Contains(err.Error(), "claude") {
			t.Fatal("competitor did not identify the current private holder")
		}
	}
	refused()
	clock := first.host.claims.clock.(*harnessTestClock)
	later := second.host.claims.clock.(*harnessTestClock)
	wait, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	if err := clock.AwaitTimers(wait, 2); err != nil {
		t.Fatal(err)
	}
	renewed := clock.Now().Add(179 * time.Second)
	clock.Advance(89 * time.Second)
	awaitSessionExpiryTimer(t, wait, clock, renewed)
	// the next renewal, a second before that term ends
	awaitSessionExpiryTimer(t, wait, clock, renewed.Add(-time.Second))
	later.Advance(91 * time.Second)
	clock.Advance(2 * time.Second)
	refused()
	first.live.Store(false)
	clock.Advance(87 * time.Second)
	select {
	case <-held.lease.done:
	case <-wait.Done():
		t.Fatal("lost registration continued renewing")
	}
	later.Advance(89 * time.Second)
	refused()
	later.Advance(2 * time.Second)
	next, err := acquire(second)
	if err != nil {
		t.Fatal(err)
	}
	defer next.lease.release()
	held.lease.release()
	if held.lease.verify(ctx) || !next.lease.verify(ctx) || next.lease.claim.RunId != held.lease.claim.RunId || next.lease.claim.LeaseId == held.lease.claim.LeaseId {
		t.Fatal("stale release, renewal or claim identity")
	}
}

// SessionStart acquires before publishing. A missing or replaced process
// cannot make a former offer into a task destination, even after sleep.
func TestAttachedSessionClaimHook(t *testing.T) {
	ctx := t.Context()
	_, a, b := testAttachedClaimPair(t)
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	if err := b.host.Observe(ctx, b.relay, b.hook); !errors.Is(err, ErrSessionClaimHeld) || b.calls != 0 {
		t.Fatal("registered competing session", err)
	}
	before := a.host.sessions["session"]
	if before == nil || before.claim == nil || !a.host.holdsSession(ctx, a.vault, before) {
		t.Fatal("missing signed lease")
	}
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	after := a.host.sessions["session"]
	if after == nil || after.registration == before.registration || after.claim == before.claim || before.claim.lease.live() || after.claim.lease.claim.RunId != before.claim.lease.claim.RunId {
		t.Fatal("new start inherited authority or changed identity")
	}
	if err := a.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
		t.Fatal(err)
	}
	a.live.Store(false)
	if task, err := a.host.Next(ctx, a.relay, "session", "hook", true); task != nil || !errors.Is(err, errAttachedStale) {
		t.Fatal("delivered without the current process", err)
	}
	if err := b.host.Observe(ctx, b.relay, b.hook); err != nil {
		t.Fatal(err)
	}
	if b.calls != 1 {
		t.Fatal("missing successor registration")
	}
}

// A caller cannot recover the holder by submitting a registration under
// a different grant, a missing vault or an unverified replacement process.
func TestAttachedSessionClaimBinding(t *testing.T) {
	ctx := t.Context()
	_, a, _ := testAttachedClaimPair(t)
	for _, change := range []func(*AttachedHarnessRelay){
		func(r *AttachedHarnessRelay) { r.Current = nil },
		func(r *AttachedHarnessRelay) { r.Process.StartMillis = 0 },
		func(r *AttachedHarnessRelay) { r.NetworkId = NewId() },
		func(r *AttachedHarnessRelay) { r.Client = "unverified" },
	} {
		r := *a.relay
		change(&r)
		if claim, err := a.host.claimSession(ctx, a.vault, &r, "session", NewId()); claim != nil || !errors.Is(err, ErrSessionClaimUnavailable) {
			t.Fatal("admitted an unverified attachment", err)
		}
	}
	missing := *a.vault
	missing.vaultId = Id{}
	if claim, err := a.host.claimSession(ctx, &missing, a.relay, "session", NewId()); claim != nil || !errors.Is(err, ErrSessionClaimUnavailable) {
		t.Fatal("accepted a missing vault", err)
	}
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	row := *a.host.sessions["session"]
	row.registration = NewId()
	if a.host.holdsSession(ctx, a.vault, &row) {
		t.Fatal("registration change retained the previous claim")
	}
	row = *a.host.sessions["session"]
	copy := *row.relay
	row.relay = &copy
	if a.host.holdsSession(ctx, a.vault, &row) {
		t.Fatal("independent relay inherited the previous claim")
	}
}

// A receipt can finish while the original host is suspended. An idle
// notification after takeover may neither deliver text nor evict a successor.
func TestAttachedSessionClaimQueue(t *testing.T) {
	testAttachedSessionClaimQueue(t, false)
}

// Exercise takeover while the first host is recording a receipt.
func TestAttachedSessionClaimQueueDuringRecord(t *testing.T) {
	testAttachedSessionClaimQueue(t, true)
}

// Check that stale queue callbacks cannot displace the new session holder.
func testAttachedSessionClaimQueue(t *testing.T, duringRecord bool) {
	t.Helper()
	ctx := t.Context()
	_, a, b := testAttachedClaimPair(t)
	if err := a.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
		t.Fatal(err)
	}
	takeover := func() {
		t.Helper()
		// No time advances for a. b observes a complete unchanged term.
		if err := b.host.Observe(ctx, b.relay, b.hook); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatal("no initial claim conflict", err)
		}
		b.host.claims.clock.(*harnessTestClock).Advance(91 * time.Second)
		if err := b.host.Observe(ctx, b.relay, b.hook); err != nil {
			t.Fatal(err)
		}
	}
	records := 0
	a.hook.RecordStart = func(context.Context, AttachedTaskOrigin) error {
		records++
		if duringRecord {
			takeover()
		}
		return nil
	}
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	row := a.host.sessions["session"].session
	model := row.Models[0]
	request := &AgentAttachedRun{Op: "request", Offer: agentCardIdText(a.vault.place.sidecarId) + "/" + row.Session,
		Model: "harness/" + row.Harness + "/" + model.Id, Effort: model.Efforts[0], Task: "read the project", WhenBusy: "queue"}
	if _, err := b.vault.postPerson(ctx, "fix", nil, request); err != nil {
		t.Fatal(err)
	}
	if task, err := a.host.Next(ctx, a.relay, "session", "hook", false); task != nil || err != nil || row.Queued != 1 {
		t.Fatal("request never entered the queue", err)
	}
	if !duringRecord {
		takeover()
	}
	for range 2 {
		if task, _ := a.host.Next(ctx, a.relay, "session", "hook", true); task != nil {
			t.Fatal("transferred a stale request")
		}
	}
	if duringRecord && records != 1 || !duringRecord && records != 0 {
		t.Fatal("unexpected record count", records)
	}
	if !b.host.holdsSession(ctx, b.vault, b.host.sessions["session"]) {
		t.Fatal("stale delivery displaced the new device")
	}
}

// A harness that exits takes its process and its pipe with it, and either may
// be seen first. The run it worked on ends and the one behind it is refused, and
// so they are where the harness goes on but its session here is over: its claim
// lapsed, its policy cannot be read, or this device's own standing could not be
// for a while. A session that another device took over keeps both.
func TestAttachedSessionClaimClose(t *testing.T) {
	for _, seen := range []string{"pipe", "process", "takeover", "lease", "policy", "standing"} {
		ctx := t.Context()
		_, a, b := testAttachedClaimPair(t)
		if err := a.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
			t.Fatal(err)
		}
		if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
			t.Fatal(err)
		}
		row := a.host.sessions["session"].session
		model := row.Models[0]
		post := func() *AgentSendResult {
			t.Helper()
			sent, err := b.vault.postPerson(ctx, "fix", nil, &AgentAttachedRun{Op: "request", Offer: agentCardIdText(a.vault.place.sidecarId) + "/" + row.Session,
				Model: "harness/" + row.Harness + "/" + model.Id, Effort: model.Efforts[0], Task: "read the project", WhenBusy: "queue"})
			if err != nil {
				t.Fatal(err)
			}
			return sent
		}
		card := func(sent *AgentSendResult) *attachedCard {
			t.Helper()
			thread, err := b.vault.agents.Thread(ctx, sent.RepoId, sent.Message.Thread)
			if err != nil {
				t.Fatal(err)
			}
			card, err := b.vault.card(ctx, thread, nil)
			if err != nil {
				t.Fatal(err)
			}
			return card
		}
		cut := post()
		if task, err := a.host.Next(ctx, a.relay, "session", "hook", true); task == nil || err != nil {
			t.Fatal("the session took no task", err)
		}
		behind := post()
		if task, err := a.host.Next(ctx, a.relay, "session", "hook", false); task != nil || err != nil {
			t.Fatal("a busy session took a second task", err)
		}
		if seen == "takeover" {
			if err := b.host.Observe(ctx, b.relay, b.hook); !errors.Is(err, ErrSessionClaimHeld) {
				t.Fatal("no initial claim conflict", err)
			}
			b.host.claims.clock.(*harnessTestClock).Advance(91 * time.Second)
			if err := b.host.Observe(ctx, b.relay, b.hook); err != nil {
				t.Fatal(err)
			}
		}
		refused := func() {
			t.Helper()
			if task, err := a.host.Next(ctx, a.relay, "session", "hook", false); task != nil || !errors.Is(err, errAttachedStale) {
				t.Fatalf("delivered to a session that is over, seen by its %s: %v", seen, err)
			}
		}
		switch seen {
		case "lease":
			// whether its watcher or this step sees it first, it is over once this returns
			a.host.sessions["session"].claim.lease.cancel()
			refused()
		case "policy":
			a.host.eligible = func(context.Context, *attachedVault, *AttachedHarnessRelay) error {
				return errors.New("the policy cannot be read")
			}
			a.hook.Start = false
			if err := a.host.Observe(ctx, a.relay, a.hook); err == nil {
				t.Fatal("a session under no readable policy was observed")
			}
			refused()
		case "standing":
			vault, clock := a.host.vault, newHarnessTestClock()
			clock.now = a.host.clock.Now()
			func() {
				a.host.stateLock.Lock()
				defer a.host.stateLock.Unlock()
				a.host.clock = clock
				a.host.vault = func() (*attachedVault, error) { return nil, errAttachedStale }
				a.host.publish(ctx)
			}()
			refused()
			if worked, waited := card(cut), card(behind); worked.finished() || waited.finished() {
				t.Fatalf("a device without its standing answered: %+v, %+v", worked, waited)
			}
			func() {
				a.host.stateLock.Lock()
				defer a.host.stateLock.Unlock()
				a.host.vault = vault
			}()
			clock.Advance(a.vault.agents.settings.WatchRetryWait)
		default:
			a.live.Store(false)
			if seen == "process" {
				refused()
			}
			if err := a.host.CloseRelay(ctx, a.relay); err != nil {
				t.Fatal(err)
			}
		}
		if seen == "takeover" {
			if worked, waited := card(cut), card(behind); worked.finished() || waited.finished() {
				t.Fatalf("a session taken over lost its runs: %+v, %+v", worked, waited)
			}
			continue
		}
		if card := card(cut); card.State != "stopped" || card.Stopped != "session_closed" || card.Result != "" {
			t.Fatalf("the run its session closed under, seen by its %s, reads %+v", seen, card)
		}
		if card := card(behind); card.State != "failed" || card.Reason != "session_closed: The session closed before it reached this task." {
			t.Fatalf("the run that waited behind it, seen by its %s, reads %+v", seen, card)
		}
	}
}

// A denied model closes an existing signed request with an explanation and
// takes nothing. The open session keeps its claim, so it takes a new task once
// the model is allowed again.
func TestAttachedSessionClaimFloor(t *testing.T) {
	testAttachedSessionClaimFloor(t, false)
}

// Refreshing an advertisement refuses what waits on a blocked session.
func TestAttachedSessionClaimFloorAdvertisement(t *testing.T) {
	testAttachedSessionClaimFloor(t, true)
}

// Disable a model after admission and check how its outstanding request closes.
func testAttachedSessionClaimFloor(t *testing.T, refresh bool) {
	t.Helper()
	ctx := t.Context()
	_, a, b := testAttachedClaimPair(t)
	var blocked atomic.Bool
	a.host.eligible = func(_ context.Context, _ *attachedVault, relay *AttachedHarnessRelay) error {
		key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{TeeOnly: blocked.Load()}}
		return NewComputeModelGate(nil, key, nil).allowsAttached(relay.Binary)
	}
	records := 0
	a.hook.RecordStart = func(context.Context, AttachedTaskOrigin) error {
		if blocked.Load() {
			t.Error("the disabled model received a start")
		}
		records++
		return nil
	}
	if err := a.host.BindQueue(NewHarnessSessionQueue(nil)); err != nil {
		t.Fatal(err)
	}
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	row := a.host.sessions["session"]
	choice := row.session.Models[0]
	request := &AgentAttachedRun{Op: "request", Offer: agentCardIdText(a.vault.place.sidecarId) + "/session",
		Model: "harness/claude/" + choice.Id, Effort: choice.Efforts[0], Task: "read the project", WhenBusy: "queue"}
	sent, err := b.vault.postPerson(ctx, "fix", nil, request)
	if err != nil {
		t.Fatal(err)
	}
	if task, err := a.host.Next(ctx, a.relay, "session", "hook", false); task != nil || err != nil || row.session.Queued != 1 {
		t.Fatal("did not queue the admitted request", err)
	}
	blocked.Store(true)
	if !a.host.holdsRegistration(ctx, a.vault, row) || a.host.holdsSession(ctx, a.vault, row) {
		t.Fatal("a refusal ended the registration or admitted work")
	}
	if refresh {
		a.host.stateLock.Lock()
		err := a.host.publish(ctx)
		a.host.stateLock.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	} else if task, err := a.host.Next(ctx, a.relay, "session", "hook", true); err != nil || task != nil {
		t.Fatal("admitted a blocked session", err)
	}
	thread, err := b.vault.agents.Thread(ctx, sent.RepoId, sent.Message.Thread)
	if err != nil {
		t.Fatal(err)
	}
	card, err := b.vault.card(ctx, thread, nil)
	if err != nil || card.State != "failed" || !strings.HasPrefix(card.Reason, "model_refused: Not private is off") ||
		a.host.sessions["session"] != row || !row.claim.lease.live() || records != 0 {
		t.Fatal("missing final policy refusal or lost session", err)
	}
	blocked.Store(false)
	request.WhenBusy = "auto"
	if _, err := b.vault.postPerson(ctx, "fix", nil, request); err != nil {
		t.Fatal(err)
	}
	if task, err := a.host.Next(ctx, a.relay, "session", "hook", true); err != nil || task == nil || task.Text != "read the project" || records != 1 {
		t.Fatalf("the open session took no new task (%+v, %d recordings): %v", task, records, err)
	}
}

// A busy source's fresh checkout requires a distinct leased session.
func TestAttachedSessionClaimFinish(t *testing.T) {
	ctx := t.Context()
	writer, a, b := testAttachedClaimPair(t)
	id, err := attachedSessionClaimId(testNetworkId, writer.world.repoId, "claude", "fresh")
	if err != nil {
		t.Fatal(err)
	}
	writer.server.know("session-claims/attached/" + id.String())
	a.hook.Idle, a.hook.Directory = false, t.TempDir()
	observer := &testAttachedFinish{used: map[Id]bool{}}
	if err := a.host.bindFinish(observer); err != nil {
		t.Fatal(err)
	}
	if err := a.host.Observe(ctx, a.relay, a.hook); err != nil {
		t.Fatal(err)
	}
	target := attachedFinishTarget{Thread: NewId(), Version: NewId(), Device: a.vault.place.sidecarId, Harness: "claude", Session: "session", Repository: a.hook.Directory}
	reserve := func() *attachedFinishReservation {
		t.Helper()
		r, err := a.host.reserveFinish(ctx, target)
		if err != nil || r.Session != "fresh" {
			t.Fatal("no fresh review", err)
		}
		t.Cleanup(r.close)
		return r
	}
	before := reserve()
	other, err := b.host.claimSession(ctx, b.vault, b.relay, "fresh", NewId())
	if err != nil {
		t.Fatal(err)
	}
	defer other.lease.release()
	if err := before.begin(ctx); !errors.Is(err, ErrSessionClaimHeld) || observer.begun != 0 {
		t.Fatal("a preview could bypass another holder", err)
	}
	other.lease.release()
	after := reserve()
	if err := after.begin(ctx); err != nil || observer.begun != 1 || after.claim.lease.claim.RunId != id {
		t.Fatal("fresh grant was not bound to its own session", err)
	}
	a.live.Store(false)
	if after.current(ctx) == nil {
		t.Fatal("Finish survived a revoked process")
	}
}
