//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Two independent signing clients on the verifying reader's synthetic EVS
// server. They share an owner vault and have deliberately skewed clocks.
func testSessionClaimPair(t *testing.T, runId Id) (*evsTestWriter, *harnessSessionClaims, *harnessSessionClaims) {
	t.Helper()
	writer := newEvsTestWriter(t)
	one, two := testSessionClaimPairOn(t, writer, runId)
	return writer, one, two
}

// A session list reads the claims of its sessions side by side, so a person waits for the store once and not once for each
// session. Each row still names its own holder and no other's.
func TestSessionListReadsItsClaimsSideBySide(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	heldId := NewId()
	writer, first, second := testSessionClaimPair(t, heldId)
	lease, err := first.acquire(ctx, heldId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	list := func(rows ...*SessionRunSize) {
		second.project(ctx, &SessionSizes{LogId: writer.world.repoId, Runs: rows})
	}
	// what a device reads once, whatever it asks next
	alone := &SessionRunSize{RunId: heldId}
	if list(alone); !alone.ClaimKnown || len(alone.ClaimedBy) != 1 {
		t.Fatalf("one held session is listed as %+v", alone)
	}

	rows := []*SessionRunSize{}
	for range 2 * sessionClaimListReadCount {
		runId := NewId()
		writer.server.know(sessionClaimPath(runId))
		rows = append(rows, &SessionRunSize{RunId: runId})
	}
	rows[5].RunId = heldId
	// no read is answered before as many are under way as the list reads at once
	var askCount atomic.Int64
	together := make(chan struct{})
	func() {
		writer.world.stateLock.Lock()
		defer writer.world.stateLock.Unlock()
		writer.world.beforeRead = func(*protocol.EvsReadRequest) {
			if askCount.Add(1) == sessionClaimListReadCount {
				close(together)
			}
			select {
			case <-together:
			case <-ctx.Done():
			}
		}
	}()
	list(rows...)
	if ctx.Err() != nil {
		t.Fatalf("the list asked for %d claims at once, not %d", askCount.Load(), sessionClaimListReadCount)
	}
	for i, row := range rows {
		holders := []string(nil)
		if i == 5 {
			holders = []string{"device:" + writer.world.signer.sidecarId.String()}
		}
		if !row.ClaimKnown || !slices.Equal(row.ClaimedBy, holders) {
			t.Errorf("session %d is listed as known %t, held by %q", i, row.ClaimKnown, row.ClaimedBy)
		}
	}
}

// The writer's device and another of its member's, each with a clock of its own, over the writer's store.
func testSessionClaimPairOn(t *testing.T, writer *evsTestWriter, runId Id) (*harnessSessionClaims, *harnessSessionClaims) {
	t.Helper()
	writer.server.know(sessionClaimPath(runId))
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_VAULT
	second := newEvsTestSigner("another authorized device")
	for _, device := range []Id{writer.world.signer.sidecarId, second.sidecarId} {
		writer.server.know(sessionTakerDirectory + "/" + device.String())
	}
	auth := writer.world.config
	auth.identityKeys[second.sidecarId] = second.publicKey()
	auth.writers = append(auth.writers, second.sidecarId)
	auth.readers = append(auth.readers, second.sidecarId)
	test := newEvsTestClient(t, writer.server, newEvsTestStore(t))
	test.client.args.Gkm = writer.gkm
	test.client.args.Config = func() GkmAuthView { return auth }
	test.client.args.Sign = second.sign
	test.client.args.Identity = func() *SidecarIdentity {
		return &SidecarIdentity{NetworkId: testNetworkId, SidecarId: second.sidecarId, ClientId: evsTestId("second client")}
	}

	claims := func(client *EvsClient) *harnessSessionClaims {
		settings := DefaultHarnessSettings()
		vault := &sessionClaimVault{
			repo: client.Repo(writer.world.repoId), device: client.args.Identity().SidecarId, swapped: client.http.endpointSwapped(),
			admitted: func(write bool) bool { return true },
		}
		return &harnessSessionClaims{
			settings: settings, clock: newHarnessTestClock(),
			open: func() (*sessionClaimVault, error) { return vault, nil },
		}
	}
	one, two := claims(writer.test.client), claims(test.client)
	two.clock.(*harnessTestClock).Advance(12 * time.Hour)
	return one, two
}

// What EVS stores may expose a signer, but never these content fields.
func testSessionClaimSealed(t *testing.T, writer *evsTestWriter, claim sessionClaim) {
	t.Helper()
	check := func(encoded []byte) {
		if bytes.Contains(encoded, []byte("session-claims/")) ||
			bytes.Contains(encoded, []byte(claim.LeaseId.String())) || bytes.Contains(encoded, claim.LeaseId.Bytes()) ||
			bytes.Contains(encoded, []byte("duration_ms")) {
			t.Fatal("the store received clear claim material")
		}
	}
	world := writer.world
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	if len(world.commits) == 0 || len(world.paths) == 0 {
		t.Fatal("no committed files to check")
	}
	for _, commit := range world.commits {
		check(commit.statement)
	}
	for _, data := range world.segments {
		check(data)
	}
	for _, path := range world.paths {
		for _, entry := range path.versions {
			check(entry.entryBytes)
		}
	}
}

// DEC-6. Competing claims, renewal, takeover, stale releases and no daemon
// resume on an observer that owns the lease but has no sealed open run.
func TestSessionClaimRenewalAndTakeover(t *testing.T) {
	ctx := t.Context()
	runId := NewId()
	writer, first, second := testSessionClaimPair(t, runId)
	first.settings.SessionClaimRenewAfter = 89 * time.Second
	lease, err := first.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	testSessionClaimSealed(t, writer, lease.claim)
	holder := writer.world.signer.sidecarId
	verifyHolder := func() {
		t.Helper()
		row := &SessionRunSize{RunId: runId}
		second.project(ctx, &SessionSizes{LogId: writer.world.repoId, Runs: []*SessionRunSize{row}})
		data, _ := json.Marshal(row)
		if !row.ClaimKnown || len(row.ClaimedBy) != 1 || row.ClaimedBy[0] != "device:"+holder.String() ||
			bytes.Contains(data, []byte(lease.claim.LeaseId.String())) {
			t.Fatal("verified holder not projected, or private lease exposed")
		}
	}
	verifyHolder()
	denied, err := second.acquire(ctx, runId)
	var held *SessionClaimHeldError
	if denied != nil || !errors.As(err, &held) || !errors.Is(err, ErrSessionClaimHeld) || held.Holder != holder ||
		!strings.Contains(err.Error(), holder.String()) {
		t.Fatal("competing admission did not name the holder")
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	clock, otherClock := first.clock.(*harnessTestClock), second.clock.(*harnessTestClock)
	if err := clock.AwaitTimers(wait, 2); err != nil {
		t.Fatal(err)
	}
	renewed := clock.Now().Add(89*time.Second + first.settings.SessionClaimDuration)
	clock.Advance(89 * time.Second)
	awaitSessionExpiryTimer(t, wait, clock, renewed)
	otherClock.Advance(91 * time.Second)
	clock.Advance(2 * time.Second)
	verifyHolder()
	lease.cancel()
	<-lease.done
	otherClock.Advance(89 * time.Second)
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("a competing device took the lease early")
	}
	otherClock.Advance(2 * time.Second)
	successor, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	lease.release()
	if _, err := first.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the stale release cleared another holder's lease")
	}
	harness := &Harness{sessionClaims: second, openRuns: newHarnessTestOpenRuns(), runReader: &harnessTestRunReader{}}
	if reopened, err := harness.Reopen(ctx); err != nil || len(reopened) != 0 {
		t.Fatal("a lease restored a run without a local registry")
	}
	successor.release()
	if free, isAway, err := first.available(ctx, runId, successor.claim.Holder); err != nil || !free || isAway {
		t.Fatalf("an orderly close did not release its own version: %t, %t, %v", free, isAway, err)
	}
	if holder, err := first.holder(ctx, runId); err != nil || holder != (Id{}) {
		t.Fatal("an orderly close did not release its own version")
	}
}

// A continue refused because another device holds the run says which one, and an expired claim refuses nothing.
func TestSessionContinueNamesTheHolder(t *testing.T) {
	ctx, runId := t.Context(), NewId()
	writer, first, second := testSessionClaimPair(t, runId)
	lease, err := first.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	harness := &Harness{sessionClaims: second}
	continues := &SessionContinue{harness: harness, available: harness.sessionAvailable()}
	holder := writer.world.signer.sidecarId
	state, holding, _, err := continues.liveness(ctx, &SessionContinuePlan{AgentId: NewId(), RunId: runId})
	if err != nil || state != AgentStateWorking || holding != holder {
		t.Fatalf("the held run reads %q of %s: %v", state, holding, err)
	}
	work := &sessionContinueWork{plan: &SessionContinuePlan{Act: SessionContinueActContinue, Live: true, LiveState: state}, holder: holding}
	var held *SessionClaimHeldError
	if err := work.refused(); !errors.Is(err, ErrSessionContinueLive) || !errors.As(err, &held) || held.Holder != holder ||
		!strings.Contains(err.Error(), "device:"+holder.String()) {
		t.Fatalf("the refusal does not name the holder: %v", err)
	}
	work.plan.Act = SessionContinueActFork
	if err := work.refused(); err != nil {
		t.Fatalf("a fork was refused for the holder: %v", err)
	}
	second.clock.(*harnessTestClock).Advance(second.settings.SessionClaimDuration)
	if _, holding, _, _ := continues.liveness(ctx, &SessionContinuePlan{RunId: runId}); holding != (Id{}) {
		t.Fatalf("an expired claim still names %s", holding)
	}
}

// A claimant can never pass off a byte-valid claim in someone else's name.
func TestSessionClaimRejectsMalformedOrForgedHolder(t *testing.T) {
	runId := NewId()
	writer, first, second := testSessionClaimPair(t, runId)
	vault, _ := second.open()
	claim := sessionClaim{Format: 1, RunId: runId, Holder: vault.device, LeaseId: NewId(), DurationMillis: 90000}
	forged, _ := json.Marshal(claim)
	claim.Holder = writer.world.signer.sidecarId
	valid, _ := json.Marshal(claim)
	for _, bad := range [][]byte{forged, append([]byte(" "), valid...), []byte("{}"), bytes.Repeat([]byte("x"), first.settings.SessionClaimByteCount+1)} {
		if _, err := writer.write(t, sessionClaimPath(runId), bad); err != nil {
			t.Fatal(err)
		}
		if _, err := second.acquire(t.Context(), runId); !errors.Is(err, ErrSessionClaimUnavailable) {
			t.Fatalf("malformed claim granted admission: %v", err)
		}
	}
}

// The real reopening path needs both the local registry and a claim.
// A suspended client has to check the current lease before resuming.
func TestSessionClaimRegisteredReopenAndWake(t *testing.T) {
	ctx := t.Context()
	registry := newHarnessTestOpenRuns()
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: registry})
	before := world.agent(t, &HarnessAgentSpec{Name: "registered"})
	runId := before.Run().Id()
	_, first, second := testSessionClaimPair(t, runId)
	restart, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: first.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: registry, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restart.Close)
	restart.sessionClaims = first
	other, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := restart.Reopen(ctx); len(opened) != 0 || !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("reopened under a different holder", err)
	}
	// it is given back: a claim that is only released says that the session went on over there, and the run ends here (owner decision 1142)
	other.passOn(false)
	opened, err := restart.Reopen(ctx)
	if err != nil || len(opened) != 1 {
		t.Fatal("failed to reopen after release", err)
	}
	agent := opened[0].(*harnessAgent)
	if !agent.sessionHeld(ctx) || agent.Run().Id() != runId {
		t.Fatal("registered agent did not hold the restored run")
	}
	command := NewHarnessRpcCommand("participant", HarnessRpcPrompt)
	command.Origin = HarnessPersonOrigin()
	if err := command.SetField("message", "message"); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.joinedPrompt(ctx, NewId(), command); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("joined another session")
	}
	world.router.script(harnessTextCall("reply"))
	if _, err := agent.joinedPrompt(ctx, runId, command); err != nil {
		t.Fatal(err)
	}
	<-world.router.called
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}

	// Freeze the holder's clock. Another device sees no renewal for
	// a full term. Its takeover fences the prior agent on wake even
	// though the old elapsed clock has not advanced.
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("missing incumbent", err)
	}
	second.clock.(*harnessTestClock).Advance(91 * time.Second)
	current, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer current.release()
	if err := agent.Resume(ctx); !errors.Is(err, ErrSessionClaimUnavailable) || agent.sessionHeld(ctx) || agent.lease.live() {
		t.Fatal("a suspended former holder retained authority", err)
	}
	if err := agent.Prompt(ctx, "too late", nil); err == nil {
		t.Fatal("a superseded agent took another prompt")
	}
	agent.Close()
	agent.waitWorkClosed()
	if !current.verify(ctx) {
		t.Fatal("the old daemon affected its successor")
	}
}

// What a claim that is free says of the device that wrote the run.
func TestSessionWriterAway(t *testing.T) {
	writerId, deviceId, otherId := NewId(), NewId(), NewId()
	for _, c := range []struct {
		name     string
		claim    *sessionClaim
		deviceId Id
		want     bool
	}{
		{name: "never claimed", claim: nil, deviceId: deviceId, want: false},
		{name: "given up by its writer", claim: &sessionClaim{Holder: writerId, Released: true}, deviceId: deviceId, want: false},
		{name: "lapsed in its writer's name", claim: &sessionClaim{Holder: writerId}, deviceId: deviceId, want: true},
		{name: "went on with elsewhere", claim: &sessionClaim{Holder: otherId, Released: true}, deviceId: deviceId, want: true},
		{name: "taken elsewhere, and lapsed there", claim: &sessionClaim{Holder: otherId}, deviceId: deviceId, want: true},
		{name: "taken here before, and lapsed", claim: &sessionClaim{Holder: deviceId}, deviceId: deviceId, want: true},
		{name: "this device wrote it", claim: &sessionClaim{Holder: writerId}, deviceId: writerId, want: false},
	} {
		if got := sessionWriterAway(c.claim, writerId, c.deviceId); got != c.want {
			t.Errorf("%s: %t", c.name, got)
		}
	}
	if sessionWriterAway(&sessionClaim{Holder: otherId}, Id{}, deviceId) {
		t.Error("a run that names no writer")
	}
}

// Neither an out-of-date renewal nor a delayed release may write over a
// new version. A loss of proof resets the observer's elapsed interval.
func TestSessionClaimStaleWritesAndInterruptedObservation(t *testing.T) {
	ctx := t.Context()
	runId := NewId()
	_, first, second := testSessionClaimPair(t, runId)
	old, err := first.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer old.release()
	old.cancel()
	<-old.done
	if free, isAway, err := second.available(ctx, runId, old.claim.Holder); err != nil || free || !isAway {
		t.Fatalf("a session that another device holds: %t, %t, %v", free, isAway, err)
	}
	if holder, err := second.holder(ctx, runId); err != nil || holder != old.claim.Holder {
		t.Fatal("did not observe first claim")
	}
	clock := second.clock.(*harnessTestClock)
	clock.Advance(89 * time.Second)
	vault, _ := second.open()
	vault.admitted = func(bool) bool { return false }
	if _, _, err := second.available(ctx, runId, old.claim.Holder); !errors.Is(err, ErrSessionClaimUnavailable) {
		t.Fatal("read across loss of authority")
	}
	if _, err := second.holder(ctx, runId); !errors.Is(err, ErrSessionClaimUnavailable) {
		t.Fatal("read across loss of authority")
	}
	vault.admitted = func(bool) bool { return true }
	clock.Advance(2 * time.Second)
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("an interruption did not reset the wait", err)
	}
	clock.Advance(90 * time.Second)
	// free by its term alone: nobody knows what its last holder did
	if free, isAway, err := second.available(ctx, runId, old.claim.Holder); err != nil || !free || !isAway {
		t.Fatalf("a holder that went silent: %t, %t, %v", free, isAway, err)
	}
	current, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer current.release()
	if _, err := old.vault.write(ctx, old.claim, old.version, first.settings); err == nil {
		t.Fatal("stale CAS beat a newer version")
	}
	if !current.verify(ctx) {
		t.Fatal("stale renewal displaced a successor")
	}
}

// Goes through renewals the absent holder gives no answer to, or a read-only store refuses, past the lease's term, and
// checks that each left the lease as it was. The clock must stand at the lease's last renewal.
func testSessionClaimHolderAway(t *testing.T, ctx context.Context, lease *harnessSessionLease, renewals int) {
	t.Helper()
	settings, clock := lease.claims.settings, lease.claims.clock.(*harnessTestClock)
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	for range renewals {
		clock.Advance(settings.SessionClaimRenewAfter)
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
		if !lease.live() || !lease.holds() || !lease.verify(ctx) || lease.ctx.Err() != nil {
			t.Fatal("a renewal that decided nothing ended the lease")
		}
	}
}

// Waits for the version the lease holds to rise past version, and answers the new one.
func awaitSessionClaimRenewal(t *testing.T, ctx context.Context, lease *harnessSessionLease, version uint64) uint64 {
	t.Helper()
	clock := lease.claims.clock.(*harnessTestClock)
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(lease.claims.settings.SessionClaimDuration))
	lease.stateLock.Lock()
	defer lease.stateLock.Unlock()
	if lease.version <= version || lease.away {
		t.Fatalf("the claim was not renewed: version %d after %d, away %t", lease.version, version, lease.away)
	}
	return lease.version
}

// On Community a run's claim outlives its term while the device that holds the store is away, and is renewed once it
// answers. Neither the claim nor a new one enters the write queue, and no run is admitted meanwhile (QD-2094).
func TestSessionClaimOfflineHolder(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	runId := NewId()
	claims, second := testSessionClaimPairOn(t, writer.evsTestWriter, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	version := lease.version
	writer.holder.goAway()
	testSessionClaimHolderAway(t, ctx, lease, 6)
	if _, err := claims.acquire(ctx, NewId()); !errors.Is(err, errSessionClaimStoreAway) || !errors.Is(err, ErrSessionClaimUnavailable) {
		t.Fatal("a claim was admitted while the holder is away", err)
	}
	if waiting, err := writer.test.client.QueueWaiting(true); err != nil || len(waiting) != 0 {
		t.Fatal("a claim went into the offline queue", err)
	}
	clock := claims.clock.(*harnessTestClock)
	writer.holder.comeBack()
	clock.Advance(claims.settings.SessionClaimRenewAfter)
	version = awaitSessionClaimRenewal(t, ctx, lease, version)

	// a renewal the holder applied, whose answer was lost with the link
	writer.holder.dropAfterApplying(1)
	testSessionClaimHolderAway(t, ctx, lease, 4)
	writer.holder.comeBack()
	clock.Advance(claims.settings.SessionClaimRenewAfter)
	if renewed := awaitSessionClaimRenewal(t, ctx, lease, version); renewed != version+2 {
		t.Fatalf("the store holds version %d, not the lost renewal's %d and one more", renewed, version+1)
	}

	// answered again, another device is refused by name
	var held *SessionClaimHeldError
	if _, err := second.acquire(ctx, runId); !errors.As(err, &held) || held.Holder != writer.world.signer.sidecarId {
		t.Fatal("another device was not refused", err)
	}
}

// Has the store refuse every push of either device with code at status, until the answered func lifts it.
func testSessionClaimRefusals(writer *evsTestWriter, status int, code protocol.EvsRefusalCode) (lift func()) {
	set := func(refusals []*evsTestRefusal) {
		writer.server.stateLock.Lock()
		defer writer.server.stateLock.Unlock()
		writer.server.pushRefusals = refusals
	}
	// more pushes than any case here makes
	refusals := make([]*evsTestRefusal, 64)
	for i := range refusals {
		refusals[i] = &evsTestRefusal{status: status, reply: &protocol.EvsRefusalReply{Code: code}}
	}
	set(refusals)
	return func() { set(nil) }
}

// A store that is read-only until the network pays refuses every device's claim. A run that holds its session goes on past
// its claim's term, no other device can take the session meanwhile, and the claim is renewed once the store takes writes
// (PAY-3, QD-2094).
func TestSessionClaimOutlivesAReadOnlyStore(t *testing.T) {
	runId := NewId()
	writer, claims, second := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	version := lease.version
	lift := testSessionClaimRefusals(writer, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the session was taken at once", err)
	}
	testSessionClaimHolderAway(t, ctx, lease, 6)
	// a device that saw no renewal for the full term finds the session free, and can't claim it either
	second.clock.(*harnessTestClock).Advance(second.settings.SessionClaimDuration)
	if taken, err := second.acquire(ctx, runId); taken != nil || !errors.Is(err, errSessionClaimStoreReadOnly) || !errors.Is(err, ErrSessionClaimUnavailable) {
		t.Fatalf("another device took the session in a read-only store: %v, %v", taken, err)
	}
	lift()
	claims.clock.(*harnessTestClock).Advance(claims.settings.SessionClaimRenewAfter)
	awaitSessionClaimRenewal(t, ctx, lease, version)
	var held *SessionClaimHeldError
	if _, err := second.acquire(ctx, runId); !errors.As(err, &held) || held.Holder != writer.world.signer.sidecarId {
		t.Fatal("another device was not refused", err)
	}
}

// A run that goes on in a read-only store can't renew its claim, so the claim another device saw unchanged for a full term
// there shows no lapse. Refused there itself, that device watches for a full term anew once the store takes writes, and
// does not take the session from a run that goes on (QD-2094).
func TestSessionClaimReadOnlyTimeShowsNoLapse(t *testing.T) {
	runId := NewId()
	writer, claims, second := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	lift := testSessionClaimRefusals(writer, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
	held := func(when string) {
		t.Helper()
		var holder *SessionClaimHeldError
		if taken, err := second.acquire(ctx, runId); taken != nil || !errors.As(err, &holder) || holder.Holder != writer.world.signer.sidecarId {
			t.Fatalf("%s the session was not its holder's: %v, %v", when, taken, err)
		}
	}
	held("in the read-only store")
	clock := second.clock.(*harnessTestClock)
	clock.Advance(second.settings.SessionClaimDuration)
	if taken, err := second.acquire(ctx, runId); taken != nil || !errors.Is(err, errSessionClaimStoreReadOnly) {
		t.Fatalf("another device took the session in a read-only store: %v, %v", taken, err)
	}
	lift()
	held("once the store took writes")
	if !lease.verify(ctx) {
		t.Fatal("the run that went on lost its session")
	}
	// its holder never renewed the claim, for a full term in which it could
	clock.Advance(second.settings.SessionClaimDuration)
	taken, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	taken.release()
}

// A store that can leave the writer's device without an answer. silence names the requests it is silent to, nil for none.
// unanswered waits for the next of them and moves the clock past the time its caller gives it, after which the store takes
// it all the same. A read of a claim that stands makes two requests, the head and then the content: one made once that time
// is over is no longer waited for, and holds nothing up.
func testSessionClaimSilence(t *testing.T, ctx context.Context, writer *evsTestWriter, claims *harnessSessionClaims) (silence func(takes func(*http.Request) bool), unanswered func()) {
	t.Helper()
	var stateLock sync.Mutex
	var silent func(*http.Request) bool
	silence = func(takes func(*http.Request) bool) {
		stateLock.Lock()
		defer stateLock.Unlock()
		silent = takes
	}
	asked := make(chan struct{})
	writer.test.client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: http.HandlerFunc(func(answer http.ResponseWriter, request *http.Request) {
		stateLock.Lock()
		takes := silent
		stateLock.Unlock()
		if takes != nil && takes(request) && request.Context().Err() == nil {
			select {
			case asked <- struct{}{}:
			case <-request.Context().Done():
			}
			<-request.Context().Done()
		}
		writer.server.ServeHTTP(answer, request)
	})})
	unanswered = func() {
		t.Helper()
		select {
		case <-asked:
		case <-ctx.Done():
			t.Fatal("the store was not asked again")
		}
		claims.clock.(*harnessTestClock).Advance(claims.settings.SessionClaimTimeout)
	}
	return silence, unanswered
}

// A store that was read-only and then gives no answer at all may have been paid for since, and another device may hold the
// session. So a claimed session's term runs again from the last refusal and ends the run, as it does where a store
// URnetwork hosts is out of reach. A session with no claim in the store is one that no other device can know of: its run
// goes on, and is claimed once the store takes it (QD-2094).
func TestSessionClaimReadOnlyStoreGoneSilent(t *testing.T) {
	for _, claimed := range []bool{true, false} {
		runId := NewId()
		writer, claims, _ := testSessionClaimPair(t, runId)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		clock, settings := claims.clock.(*harnessTestClock), claims.settings
		silence, unanswered := testSessionClaimSilence(t, ctx, writer, claims)
		refuse := func() (lift func()) {
			return testSessionClaimRefusals(writer, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
		}
		var lift func()
		if !claimed {
			lift = refuse()
		}
		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.release()
		if claimed {
			lift = refuse()
		}
		// past the term of a claim that is not renewed
		for elapsed := time.Duration(0); elapsed <= settings.SessionClaimDuration; elapsed += settings.SessionClaimRenewAfter {
			awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
			clock.Advance(settings.SessionClaimRenewAfter)
		}
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
		if !lease.live() {
			t.Fatal("a read-only store ended the lease")
		}
		ends := clock.Now().Add(settings.SessionClaimDuration)

		defer silence(nil)
		silence(evsTestIsRead)
		// renewals that get no answer in time, as long as the next one is due before the term could end
		clock.Advance(settings.SessionClaimRenewAfter)
		for {
			unanswered()
			next := clock.Now().Add(settings.SessionClaimTimeout)
			awaitSessionExpiryTimer(t, ctx, clock, next)
			if !lease.live() {
				t.Fatal("silence ended the lease within its term")
			}
			if !next.Before(ends) {
				break
			}
			clock.Advance(settings.SessionClaimTimeout)
		}
		silence(nil)
		if claimed {
			clock.Advance(settings.SessionClaimTimeout)
			select {
			case <-lease.done:
			case <-ctx.Done():
				t.Fatal("a lease outlived its term in a store that gave no answer")
			}
			if lease.live() {
				t.Fatal("a lease nothing renewed still speaks for the session")
			}
			continue
		}
		lift()
		clock.Advance(settings.SessionClaimTimeout)
		awaitSessionClaimRenewal(t, ctx, lease, 0)
		if !lease.verify(ctx) {
			t.Fatal("a session no other device could know of ended while its store was silent")
		}
	}
}

// The first claim of a session that started in a read-only store may get no answer. The store can have it all the same,
// where another device sees it lapse, so silence then ends the run a term after that write. A store that shows no claim
// and refuses the next one leaves the session one that no other device can know of, and its run goes on (QD-2094).
func TestSessionClaimFirstClaimWithoutAnAnswer(t *testing.T) {
	for _, applied := range []bool{true, false} {
		runId := NewId()
		writer, claims, second := testSessionClaimPair(t, runId)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		clock, settings := claims.clock.(*harnessTestClock), claims.settings
		silence, unanswered := testSessionClaimSilence(t, ctx, writer, claims)
		lift := testSessionClaimRefusals(writer, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
		lease, err := claims.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		defer lease.release()
		defer silence(nil)
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
		if applied {
			lift()
		}
		silence(evsTestIsPush)
		clock.Advance(settings.SessionClaimRenewAfter)
		ends := clock.Now().Add(settings.SessionClaimDuration)
		unanswered()
		awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimTimeout))
		if !lease.live() {
			t.Fatal("a first claim without an answer ended the lease at once")
		}

		wait := settings.SessionClaimTimeout
		if !applied {
			// the store answers once: it has no claim, and refuses this one
			silence(nil)
			clock.Advance(wait)
			wait = settings.SessionClaimRenewAfter
			awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(wait))
			ends = clock.Now().Add(2 * settings.SessionClaimDuration)
		}
		silence(evsTestIsRead)
		for clock.Now().Add(wait + settings.SessionClaimTimeout).Before(ends) {
			clock.Advance(wait)
			unanswered()
			wait = settings.SessionClaimTimeout
			awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(wait))
			if !lease.live() {
				t.Fatal("silence ended the lease within its term")
			}
		}
		if applied {
			clock.Advance(wait)
			unanswered()
			silence(nil)
			select {
			case <-lease.done:
			case <-ctx.Done():
				t.Fatal("a lease whose claim another device can see lapse went on in a store that gave no answer")
			}
			if holder, err := second.holder(ctx, runId); err != nil || holder != writer.world.signer.sidecarId {
				t.Fatalf("the claim whose answer was lost names %s: %v", holder, err)
			}
			continue
		}
		silence(nil)
		lift()
		clock.Advance(wait)
		awaitSessionClaimRenewal(t, ctx, lease, 0)
		if !lease.verify(ctx) {
			t.Fatal("a session no other device could know of ended while its store was silent")
		}
	}
}

// A first claim that got no answer can reach the store while the next renewal reads that there is none, and another device
// counts its lapse from then. So where the next claim gets no answer either, the term runs from before that read, however
// long it took (QD-2094).
func TestSessionClaimUnansweredAgainCountsFromBeforeItsRead(t *testing.T) {
	runId := NewId()
	writer, claims, _ := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	clock, settings := claims.clock.(*harnessTestClock), claims.settings
	silence, unanswered := testSessionClaimSilence(t, ctx, writer, claims)
	testSessionClaimRefusals(writer, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	defer silence(nil)
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	silence(evsTestIsPush)
	clock.Advance(settings.SessionClaimRenewAfter)
	unanswered()
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimTimeout))

	begun := clock.Now().Add(settings.SessionClaimTimeout)
	var slow sync.Once
	silence(func(request *http.Request) bool {
		if evsTestIsRead(request) {
			slow.Do(func() { clock.Advance(settings.SessionClaimTimeout / 2) })
		}
		return evsTestIsPush(request)
	})
	clock.Advance(settings.SessionClaimTimeout)
	unanswered()
	awaitSessionExpiryTimer(t, ctx, clock, begun.Add(settings.SessionClaimDuration))
	if !lease.live() {
		t.Fatal("a first claim without an answer ended the lease at once")
	}
}

// Local models run in every state of the balance, so a session no device ever claimed starts in a read-only store, and is
// claimed once the store takes writes. The claim decides as ever: a second holder of the same session then ends.
func TestSessionClaimStartsInAReadOnlyStore(t *testing.T) {
	runId := NewId()
	writer, claims, second := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lift := testSessionClaimRefusals(writer, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal("a new run did not start in a read-only store", err)
	}
	defer lease.release()
	other, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer other.release()
	testSessionClaimHolderAway(t, ctx, lease, 4)
	if holder, err := claims.holder(ctx, runId); err != nil || holder != (Id{}) {
		t.Fatalf("a claim the store refused names %s: %v", holder, err)
	}
	lift()
	claims.clock.(*harnessTestClock).Advance(claims.settings.SessionClaimRenewAfter)
	awaitSessionClaimRenewal(t, ctx, lease, 0)
	if holder, err := second.holder(ctx, runId); err != nil || holder != writer.world.signer.sidecarId {
		t.Fatalf("the claim names %s: %v", holder, err)
	}
	otherClock := second.clock.(*harnessTestClock)
	awaitSessionExpiryTimer(t, ctx, otherClock, otherClock.Now().Add(second.settings.SessionClaimRenewAfter))
	otherClock.Advance(second.settings.SessionClaimRenewAfter)
	select {
	case <-other.done:
	case <-ctx.Done():
		t.Fatal("a session claimed by another device went on here")
	}
	if !lease.verify(ctx) || other.verify(ctx) {
		t.Fatal("the store's claim did not decide who holds the session")
	}
}

// Only the read-only store and a session nobody claimed yet start a run without its claim. A session that was given up
// needs one, since any device may take it up, and any other refusal admits nothing and ends a held lease at once.
func TestSessionClaimRefusalsThatStillStop(t *testing.T) {
	runId, nextRunId := NewId(), NewId()
	writer, claims, second := testSessionClaimPair(t, runId)
	writer.server.know(sessionClaimPath(nextRunId))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	given, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	given.release()
	lift := testSessionClaimRefusals(writer, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
	if lease, err := second.acquire(ctx, runId); lease != nil || !errors.Is(err, errSessionClaimStoreReadOnly) {
		t.Fatalf("a session given up was taken without a claim: %v, %v", lease, err)
	}
	lift()

	// apart from the renewal of the lease given up, whose timer is still set
	clock := claims.clock.(*harnessTestClock)
	clock.Advance(time.Second)
	held, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer held.release()
	defer testSessionClaimRefusals(writer, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT)()
	if lease, err := claims.acquire(ctx, nextRunId); lease != nil || !errors.Is(err, ErrSessionClaimUnavailable) || errors.Is(err, errSessionClaimStoreReadOnly) {
		t.Fatalf("a refused claim admitted a run: %v, %v", lease, err)
	}
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(claims.settings.SessionClaimRenewAfter))
	clock.Advance(claims.settings.SessionClaimRenewAfter)
	select {
	case <-held.done:
	case <-ctx.Done():
		t.Fatal("a refused renewal left the lease")
	}
}

// The vault's other writers can overtake each read of the claim, as while several agents renew theirs at once. The store
// answered and refused nothing, so the use alone is refused, and the run goes on under its claim.
func TestSessionClaimOutlivesAReadOthersOvertook(t *testing.T) {
	runId := NewId()
	writer, claims, others := testSessionClaimPair(t, runId)
	hold := &evsTestHold{handler: writer.server}
	client, world := writer.test.client, writer.world
	client.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: hold})
	client.settings.ReadStaleRetryCount = 0
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()

	read := hold.arm(evsTestIsRead, false)
	defer read.let()
	verified := make(chan bool, 1)
	go func() { verified <- lease.verify(ctx) }()
	select {
	case <-read.held:
	case <-ctx.Done():
		t.Fatal("the store was not asked")
	}
	// another device writes, and this one learns of that head before the read's answer reaches it
	other, err := others.open()
	if err != nil {
		t.Fatal(err)
	}
	writer.server.know("notes.txt")
	if _, err := other.repo.Write(ctx, &EvsWriteArgs{Path: "notes.txt", Content: strings.NewReader("hours"), Size: 5}); err != nil {
		t.Fatal(err)
	}
	version, chain := world.head()
	if err := client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: world.refId, Version: version, Chain: chain}); err != nil {
		t.Fatal(err)
	}
	read.let()
	if <-verified {
		t.Fatal("a read that others overtook proved the claim")
	}
	if lease.ctx.Err() != nil || !lease.live() || !lease.admitsWork() {
		t.Fatal("a read that others overtook ended a run whose claim still stands")
	}
	if !lease.verify(ctx) {
		t.Fatal("the claim that still stands does not pass once it is read")
	}
}

// A check the store did not answer in time refuses the use it was made for, such as another device's join, and leaves
// the lease and its run alone. The next check passes.
func TestSessionClaimSilenceRefusesTheUseAlone(t *testing.T) {
	runId := NewId()
	writer, claims, _ := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	clock := claims.clock.(*harnessTestClock)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	onRead := func(hook func(*protocol.EvsReadRequest)) {
		writer.world.stateLock.Lock()
		defer writer.world.stateLock.Unlock()
		writer.world.beforeRead = hook
	}
	defer onRead(nil)

	asked := make(chan struct{}, 1)
	onRead(func(*protocol.EvsReadRequest) {
		select {
		case asked <- struct{}{}:
			clock.Advance(claims.settings.SessionClaimTimeout)
		default:
		}
	})
	if lease.verify(ctx) {
		t.Fatal("a store that gave no answer proved the claim")
	}
	select {
	case <-asked:
	default:
		t.Fatal("the store was not asked")
	}
	if lease.ctx.Err() != nil || !lease.live() || !lease.admitsWork() {
		t.Fatal("a store that gave no answer ended a run whose claim still stood")
	}
	onRead(nil)
	if !lease.verify(ctx) {
		t.Fatal("the claim that still stands does not pass once the store answers")
	}
}

// A renewal that a busy device's store did not answer in time is asked again within the claim's term, so the run goes on.
// Where no answer comes at all, the lease ends with that term.
func TestSessionClaimAsksAgainForAnUnansweredRenewal(t *testing.T) {
	runId := NewId()
	writer, claims, _ := testSessionClaimPair(t, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	clock, settings := claims.clock.(*harnessTestClock), claims.settings
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	onPush := func(hook func(*EvsStatement)) {
		writer.server.stateLock.Lock()
		defer writer.server.stateLock.Unlock()
		writer.server.onPush = hook
	}
	defer onPush(nil)
	tooLate := func(*EvsStatement) { clock.Advance(settings.SessionClaimTimeout) }
	version := lease.version

	// the store applies the renewal, and its answer comes too late
	onPush(tooLate)
	asksAgain := clock.Now().Add(settings.SessionClaimRenewAfter + 2*settings.SessionClaimTimeout)
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	clock.Advance(settings.SessionClaimRenewAfter)
	awaitSessionExpiryTimer(t, ctx, clock, asksAgain)
	if !lease.live() || !lease.admitsWork() {
		t.Fatal("a renewal the store did not answer in time ended a run whose claim still stood")
	}
	onPush(nil)
	clock.Advance(settings.SessionClaimTimeout)
	if renewed := awaitSessionClaimRenewal(t, ctx, lease, version); renewed != version+2 {
		t.Fatalf("the store holds version %d, not the unanswered renewal's %d and one more", renewed, version+1)
	}

	// no answer comes in time any more
	onPush(tooLate)
	asksAgain = clock.Now().Add(settings.SessionClaimRenewAfter + 2*settings.SessionClaimTimeout)
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	clock.Advance(settings.SessionClaimRenewAfter)
	awaitSessionExpiryTimer(t, ctx, clock, asksAgain)
	clock.Advance(settings.SessionClaimDuration)
	select {
	case <-lease.done:
	case <-ctx.Done():
		t.Fatal("a lease nothing renewed outlived its term")
	}
	if lease.live() {
		t.Fatal("a lease nothing renewed still speaks for the session")
	}
}

// Another device that still reaches the holder may take the session after the full term. The device that was away keeps
// its run until the holder answers it, then loses it and leaves the successor's claim alone (QD-2094).
func TestSessionClaimTakenWhileHolderAway(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	runId := NewId()
	claims, second := testSessionClaimPairOn(t, writer.evsTestWriter, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	writer.holder.goAway()
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the session was taken at once", err)
	}
	testSessionClaimHolderAway(t, ctx, lease, 3)
	second.clock.(*harnessTestClock).Advance(second.settings.SessionClaimDuration)
	successor, err := second.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer successor.release()
	testSessionClaimHolderAway(t, ctx, lease, 1)
	writer.holder.comeBack()
	claims.clock.(*harnessTestClock).Advance(claims.settings.SessionClaimRenewAfter)
	select {
	case <-lease.done:
	case <-ctx.Done():
		t.Fatal("a run another device took went on")
	}
	lease.release()
	if lease.live() || lease.verify(ctx) || !successor.verify(ctx) {
		t.Fatal("the lost lease still speaks for the session, or displaced its successor")
	}
}

// A lease asks again as the link to the holder returns, before its next renewal is due, and a device that waits for the
// session to lapse counts nothing from before the link moved: the run that sat out the absence is renewed first.
func TestSessionClaimRenewsAsHolderReturns(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	runId := NewId()
	claims, second := testSessionClaimPairOn(t, writer.evsTestWriter, runId)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	// the link of each device, whose channel closes at its next move
	var stateLock sync.Mutex
	links := []chan struct{}{make(chan struct{}), make(chan struct{})}
	for i, claims := range []*harnessSessionClaims{claims, second} {
		vault, _ := claims.open()
		vault.holderMoved = func() <-chan struct{} {
			stateLock.Lock()
			defer stateLock.Unlock()
			return links[i]
		}
	}
	move := func() {
		stateLock.Lock()
		defer stateLock.Unlock()
		for i, link := range links {
			close(link)
			links[i] = make(chan struct{})
		}
	}
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	version := lease.version
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal(err)
	}
	writer.holder.goAway()
	move()
	testSessionClaimHolderAway(t, ctx, lease, 3)
	otherClock := second.clock.(*harnessTestClock)
	otherClock.Advance(second.settings.SessionClaimDuration)
	writer.holder.comeBack()
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("the holder's absence counted toward the session's term", err)
	}
	move()
	awaitSessionClaimRenewal(t, ctx, lease, version)
}

// An unavailable owner-bound vault must stop admission before a new run.
func TestSessionClaimNewAgentRequiresVerifiedVault(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	world.harness.sessionClaims = &harnessSessionClaims{settings: DefaultHarnessSettings(), clock: world.clock,
		open: func() (*sessionClaimVault, error) { return nil, ErrSessionClaimUnavailable }}
	agent, err := world.harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: "unverified", Model: harnessTestModel})
	if agent != nil || !errors.Is(err, ErrSessionClaimUnavailable) || len(world.harness.Agents()) != 0 {
		t.Fatal("agent started without its verified vault", err)
	}
}

// The first session of a member no device of whose has made a vault: the device that starts it makes the vault once and
// claims the session there. One that may make none starts nothing.
func TestSessionClaimMakesTheFirstVault(t *testing.T) {
	runId, nextRunId := NewId(), NewId()
	writer, claims, _ := testSessionClaimPair(t, runId)
	writer.server.know(sessionClaimPath(nextRunId))
	open, stands, asked := claims.open, false, 0
	claims.open = func() (*sessionClaimVault, error) {
		if !stands {
			return nil, ErrSessionClaimUnavailable
		}
		return open()
	}
	claims.makeVault = func(ctx context.Context) error {
		asked++
		return ErrRecordVaultNotCreator
	}
	if lease, err := claims.acquire(t.Context(), runId); lease != nil || !errors.Is(err, ErrSessionClaimUnavailable) || asked != 1 {
		t.Fatalf("a device that makes no vault claimed %v after asking %d times: %v", lease, asked, err)
	}
	claims.makeVault = func(ctx context.Context) error {
		asked++
		stands = true
		return nil
	}
	for _, runId := range []Id{runId, nextRunId} {
		lease, err := claims.acquire(t.Context(), runId)
		if err != nil || lease == nil {
			t.Fatalf("the first session of a member with no vault: %v", err)
		}
		defer lease.release()
	}
	if asked != 2 {
		t.Fatalf("the vault was asked for %d times, not once for the first session", asked-1)
	}
}

// The device's own Harness makes that vault: without it the first session of a member with none could take no claim.
func TestSessionClaimOfADeviceMakesItsVault(t *testing.T) {
	device, _, _ := newIdentityTestSidecar(t)
	device.ctx = t.Context()
	component, err := newSidecarHarness(device)
	if err != nil {
		t.Fatal(err)
	}
	defer component.close()
	if claims := component.harness.sessionClaims; claims == nil || claims.makeVault == nil {
		t.Fatalf("the device's Harness claims its sessions by %+v, which makes no first vault", claims)
	}
}

// A daemon files no vault without its person's yes, so a first session it starts says what is missing and how to get it,
// not only that no claim could be taken.
func TestSessionClaimSaysThatNoVaultStands(t *testing.T) {
	runId := NewId()
	_, claims, _ := testSessionClaimPair(t, runId)
	claims.open = func() (*sessionClaimVault, error) { return nil, ErrSessionClaimUnavailable }
	claims.makeVault = func(ctx context.Context) error {
		return fmt.Errorf("record vault: %w", ErrEvsNoStatementPoster)
	}
	lease, err := claims.acquire(t.Context(), runId)
	if lease != nil || !errors.Is(err, ErrSessionClaimUnavailable) || !strings.Contains(err.Error(), "you have no vault yet") ||
		!strings.Contains(err.Error(), "ur harness") {
		t.Fatalf("a first session with no vault claimed %v: %v", lease, err)
	}
}

// Wait for the new term's exact deadline. A temporary network wait is
// also a timer and cannot establish that the renewal completed.
func awaitSessionExpiryTimer(t *testing.T, ctx context.Context, clock *harnessTestClock, want time.Time) {
	t.Helper()
	for {
		clock.stateLock.Lock()
		armed := clock.armed
		found := false
		for _, timer := range clock.timers {
			found = found || timer.at.Equal(want)
		}
		clock.stateLock.Unlock()
		if found {
			return
		}
		select {
		case <-armed:
		case <-ctx.Done():
			t.Fatal("the holder never installed its new verified deadline")
		}
	}
}

// The runs as a schedule started them, whose sessions end with their claim's proof (harnessSessionLease.goesOn).
type testScheduledRuns struct{ HarnessRunStore }

func (self testScheduledRuns) Get(runId Id) (*RunFile, error) {
	file, err := self.HarnessRunStore.Get(runId)
	if err != nil || file == nil {
		return file, err
	}
	scheduled := *file
	scheduled.Scheduled = true
	return &scheduled, nil
}

// The reopened agent and its peer use distinct signing clients. Only the
// first writer depends on this Sidecar's exact enrollment, as in sessionClaimVault.
func testSessionClaimSidecar(t *testing.T) (*Sidecar, *harnessAgent, *harnessSessionClaims) {
	t.Helper()
	return testSessionClaimSidecarOver(t, func(runs HarnessRunStore) HarnessRunStore { return runs })
}

// testSessionClaimSidecar with the session of a scheduled run in place of the person's own.
func testSessionClaimScheduledSidecar(t *testing.T) (*Sidecar, *harnessAgent, *harnessSessionClaims) {
	t.Helper()
	return testSessionClaimSidecarOver(t, func(runs HarnessRunStore) HarnessRunStore { return testScheduledRuns{HarnessRunStore: runs} })
}

func testSessionClaimSidecarOver(t *testing.T, runsOver func(runs HarnessRunStore) HarnessRunStore) (*Sidecar, *harnessAgent, *harnessSessionClaims) {
	t.Helper()
	registry := newHarnessTestOpenRuns()
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: registry})
	runId := world.agent(t, &HarnessAgentSpec{Name: "registered"}).Run().Id()
	_, first, second := testSessionClaimPair(t, runId)
	harness, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: world.journal, Skill: world.skill, Runs: runsOver(world.runs),
		Clock: first.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: t.TempDir(), OpenRuns: registry, RunReader: &harnessTestRunReader{journal: world.journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	enrollment := testNetworkId
	owner := &Sidecar{ctx: ctx, cancel: cancel, networkId: &enrollment, done: make(chan struct{})}
	vault, _ := first.open()
	vault.admitted = func(bool) bool { return owner.recordEnrollment() == &enrollment }
	first.owner = ctx
	harness.sessionClaims = first
	registration := newSidecarComputeRegistration(harnessComponentName, func(sidecar *Sidecar) (*sidecarHarness, error) {
		return &sidecarHarness{sidecar: sidecar, harness: harness, unwatchFinishes: func() {}, unwatchEnds: func() {}}, nil
	}, (*sidecarHarness).close)
	owner.compute.Store(newSidecarComputeComponents(owner, []*sidecarComputeRegistration{registration}))
	// The run loop closes compute components after cancellation.
	go func() {
		<-ctx.Done()
		owner.closeComputeComponents()
		close(owner.done)
	}()
	t.Cleanup(func() {
		owner.Close()
		<-owner.done
	})
	opened, err := harness.Reopen(ctx)
	if err != nil || len(opened) != 1 {
		t.Fatal("could not reopen the registered run", err)
	}
	agent := opened[0].(*harnessAgent)
	_, scheduled := runsOver(world.runs).(testScheduledRuns)
	if agent.lease.goesOn == scheduled {
		t.Fatalf("a run whose schedule is %t goes on without its claim: %t", scheduled, agent.lease.goesOn)
	}
	return owner, agent, second
}

// A daemon that crashed finds its own claim standing, on which nobody relies any more, and takes its run up without a wait
// for that claim's term (owner decision 1275), once it can read the claim. A run that another device holds opens only after
// that device's claim has lapsed.
func TestSessionClaimReopensOnceItsOwnClaimLapses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, holder := range []string{"this device", "another device"} {
		registry := newHarnessTestOpenRuns()
		world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: registry})
		before := world.agent(t, &HarnessAgentSpec{Name: "interrupted"})
		runId := before.Run().Id()
		_, own, other := testSessionClaimPair(t, runId)
		clock := own.clock.(*harnessTestClock)
		restart, err := NewHarness(&HarnessArgs{
			Router: world.router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
			Clock: newHarnessTestClock(), Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
			WorkspaceParent: t.TempDir(), OpenRuns: registry, RunReader: &harnessTestRunReader{journal: world.journal},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(restart.Close)
		restart.sessionClaims = own
		waits := restart.clock.(*harnessTestClock)
		// the crashed process is another set of claims on the device's own vault
		crashed := &harnessSessionClaims{open: own.open, clock: newHarnessTestClock(), settings: own.settings}
		if holder == "another device" {
			crashed = other
		}
		lease, err := crashed.acquire(ctx, runId)
		if err != nil {
			t.Fatal(err)
		}
		lease.cancel()
		<-lease.done

		// the first pass comes before the device can read a claim, as a page's does while it opens
		vaultOf := own.open
		own.open = func() (*sessionClaimVault, error) { return nil, ErrSessionClaimUnavailable }
		if opened, err := restart.Reopen(ctx); len(opened) != 0 || !errors.Is(err, ErrSessionClaimUnavailable) {
			t.Fatalf("%s: a run whose claim can't be read was taken up: %d, %v", holder, len(opened), err)
		}
		isOpen := func() bool {
			_, open := restart.agentOf(before.Id())
			return open
		}
		ask := restart.settings.SessionClaimAskAgainAfter
		due := ask
		// each later pass, until the next one, which is due after next
		pass := func(next time.Duration) {
			t.Helper()
			waits.Advance(due)
			due = next
			awaitSessionExpiryTimer(t, ctx, waits, waits.Now().Add(due))
			if isOpen() {
				t.Fatalf("%s: the run was taken up while its claim could not be had", holder)
			}
		}
		awaitSessionExpiryTimer(t, ctx, waits, waits.Now().Add(due))
		pass(ask)
		own.open = vaultOf
		if holder == "another device" {
			pass(ask)
			clock.Advance(own.settings.SessionClaimDuration - time.Millisecond)
			// asked again as the claim lapses, not a whole pass later
			pass(time.Millisecond)
			clock.Advance(time.Millisecond)
		}
		waits.Advance(due)
		awaitTestState(t, "the run is open", isOpen)
		if agent, _ := restart.agentOf(before.Id()); agent.Run().Id() != runId {
			t.Fatalf("%s: the restart took up another run", holder)
		}
	}
}

// An orderly daemon restart can reclaim its run immediately. An interrupted
// shutdown leaves the same version held for the observer's entire local term.
func TestSessionClaimSidecarShutdown(t *testing.T) {
	for _, mode := range []string{"orderly", "interrupted"} {
		ctx := t.Context()
		owner, agent, peer := testSessionClaimSidecar(t)
		runId := agent.Run().Id()
		vault, _ := peer.open()
		before, version, err := vault.read(ctx, runId, peer.settings)
		if err != nil || before == nil || *before != agent.lease.claim || before.Released {
			t.Fatal("missing live claim", err)
		}
		if _, err := peer.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatal("the peer was not excluded before shutdown", err)
		}
		if mode == "interrupted" {
			owner.Close()
		}
		if err := owner.CloseAndWait(ctx); err != nil {
			t.Fatal(err)
		}
		after, current, err := vault.read(ctx, runId, peer.settings)
		if err != nil || after == nil || !agent.isClosed() {
			t.Fatal("missing claim or agent still open after shutdown", err)
		}
		if runs, err := agent.harness.openRuns.List(); err != nil || len(runs) != 1 || runs[0].RunId != runId {
			t.Fatalf("an %s shutdown left %d runs for the restart: %v", mode, len(runs), err)
		}
		if mode == "orderly" {
			before.Released = true
			if *after != *before || current <= version {
				t.Fatal("orderly shutdown did not release the exact session claim")
			}
		} else {
			if *after != *before || current != version {
				t.Fatal("an interrupted shutdown changed the session claim")
			}
			clock := peer.clock.(*harnessTestClock)
			clock.Advance(peer.settings.SessionClaimDuration - time.Millisecond)
			if _, err := peer.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
				t.Fatal("the peer took over before the full local term", err)
			}
			clock.Advance(time.Millisecond)
		}
		successor, err := peer.acquire(ctx, runId)
		if err != nil {
			t.Fatal("could not reclaim the run", err)
		}
		defer successor.release()
		if !successor.verify(ctx) {
			t.Fatal("the new claim did not verify")
		}
	}
}

// Pause the Harness before its first agent closes. Admission must already
// be sealed. A direct Close or the drain deadline can still end enrollment
// while two waiters join the same teardown.
func TestSessionClaimSidecarShutdownRace(t *testing.T) {
	for _, mode := range []string{"direct", "deadline"} {
		owner, agent, peer := testSessionClaimSidecar(t)
		component, err := sidecarComputeComponent[sidecarHarness](owner, harnessComponentName)
		if err != nil {
			t.Fatal(err)
		}
		gate, resume := context.WithCancel(t.Context())
		defer resume()
		entered := make(chan struct{})
		component.unregisterContinuation = func() {
			close(entered)
			<-gate.Done()
		}
		wait, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		joined := make(chan error, 2)
		go func() { joined <- owner.CloseAndWait(wait) }()
		select {
		case <-entered:
		case <-wait.Done():
			t.Fatal("the Harness never began closing", mode)
		}
		secondary, stop := context.WithCancel(wait)
		stop()
		if err := owner.CloseAndWait(secondary); !errors.Is(err, context.Canceled) {
			t.Fatal("the second caller could not end its own wait", mode, err)
		}
		if owner.recordEnrollment() == nil {
			t.Fatal("enrollment ended before the agent stopped", mode)
		}
		if _, err := owner.awaitWorkItem(wait); !errors.Is(err, ErrSidecarClosed) {
			t.Fatal("the closing Sidecar admitted more work", mode, err)
		}
		if _, err := owner.Harness(); !errors.Is(err, ErrHarnessClosed) {
			t.Fatal("the closing Sidecar admitted a Harness", mode, err)
		}
		if _, err := agent.startRun(); !errors.Is(err, ErrSessionClaimUnavailable) {
			if err == nil {
				agent.endRun()
			}
			t.Fatal("the agent could start work while draining", mode, err)
		}
		claims := agent.lease.claims
		if _, err := claims.acquire(wait, agent.Run().Id()); !errors.Is(err, ErrHarnessClosed) {
			t.Fatal("the closing Harness admitted a claim attempt", mode, err)
		}
		go func() { joined <- owner.CloseAndWait(wait) }()
		if mode == "direct" {
			owner.Close()
		} else {
			claims.clock.(*harnessTestClock).Advance(claims.settings.SessionClaimTimeout)
		}
		select {
		case <-owner.ctx.Done():
		case <-wait.Done():
			t.Fatal("shutdown waited for the blocked callback", mode)
		}
		resume()
		for range 2 {
			if err := <-joined; err != nil {
				t.Fatal("did not join teardown", mode, err)
			}
		}
		if _, err := peer.acquire(wait, agent.Run().Id()); !errors.Is(err, ErrSessionClaimHeld) {
			t.Fatal("a release escaped after cancellation", mode, err)
		}
	}
}

// Only close is used. A second retirement of the same host pipe panics.
type sessionClaimTestJobPipe struct {
	harnessJobPipe
	closed chan struct{}
}

func (self *sessionClaimTestJobPipe) close() error {
	close(self.closed)
	return nil
}

// A start can already hold a lease while its registration is in flight.
// Even an empty agent list must leave the writer enrolled for that release.
func TestSessionClaimSidecarPendingAdmission(t *testing.T) {
	wait, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	owner, agent, peer := testSessionClaimSidecar(t)
	harness, runId := agent.harness, agent.Run().Id()
	agent.Close()
	pending, err := harness.sessionClaims.acquire(wait, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if pending != nil {
			pending.release()
		}
	}()
	pipe := &sessionClaimTestJobPipe{closed: make(chan struct{})}
	harness.tokens.stateLock.Lock()
	harness.tokens.pipe = pipe
	harness.tokens.stateLock.Unlock()
	joined := make(chan error, 1)
	go func() { joined <- owner.CloseAndWait(wait) }()
	select {
	case <-pipe.closed:
	case <-wait.Done():
		t.Fatal("the Harness did not retire its resources")
	}
	harness.Close()
	if owner.recordEnrollment() == nil {
		t.Fatal("teardown revoked the writer during an unpublished start")
	}
	if err := harness.publishSessionAgent(&harnessAgent{id: NewId(), lease: pending}); !errors.Is(err, ErrHarnessClosed) {
		t.Fatal("the closing Harness published a pending agent", err)
	}
	pending.release()
	pending = nil
	if err := <-joined; err != nil {
		t.Fatal(err)
	}
	successor, err := peer.acquire(wait, runId)
	if err != nil {
		t.Fatal("shutdown did not wait for the unpublished start's release", err)
	}
	successor.release()
}

// Whether the device that wrote a run may do more isn't known while the vault can't be opened, and then it counts as one that may.
func TestHarnessSessionMayActWhereItCantBeChecked(t *testing.T) {
	claims := &harnessSessionClaims{open: func() (*sessionClaimVault, error) { return nil, errors.New("the vault is locked") }}
	available := (&Harness{sessionClaims: claims}).sessionAvailable()
	if !available.mayAct(t.Context(), NewId(), NewId()) {
		t.Fatal("the vault is locked, and the other device counts as one that gave the session up")
	}
	if available.mayAct(t.Context(), NewId(), Id{}) || (&Harness{}).sessionAvailable().mayAct(t.Context(), NewId(), NewId()) {
		t.Fatal("a run of this device, and one without claims, count as another device's")
	}
}
