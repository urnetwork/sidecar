//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Two independent signing clients on the verifying reader's synthetic EVS
// server. They share an owner vault and have deliberately skewed clocks.
func testSessionClaimPair(t *testing.T, runId Id) (*evsTestWriter, *harnessSessionClaims, *harnessSessionClaims) {
	t.Helper()
	writer := newEvsTestWriter(t)
	writer.server.know(sessionClaimPath(runId))
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_VAULT
	second := newEvsTestSigner("another authorized device")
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
	return writer, one, two
}

// What EVS stores may expose a signer, but never these content fields.
func testSessionClaimSealed(t *testing.T, writer *evsTestWriter, claim sessionClaim) {
	t.Helper()
	check := func(encoded []byte) {
		if bytes.Contains(encoded, []byte(sessionClaimPath(claim.RunId))) ||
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
	if free, err := first.available(ctx, runId); err != nil || !free {
		t.Fatal("an orderly close did not release its own version")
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
	other.release()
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
	if free, err := second.available(ctx, runId); err != nil || free {
		t.Fatal("did not observe first claim")
	}
	clock := second.clock.(*harnessTestClock)
	clock.Advance(89 * time.Second)
	vault, _ := second.open()
	vault.admitted = func(bool) bool { return false }
	if _, err := second.available(ctx, runId); !errors.Is(err, ErrSessionClaimUnavailable) {
		t.Fatal("read across loss of authority")
	}
	vault.admitted = func(bool) bool { return true }
	clock.Advance(2 * time.Second)
	if _, err := second.acquire(ctx, runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("an interruption did not reset the wait", err)
	}
	clock.Advance(90 * time.Second)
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

// A direct claim on a Community holder must never enter the write queue
// and a disconnected holder must cancel work at the failed renewal.
func TestSessionClaimOfflineHolder(t *testing.T) {
	writer := newEvsQueueTestWriter(t)
	runId := NewId()
	writer.server.know(sessionClaimPath(runId))
	writer.world.config.repo.Kind = protocol.RepoKind_REPO_KIND_VAULT
	vault := &sessionClaimVault{repo: writer.repo, device: writer.world.signer.sidecarId, swapped: writer.test.client.http.endpointSwapped(), admitted: func(bool) bool { return true }}
	clock := newHarnessTestClock()
	claims := &harnessSessionClaims{settings: DefaultHarnessSettings(), clock: clock, open: func() (*sessionClaimVault, error) { return vault, nil }}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.release()
	if err := clock.AwaitTimers(ctx, 2); err != nil {
		t.Fatal(err)
	}
	writer.holder.goAway()
	clock.Advance(claims.settings.SessionClaimRenewAfter)
	select {
	case <-lease.done:
	case <-ctx.Done():
		t.Fatal("renewal did not stop after lost connectivity")
	}
	if lease.live() {
		t.Fatal("a disconnected holder may not remain active")
	}
	if _, err := claims.acquire(ctx, runId); err == nil {
		t.Fatal("a disconnected claim succeeded")
	}
	if waiting, err := writer.test.client.QueueWaiting(true); err != nil || len(waiting) != 0 {
		t.Fatal("a claim went into the offline queue", err)
	}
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
