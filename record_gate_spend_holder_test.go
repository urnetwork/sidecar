//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// §16.6's spend on Community (owner decision 816; D-MCP-36; STORAGE-814 T52): step 3 refuses an effect whose store's
// holder is unreachable (SidecarEffectHolder), retryably with its *EvsHolderOfflineError, before step 4's Reserve, so no
// use is reserved meanwhile, and the same action spends once the holder answers; and a holder lost after the Reserve
// leaves the effect's push in the write queue under its effect key, the use uncertain until delivery: through the gate,
// the outcome is uncertain with *EvsEffectQueuedError, a retry finds the same push and queues nothing more, the restart
// Lookup is uncertain while it waits, and once delivered the retry and the Lookup are done at the version delivery
// committed; a push delivery ended refused or in a conflict is not_done. A standing grant's keyless run sends nothing
// while the holder is away. The holder's link is evs_queue_test.go's stand-in; the approval world
// record_approval_state_test.go's.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The approval world's effect with a store's holder that goes away and comes back as a test says (SidecarEffectHolder).
type testHolderGateEffect struct {
	*testGateEffect

	holderLock sync.Mutex
	away       error
	// HolderAway's calls
	asked int
}

func (self *testHolderGateEffect) HolderAway() error {
	self.holderLock.Lock()
	defer self.holderLock.Unlock()
	self.asked += 1
	return self.away
}

func (self *testHolderGateEffect) setAway(away error) {
	self.holderLock.Lock()
	defer self.holderLock.Unlock()
	self.away = away
}

func (self *testHolderGateEffect) askedCount() int {
	self.holderLock.Lock()
	defer self.holderLock.Unlock()
	return self.asked
}

// An approved action whose effect's holder is away is refused with the holder's *EvsHolderOfflineError, retryable
// EVS_HOLDER_OFFLINE, again and again, with no use reserved and nothing run; once the holder answers, the same action
// spends its one use; and a retry of that use answers its done outcome from the ledger, the holder never asked, since
// step 3 follows the retry path.
func TestApprovalSpendRefusesBeforeReserveWhileHolderAway(t *testing.T) {
	world := newTestApprovalWorld(t)
	stored := world.mailAction("someone@example.com")
	request := world.approved(stored)
	away := &EvsHolderOfflineError{HolderId: testConfigId("the holder"), Holder: "desk", Since: time.UnixMilli(world.spend.nowMs).Add(-time.Minute)}
	effect := &testHolderGateEffect{testGateEffect: world.effect, away: away}
	holding := func() *SidecarAction {
		action := world.action(stored)
		action.Effect = effect
		return action
	}
	for attempt := range 2 {
		action := holding()
		err := world.gate.Authorize(t.Context(), action, nil)
		offline, ok := EvsHolderOfflineOf(err)
		if !ok || offline != away || action.Outcome != nil {
			t.Fatalf("attempt %d while the holder is away: %v, outcome %+v", attempt, err, action.Outcome)
		}
		if pending := (&ApprovalPendingError{}); errors.As(err, &pending) {
			t.Fatalf("attempt %d filed a request: %v", attempt, err)
		}
	}
	if effect.askedCount() != 2 {
		t.Errorf("the holder was asked %d times for 2 attempts", effect.askedCount())
	}
	if runCount, _ := world.effect.counts(); runCount != 0 {
		t.Errorf("the effect ran %d times while the holder was away", runCount)
	}
	if reserves := world.state(request.ApprovalId()).Reserves; len(reserves) != 0 {
		t.Fatalf("%d uses reserved while the holder was away", len(reserves))
	}

	effect.setAway(nil)
	action := holding()
	testGateExpectOutcome(t, "the holder back", world.gate.Authorize(t.Context(), action, nil), action, ApprovalOutcomeDone)
	if reserves := world.state(request.ApprovalId()).Reserves; len(reserves) != 1 {
		t.Fatalf("%d uses reserved once the holder answered", len(reserves))
	}
	if runCount, _ := world.effect.counts(); runCount != 1 {
		t.Errorf("the effect ran %d times", runCount)
	}

	effect.setAway(away)
	asked := effect.askedCount()
	again := holding()
	testGateExpectOutcome(t, "a retry of the done use", world.gate.Authorize(t.Context(), again, nil), again, ApprovalOutcomeDone)
	if !bytes.Equal(again.Outcome.EffectRef, action.Outcome.EffectRef) || effect.askedCount() != asked {
		t.Errorf("the retry: %x after %x, the holder asked %d more times", again.Outcome.EffectRef, action.Outcome.EffectRef, effect.askedCount()-asked)
	}
	if runCount, _ := world.effect.counts(); runCount != 1 {
		t.Errorf("the retry ran the effect again: %d runs", runCount)
	}
}

// Which storage status leaves an effect's holder away: none on a hosted store, on a store this device holds and while
// the holder answers; a network store's or an island's holder that does not answer is, named by its id.
func TestApprovalSpendHolderAwayByTheStorageStatus(t *testing.T) {
	holderId := testConfigId("the holder")
	for name, state := range map[string]*SidecarStorageState{
		"no status":             nil,
		"no mode":               {},
		"hosted":                {Mode: string(StorageModeHosted), Holder: "desk", HolderId: &holderId},
		"this device's network": {Mode: string(StorageModeNetwork), Holder: "laptop", HolderId: &holderId, HolderThis: true},
		"this device's island":  {Mode: string(StorageModeIsland), Holder: "laptop", HolderId: &holderId, HolderThis: true},
		"a holder that answers": {Mode: string(StorageModeNetwork), Holder: "desk", HolderId: &holderId, HolderReachable: true},
	} {
		if err := storageStateHolderAway(state); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, state := range map[string]*SidecarStorageState{
		"a network's":  {Mode: string(StorageModeNetwork), Holder: "desk", HolderId: &holderId},
		"an island's":  {Mode: string(StorageModeIsland), Holder: "desk", HolderId: &holderId},
		"an unnamed's": {Mode: string(StorageModeNetwork)},
	} {
		offline, ok := EvsHolderOfflineOf(storageStateHolderAway(state))
		if !ok || offline.Holder != state.Holder || (state.HolderId != nil && offline.HolderId != *state.HolderId) ||
			(state.HolderId == nil && offline.HolderId != (Id{})) {
			t.Errorf("%s holder away: %+v, %t", name, offline, ok)
		}
	}
	effect := &EvsWriteEffect{}
	if err := effect.HolderAway(); err != nil {
		t.Errorf("an effect that asks no holder: %v", err)
	}
	away := &EvsHolderOfflineError{HolderId: holderId, Holder: "desk"}
	effect.Holder = func() error { return away }
	if err := effect.HolderAway(); err != away {
		t.Errorf("an effect's holder away: %v", err)
	}
}

// The canonical agent-config write of path in the writer's repo, on base, with the content's SHA-256: what the gate's
// restart Lookup reads.
func testHolderEffectAction(t *testing.T, writer *evsQueueTestWriter, path string, base uint64, content []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(content)
	encoded, err := proto.Marshal(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionAgentConfigWrite), Version: 1, RepoId: writer.world.repoId.Bytes(), Path: path,
		ContentSha256: digest[:], BaseVersion: base,
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// An approved agent-config write whose holder is lost after step 3 answered: the gate reserves its use and the effect's
// push queues under the use's key, the outcome uncertain with *EvsEffectQueuedError, not not_done; a retry while it
// waits finds the same push, queues nothing more and stays uncertain, one use reserved; the restart Lookup is uncertain
// meanwhile. Once delivered, the retry is done at the version delivery committed, nothing pushed again, and the Lookup
// agrees. A keyless run, a standing grant's, sends nothing: not_done with the holder's error, whether HolderAway or the
// path's history met it. A push delivery refused, the path left at its base, and one that met another device's version
// are each not_done.
func TestApprovalSpendUncertainUntilDelivered(t *testing.T) {
	world := newTestApprovalWorld(t)
	writer := newEvsQueueTestWriter(t)
	client := writer.test.client
	ctx := context.Background()
	lookup := NewEvsEffectLookup(client)
	world.lookups[SidecarActionAgentConfigWrite] = lookup
	seed := writer.commit(t, "CLAUDE.md", []byte("# rules\n"))

	content := []byte("# rules, written away\n")
	digest := sha256.Sum256(content)
	stored, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionAgentConfigWrite), RepoId: writer.world.repoId.Bytes(), Path: "CLAUDE.md",
		ContentSha256: digest[:], BaseVersion: seed.PathVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := world.approved(stored)
	effect := &EvsWriteEffect{Repo: writer.repo, Path: "CLAUDE.md", BaseVersion: seed.PathVersion, Content: bytes.NewReader(content)}
	writing := func() *SidecarAction {
		action := world.action(stored)
		action.Effect = effect
		return action
	}
	writer.holder.goAway()
	posted := writer.postedStatementCount()
	action := writing()
	if err := world.gate.Authorize(t.Context(), action, nil); err != nil {
		t.Fatalf("the spend with the holder lost after step 3: %v", err)
	}
	if action.Outcome == nil || action.Outcome.State != ApprovalOutcomeUncertain || errors.Is(action.Outcome.Err, ErrSidecarEffectNotDone) {
		t.Fatalf("the outcome of a queued push: %+v", action.Outcome)
	}
	queued, ok := EvsEffectQueuedOf(action.Outcome.Err)
	if !ok || queued.Queued.Count != 1 || !errors.Is(action.Outcome.Err, ErrEvsEffectQueued) {
		t.Fatalf("the queued push's error: %v", action.Outcome.Err)
	}
	again := writing()
	if err := world.gate.Authorize(t.Context(), again, nil); err != nil || again.Outcome == nil || again.Outcome.State != ApprovalOutcomeUncertain {
		t.Fatalf("a retry while the push waits: %+v, %v", again.Outcome, err)
	}
	if retried, ok := EvsEffectQueuedOf(again.Outcome.Err); !ok || retried.Queued.QueueId != queued.Queued.QueueId {
		t.Fatalf("a retry while the push waits names %v", again.Outcome.Err)
	}
	if status, err := client.QueueStatus(); err != nil || status.Count != 1 {
		t.Fatalf("the queue after a retry: %+v, %v", status, err)
	}
	if reserves := world.state(request.ApprovalId()).Reserves; len(reserves) != 1 {
		t.Fatalf("%d uses reserved for one action", len(reserves))
	}
	reserved := world.state(request.ApprovalId()).Reserves[0]
	if outcome, err := lookup(ctx, stored.Bytes, reserved.EffectKey); err != nil || outcome.State != ApprovalOutcomeUncertain {
		t.Fatalf("the restart Lookup while the push waits: %+v, %v", outcome, err)
	}
	if writer.postedStatementCount() != posted {
		t.Fatal("a queued push was sent")
	}

	// a standing grant's keyless run: nothing sent, nothing queued
	writer.server.know("AGENTS.md")
	keyless := &EvsWriteEffect{Repo: writer.repo, Path: "AGENTS.md", Content: bytes.NewReader([]byte("# agents\n"))}
	if _, err := keyless.Run(ctx, nil); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Errorf("a keyless run the history refused: %v", err)
	} else if _, ok := EvsHolderOfflineOf(err); !ok {
		t.Errorf("a keyless run's refusal names no holder: %v", err)
	}
	away := &EvsHolderOfflineError{HolderId: writer.holder.holderId, Holder: "desk"}
	keyless.Holder = func() error { return away }
	if _, err := keyless.Run(ctx, nil); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Errorf("a keyless run whose holder is away: %v", err)
	} else if offline, ok := EvsHolderOfflineOf(err); !ok || offline != away {
		t.Errorf("a keyless run's refusal: %v", err)
	}
	if status, err := client.QueueStatus(); err != nil || status.Count != 1 || writer.postedStatementCount() != posted {
		t.Fatalf("keyless runs queued or sent: %+v, %v", status, err)
	}

	// delivered: the retry is done at the version delivery committed
	writer.holder.comeBack()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	entry := writer.requireCommitted(t, queued.Queued.QueueId)
	want := EvsEffectRef(*entry.PushId, entry.PathVersions[0])
	done := writing()
	testGateExpectOutcome(t, "the retry once delivered", world.gate.Authorize(t.Context(), done, nil), done, ApprovalOutcomeDone)
	if !bytes.Equal(done.Outcome.EffectRef, want) {
		t.Fatalf("the retry's reference %x, delivery's %x", done.Outcome.EffectRef, want)
	}
	if outcome, err := lookup(ctx, stored.Bytes, reserved.EffectKey); err != nil || outcome.State != ApprovalOutcomeDone || !bytes.Equal(outcome.EffectRef, want) {
		t.Fatalf("the restart Lookup once delivered: %+v, %v", outcome, err)
	}
	if reserves := world.state(request.ApprovalId()).Reserves; len(reserves) != 1 {
		t.Fatalf("%d uses reserved once delivered", len(reserves))
	}
	if writer.postedStatementCount() != posted+1 {
		t.Errorf("%d statements for one queued push", writer.postedStatementCount()-posted)
	}
	writer.requireRead(t, "CLAUDE.md", content)

	// delivery refused, the path left at its base
	base := entry.PathVersions[0]
	writer.holder.goAway()
	refusedContent := []byte("# rules, refused\n")
	refused := &EvsWriteEffect{Repo: writer.repo, Path: "CLAUDE.md", BaseVersion: base, Content: bytes.NewReader(refusedContent)}
	refusedKey := []byte("a refused use's key")
	if _, err := refused.Run(ctx, refusedKey); !errors.Is(err, ErrEvsEffectQueued) {
		t.Fatalf("the refused push's run: %v", err)
	}
	writer.holder.comeBack()
	writer.server.stateLock.Lock()
	writer.server.pushRefusals = append(writer.server.pushRefusals, &evsTestRefusal{
		status: http.StatusConflict, reply: &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED},
	})
	writer.server.stateLock.Unlock()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	refusedAction := testHolderEffectAction(t, writer, "CLAUDE.md", base, refusedContent)
	if outcome, err := lookup(ctx, refusedAction, refusedKey); err != nil || outcome.State != ApprovalOutcomeNotDone {
		t.Errorf("the restart Lookup of a refused push: %+v, %v", outcome, err)
	}
	if _, err := refused.Run(ctx, refusedKey); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Errorf("a retry of a refused push: %v", err)
	}

	// delivery met another device's version
	phone := writer.otherWriter(t, "phone")
	writer.holder.goAway()
	mineContent := []byte("# rules, mine\n")
	mine := &EvsWriteEffect{Repo: writer.repo, Path: "CLAUDE.md", BaseVersion: base, Content: bytes.NewReader(mineContent)}
	mineKey := []byte("a conflicting use's key")
	_, err = mine.Run(ctx, mineKey)
	mineQueued, ok := EvsEffectQueuedOf(err)
	if !ok {
		t.Fatalf("the conflicting push's run: %v", err)
	}
	phone.server.know("CLAUDE.md")
	if _, err := phone.write(t, "CLAUDE.md", []byte("# rules, the phone's\n")); err != nil {
		t.Fatal(err)
	}
	writer.holder.comeBack()
	if err := client.DeliverQueue(ctx); err != nil {
		t.Fatal(err)
	}
	if entry := writer.entry(t, mineQueued.Queued.QueueId); entry.State != EvsQueueConflict {
		t.Fatalf("the conflicting push: %+v", entry)
	}
	mineAction := testHolderEffectAction(t, writer, "CLAUDE.md", base, mineContent)
	if outcome, err := lookup(ctx, mineAction, mineKey); err != nil || outcome.State != ApprovalOutcomeNotDone {
		t.Errorf("the restart Lookup of a conflicting push: %+v, %v", outcome, err)
	}
	if _, err := mine.Run(ctx, mineKey); !errors.Is(err, ErrSidecarEffectNotDone) || !errors.Is(err, ErrEvsPathMoved) {
		t.Errorf("a retry of a conflicting push: %v", err)
	}
}
