// EVS1-M2-20's tests: §22.5's erasure list on T2. An ERASE through slots/delete rewrites the named slots without
// their keys before its 200, and its retry finds nothing left; a list naming no held key gets 409 NOTHING_TO_ERASE,
// recorded; slots/delete below admin is refused at arrival with every slot as it was (I-EVS-16); a rewrite that
// cannot finish queues the reconciler, which FinishErasures runs; FS-47's CLOSURE rows; a CONSUME deleting its
// deposit's slots and raising consumed_through; and the read-receipt budget.

package evsservice

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A slot of keyCount keys, its id, new-objects item and body.
func eraseTestSlot(t *testing.T, label string, keyCount int) (sidecar.Id, *sidecar.EvsNewObject, []byte) {
	t.Helper()
	slot := &protocol.EvsSlotObject{}
	for index := 0; index < keyCount; index += 1 {
		slot.Keys = append(slot.Keys, &protocol.EvsSlotKey{KeyIndex: uint32(index), Generation: 1, Wrapped: bytes.Repeat([]byte{byte(index + 1)}, sidecar.EvsWrappedKeyByteCount)})
	}
	body, err := sidecar.EvsEncodeSlotObject(slot)
	if err != nil {
		t.Fatal(err)
	}
	slotId := testId("erase slot " + label)
	return slotId, &sidecar.EvsNewObject{Kind: protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT, Id: slotId.Bytes()}, body
}

// Commits a file at labels on the shared ref naming a new slot of keyCount keys, at the head's next version.
func (self *pushFixture) commitWithSlot(slotLabel string, keyCount int, labels ...string) sidecar.Id {
	slotId, object, body := eraseTestSlot(self.t, slotLabel, keyCount)
	plan := self.plan()
	plan.Changes = append(plan.Changes, &sidecar.EvsPlannedChange{
		TokenPath: checkTestPath(labels...), EntryVersion: self.check.fileEntry(plan, plan.BaseVersion+1, nil, slotId),
	})
	plan.NewObjects = append(plan.NewObjects, object)
	plan.SlotBodies = append(plan.SlotBodies, body)
	self.requireCommitted(self.push(plan), plan.BaseVersion+1)
	return slotId
}

// The slot's keys' indexes as stored, nil for a slot that is gone.
func (self *pushFixture) slotIndexes(slotId sidecar.Id) []uint32 {
	object, err := self.cluster.Get(self.ctx, SlotKey(self.check.repoId, slotId))
	if err != nil {
		return nil
	}
	objectBytes, _ := readAllLimited(object, DefaultEvsSettings().SlotMaxByteCount)
	object.Body.Close()
	slot, err := sidecar.EvsDecodeSlotObject(objectBytes)
	if err != nil {
		self.t.Fatal(err)
	}
	indexes := []uint32{}
	for _, key := range slot.GetKeys() {
		indexes = append(indexes, key.GetKeyIndex())
	}
	return indexes
}

// An ERASE on the repo's erasure ref, its note at a random id, naming erased.
func (self *pushFixture) erasePlan(erased ...*sidecar.EvsErasedKey) *sidecar.EvsPushPlan {
	plan := self.plan()
	plan.RefId = sidecar.EvsErasureRefId(self.check.repoId)
	plan.RefKind = protocol.EvsRefKind_EVS_REF_ERASURE
	plan.Flags = uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE)
	plan.Erased = erased
	erasureHead, err := self.engine.heads.ReadCluster(self.ctx, self.cluster, self.check.repoId, plan.RefId)
	if err != nil {
		self.t.Fatal(err)
	}
	plan.BaseVersion = 0
	plan.BaseChain = sidecar.EvsChainStart(self.check.repoId, plan.RefId)
	if !erasureHead.Absent() && 0 < erasureHead.Version() {
		plan.BaseVersion = erasureHead.Version()
		plan.BaseChain = [32]byte(erasureHead.Head.GetChain())
	}
	plan.Changes = append(plan.Changes, self.check.change(plan, checkTestPath("note", plan.PushId.String()), 0, plan.BaseVersion+1))
	return plan
}

// One POST .../slots/delete of plan under the writer's token with roles.
func (self *pushFixture) slotsDelete(plan *sidecar.EvsPushPlan, roles ...string) *httptest.ResponseRecorder {
	return self.slotsDeleteBody(self.body(plan), roles...)
}

// slotsDelete of plan built as a format-2 statement, a completion ERASE's (QD-1137).
func (self *pushFixture) slotsDeleteFormat2(plan *sidecar.EvsPushPlan, roles ...string) *httptest.ResponseRecorder {
	return self.slotsDeleteBody(self.bodyFormat2(plan), roles...)
}

// One POST .../slots/delete of body under the writer's token with roles.
func (self *pushFixture) slotsDeleteBody(body *protocol.EvsPushRequest, roles ...string) *httptest.ResponseRecorder {
	bodyBytes, err := proto.Marshal(body)
	if err != nil {
		self.t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(self.ctx, http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(self.check.repoId)+"/slots/delete", bytes.NewReader(bodyBytes))
	request.Header.Set("Authorization", "Bearer "+self.token(self.check.signerId, roles...))
	recorder := httptest.NewRecorder()
	self.engine.Handler().ServeHTTP(recorder, request)
	return recorder
}

func TestEraseRewritesTheNamedSlots(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.auth.grant(fixture.check.signerId, fixture.check.repoId, sidecar.AclEvsAdmin)
	slotId := fixture.commitWithSlot("a", 2, "a")
	erase := fixture.erasePlan(&sidecar.EvsErasedKey{SlotId: slotId, KeyIndex: 0})
	fixture.requireCommitted(fixture.slotsDelete(erase, "admin"), 1)
	if indexes := fixture.slotIndexes(slotId); len(indexes) != 1 || indexes[0] != 1 {
		t.Fatalf("slot keys %v after erasing key 0", indexes)
	}
	// its retry answers the commit, and the slot stays as rewritten
	fixture.requireCommitted(fixture.slotsDelete(erase, "admin"), 1)
	// a list naming no key the slot still holds
	fixture.clock.Advance(fixture.settings.RefusalFenceInterval)
	again := fixture.erasePlan(&sidecar.EvsErasedKey{SlotId: slotId, KeyIndex: 0})
	requireRefusal(t, fixture.slotsDelete(again, "admin"), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE)
}

// A preservation hold never blocks a person's erasure (owner decision 133; DESIGN.md 15.7's shred of the trash is one):
// under a hold placed before the message was stored, or after it, the key goes and the push answers as with no hold,
// and nothing evs stored goes with it, so what the hold covers stays as ciphertext.
func TestEraseGoesOnUnderAPreservationHold(t *testing.T) {
	for _, holdFirst := range []bool{true, false} {
		fixture := newPushFixture(t, nil)
		fixture.auth.grant(fixture.check.signerId, fixture.check.repoId, sidecar.AclEvsAdmin)
		if holdFirst {
			placeTestHold(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.check.networkId, "before the message")
		}
		slotId := fixture.commitWithSlot("a", 1, "a")
		if !holdFirst {
			placeTestHold(t, fixture.ctx, fixture.host.Blobs, fixture.clock, fixture.check.networkId, "after the message")
		}
		stored := fixture.storedKeys()
		if len(stored) == 0 {
			t.Fatal("the store lists nothing")
		}
		fixture.requireCommitted(fixture.slotsDelete(fixture.erasePlan(&sidecar.EvsErasedKey{SlotId: slotId, KeyIndex: 0}), "admin"), 1)
		if indexes := fixture.slotIndexes(slotId); len(indexes) != 0 {
			t.Errorf("held first %t: slot keys %v after the erasure", holdFirst, indexes)
		}
		after := fixture.storedKeys()
		for key := range stored {
			// a slot with no key left may stand empty or be gone
			if !after[key] && key != SlotKey(fixture.check.repoId, slotId) {
				t.Errorf("held first %t: %s went with the erasure", holdFirst, key)
			}
		}
	}
}

// Every object of the repo's cluster, by key.
func (self *pushFixture) storedKeys() map[string]bool {
	self.t.Helper()
	keys := map[string]bool{}
	after := ""
	for {
		page, more, err := self.cluster.List(self.ctx, "", after, 1000)
		if err != nil {
			self.t.Fatal(err)
		}
		for _, info := range page {
			keys[info.Key] = true
			after = info.Key
		}
		if !more {
			return keys
		}
	}
}

// I-EVS-16: below admin, slots/delete is refused at arrival, every slot as it was and nothing committed.
func TestEraseBelowAdminIsRefusedAtArrival(t *testing.T) {
	fixture := newPushFixture(t, nil)
	slotId := fixture.commitWithSlot("a", 2, "a")
	erase := fixture.erasePlan(&sidecar.EvsErasedKey{SlotId: slotId, KeyIndex: 0})
	requireRefusal(t, fixture.slotsDelete(erase), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if indexes := fixture.slotIndexes(slotId); len(indexes) != 2 {
		t.Fatalf("slot keys %v after a refused erasure", indexes)
	}
	head, err := fixture.engine.heads.ReadCluster(fixture.ctx, fixture.cluster, fixture.check.repoId, sidecar.EvsErasureRefId(fixture.check.repoId))
	if err != nil || !head.Absent() {
		t.Fatal("a refused erasure wrote the erasure ref")
	}
}

// QD-1137's completion ERASE through slots/delete, a format-2 statement flagged COMPLETION beside ERASE alone: one
// naming a key a slot holds is INVALID; one naming a key no ERASE named, NOTHING_TO_ERASE; one below admin, 403
// SCOPE at arrival; one naming the key an earlier ERASE destroyed commits, destroying nothing; a second one naming it
// meets the first's flag, NOTHING_TO_ERASE, recorded so its retry is answered from the head's records; an unflagged
// duplicate stays NOTHING_TO_ERASE; and after a late copy's ERASE a completion naming the key the first completion
// took is refused while one naming the late copy's key commits. The reconciler then finishes the two ERASEs that
// destroyed keys and passes over both completions, which destroyed nothing.
func TestEraseTakesACompletionWhoseKeysNewestEraseIsNoCompletion(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.openFormat2Checked()
	fixture.auth.grant(fixture.check.signerId, fixture.check.repoId, sidecar.AclEvsAdmin)
	slotId := fixture.commitWithSlot("a", 3, "a")
	key := func(index uint16) *sidecar.EvsErasedKey {
		return &sidecar.EvsErasedKey{SlotId: slotId, KeyIndex: index}
	}
	erase := func(completion bool, erased *sidecar.EvsErasedKey, roles ...string) (*sidecar.EvsPushPlan, *httptest.ResponseRecorder) {
		fixture.clock.Advance(fixture.settings.RefusalFenceInterval)
		plan := fixture.erasePlan(erased)
		if completion {
			plan.Flags |= uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION)
		}
		return plan, fixture.slotsDeleteFormat2(plan, roles...)
	}
	_, first := erase(false, key(0), "admin")
	fixture.requireCommitted(first, 1)
	refusals := []struct {
		what       string
		completion bool
		key        *sidecar.EvsErasedKey
		roles      []string
		status     int
		code       protocol.EvsRefusalCode
	}{
		{what: "a completion naming a held key", completion: true, key: key(1), roles: []string{"admin"}, status: http.StatusBadRequest, code: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID},
		{what: "a completion naming a key no ERASE named", completion: true, key: key(5), roles: []string{"admin"}, status: http.StatusConflict, code: protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE},
		{what: "a completion below admin", completion: true, key: key(0), status: http.StatusForbidden, code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE},
		{what: "an unflagged duplicate", key: key(0), roles: []string{"admin"}, status: http.StatusConflict, code: protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE},
	}
	for _, refusal := range refusals {
		if _, recorder := erase(refusal.completion, refusal.key, refusal.roles...); recorder.Code != refusal.status || refusalOf(t, recorder).GetCode() != refusal.code {
			t.Fatalf("%s: status %d, %s", refusal.what, recorder.Code, refusalOf(t, recorder).GetCode())
		}
	}
	_, completion := erase(true, key(0), "admin")
	fixture.requireCommitted(completion, 2)
	second, recorder := erase(true, key(0), "admin")
	requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE)
	if retry := fixture.slotsDeleteFormat2(second, "admin"); retry.Code != http.StatusConflict || !refusalOf(t, retry).GetRecorded() {
		t.Fatalf("the second completion's retry was not answered from the head's records: status %d", retry.Code)
	}
	// a late copy's ERASE reopens the erasure with a key no completion took
	_, late := erase(false, key(1), "admin")
	fixture.requireCommitted(late, 3)
	_, again := erase(true, key(0), "admin")
	requireRefusal(t, again, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE)
	_, reopened := erase(true, key(1), "admin")
	fixture.requireCommitted(reopened, 4)
	if indexes := fixture.slotIndexes(slotId); len(indexes) != 1 || indexes[0] != 2 {
		t.Fatalf("slot keys %v", indexes)
	}
	finished, err := FinishErasures(fixture.ctx, fixture.host.ServiceHost(), fixture.check.repoId)
	if err != nil || finished != 2 {
		t.Fatalf("the reconciler went over %d ERASEs: %v", finished, err)
	}
	if indexes := fixture.slotIndexes(slotId); len(indexes) != 1 || indexes[0] != 2 {
		t.Fatalf("slot keys %v after the reconciler", indexes)
	}
}

// A completion whose key's destroying ERASE lies past CompletionLookbackCount ERASEs back from the head is answered
// NOTHING_TO_ERASE, as one naming a key no ERASE named; within the bound it commits.
func TestEraseLooksBackForACompletionsKeyWithinItsBound(t *testing.T) {
	fixture := newPushFixture(t, func(settings *EvsSettings) { settings.CompletionLookbackCount = 2 })
	fixture.openFormat2Checked()
	fixture.auth.grant(fixture.check.signerId, fixture.check.repoId, sidecar.AclEvsAdmin)
	slotId := fixture.commitWithSlot("a", 3, "a")
	for index := uint16(0); index < 3; index += 1 {
		fixture.clock.Advance(fixture.settings.RefusalFenceInterval)
		fixture.requireCommitted(fixture.slotsDeleteFormat2(fixture.erasePlan(&sidecar.EvsErasedKey{SlotId: slotId, KeyIndex: index}), "admin"), uint64(index)+1)
	}
	completion := func(index uint16) *httptest.ResponseRecorder {
		fixture.clock.Advance(fixture.settings.RefusalFenceInterval)
		plan := fixture.erasePlan(&sidecar.EvsErasedKey{SlotId: slotId, KeyIndex: index})
		plan.Flags |= uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION)
		return fixture.slotsDeleteFormat2(plan, "admin")
	}
	requireRefusal(t, completion(0), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE)
	fixture.requireCommitted(completion(1), 4)
}

// A rewrite that cannot finish answers 503 unknown and queues evs.erasure_finish; FinishErasures then finishes it.
func TestEraseRewriteFinishedByTheReconciler(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.auth.grant(fixture.check.signerId, fixture.check.repoId, sidecar.AclEvsAdmin)
	slotId := fixture.commitWithSlot("a", 2, "a")
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpPut, KeyPrefix: SlotKey(fixture.check.repoId, slotId), Result: sidecartest.FailBeforeApply, Repeat: DefaultEvsSettings().SlotRewriteRetryCount,
	}); err != nil {
		t.Fatal(err)
	}
	erase := fixture.erasePlan(&sidecar.EvsErasedKey{SlotId: slotId, KeyIndex: 1})
	recorder := fixture.slotsDelete(erase, "admin")
	requireRefusal(t, recorder, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if refusalOf(t, recorder).GetOutcome() != protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN {
		t.Fatal("an unfinished rewrite's answer is not unknown")
	}
	if len(fixture.slotIndexes(slotId)) != 2 {
		t.Fatal("the failed rewrite applied")
	}
	queued := false
	for _, request := range fixture.host.Tasks.AllRequests() {
		queued = queued || request.Name == EvsErasureFinishTaskName
	}
	if !queued {
		t.Fatal("the reconciler was not queued")
	}
	finished, err := FinishErasures(fixture.ctx, fixture.host.ServiceHost(), fixture.check.repoId)
	if err != nil || finished != 1 {
		t.Fatalf("finished %d %v", finished, err)
	}
	if indexes := fixture.slotIndexes(slotId); len(indexes) != 1 || indexes[0] != 0 {
		t.Fatalf("slot keys %v after the reconciler", indexes)
	}
}

// A CLOSURE replacing a's version 1, its chain records and its list as given.
func (self *pushFixture) closurePlan(base uint64, chain []*protocol.EvsLocator, erased ...*sidecar.EvsErasedKey) *sidecar.EvsPushPlan {
	plan := self.plan()
	plan.Flags = uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE)
	plan.Erased = erased
	plan.Changes = append(plan.Changes, &sidecar.EvsPlannedChange{
		TokenPath: checkTestPath("a"), BaseEntryVersion: base, EntryVersion: self.check.fileEntry(plan, base+1, chain),
	})
	return plan
}

// FS-47's CLOSURE rows below the limit: one replacing a's version, listing its slot, within Padmé, commits; one
// omitting the slot, one growing the chain past Padmé and one creating a path get 409 with the paths; a non-admin's
// is refused.
func TestClosureRules(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.auth.grant(fixture.check.signerId, fixture.check.repoId, sidecar.AclEvsAdmin)
	slotId := fixture.commitWithSlot("a", 1, "a")
	admin := fixture.token(fixture.check.signerId, "admin")
	inline := func(byteCount int) []*protocol.EvsLocator {
		return []*protocol.EvsLocator{{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE), Inline: make([]byte, byteCount)}}
	}
	listed := &sidecar.EvsErasedKey{SlotId: slotId, KeyIndex: 0}
	// the committed version's chain is fileEntry's one inline record of 13 bytes
	omitted := fixture.closurePlan(1, inline(13))
	requireRefusal(t, fixture.post(admin, fixture.body(omitted)), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
	grown := fixture.closurePlan(1, inline(4096), listed)
	requireRefusal(t, fixture.post(admin, fixture.body(grown)), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
	creating := fixture.plan()
	creating.Flags = uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE)
	creating.Erased = []*sidecar.EvsErasedKey{listed}
	fixture.create(creating, "new")
	requireRefusal(t, fixture.post(admin, fixture.body(creating)), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
	rw := fixture.closurePlan(1, inline(13), listed)
	requireRefusal(t, fixture.post(fixture.token(fixture.check.signerId), fixture.body(rw)), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	fixture.clock.Advance(fixture.settings.RefusalFenceInterval)
	good := fixture.closurePlan(1, inline(14), listed)
	fixture.requireCommitted(fixture.post(admin, fixture.body(good)), 2)
}

// A committed deposit and the reader's signed request to consume it.
func consumeTestDeposit(t *testing.T) (*pushFixture, sidecar.Id, sidecar.Id, *protocol.EvsPushRequest) {
	t.Helper()
	fixture := newPushFixture(t, nil)
	depositor := fixture.check.signerId
	fixture.auth.grant(depositor, fixture.check.repoId, sidecar.AclEvsDeposit)
	refId := sidecar.EvsDepositRefId(fixture.check.repoId, depositor)
	slotId, object, slotBody := eraseTestSlot(t, "deposit", 1)
	deposit := fixture.plan()
	deposit.RefId = refId
	deposit.RefKind = protocol.EvsRefKind_EVS_REF_DEPOSIT
	deposit.OwnerSidecarId = &depositor
	deposit.BaseVersion = 0
	deposit.BaseChain = sidecar.EvsChainStart(fixture.check.repoId, refId)
	deposit.Changes = append(deposit.Changes, &sidecar.EvsPlannedChange{
		TokenPath: checkTestPath("deposit 1"), EntryVersion: fixture.check.fileEntry(deposit, 1, nil, slotId),
	})
	deposit.NewObjects = append(deposit.NewObjects, object)
	deposit.SlotBodies = append(deposit.SlotBodies, slotBody)
	reply := fixture.requireCommitted(fixture.post(fixture.token(depositor, "deposit"), fixture.body(deposit)), 1)
	if reply.GetDepositHead().GetVersion() != 1 {
		t.Fatalf("a depositor's 200 carries head %v", reply.GetDepositHead())
	}

	consume := fixture.plan()
	consume.PushId = testId("consume push")
	consume.RefId = refId
	consume.RefKind = protocol.EvsRefKind_EVS_REF_DEPOSIT
	consume.OwnerSidecarId = &depositor
	consume.SignerSidecarId = fixture.check.otherId
	consume.Flags = uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME)
	consume.ConsumedThrough = 1
	consume.BaseVersion = 1
	consume.BaseChain = [32]byte(fixture.headOf(refId).Head.GetChain())
	consume.Changes = append(consume.Changes, &sidecar.EvsPlannedChange{TokenPath: checkTestPath("deposit 1"), BaseEntryVersion: 1})
	built, err := sidecar.NewEvsStatementBuilder(checkTestSign(fixture.check.otherKey, fixture.check.otherId)).Build(consume)
	if err != nil {
		t.Fatal(err)
	}
	return fixture, refId, slotId, &protocol.EvsPushRequest{Statement: built.Statement.Bytes, Payload: built.Payload}
}

// A depositor's deposit naming a new slot, then a reader's CONSUME of it: the slot goes and consumed_through rises.
func TestConsumeDeletesItsSlotsAndRaisesConsumedThrough(t *testing.T) {
	fixture, refId, slotId, request := consumeTestDeposit(t)
	fixture.requireCommitted(fixture.post(fixture.token(fixture.check.otherId), request), 2)
	if _, err := fixture.cluster.Head(fixture.ctx, SlotKey(fixture.check.repoId, slotId)); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the consumed deposit's slot: %v", err)
	}
	if head := fixture.headOf(refId); head.Head.GetConsumedThrough() != 1 {
		t.Fatalf("consumed_through %d", head.Head.GetConsumedThrough())
	}
}

// A CONSUME committed before its slot delete failed. The signed request repeats the delete before acknowledging
// that same commit, including a retry after the delete has already succeeded.
func TestConsumeRetryFinishesTheSlotDeleteAfterACommittedRemoval(t *testing.T) {
	fixture, refId, slotId, request := consumeTestDeposit(t)
	key := SlotKey(fixture.check.repoId, slotId)
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpDelete, KeyPrefix: key, Result: sidecartest.FailBeforeApply, Repeat: 1,
	}); err != nil {
		t.Fatal(err)
	}
	token := fixture.token(fixture.check.otherId)
	for range 2 {
		answer := fixture.post(token, request)
		requireRefusal(t, answer, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
		if refusalOf(t, answer).GetOutcome() != protocol.EvsPushOutcome_EVS_PUSH_OUTCOME_UNKNOWN {
			t.Fatal("the unfinished slot delete did not report an unknown outcome")
		}
		if head := fixture.headOf(refId); head.Version() != 2 || head.Head.GetConsumedThrough() != 1 {
			t.Fatalf("the interrupted CONSUME: version %d, consumed through %d", head.Version(), head.Head.GetConsumedThrough())
		}
		if _, err := fixture.cluster.Head(fixture.ctx, key); err != nil {
			t.Fatalf("the slot before its delete: %v", err)
		}
	}
	for range 2 {
		fixture.requireCommitted(fixture.post(token, request), 2)
		if _, err := fixture.cluster.Head(fixture.ctx, key); !errors.Is(err, sidecar.ErrBlobNotFound) {
			t.Fatalf("the slot after replay: %v", err)
		}
	}
}

// A ref's head from the cluster.
func (self *pushFixture) headOf(refId sidecar.Id) *EvsStoredHead {
	head, err := self.engine.heads.ReadCluster(self.ctx, self.cluster, self.check.repoId, refId)
	if err != nil {
		self.t.Fatal(err)
	}
	return head
}

// §11.12's receipts: a reader of a vault that does not write it deposits receipts of at most 8 KiB under the double
// signature (owner decision 821), 256 a day; past the count 429 RESOURCE_EXHAUSTED with retry_after_ms, past the size
// 403 naming evs_read_receipt_bytes.
func TestReadReceiptsBudget(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.putRepo(protocol.RepoKind_REPO_KIND_VAULT, protocol.EvsRepoState_EVS_REPO_ACTIVE)
	// the state: other reads the vault and does not write it
	rows := sidecartest.FakeGkmAuthRows(&protocol.AclRepo{RepoId: fixture.check.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	sidecarRows, member := sidecartest.FakeGkmAuthMemberDevices(testId("check member"), fixture.check.signerId, fixture.check.otherId)
	rows.Sidecars = sidecarRows
	rows.Members = []*bridge.MemberRow{member}
	fixture.check.auth = fixture.check.authLog.Append(&sidecartest.FakeGkmAuthFixture{
		Rows: rows,
		IdentityKeys: map[sidecar.Id][]byte{
			fixture.check.signerId: checkTestPublicKey(fixture.check.signingKey),
			fixture.check.otherId:  checkTestPublicKey(fixture.check.otherKey),
		},
		RepoReaders: map[sidecar.Id][]sidecar.Id{fixture.check.repoId: {fixture.check.signerId, fixture.check.otherId}},
		RepoWriters: map[sidecar.Id][]sidecar.Id{fixture.check.repoId: {fixture.check.signerId}},
	})
	fixture.host.Quota.SetLimits(connect.Id(fixture.check.networkId), &sidecar.QuotaLimits{Tier: "pro", Limits: map[string]int64{"evs_read_receipts_per_repo_day": 1}})
	reader := fixture.check.otherId
	fixture.auth.grant(reader, fixture.check.repoId, sidecar.AclEvsDeposit)
	refId := sidecar.EvsDepositRefId(fixture.check.repoId, reader)
	receipt := func(label string, paddedSize uint64) *protocol.EvsPushRequest {
		plan := fixture.plan()
		plan.RefId = refId
		plan.RefKind = protocol.EvsRefKind_EVS_REF_DEPOSIT
		plan.OwnerSidecarId = &reader
		plan.SignerSidecarId = reader
		plan.BaseVersion = 0
		plan.BaseChain = sidecar.EvsChainStart(fixture.check.repoId, refId)
		if head := fixture.headOf(refId); !head.Absent() && 0 < head.Version() {
			plan.BaseVersion = head.Version()
			plan.BaseChain = [32]byte(head.Head.GetChain())
		}
		entry := &protocol.EvsEntryVersion{
			Version: plan.BaseVersion + 1, PushId: plan.PushId.Bytes(), BaseVersion: plan.BaseVersion, TimeMs: plan.TimeMs,
			Kind: uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE), PaddedSize: paddedSize, SealedFields: []byte("sealed fields"),
			Chain: []*protocol.EvsLocator{{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE), Inline: []byte("receipt")}},
		}
		entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		plan.Changes = append(plan.Changes, &sidecar.EvsPlannedChange{TokenPath: checkTestPath(label), EntryVersion: entryBytes})
		built, err := sidecar.NewEvsStatementBuilder(checkTestSign(fixture.check.otherKey, reader)).Build(plan)
		if err != nil {
			t.Fatal(err)
		}
		return &protocol.EvsPushRequest{Statement: built.Statement.Bytes, Payload: built.Payload}
	}
	token := fixture.token(reader, "deposit")
	fixture.engine.settings.ReadReceiptMaxByteCount = 4096
	requireRefusal(t, fixture.post(token, receipt("over custom limit", 8192)), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT)
	fixture.engine.settings.ReadReceiptMaxByteCount = 0
	requireRefusal(t, fixture.post(token, receipt("large", 8704)), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT)
	fixture.requireCommitted(fixture.post(token, receipt("first", 8192)), 1)
	limited := fixture.post(token, receipt("second", 8192))
	requireRefusal(t, limited, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED)
	if refusalOf(t, limited).GetRetryAfterMs() == 0 {
		t.Fatal("the receipt budget's 429 carries no wait")
	}
}
