//go:build sidecar_testhooks

package evsservice

import (
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What a head write that commits nothing rests on when it is issued, each held at its barrier: a lease on a repo/ read
// within step 7's window, and a refusal record on every record a process with an unsure clock may not call lapsed.

// A second engine over the fixture's host whose clock runs ahead by offset, with a clock check of its own.
func (self *pushFixture) aheadEngine(offset time.Duration) (*EvsEngine, *sidecartest.FakeClockCheck) {
	self.t.Helper()
	host := self.host.ServiceHost()
	clockCheck := sidecartest.NewFakeClockCheck(nil)
	host.Clock, host.ClockCheck = self.clock.WithOffset(offset), clockCheck
	settings := *self.settings
	engine, err := NewEvsEngine(self.ctx, host, &settings, &EvsEngineDeps{
		AuthState: self.auth,
		Uploads:   self.engine.deps.Uploads,
		GateViews: &pushTestGateViews{check: self.check},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(engine.Close)
	return engine, clockCheck
}

// A lease that waited past step 7's window between its read of repo/ and its head write reads repo/ again: a repo
// deleted meanwhile refuses it with no head written, which is what a shred's 20 s wait before it deletes the heads
// rests on, and one still active takes the lease.
func TestLeaseHeldPastItsRepoReadReadsTheRepoAgain(t *testing.T) {
	for _, deleted := range []bool{true, false} {
		fixture := newPushFixture(t, nil)
		pushId := testId("held lease")
		reached := atBarrierOnce(t, BarrierLeaseCasBefore, barrierRefKey(fixture.check.repoId, fixture.check.refId), func() {
			if deleted {
				fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_DELETED)
			}
			fixture.clock.Advance(fixture.settings.PushStepSevenWindow)
		})
		recorder := fixture.lease(fixture.token(fixture.check.signerId), pushId, 0, time.Minute)
		head := fixture.head()
		if deleted {
			requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED)
			if !head.Absent() {
				t.Fatalf("a lease wrote a head into a deleted repo: %v", head.Head)
			}
			continue
		}
		if recorder.Code != http.StatusOK || *reached != 2 {
			t.Fatalf("the lease on a repo still active: %d %s after %d head writes tried, want 200 after 2",
				recorder.Code, refusalOf(t, recorder).GetCode(), *reached)
		}
		if head.Absent() || sidecar.Id(head.Head.GetLease().GetPushId()) != pushId {
			t.Fatalf("the head without its lease: %v", head.Head)
		}
	}
}

// Two processes and one ref: the first refuses a push over the limit and records it; the second, whose clock runs
// 11 min ahead and turns unsure while its own push is in flight, records a refusal beside it. By that clock the first
// record has lapsed, but an unsure clock drops none, so the first push's late attempt meets its refusal though the
// limit has been lifted. Dropped, the push commits after its sender was told that it was refused.
func TestRefusalRecordOutlivesAnUnsureClocksRecording(t *testing.T) {
	fixture := newPushFixture(t, nil)
	networkId := connect.Id(fixture.check.networkId)
	token := fixture.token(fixture.check.signerId)
	refused := fixture.plan()
	fixture.create(refused, "refused")
	body := fixture.body(refused)
	fixture.check.quota.atLimit(networkId)
	requireRefusal(t, fixture.post(token, body), http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)

	const ahead = 11 * time.Minute
	other, clockCheck := fixture.aheadEngine(ahead)
	second := fixture.plan()
	second.TimeMs = fixture.clock.Now().Add(ahead).UnixMilli()
	fixture.create(second, "second")
	atBarrierOnce(t, BarrierPushRefuseBefore, barrierRefKey(fixture.check.repoId, fixture.check.refId), clockCheck.SetUnknown)
	requireRefusal(t, fixture.postOn(other, token, fixture.body(second)), http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
	records, err := sidecar.DecodeEvsRefusals(fixture.head().Head.GetRefused())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || !records[0].RecordsPush(refused.PushId) || !records[1].RecordsPush(second.PushId) {
		t.Errorf("%d refusal records, want the first push's and the second's", len(records))
	}

	fixture.check.quota.host.Quota.SetStorageRefusal(networkId, nil)
	fixture.check.quota.gate.refresh(fixture.ctx)
	late := fixture.post(token, body)
	requireRefusal(t, late, http.StatusPaymentRequired, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT)
	if !refusalOf(t, late).GetRecorded() || fixture.head().Version() != 0 {
		t.Fatalf("the refused push's late attempt: recorded %t, head at version %d", refusalOf(t, late).GetRecorded(), fixture.head().Version())
	}
}

// With 8 records, all lapsed by a clock that turned unsure, there is no room for another and none is dropped: the push
// answers 503, refusing nothing, and the head is as it was.
func TestRefusalBesideAFullRecordOnAnUnsureClockRefusesNothing(t *testing.T) {
	fixture := newPushFixture(t, nil)
	untilMs := fixture.clock.Now().Add(5 * time.Minute).UnixMilli()
	records := []*sidecar.EvsRefusal{}
	for len(records) < sidecar.EvsHeadMaxRefusalCount {
		record, err := sidecar.NewEvsRefusal(sidecar.NewId(), [32]byte{}, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT, untilMs)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	refused, err := sidecar.EncodeEvsRefusals(records)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.engine.heads.Commit(fixture.paidContext(), fixture.cluster, fixture.check.repoId, fixture.check.refId,
		&EvsStoredHead{}, &protocol.EvsHead{Fence: 1, Refused: refused}); err != nil {
		t.Fatal(err)
	}
	etag := fixture.head().Etag

	const ahead = 11 * time.Minute
	other, clockCheck := fixture.aheadEngine(ahead)
	fixture.check.quota.atLimit(connect.Id(fixture.check.networkId))
	plan := fixture.plan()
	plan.TimeMs = fixture.clock.Now().Add(ahead).UnixMilli()
	fixture.create(plan, "a")
	atBarrierOnce(t, BarrierPushRefuseBefore, barrierRefKey(fixture.check.repoId, fixture.check.refId), clockCheck.SetUnknown)
	recorder := fixture.postOn(other, fixture.token(fixture.check.signerId), fixture.body(plan))
	requireRefusal(t, recorder, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if fixture.head().Etag != etag {
		t.Fatal("an unsure clock's process dropped refusal records")
	}
}
