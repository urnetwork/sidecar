//go:build !sidecar_http && !ios_extension

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

func TestComputeAdmissionPreservesPendingIntervalAcrossGenericRebuild(t *testing.T) {
	env, settings, request := newTestPendingRebuild()
	ctx := context.Background()
	interval := testHoldWithUnknownRow(t, env, settings, request, false)
	key := pendingRebuildHex(interval.OpKey)
	before := env.projection.holds[key]
	if !strings.HasPrefix(before, "p|") || !strings.Contains(before, strconv.FormatInt(interval.StartTime.UnixMilli(), 10)) {
		t.Fatalf("the SQL-uncertain interval has no exact pending evidence: %q", before)
	}
	if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
		t.Fatal(err)
	}
	call := testLedgerTeeRequest(settings)
	call.NetworkId, call.HoldNanoUsd, call.ReserveNanoUsd = request.Source.NetworkId, 1000, 1000
	call.Lines, call.Budgets = nil, testPendingRebuildBudgets
	held, err := ComputeHold(env, ctx, settings, call)
	if err != nil || held == nil || held.Admitted || held.Refusal == nil || held.Refusal.Reason != ComputeRefusalHeld ||
		env.projection.publishes != 1 || env.projection.holds[key] != before || env.projection.available() != 0 {
		t.Fatalf("ordinary admission lost pending credit: %+v, %v, projection %+v", held, err, env.projection)
	}
	// An unrelated credit can be used after successful repair, while the interval's exact reservation stands.
	env.projection.settled += 1000
	admitted, err := ComputeHold(env, ctx, settings, call)
	if err != nil || admitted == nil || !admitted.Admitted || env.projection.holds[key] != before {
		t.Fatalf("ordinary funded retry was not admitted: %+v, %v, projection %+v", admitted, err, env.projection)
	}
}

func TestComputeOrdinaryAdmissionBootstrapsAbsentProjection(t *testing.T) {
	env, settings, request := newTestPendingRebuild()
	env.projection.version = ""
	call := testLedgerTeeRequest(settings)
	call.NetworkId, call.HoldNanoUsd, call.ReserveNanoUsd = request.Source.NetworkId, 1000, 1000
	call.Lines, call.Budgets = nil, testPendingRebuildBudgets
	answer, err := ComputeHold(env, context.Background(), settings, call)
	if err != nil || answer == nil || !answer.Admitted || env.projection.publishes != 1 || env.projection.available() != 5000 {
		t.Fatalf("ordinary bootstrap: %+v, %v, projection %+v", answer, err, env.projection)
	}
}

func TestComputeIntervalTimeoutDoesNotDemoteDurableConfirmation(t *testing.T) {
	env, settings, request := newTestPendingRebuild()
	ctx := context.Background()
	first, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || first == nil || !first.Admitted || first.IntervalRowPending {
		t.Fatalf("durable interval: %+v, %v", first, err)
	}
	key := pendingRebuildHex(first.OpKey)
	before := env.projection.holds[key]
	env.sql.claimError = context.DeadlineExceeded
	replay, err := ComputeHoldInterval(env, ctx, settings, request)
	if err != nil || replay == nil || !replay.Admitted || !replay.IntervalRowPending ||
		!strings.HasPrefix(before, "c|") || env.projection.holds[key] != before {
		t.Fatalf("timeout demoted a durable hold: %+v, %v, Redis %q", replay, err, env.projection.holds[key])
	}
}

func TestComputePendingRebuildUsesDurableIntervalClaims(t *testing.T) {
	ctx := context.Background()
	for _, state := range []model.ComputeOpState{model.ComputeOpStateOpen, model.ComputeOpStateSettled, model.ComputeOpStateVoid, model.ComputeOpStateApplied, 0} {
		env, settings, request := newTestPendingRebuild()
		interval := testHoldWithUnknownRow(t, env, settings, request, true)
		key := pendingRebuildHex(interval.OpKey)
		row := env.sql.rows[interval.OpKey]
		if state == 0 {
			env.sql.bookedInterval = &model.ComputeCharge{
				ChargeId: interval.OpKey, NetworkId: request.Source.NetworkId, Kind: model.ComputeChargeKindEnclaveRun,
				StartTime: interval.StartTime, AmountNanoUsd: 600,
			}
			delete(env.sql.rows, interval.OpKey)
		} else {
			row[3] = int16(state)
		}
		if state == model.ComputeOpStateOpen {
			row[16], row[17] = int64(4000), int64(4000)
		}
		if state == model.ComputeOpStateSettled {
			outcome := model.ComputeOpOutcome{Units: model.ComputeUnits{Seconds: 60}, AmountNanoUsd: 600,
				EndTime: interval.StartTime.Add(time.Minute), SettleTime: interval.StartTime.Add(time.Minute)}
			raw, err := outcome.Json()
			if err != nil {
				t.Fatal(err)
			}
			encoded := string(raw)
			row[20] = &encoded
		}
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
		rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
		if err != nil || !rebuilt || strings.HasPrefix(env.projection.holds[key], "p|") {
			t.Fatalf("%d: durable interval authority did not replace pending evidence: %v, %v", state, rebuilt, err)
		}
		if state == model.ComputeOpStateOpen && env.projection.available() != 2000 {
			t.Fatalf("open row's reservation was not authoritative: %+v", env.projection)
		}
		if state == model.ComputeOpStateSettled && env.projection.debits[key] != 600 {
			t.Fatalf("settled row's actual debit was not restored: %+v", env.projection)
		}
	}
}

func TestComputeRebuildKeepsUnresolvedPendingAndLegacyEvidenceHeld(t *testing.T) {
	ctx := context.Background()
	for _, fault := range []string{"aged", "legacy", "wrong-slot", "wrong-network", "lost-after-read"} {
		env, settings, request := newTestPendingRebuild()
		durable := fault == "wrong-slot" || fault == "wrong-network"
		interval := testHoldWithUnknownRow(t, env, settings, request, durable)
		key := pendingRebuildHex(interval.OpKey)
		switch fault {
		case "aged":
			env.clock.now = interval.StartTime.Add(settings.ChargeRetention + time.Second)
		case "legacy":
			env.projection.holds[key] = "c" + env.projection.holds[key][1:]
		case "wrong-slot":
			env.sql.rows[interval.OpKey][19] = interval.StartTime.Add(settings.EnclaveInterval)
		case "wrong-network":
			env.sql.rows[interval.OpKey][1] = testOpKeyId(0x70)
		case "lost-after-read":
			env.projection.beforePublish = func() { delete(env.projection.holds, key) }
		}
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
		rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
		if rebuilt || !errors.Is(err, model.ErrComputeRebuildHeld) || env.projection.mark == "" ||
			env.projection.publishes != 0 || (fault != "lost-after-read" && env.projection.holds[key] == "") {
			t.Fatalf("%s: unresolved authority admitted the rebuilt projection: %v, %v, %+v", fault, rebuilt, err, env.projection)
		}
		if fault == "lost-after-read" {
			_, witness, _ := strings.Cut(env.projection.mark, "|")
			if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
				t.Fatal(err)
			}
			rebuilt, err = ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
			_, witnessAfter, _ := strings.Cut(env.projection.mark, "|")
			if rebuilt || !errors.Is(err, model.ErrComputeRebuildHeld) || witness == "" || witnessAfter != witness {
				t.Fatalf("a later generic dirty mark erased lost evidence: %v, %v", rebuilt, err)
			}
		}
	}
}

func TestComputeAdmissionKeepsLostPendingWitnessAcrossRebuildTakeover(t *testing.T) {
	ctx := context.Background()
	for _, dirtyAgain := range []bool{false, true} {
		env, settings, request := newTestPendingRebuild()
		interval := testHoldWithUnknownRow(t, env, settings, request, false)
		key := pendingRebuildHex(interval.OpKey)
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
		env.projection.delayPublish = true
		if rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets); rebuilt || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected unresolved first publisher: %v, %v", rebuilt, err)
		}
		owner, witness, _ := strings.Cut(env.projection.mark, "|")
		delete(env.projection.holds, key)
		if dirtyAgain {
			if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
				t.Fatal(err)
			}
		}

		call := testPendingRebuildCall(settings, request.Source.NetworkId)
		answer, err := ComputeHold(env, ctx, settings, call)
		ownerAfter, witnessAfter, _ := strings.Cut(env.projection.mark, "|")
		if err != nil || answer == nil || answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalHeld ||
			env.projection.publishes != 0 || owner == ownerAfter || !strings.Contains(witness, key) || witnessAfter != witness {
			t.Fatalf("dirty again %v: successor lost the captured pending witness: %+v, %v, mark %q",
				dirtyAgain, answer, err, env.projection.mark)
		}
	}
}

func TestComputeAdmissionReconcilesLostWitnessWithDurableIntervalVoid(t *testing.T) {
	ctx := context.Background()
	env, settings, request := newTestPendingRebuild()
	interval := testHoldWithUnknownRow(t, env, settings, request, true)
	key := pendingRebuildHex(interval.OpKey)
	if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
		t.Fatal(err)
	}
	env.projection.delayPublish = true
	if rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets); rebuilt || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected unresolved first publisher: %v, %v", rebuilt, err)
	}
	env.projection.unattributedHolds = pendingRebuildAmount(env.projection.holds[key])
	delete(env.projection.holds, key)
	released, err := ComputeRelease(env, ctx, settings, request.Source.NetworkId, interval.OpKey)
	if err != nil || released != ComputeReleaseReleased {
		t.Fatalf("could not cancel the exact interval: %s, %v", released, err)
	}

	call := testPendingRebuildCall(settings, request.Source.NetworkId)
	answer, err := ComputeHold(env, ctx, settings, call)
	if err != nil || answer == nil || !answer.Admitted || env.projection.mark != "" ||
		env.projection.publishes != 1 || env.projection.holds[key] != "" || env.projection.available() != 5000 {
		t.Fatalf("exact cancellation failed to reconcile the captured hold: %+v, %v, projection %+v", answer, err, env.projection)
	}
}

func TestComputeAdmissionKeepsUnexplainedHoldsAndOpaqueIntervalsHeld(t *testing.T) {
	ctx := context.Background()
	for _, fault := range []string{"unwitnessed-loss", "opaque", "invalid-tentative", "tentative"} {
		env, settings, request := newTestPendingRebuild()
		interval := testHoldWithUnknownRow(t, env, settings, request, false)
		key := pendingRebuildHex(interval.OpKey)
		value := env.projection.holds[key]
		switch fault {
		case "unwitnessed-loss":
			env.projection.unattributedHolds = pendingRebuildAmount(value)
			delete(env.projection.holds, key)
		case "opaque":
			env.projection.holds[key] = "q" + value[1:]
		case "invalid-tentative":
			env.projection.holds[key] = "u" + value[1:] + "|1"
		case "tentative":
			env.projection.holds[key] = "u" + value[1:]
		}
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}

		call := testPendingRebuildCall(settings, request.Source.NetworkId)
		answer, err := ComputeHold(env, ctx, settings, call)
		if err != nil || answer == nil {
			t.Fatalf("%s: ordinary admission did not return an answer: %+v, %v", fault, answer, err)
		}
		if fault == "tentative" {
			if !answer.Admitted || env.projection.mark != "" || env.projection.publishes != 1 {
				t.Fatalf("known tentative hold blocked authoritative rebuild: %+v, projection %+v", answer, env.projection)
			}
		} else if answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalHeld ||
			env.projection.mark == "" || env.projection.publishes != 0 {
			t.Fatalf("%s: ordinary admission cleared ambiguous evidence: %+v, projection %+v", fault, answer, env.projection)
		}
	}
}

func TestComputeVoidRecoveryRetriesHeldProjection(t *testing.T) {
	ctx := context.Background()
	for _, interval := range []bool{false, true} {
		env, settings, request := newTestPendingRebuild()
		call := testPendingRebuildCall(settings, request.Source.NetworkId)
		var opKey operator.Id
		if interval {
			opKey = testHoldWithUnknownRow(t, env, settings, request, true).OpKey
		} else {
			answer, err := ComputeHold(env, ctx, settings, call)
			if err != nil || answer == nil || !answer.Admitted {
				t.Fatalf("could not admit TEE control: %+v, %v", answer, err)
			}
			opKey = answer.OpKey
		}
		key := pendingRebuildHex(opKey)
		row := env.sql.rows[opKey]
		row[3] = int16(model.ComputeOpStateVoid)
		env.clock.now = row[19].(time.Time).Add(settings.ProjectionMemoTtl + time.Second)
		env.projection.memos[key] = "d"

		outcome, err := model.ComputeProjectionVoid(env, ctx, settings, request.Source.NetworkId, opKey, nil)
		if err != nil || outcome != model.ComputeScriptHeld {
			t.Fatalf("interval %v: held void reply was misclassified: %s, %v", interval, outcome, err)
		}
		if _, err := ComputeRecover(env, ctx, settings); err != nil || env.sql.rows[opKey] == nil ||
			env.sql.rows[opKey][16] == int64(0) || env.projection.holds[key] == "" {
			t.Fatalf("interval %v: void recovery retired unresolved work: %v, row %v", interval, err, env.sql.rows[opKey])
		}
		delete(env.projection.memos, key)
		if _, err := ComputeRecover(env, ctx, settings); err != nil || env.projection.holds[key] != "" {
			t.Fatalf("interval %v: resolved void was still reserved: %v", interval, err)
		}
		if row := env.sql.rows[opKey]; (interval && (row == nil || row[16] != int64(0))) || (!interval && row != nil) {
			t.Fatalf("interval %v: resolved void did not finish recovery: %v", interval, row)
		}
	}
}

func testPendingRebuildCall(settings *model.ComputeLedgerSettings, networkId operator.Id) *ComputeHoldRequest {
	call := testLedgerTeeRequest(settings)
	call.NetworkId, call.HoldNanoUsd, call.ReserveNanoUsd = networkId, 1000, 1000
	call.Lines, call.Budgets = nil, testPendingRebuildBudgets
	return call
}

func TestComputeLateRebuildCannotUndoIntervalVoidOrBooking(t *testing.T) {
	ctx := context.Background()
	for _, mutation := range []string{"void", "booked-drop"} {
		env, settings, request := newTestPendingRebuild()
		interval := testHoldWithUnknownRow(t, env, settings, request, true)
		if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
			t.Fatal(err)
		}
		env.projection.delayPublish = true
		if rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets); rebuilt || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s: expected lost publication reply: %v, %v", mutation, rebuilt, err)
		}
		old, oldArgs := env.projection.delayedScript, env.projection.delayedArgs
		switch mutation {
		case "void":
			released, err := ComputeReleaseInterval(env, ctx, settings, request.Source, request.At)
			if err != nil || released != ComputeReleaseReleased {
				t.Fatalf("void: %s, %v", released, err)
			}
			env.clock.now = interval.StartTime.Add(settings.ProjectionMemoTtl + time.Second)
			if _, err := ComputeRecover(env, ctx, settings); err != nil || env.sql.rows[interval.OpKey][16] != int64(0) {
				t.Fatalf("void recovery: %v, row %v", err, env.sql.rows[interval.OpKey])
			}
		case "booked-drop":
			// The drop rereads the applied row under the fence, so the row carries the outcome its booking applied.
			testTransferOutcome(t, env.sql.rows[interval.OpKey], model.ComputeOpStateApplied, 600)
			env.sql.account = []any{int64(2), int64(5400), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
			op := &model.ComputeOp{OpKey: interval.OpKey, NetworkId: request.Source.NetworkId, State: model.ComputeOpStateApplied,
				Kind: model.ComputeChargeKindEnclaveRun, SubjectRef: request.Source.EnclaveId, EnclaveId: &request.Source.EnclaveId,
				StartTime: interval.StartTime, Outcome: &model.ComputeOpOutcome{AmountNanoUsd: 600}}
			if _, err := computeBookDrop(env, ctx, settings, request.Source.NetworkId, []*model.ComputeOp{op}, env.clock.now); err != nil {
				t.Fatal(err)
			}
		}
		reply, err := env.projection.RunScript(ctx, old, nil, oldArgs)
		if err != nil || reply == nil || len(reply.Replies) != 1 || string(reply.Replies[0].Bulk) != "held" ||
			env.projection.holds[pendingRebuildHex(interval.OpKey)] != "" || env.projection.publishes != 0 {
			t.Fatalf("%s: stale publication changed credit without a successor rebuild: %v, %v, %+v", mutation, reply, err, env.projection)
		}
	}
}

func TestComputeAdmissionRebuildsAfterConfirmedIntervalBooking(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		chargeEvidence string
		lostReply      bool
		amount         int64
		expectHeld     bool
	}{
		{chargeEvidence: "matches", amount: 600},
		{chargeEvidence: "expired", lostReply: true, amount: 600},
		{chargeEvidence: "matches", amount: 0},
		{chargeEvidence: "wrong-network", amount: 600, expectHeld: true},
		{chargeEvidence: "wrong-kind", amount: 600, expectHeld: true},
		{chargeEvidence: "refund", amount: 600, expectHeld: true},
		{chargeEvidence: "missing", amount: 600, expectHeld: true},
	}
	for _, test := range cases {
		env, settings, request := newTestPendingRebuild()
		source := request.Source
		interval, err := ComputeHoldInterval(env, ctx, settings, request)
		if err != nil || interval == nil || !interval.Admitted || interval.IntervalRowPending {
			t.Fatalf("could not confirm the durable interval: %+v, %v", interval, err)
		}
		key := pendingRebuildHex(interval.OpKey)
		if hold := env.projection.holds[key]; !strings.HasPrefix(hold, "c|") || strings.Split(hold, "|")[4] == strconv.FormatInt(interval.StartTime.UnixMilli(), 10) {
			t.Fatalf("expected a confirmed hold with Redis time: %q", hold)
		}
		testDelayPendingRebuildPublish(t, env, settings, source.NetworkId)

		// The booking transaction has committed. Its drop uses the committed account and deletes the applied row.
		settled := int64(6000) - test.amount
		testTransferOutcome(t, env.sql.rows[interval.OpKey], model.ComputeOpStateApplied, test.amount)
		env.sql.account = []any{int64(2), settled, int64(0), int16(model.ComputeAccountStateActive), int64(0)}
		op := &model.ComputeOp{OpKey: interval.OpKey, NetworkId: source.NetworkId, State: model.ComputeOpStateApplied,
			Kind: model.ComputeChargeKindEnclaveRun, SubjectRef: source.EnclaveId, EnclaveId: &source.EnclaveId,
			StartTime: interval.StartTime, Outcome: &model.ComputeOpOutcome{AmountNanoUsd: test.amount}}
		env.projection.loseDropReply = test.lostReply
		_, err = computeBookDrop(env, ctx, settings, source.NetworkId, []*model.ComputeOp{op}, env.clock.now)
		if test.lostReply {
			if !errors.Is(err, context.DeadlineExceeded) || env.sql.rows[interval.OpKey] == nil || env.projection.holds[key] != "" {
				t.Fatalf("unacknowledged drop did not preserve its retry row: %v, row %v", err, env.sql.rows[interval.OpKey])
			}
			_, err = computeBookDrop(env, ctx, settings, source.NetworkId, []*model.ComputeOp{op}, env.clock.now)
		}
		if err != nil || env.sql.rows[interval.OpKey] != nil || env.projection.holds[key] != "" {
			t.Fatalf("committed booking was not dropped: %v, row %v", err, env.sql.rows[interval.OpKey])
		}
		charge := &model.ComputeCharge{ChargeId: interval.OpKey, NetworkId: source.NetworkId, Kind: model.ComputeChargeKindEnclaveRun,
			StartTime: interval.StartTime, AmountNanoUsd: test.amount}
		switch test.chargeEvidence {
		case "wrong-network":
			charge.NetworkId = testOpKeyId(0x70)
		case "wrong-kind":
			charge.Kind = model.ComputeChargeKindInference
		case "refund":
			charge.AmountNanoUsd = -test.amount
		case "expired":
			env.clock.now = interval.StartTime.Add(settings.ChargeRetention + time.Second)
			charge = nil
		case "missing":
			charge = nil
		}
		env.sql.bookedInterval = charge

		call := testPendingRebuildCall(settings, source.NetworkId)
		answer, err := ComputeHold(env, ctx, settings, call)
		if err != nil || answer == nil {
			t.Fatalf("%s: normal admission failed to answer: %+v, %v", test.chargeEvidence, answer, err)
		}
		if test.expectHeld {
			if answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalHeld ||
				env.projection.publishes != 0 || env.projection.mark == "" {
				t.Fatalf("%s: admission discarded unresolved receipt evidence: %+v, projection %+v", test.chargeEvidence, answer, env.projection)
			}
		} else if !answer.Admitted || env.projection.publishes != 1 || env.projection.mark != "" ||
			env.projection.holds[key] != "" || env.projection.available() != settled-1000 {
			t.Fatalf("%s: booking proof failed to reconcile admission: %+v, projection %+v", test.chargeEvidence, answer, env.projection)
		}
	}
}

func TestComputeBookedEnclaveRefundUpdatesProjectionAtWallClockTime(t *testing.T) {
	ctx := context.Background()
	env, settings, request := newTestPendingRebuild()
	source := request.Source
	chargeId, start, err := computeEnclaveIntervalKey(settings, source, request.At)
	if err != nil {
		t.Fatal(err)
	}
	end := start.Add(settings.EnclaveInterval)
	env.sql.bookedCharge = []any{
		chargeId, source.NetworkId, int16(model.ComputeChargeKindEnclaveRun), source.EnclaveId,
		source.SidecarId, (*operator.Id)(nil), source.MemberId, &source.EnclaveId, &source.CatalogId,
		source.Provider, `{"seconds":600}`, int64(6000), int64(0), int64(0), int64(0), start, end, end,
	}
	env.clock.now = end.Add(time.Second)

	refund, err := ComputeRefundCharge(env, ctx, settings, &ComputeRefundChargeRequest{
		NetworkId: &source.NetworkId, ChargeId: chargeId, AmountNanoUsd: 500,
	})
	if err != nil || refund == nil || refund.Write == nil || !refund.Write.Written ||
		!refund.Write.StartTime.Equal(env.clock.now) || refund.Write.Outcome.AmountNanoUsd != -500 {
		t.Fatalf("could not write the off-grid refund: %+v, %v", refund, err)
	}
	key := ComputeOpKeyForRefund(chargeId)
	env.sql.rows[key][3] = int16(model.ComputeOpStateApplied)
	env.sql.account = []any{int64(2), int64(6500), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
	op, err := model.ComputeOpGet(env, ctx, source.NetworkId, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := computeBookDrop(env, ctx, settings, source.NetworkId, []*model.ComputeOp{op}, env.clock.now); err != nil {
		t.Fatalf("committed refund failed to reach the projection: %v", err)
	}
	if env.sql.rows[key] == nil || env.projection.version != "2" || env.projection.available() != 6500 || env.projection.mark != "" {
		t.Fatalf("refund cleanup or account projection differed: row %v, projection %+v", env.sql.rows[key], env.projection)
	}
}

func TestComputeAdmissionRebuildsAfterAgedIntervalVoidCleanup(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		pending      bool
		bookedCharge bool
	}{{}, {pending: true}, {pending: true, bookedCharge: true}}
	for _, test := range cases {
		env, settings, request := newTestPendingRebuild()
		var interval *ComputeIntervalHoldAnswer
		if test.pending {
			interval = testHoldWithUnknownRow(t, env, settings, request, true)
		} else {
			var err error
			interval, err = ComputeHoldInterval(env, ctx, settings, request)
			if err != nil || interval == nil || !interval.Admitted || interval.IntervalRowPending {
				t.Fatalf("could not confirm the durable interval: %+v, %v", interval, err)
			}
		}
		testDelayPendingRebuildPublish(t, env, settings, request.Source.NetworkId)
		key := pendingRebuildHex(interval.OpKey)
		if answer, err := ComputeRelease(env, ctx, settings, request.Source.NetworkId, interval.OpKey); err != nil || answer != ComputeReleaseReleased {
			t.Fatalf("could not cancel the interval: %s, %v", answer, err)
		}
		env.clock.now = interval.StartTime.Add(settings.ChargeRetention + time.Second)
		delete(env.projection.memos, key)
		if result, err := ComputeRecover(env, ctx, settings); err != nil || result.VoidDeletedCount != 1 ||
			env.sql.rows[interval.OpKey] != nil || env.projection.holds[key] != "" {
			t.Fatalf("void cleanup: %+v, %v, row %v", result, err, env.sql.rows[interval.OpKey])
		}

		if test.bookedCharge {
			env.sql.bookedInterval = &model.ComputeCharge{ChargeId: interval.OpKey, NetworkId: request.Source.NetworkId,
				Kind: model.ComputeChargeKindEnclaveRun, StartTime: interval.StartTime, AmountNanoUsd: 600}
		}
		call := testPendingRebuildCall(settings, request.Source.NetworkId)
		answer, err := ComputeHold(env, ctx, settings, call)
		if err != nil || answer == nil {
			t.Fatalf("normal admission failed to answer: %+v, %v", answer, err)
		}
		if test.bookedCharge {
			if answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalHeld ||
				env.projection.publishes != 0 || env.projection.mark == "" {
				t.Fatalf("void receipt bypassed a conflicting booked charge: %+v, projection %+v", answer, env.projection)
			}
		} else if !answer.Admitted || env.projection.publishes != 1 || env.projection.mark != "" ||
			env.projection.holds[key] != "" || env.projection.available() != 5000 {
			t.Fatalf("pending %v: void proof failed to reconcile admission: %+v, projection %+v", test.pending, answer, env.projection)
		}
	}
}

func TestComputePendingRebuildIgnoresVoidMemoWithoutDurableProof(t *testing.T) {
	ctx := context.Background()
	env, settings, request := newTestPendingRebuild()
	interval := testHoldWithUnknownRow(t, env, settings, request, false)
	testDelayPendingRebuildPublish(t, env, settings, request.Source.NetworkId)
	outcome, err := model.ComputeProjectionVoid(env, ctx, settings, request.Source.NetworkId, interval.OpKey, nil)
	if err != nil || outcome != model.ComputeScriptVoid {
		t.Fatalf("raw void did not set the temporary memo: %s, %v", outcome, err)
	}
	env.clock.now = interval.StartTime.Add(settings.ChargeRetention + time.Second)

	call := testPendingRebuildCall(settings, request.Source.NetworkId)
	answer, err := ComputeHold(env, ctx, settings, call)
	if err != nil || answer == nil || answer.Admitted || answer.Refusal == nil || answer.Refusal.Reason != ComputeRefusalHeld ||
		env.projection.mark == "" || env.projection.publishes != 0 {
		t.Fatalf("raw void memo supplied terminal proof: %+v, %v, projection %+v", answer, err, env.projection)
	}
}

func testDelayPendingRebuildPublish(t *testing.T, env *testPendingRebuildEnv, settings *model.ComputeLedgerSettings, networkId operator.Id) {
	t.Helper()
	ctx := context.Background()
	if err := model.ComputeProjectionMarkRebuild(env, ctx, networkId); err != nil {
		t.Fatal(err)
	}
	env.projection.delayPublish = true
	if rebuilt, err := ComputeRebuild(env, ctx, settings, networkId, testPendingRebuildBudgets); rebuilt || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected unresolved first publisher: %v, %v", rebuilt, err)
	}
}

func TestComputePendingRebuildCanRetryLostPublishReply(t *testing.T) {
	env, settings, request := newTestPendingRebuild()
	ctx := context.Background()
	interval := testHoldWithUnknownRow(t, env, settings, request, false)
	key := pendingRebuildHex(interval.OpKey)
	before := env.projection.holds[key]
	if err := model.ComputeProjectionMarkRebuild(env, ctx, request.Source.NetworkId); err != nil {
		t.Fatal(err)
	}
	env.projection.losePublishReply = true
	rebuilt, err := ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
	if rebuilt || !errors.Is(err, context.DeadlineExceeded) || env.projection.mark != "" || env.projection.holds[key] != before {
		t.Fatalf("lost successful reply: rebuilt %v, %v, %+v", rebuilt, err, env.projection)
	}
	rebuilt, err = ComputeRebuild(env, ctx, settings, request.Source.NetworkId, testPendingRebuildBudgets)
	if rebuilt || err != nil || env.projection.publishes != 1 || env.projection.holds[key] != before {
		t.Fatalf("successful rebuild was replayed: rebuilt %v, %v, %+v", rebuilt, err, env.projection)
	}
}

func testPendingRebuildBudgets(context.Context, *ComputeBudgetSubjects) ([]*model.ComputeBudgetLine, error) {
	return nil, nil
}

type testPendingRebuildEnv struct {
	*testEnclaveStoreEnv
	sql        *testPendingRebuildDb
	projection *testPendingRebuildRedis
}

func (self *testPendingRebuildEnv) Db() (operator.Db, error)       { return self.sql, nil }
func (self *testPendingRebuildEnv) Redis() (operator.Redis, error) { return self.projection, nil }

func newTestPendingRebuild() (*testPendingRebuildEnv, *model.ComputeLedgerSettings, *ComputeIntervalHoldRequest) {
	base := newTestEnclaveStoreEnv()
	settings := model.DefaultComputeLedgerSettings()
	sql := &testPendingRebuildDb{testEnclaveStore: base.store}
	sql.account = []any{int64(1), int64(6000), int64(0), int16(model.ComputeAccountStateActive), int64(0)}
	projection := &testPendingRebuildRedis{
		testLedgerRedis: base.redis, version: "1", settled: 6000,
		holds: map[string]string{}, debits: map[string]int64{}, memos: map[string]string{},
	}
	env := &testPendingRebuildEnv{testEnclaveStoreEnv: base, sql: sql, projection: projection}
	return env, settings, testEnclaveIntervalHold(env.clock.now, model.ComputeIntervalHoldRunning)
}

func testHoldWithUnknownRow(t *testing.T, env *testPendingRebuildEnv, settings *model.ComputeLedgerSettings,
	request *ComputeIntervalHoldRequest, committed bool) *ComputeIntervalHoldAnswer {
	t.Helper()
	if committed {
		env.sql.lostCommitReply = true
	} else {
		env.sql.claimError = context.DeadlineExceeded
	}
	answer, err := ComputeHoldInterval(env, context.Background(), settings, request)
	env.sql.claimError = nil
	if err != nil || answer == nil || !answer.Admitted || !answer.IntervalRowPending {
		t.Fatalf("running SQL-uncertain hold: %+v, %v", answer, err)
	}
	if (env.sql.rows[answer.OpKey] != nil) != committed {
		t.Fatalf("operation commit did not match the injected fault: %v", env.sql.rows)
	}
	return answer
}

type testPendingRebuildDb struct {
	*testEnclaveStore
	bookedInterval *model.ComputeCharge
}

func (self *testPendingRebuildDb) Tx(ctx context.Context, callback func(operator.DbTx) error, options ...operator.DbOption) error {
	return self.testEnclaveStore.Tx(ctx, func(operator.DbTx) error { return callback(self) }, options...)
}

func (self *testPendingRebuildDb) Query(ctx context.Context, query string, args ...any) (operator.DbRows, error) {
	rows := &testEnclaveStoreRows{}
	switch {
	case strings.Contains(query, "WHERE network_id = $1 AND state IN ($2, $3)"):
		for _, row := range self.rows {
			if row[1] == args[0] && (row[3] == args[1] || row[3] == args[2]) {
				rows.values = append(rows.values, row)
			}
		}
	case strings.Contains(query, "WHERE op_key = ANY($1::uuid[])"):
		for key, row := range self.rows {
			if slices.Contains(args[0].([]string), key.String()) {
				rows.values = append(rows.values, row)
			}
		}
	case strings.Contains(query, "JOIN compute_charge AS charge") && strings.Contains(query, "charge.start_time = requested.start_time"):
		if charge := self.bookedInterval; charge != nil {
			for i, key := range args[0].([]string) {
				if key == charge.ChargeId.String() && args[1].([]string)[i] == charge.StartTime.Format(time.RFC3339Nano) {
					rows.values = append(rows.values, []any{charge.ChargeId, charge.NetworkId, int16(charge.Kind), charge.AmountNanoUsd})
				}
			}
		}
	case strings.Contains(query, "FROM compute_overrun_question WHERE network_id=$1 ORDER BY provider"):
		// This enclave-only network has no direct provider questions to restore.
	case strings.Contains(query, "FROM compute_charge_day"), strings.Contains(query, "FROM compute_budget_raise"), strings.Contains(query, "FROM compute_terms"):
	default:
		return self.testEnclaveStore.Query(ctx, query, args...)
	}
	return rows, nil
}

type testPendingRebuildRedis struct {
	*testLedgerRedis
	version           string
	mark              string
	settled           int64
	unattributedHolds int64
	holds             map[string]string
	debits            map[string]int64
	memos             map[string]string
	publishes         int
	beforePublish     func()
	delayPublish      bool
	losePublishReply  bool
	loseDropReply     bool
	delayedScript     *operator.RedisScript
	delayedArgs       []string
}

func pendingRebuildHex(id operator.Id) string { return fmt.Sprintf("%x", id[:]) }

func pendingRebuildAmount(value string) int64 {
	parts := strings.Split(value, "|")
	if len(parts) < 3 {
		return 0
	}
	amount, _ := strconv.ParseInt(parts[2], 10, 64)
	return amount
}

func (self *testPendingRebuildRedis) liabilities() (held, unsettled int64) {
	held = self.unattributedHolds
	for _, hold := range self.holds {
		held += pendingRebuildAmount(hold)
	}
	for _, debit := range self.debits {
		unsettled += debit
	}
	return held, unsettled
}

func (self *testPendingRebuildRedis) available() int64 {
	holds, unsettled := self.liabilities()
	return self.settled - holds - unsettled
}

func (self *testPendingRebuildRedis) HashGetAll(context.Context, string) (map[string][]byte, error) {
	fields := map[string][]byte{"version": []byte(self.version), "rebuild": []byte(self.mark)}
	for key, value := range self.holds {
		fields["h:"+key] = []byte(value)
	}
	return fields, nil
}

func (self *testPendingRebuildRedis) RunScript(ctx context.Context, script *operator.RedisScript, keys, args []string) (*operator.RedisReply, error) {
	const now = "1764072000000"
	var reply []string
	switch script.Name {
	case "compute-hold-interval", "compute-projection-hold":
		if self.version != "" && self.mark == "" && self.holds[args[0]] != "" {
			reply = []string{"taken", "0", now}
			if script.Name == "compute-hold-interval" {
				reply = append(reply, strconv.FormatInt(pendingRebuildAmount(self.holds[args[0]]), 10))
			}
			break
		}
		amount, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil {
			return nil, err
		}
		if self.version == "" || self.mark != "" || amount > self.available() {
			reply = []string{"held", "1000", now}
			if script.Name == "compute-hold-interval" {
				reply = append(reply, "0")
			}
			break
		}
		self.holds[args[0]] = strings.Join([]string{"u", args[1], args[2], args[2], now, "0"}, "|")
		reply = []string{"taken", "0", now}
		if script.Name == "compute-hold-interval" {
			reply = append(reply, args[2])
		}
	case "compute-confirm-interval", "compute-projection-confirm":
		hold := strings.Split(self.holds[args[0]], "|")
		if len(hold) != 6 {
			return nil, fmt.Errorf("confirm did not identify an existing test hold")
		}
		if script.Name == "compute-confirm-interval" && args[7] != "0" && hold[0] != "c" {
			hold[0], hold[4] = "p", args[7]
		} else if hold[0] != "p" {
			hold[0] = "c"
		}
		self.holds[args[0]] = strings.Join(hold, "|")
		reply = []string{"confirmed"}
	case "compute-projection-read":
		held, unsettled := self.liabilities()
		reply = []string{self.version, self.mark, strconv.FormatInt(self.settled, 10),
			strconv.FormatInt(unsettled, 10), strconv.FormatInt(held, 10), "0", "0", "0", "1"}
	case "compute-projection-mark":
		if !strings.HasPrefix(self.mark, "interval-recovery") {
			self.changeMark("1")
		}
		reply = []string{"marked"}
	case "compute-projection-begin-rebuild":
		var err error
		reply, err = self.beginRebuild(args)
		if err != nil {
			return nil, err
		}
	case "compute-projection-rebuild":
		if self.delayPublish {
			self.delayPublish = false
			self.delayedScript, self.delayedArgs = script, slices.Clone(args)
			return nil, context.DeadlineExceeded
		}
		if self.beforePublish != nil {
			self.beforePublish()
			self.beforePublish = nil
		}
		result, err := self.publish(args)
		if err != nil {
			return nil, err
		}
		if self.losePublishReply && result == "rebuilt" {
			self.losePublishReply = false
			return nil, context.DeadlineExceeded
		}
		reply = []string{result}
	case "compute-projection-void":
		if self.memos[args[0]] == "d" && self.holds[args[0]] != "" {
			reply = []string{"held"}
			break
		}
		if err := self.recordTerminal(args[0], args[3], "v", args[4]); err != nil {
			reply = []string{"held"}
			break
		}
		self.invalidateRebuild(script)
		delete(self.holds, args[0])
		self.memos[args[0]] = "v"
		reply = []string{"void"}
	case "compute-projection-drop":
		for at := 9; at < len(args)-1; at += 3 {
			if err := self.recordTerminal(args[at], args[at+2], "b", args[len(args)-1]); err != nil {
				return nil, err
			}
		}
		self.invalidateRebuild(script)
		settled, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return nil, err
		}
		self.version, self.settled = args[0], settled
		for at := 9; at < len(args)-1; at += 3 {
			delete(self.holds, args[at])
			delete(self.debits, args[at])
		}
		if self.loseDropReply {
			self.loseDropReply = false
			return nil, context.DeadlineExceeded
		}
		reply = []string{"dropped", "0", "1"}
	default:
		return nil, fmt.Errorf("unexpected rebuild fixture script %s", script.Name)
	}
	self.replies[script.Name] = reply
	return self.testLedgerRedis.RunScript(ctx, script, keys, args)
}

func (self *testPendingRebuildRedis) invalidateRebuild(script *operator.RedisScript) {
	// Require a call in the script body, beyond the definition shared by the prelude.
	if strings.HasPrefix(self.mark, "r:") && strings.Count(script.Source, "cmp_invalidate_rebuild()") > 1 {
		self.changeMark("1")
	}
}

func (self *testPendingRebuildRedis) changeMark(tag string) {
	_, witnesses, haveWitnesses := strings.Cut(self.mark, "|")
	self.mark = tag
	if haveWitnesses {
		self.mark += "|" + witnesses
	}
}

func (self *testPendingRebuildRedis) beginRebuild(args []string) ([]string, error) {
	tag, witnesses, err := self.rebuildWitnesses()
	if err != nil {
		return nil, err
	}
	if (tag == "" && self.version != "") || (tag != "" && tag != "1" && !strings.HasPrefix(tag, "r:")) {
		return []string{"held"}, nil
	}
	seen := map[string]bool{}
	for at := 0; at < len(witnesses); at += 3 {
		seen[witnesses[at][2:]] = true
	}
	for key, hold := range self.holds {
		parts := strings.Split(hold, "|")
		knownTentative := len(parts) == 6 && parts[0] == "u" && parts[2] == parts[3] && parts[5] == "0"
		if !seen[key] && (parts[0] == "p" || (len(parts) >= 2 && parts[1] == args[1] && !knownTentative)) {
			witnesses = append(witnesses, "h:"+key, hold, "")
		}
	}
	if err := self.setRebuildWitnesses(args[0], witnesses); err != nil {
		return nil, err
	}
	reply := []string{"marked", self.mark}
	var witnessedMissing int64
	for at := 0; at < len(witnesses); at += 3 {
		field, witness := witnesses[at], witnesses[at+1]
		value, present := self.holds[field[2:]]
		if present && value != witness {
			self.changeMark("interval-recovery")
			return []string{"held"}, nil
		}
		if present {
			reply = append(reply, field, witness, "1", witnesses[at+2])
		} else {
			witnessedMissing += pendingRebuildAmount(witness)
			reply = append(reply, field, witness, "0", witnesses[at+2])
		}
	}
	if self.unattributedHolds > witnessedMissing {
		self.changeMark("interval-recovery")
		return []string{"held"}, nil
	}
	return reply, nil
}

func (self *testPendingRebuildRedis) recordTerminal(key, start, terminal, kind string) error {
	if start == "0" || self.mark == "" {
		return nil
	}
	tag, witnesses, err := self.rebuildWitnesses()
	if err != nil {
		return err
	}
	for at := 0; at < len(witnesses); at += 3 {
		if witnesses[at] != "h:"+key {
			continue
		}
		value := witnesses[at+1]
		hold := strings.Split(value, "|")
		receipt := terminal + "|" + start
		if (self.holds[key] != "" && self.holds[key] != value) || len(hold) != 6 || hold[1] != kind ||
			(hold[0] != "c" && (hold[0] != "p" || hold[4] != start)) ||
			(witnesses[at+2] != "" && witnesses[at+2] != receipt) {
			return fmt.Errorf("terminal interval differs from its witness")
		}
		witnesses[at+2] = receipt
		if strings.HasPrefix(tag, "r:") {
			tag = "1"
		}
		return self.setRebuildWitnesses(tag, witnesses)
	}
	return nil
}

func (self *testPendingRebuildRedis) rebuildWitnesses() (string, []string, error) {
	tag, encoded, _ := strings.Cut(self.mark, "|")
	if encoded == "" {
		return tag, nil, nil
	}
	var witnesses []string
	err := json.Unmarshal([]byte(encoded), &witnesses)
	return tag, witnesses, err
}

func (self *testPendingRebuildRedis) setRebuildWitnesses(tag string, witnesses []string) error {
	self.mark = tag
	if len(witnesses) > 0 {
		encoded, err := json.Marshal(witnesses)
		if err != nil {
			return err
		}
		self.mark += "|" + string(encoded)
	}
	return nil
}

func (self *testPendingRebuildRedis) publish(args []string) (string, error) {
	count, err := strconv.Atoi(args[len(args)-1])
	if err != nil {
		return "", err
	}
	generationAt := len(args) - 2 - 3*count
	if self.mark != args[generationAt] || self.mark == "" {
		return "held", nil
	}
	holds := map[string]string{}
	for i := generationAt + 1; i < len(args)-1; i += 3 {
		if self.holds[args[i]] != args[i+1] {
			self.changeMark("1")
			return "held", nil
		}
		if args[i+2] == "1" {
			holds[args[i]] = args[i+1]
		}
	}
	holdCount, err := strconv.Atoi(args[7])
	if err != nil {
		return "", err
	}
	at := 8
	for range holdCount {
		lines, err := strconv.Atoi(args[at+6])
		if err != nil {
			return "", err
		}
		holds[args[at]] = strings.Join([]string{"c", args[at+1], args[at+2], args[at+3], args[at+5], "0"}, "|")
		at += 7 + 3*lines
	}
	chargeCount, err := strconv.Atoi(args[at])
	if err != nil {
		return "", err
	}
	at++
	debits := map[string]int64{}
	for range chargeCount {
		amount, err := strconv.ParseInt(args[at+2], 10, 64)
		if err != nil {
			return "", err
		}
		debits[args[at]] = amount
		at += 3
	}
	settled, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil {
		return "", err
	}
	self.holds, self.debits = holds, debits
	self.unattributedHolds = 0
	self.mark, self.version, self.settled = "", args[0], settled
	self.publishes++
	return "rebuilt", nil
}
