//go:build !sidecar_http && !ios_extension

package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar/model"
)

func TestComputeBookContinuesPastHeldEnclaveIntervalTransfer(t *testing.T) {
	ownerReadError := errors.New("transfer owner read failed")
	cases := []struct {
		name  string
		phase model.ComputeOpState
		fault error
	}{
		{name: "unresolved redrop", phase: model.ComputeOpStateApplied},
		{name: "unresolved new booking", phase: model.ComputeOpStateSettled},
		{name: "redrop owner read failure", phase: model.ComputeOpStateApplied, fault: ownerReadError},
		{name: "new booking repair timeout", phase: model.ComputeOpStateSettled, fault: context.DeadlineExceeded},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			env, settings, request := newTestFirstInterval(t)
			ctx := context.Background()
			env.sql.commitFault = "sql-commit-reply"
			if _, err := ComputeTransferFirstInterval(env, ctx, settings, request); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("transfer with lost commit reply: %v", err)
			}
			destination := env.sql.rows[env.destinationKey]
			testTransferOutcome(t, destination, test.phase, 600)
			delete(env.projection.holds, testFirstIntervalKey(env.destinationKey))
			env.projection.unattributedHolds = 6000

			secondNetwork := testOpKeyId(0x70)
			refundKey, oldKey, localRefund := testOpKeyId(0x77), testOpKeyId(0x78), testOpKeyId(0x79)
			refund := slices.Clone(destination)
			// The refund has the service kind but its own off-grid booking time.
			refund[0], refund[1], refund[2], refund[5] = refundKey, secondNetwork, destination[2], testOpKeyId(0x75)
			refund[16], refund[17], refund[19] = int64(0), int64(0), env.clock.now
			testTransferOutcome(t, refund, model.ComputeOpStateSettled, -500)
			env.sql.rows[refundKey] = refund
			// A separate retained booking on the marked network must also use its ordinary drop.
			sameNetwork := slices.Clone(refund)
			sameNetwork[0], sameNetwork[1], sameNetwork[5] = localRefund, request.Source.NetworkId, testOpKeyId(0x76)
			testTransferOutcome(t, sameNetwork, model.ComputeOpStateSettled, -200)
			env.sql.rows[localRefund] = sameNetwork
			secondRedis := &testPendingRebuildRedis{
				testLedgerRedis: &testLedgerRedis{replies: map[string][]string{}},
				version:         "1", settled: 1000, holds: map[string]string{}, debits: map[string]int64{}, memos: map[string]string{},
			}
			env.projection.other = map[string]*testPendingRebuildRedis{model.ComputeProjectionKey(secondNetwork): secondRedis}
			env.sql.booking = &testTransferBookingStore{
				accounts: map[operator.Id][]any{
					request.Source.NetworkId: env.sql.account,
					secondNetwork:            {int64(1), int64(1000), int64(0), int16(model.ComputeAccountStateActive), int64(0)},
				},
				charges: map[operator.Id][]any{},
			}
			if test.phase == model.ComputeOpStateApplied {
				env.sql.account[0], env.sql.account[1] = int64(2), int64(7400)
				env.sql.booking.charges[env.destinationKey] = testTransferChargeRow(destination, 600)
				// A second already-applied group must be reached before the newly committed refund.
				unrelated := slices.Clone(refund)
				unrelated[0], unrelated[5], unrelated[19] = oldKey, destination[5], destination[19]
				unrelated[16], unrelated[17] = int64(50), int64(50)
				testTransferOutcome(t, unrelated, model.ComputeOpStateApplied, 50)
				env.sql.rows[oldKey] = unrelated
				secondRedis.debits[testFirstIntervalKey(oldKey)] = 50
			}
			switch test.fault {
			case ownerReadError:
				env.projection.heldDropReadError = test.fault
			case context.DeadlineExceeded:
				env.projection.repairError = test.fault
			}
			result, err := ComputeBook(env, ctx, settings, destination[2].(int16))
			if !errors.Is(err, test.fault) || errors.Is(err, model.ErrComputeIntervalTransferHeld) ||
				result == nil || env.projection.mark == "" || env.sql.rows[env.destinationKey] == nil ||
				env.sql.rows[env.destinationKey][3] != int16(model.ComputeOpStateApplied) ||
				env.sql.rows[refundKey][3] != int16(model.ComputeOpStateApplied) || secondRedis.available() != 1500 ||
				env.sql.rows[localRefund][3] != int16(model.ComputeOpStateApplied) || env.projection.settled != 7600 ||
				env.sql.rows[oldKey] != nil || result.NetworkCount < 1 {
				t.Fatalf("booking phase %d: %+v, %v, first %+v, second %+v", test.phase, result, err, env.projection, secondRedis)
			}
			if test.phase == model.ComputeOpStateApplied && result.RedroppedCount != 1 {
				t.Fatalf("deferred transfer was counted as a completed redrop: %+v", result)
			}
			if test.phase == model.ComputeOpStateSettled && result.NetworkCount != 1 {
				t.Fatalf("deferred transfer was counted as a successful network: %+v", result)
			}
		})
	}
}

type testTransferBookingStore struct {
	accounts map[operator.Id][]any
	charges  map[operator.Id][]any
}

func (self *testTransferBookingStore) query(rows map[operator.Id][]any, query string, args []any) (operator.DbRows, error) {
	result := &testEnclaveStoreRows{}
	switch {
	case strings.Contains(query, "FROM compute_charge WHERE charge_id = $1 AND start_time = $2"):
		if row := self.charges[args[0].(operator.Id)]; row != nil && row[15].(time.Time).Equal(args[1].(time.Time)) {
			result.values = append(result.values, row)
		}
	case strings.Contains(query, "FROM compute_account a WHERE"):
		if row := self.accounts[args[0].(operator.Id)]; row != nil {
			result.values = append(result.values, row)
		}
	case strings.Contains(query, "FROM compute_op") && strings.Contains(query, "AND (outcome->>'amount_nano_usd')::bigint >= 0"):
		for _, row := range rows {
			if row[2] == args[0] && row[3] == args[1] && row[4] != args[2] && row[4] != args[3] {
				outcome, err := model.ParseComputeOpOutcome([]byte(*row[20].(*string)))
				if err != nil {
					return nil, err
				}
				if outcome.AmountNanoUsd >= 0 {
					result.values = append(result.values, row)
				}
			}
		}
	case strings.Contains(query, "FROM compute_op") && strings.Contains(query, "FOR UPDATE SKIP LOCKED"):
		for _, row := range rows {
			if row[2] == args[0] && row[3] == args[1] {
				result.values = append(result.values, row)
			}
		}
	case strings.Contains(query, "SELECT DISTINCT") && strings.Contains(query, "FROM compute_op"):
		for _, row := range rows {
			if row[2] == args[0] && row[3] == args[1] {
				result.values = append(result.values, []any{row[19].(time.Time).UTC().Format(time.DateOnly)})
			}
		}
	case strings.Contains(query, "SELECT to_regclass"):
		result.values = append(result.values, []any{true})
	case strings.Contains(query, "INSERT INTO compute_charge ("):
		for i, key := range args[0].([]string) {
			for id, row := range rows {
				if key == id.String() && self.charges[id] == nil {
					self.charges[id] = testTransferChargeRow(row, args[11].([]int64)[i])
					result.values = append(result.values, []any{id})
				}
			}
		}
	case strings.Contains(query, "UPDATE compute_account SET"):
		network := args[0].(operator.Id)
		row := self.accounts[network]
		row[0], row[1] = row[0].(int64)+1, row[1].(int64)-args[1].(int64)
		day := args[3].(string)
		result.values = append(result.values, []any{network, row[1], row[3], row[2], &day, int64(0), (*int64)(nil), row[0], args[2]})
	case strings.Contains(query, "FROM compute_lot"), strings.Contains(query, "FROM compute_charge_lot"):
		// Empty synthetic lots and prior draws make the account entries deterministic.
	default:
		return nil, nil
	}
	return result, nil
}

func (self *testTransferBookingStore) exec(rows map[operator.Id][]any, query string, args []any) (operator.DbResult, bool) {
	var result operator.DbResult
	switch {
	case strings.Contains(query, "UPDATE compute_op SET state = $2 WHERE op_key = ANY"):
		for key, row := range rows {
			if row[3] == args[2] && slices.Contains(args[0].([]string), key.String()) {
				row[3] = args[1]
				result.RowsAffected++
			}
		}
	case strings.Contains(query, "INSERT INTO compute_account"),
		strings.Contains(query, "INSERT INTO compute_charge_day"),
		strings.Contains(query, "INSERT INTO compute_charge_total"):
	default:
		return result, false
	}
	return result, true
}
