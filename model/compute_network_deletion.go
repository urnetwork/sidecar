// A deleted network's compute rows (QD-1621; DESIGN-COMPUTE §9.9's closed, §9.12; §2.8 compute-1, compute-2,
// compute-3, compute-6): what the network's deletion deletes in its own transaction once its account is closed, the
// removal's closure (controller's ComputeCloseNetwork) having run before that transaction, and what a preservation hold
// copies of them first (DESIGN §21.9's copied_rows, which server's deletion writes):
//
//	compute_terms            the compute terms' clauses the network accepted, for its life (compute-2)
//	compute_auto_renew       its two modes, turned off by the closure, kept while set (compute-6)
//	compute_other_plan       its subscriptions beside its plan, which the closure stopped (compute-6)
//	compute_abuse_hold       an operator's suspension of its compute, for its life (compute-3)
//	compute_credit_closed    the times in which nothing could spend its credit (compute-3)
//	compute_overrun_question provider choices and their overrun counters (compute-6)
//	compute_direct_mismatch  its direct calls' mismatches, which the closure deleted already, so this takes one a late
//	                         settlement recorded since (ComputeDirectMismatchDeleteNetworkInTx; compute-1)
//
// The closed account, its lifetime totals and its pruned sums stay (compute_account, compute_charge_total and
// compute_charge_pruned): the closed row is what refuses a credit that lands after the deletion, which server's webhook
// then refunds (§9.5), what an operation settling after the closure is booked to, and what compute_rollup_day walks to
// prune the network's day rows at their 400 days and to hold its totals to them (§9.13). Deleting it, or the totals
// without the day rows, undoes each of those. By the owner's answer QD-1700 compute_rollup_day deletes the three once
// the network's last day row is pruned and no operation awaits settlement or booking. A held network keeps even
// its day rows. Later account creation still observes the network's permanent deletion record.
//
// An account that is not closed refuses the deletion (ErrComputeNetworkOpen), with nothing deleted: only the closure
// refunds and forfeits its credit with notice and cancels its plan (§9.12), and no deletion may go around it. A
// network that never had an account has nothing to close. The function takes the Env first (owner decision 594).

package model

import (
	"context"
	"errors"
	"fmt"

	operator "github.com/urnetwork/operator-core"
)

// A deletion the ledger cannot take: no network named.
var ErrComputeNetworkDeleteArgs = errors.New("compute delete: arguments refused")

// The network's account is not closed, so deleting its rows would skip its closure (§9.12): nothing is deleted.
var ErrComputeNetworkOpen = errors.New("compute delete: the network's account is not closed")

// A table whose rows of a network ComputeDeleteNetworkInTx deletes, by their network_id, with the columns a
// preservation hold copies of them first: every column but compute_auto_renew's store_ref and compute_other_plan's
// market_ref, a store plan's reference, which for Play is the purchase token that acts on the subscription under
// URnetwork's service account, as compute_lot keeps none. The plan's lots keep their store references (compute-2).
type ComputeNetworkTable struct {
	Table       string
	HoldColumns []string
}

// The tables ComputeDeleteNetworkInTx deletes a network's rows from, in its order (see the file header).
func ComputeDeleteNetworkTables() []*ComputeNetworkTable {
	return []*ComputeNetworkTable{
		{
			Table:       "compute_terms",
			HoldColumns: []string{"network_id", "clause", "terms_version", "user_id", "accept_time"},
		},
		{
			Table: "compute_auto_renew",
			HoldColumns: []string{
				"network_id", "mode", "enabled", "market", "below_nano_usd", "pack_credits", "month_limit_nano_usd",
				"monthly_credits", "payer_member_id", "stripe_customer_id", "stripe_payment_method_id",
				"stripe_subscription_id", "off_reason", "top_up_day", "top_up_day_count", "failure_day_count",
				"failure_run_count", "top_up_month", "top_up_month_nano_usd", "next_retry_time", "update_time",
			},
		},
		{
			Table: "compute_other_plan",
			HoldColumns: []string{
				"network_id", "market", "tier", "period_start", "period_end", "refunded", "passed_end", "renews", "stop", "move_from",
				"move_to", "try_count", "next_try_time", "create_time", "update_time",
			},
		},
		{
			Table: "compute_abuse_hold",
			HoldColumns: []string{
				"network_id", "reason", "hold_staff_id", "hold_time", "resume_staff_id", "resume_time", "version",
			},
		},
		{Table: "compute_credit_closed", HoldColumns: []string{"network_id", "start_time", "seen_time", "end_time", "extended_days"}},
		{
			Table: computeDirectMismatchTable,
			HoldColumns: []string{
				"op_key", "network_id", "provider", "catalog_id", "served_model", "mismatch_time", "review",
				"review_time", "review_ref",
			},
		},
		{Table: "compute_overrun_question", HoldColumns: []string{"network_id", "provider", "first_time", "latest_time", "window_start", "overrun_count", "overrun_nano_usd", "since_answer", "paused", "answer", "answer_time", "sidecar_id", "revision"}},
	}
}

// networkId's account state in tx, found false for a network with no account.
func computeAccountStateInTx(ctx context.Context, tx operator.DbTx, networkId operator.Id) (state ComputeAccountState, found bool, returnErr error) {
	rows, err := tx.Query(ctx, `SELECT state FROM compute_account WHERE network_id = $1`, networkId)
	if err != nil {
		return 0, false, err
	}
	defer rows.Close()
	if rows.Next() {
		var value int16
		if err := rows.Scan(&value); err != nil {
			return 0, false, err
		}
		state, found = ComputeAccountState(value), true
	}
	return state, found, rows.Err()
}

// Deletes networkId's compute rows that go with the network (see the file header) in tx, its deletion's own
// transaction, under the network's fence, so no booking, credit or closure of the network moves under it: how many
// rows went, by table. ErrComputeNetworkOpen, with nothing deleted, where the network has an account that is not
// closed.
func ComputeDeleteNetworkInTx(env operator.Env, ctx context.Context, tx operator.DbTx, networkId operator.Id) (map[string]int64, error) {
	var zero operator.Id
	if networkId == zero {
		return nil, fmt.Errorf("%w: a deletion names its network", ErrComputeNetworkDeleteArgs)
	}
	if err := ComputeFenceInTx(env, ctx, tx, networkId); err != nil {
		return nil, err
	}
	state, found, err := computeAccountStateInTx(ctx, tx, networkId)
	if err != nil {
		return nil, err
	}
	if found && state != ComputeAccountStateClosed {
		return nil, fmt.Errorf("%w: it is %s", ErrComputeNetworkOpen, state)
	}
	deletedCounts := map[string]int64{}
	for _, table := range ComputeDeleteNetworkTables() {
		if table.Table == computeDirectMismatchTable {
			count, err := ComputeDirectMismatchDeleteNetworkInTx(env, ctx, tx, networkId)
			if err != nil {
				return nil, err
			}
			deletedCounts[table.Table] = count
			continue
		}
		result, err := tx.Exec(ctx, `DELETE FROM `+table.Table+` WHERE network_id = $1`, networkId)
		if err != nil {
			return nil, err
		}
		deletedCounts[table.Table] = result.RowsAffected
	}
	return deletedCounts, nil
}
