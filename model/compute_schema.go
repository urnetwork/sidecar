// MG-C1, the compute ledger's schema (DESIGN-COMPUTE §9.4, §14.4; BAL-M12-01): §9.4's SQL as printed and §14.4's
// MG-C1 rows as listed, one statement a step, in order, registered as BAL's part of MG-C1 at init (CONTRACTS C-30),
// which server's migration runner applies under sidecar_pending until M12's exit registers the group (DESIGN §19.7).
//
// What each table holds, and the row of §2.8's list each sits under (I-18; sidecartest's schema guard reads them):
//
//	compute_account           a network's settled balance, state, floor, first charge day and version (compute-3);
//	                          with compute-plan-money-schema-gaps' search-cap override (QD-1252), and when it entered
//	                          its state, which §9.9's grace age reads (BAL-M12-12; a later step); its indexer reserve
//	                          is gone, compute_reserve's enclave months replacing it (DESIGN-SECOND-PASS.md §48.13;
//	                          tier-month-reserve-shapes), which MG-C1, not yet registered (§19.7), may still change
//	compute_lot               each credit and what is left of it, unique by (market, market_ref) so a replayed
//	                          webhook credits once; a Play subscription's reference is its order id, never its
//	                          purchase token; with a self-serve refund's amount (QD-1252), and whether a chargeback
//	                          or a refund reversed it (a later step) (compute-2)
//	compute_charge            each charge, partitioned by range on start_time, one partition a UTC day: the
//	                          migration makes the parent and today's, compute_rollup_day the rest (BAL-M12-05)
//	                          through ComputeChargePartitionStatement (compute-1); with what of a direct call's amount
//	                          ran past its budget reservation (compute-3; QD-1713), a step after the mismatch record's
//	compute_charge_lot        each lot a charge drew, in draw order; a refund's draws negative (compute-3)
//	compute_charge_day        the day rollup, typed units, UNIQUE NULLS NOT DISTINCT (compute-1, compute-3)
//	compute_charge_total      the lifetime rollup, no day, sidecar or agent (Q-BAL-10, QD-1258) (compute-3)
//	compute_charge_pruned     the day rows dropped past 400 days, summed per kind (compute-3)
//	compute_op                each billable operation from before its liability until booked (compute-1)
//	compute_auto_renew        each network's two modes, with a store plan's own subscription (a later step) (compute-6)
//	compute_dispute           each charge_mismatch (compute-8)
//	compute_budget_raise      each raise kind 21 approved, unique by approval and use and by effect key (compute-6)
//	compute_promo_code        each promotion code, by a keyed hash of it (compute-2)
//	compute_promo_redemption  each redemption, unique per code and network (compute-2)
//	compute_payer             a payer's keyed hash and first purchase day, no network column (compute-2)
//	compute_payer_day         a payer's day's purchases, no network column (compute-2)
//	compute_terms             the compute terms' clauses a network accepted, by whom and when (compute-2; QD-1252)
//	compute_direct_mismatch   each direct call whose provider served another model than the declared entry, and its
//	                          review (compute-1; QD-1476), compute_hold_direct.go's ComputeDirectMismatchMigrations
//	                          (BAL-M12-21), before compute_charge's overrun column
//
// Then entries 23 and 25 of DESIGN-SECOND-PASS.md, built before the second pass folds them in as DESIGN-COMPUTE §48 and
// §50 (tier-ledger-schema-1216), each a step after the overrun column, §48.17's SQL as printed:
//
//	cache_write_tokens        compute_charge_day's and compute_charge_total's cache-write tokens, every lifetime summed
//	                          (§50.11), a count within compute-1's and compute-3's units
//	compute_tier              a network's compute tier, its market and period (§48.5; compute-6)
//	compute_reserve           credit set aside: an enclave's month (kind 1, §48.13) or a network's storage retention
//	                          (kind 2, §48.11), one storage row a network by compute_reserve_storage (compute-4)
//	compute_paygo             a network's pay as you go (§48.9; compute-6)
//	compute_other_plan        a network's compute subscriptions beside its plan, their paid days, how far the plan is
//	                          moved past them, and their renewals turned off (§48.6; compute-6), the last steps
//
// Then entry 23's 2026-12-16 amendment (§48.7, D-TIER-39, CO-140; tier-credit-expiry), a step after compute_paygo:
//
//	credit_expire_time        compute_account's date, a year after the last credit added, when its free balance
//	                          lapses (DESIGN-COMPUTE fold item 10's §9.4 line) (compute-3)
//
// Traps the statements keep: money is bigint nano-USD, never a float or numeric; times are timestamptz, and a day is
// a date counted in UTC, so a partition's bounds are written at +00 and today is (now() AT TIME ZONE 'UTC')::date,
// never the session's zone; no column holds a prompt, an output, a file or a query (R-BAL-6); and no table or column
// is shared with the transfer balance's, nor converts between the two (IC-4). The rollups' UNIQUE NULLS NOT DISTINCT
// needs PostgreSQL 15 or later, which MG-C1's floor (server's computeRequirePostgres15) checks before this part runs.
//
// Every step is additive and works with the release running when it applies; once M12's exit registers the group,
// none changes again (§19.7). No statement here may name the words server's additivity check refuses.

package model

import (
	"fmt"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// BAL's part of MG-C1, registered once at init, before server builds its migrations slice.
func init() {
	RegisterComputeMigrationPart(ComputeMigrationGroupC1, ComputeMigrationOwnerBal, ComputeLedgerMigrations())
}

// The prefix of compute_charge's daily partitions: compute_charge_YYYYMMDD, the UTC day.
const computeChargePartitionPrefix = "compute_charge_"

// The name of compute_charge's partition for the UTC day day falls in.
func ComputeChargePartitionName(day time.Time) string {
	return computeChargePartitionPrefix + day.UTC().Format("20060102")
}

// The statement that makes compute_charge's partition for the UTC day day falls in, bounded at UTC midnights,
// doing nothing where it exists: what compute_rollup_day runs for the days ahead (BAL-M12-05).
func ComputeChargePartitionStatement(day time.Time) string {
	start := day.UTC().Truncate(24 * time.Hour)
	end := start.AddDate(0, 0, 1)
	return fmt.Sprintf(
		"CREATE TABLE IF NOT EXISTS %s PARTITION OF compute_charge FOR VALUES FROM ('%s 00:00:00+00') TO ('%s 00:00:00+00')",
		ComputeChargePartitionName(start),
		start.Format(time.DateOnly),
		end.Format(time.DateOnly),
	)
}

// MG-C1's ledger part, in order: what CSRV's group registration takes (CONTRACTS C-30). The direct-call mismatch
// record's steps (QD-1476), compute_charge's overrun column (QD-1713), entries 23's and 25's steps, then entry 23's
// credit expiry, x402 lookup, storage warnings and metered billing. The direct provider decisions and reservation
// details (§44) follow metered billing, then the receipt for retained storage deletion (QD-1898) and the other plans
// (§48.6). What reversed a lot (§9.11, §9.12) is the last.
func ComputeLedgerMigrations() []*operator.Migration {
	steps := []*operator.Migration{
		{
			Id: "compute_account",
			Sql: `
				CREATE TABLE compute_account (
					network_id uuid NOT NULL,
					settled_nano_usd bigint NOT NULL DEFAULT 0,
					state smallint NOT NULL,
					negative_floor_nano_usd bigint NOT NULL,
					first_charge_day date,
					search_cap_override bigint,
					version bigint NOT NULL,
					update_time timestamptz NOT NULL,
					PRIMARY KEY (network_id)
				)
			`,
		},
		{
			Id: "compute_lot",
			Sql: `
				CREATE TABLE compute_lot (
					lot_id uuid NOT NULL,
					network_id uuid NOT NULL,
					kind smallint NOT NULL,
					market smallint NOT NULL,
					market_ref text NOT NULL,
					amount_nano_usd bigint NOT NULL,
					remaining_nano_usd bigint NOT NULL,
					create_time timestamptz NOT NULL,
					expire_time timestamptz,
					reversed_time timestamptz,
					lapsed_nano_usd bigint,
					refunded_nano_usd bigint,
					PRIMARY KEY (lot_id),
					UNIQUE (market, market_ref)
				)
			`,
		},
		{
			// the draw order: unexpired promotions by nearest expiry, then subscription grants, then purchases
			Id: "compute_lot_draw",
			Sql: `
				CREATE INDEX compute_lot_draw ON compute_lot (network_id, kind, expire_time)
			`,
		},
		{
			Id: "compute_charge",
			Sql: `
				CREATE TABLE compute_charge (
					charge_id uuid NOT NULL,
					network_id uuid NOT NULL,
					kind smallint NOT NULL,
					subject_ref uuid NOT NULL,
					sidecar_id uuid NOT NULL,
					agent_id uuid,
					member_id uuid,
					enclave_id uuid,
					catalog_id text,
					provider smallint NOT NULL,
					units jsonb NOT NULL,
					amount_nano_usd bigint NOT NULL,
					cost_nano_usd bigint NOT NULL,
					absorbed_nano_usd bigint NOT NULL,
					start_time timestamptz NOT NULL,
					end_time timestamptz NOT NULL,
					settle_time timestamptz NOT NULL,
					PRIMARY KEY (start_time, charge_id)
				) PARTITION BY RANGE (start_time)
			`,
		},
		{
			// a network's charges by time: the charges route and the per-request reads
			Id: "compute_charge_network",
			Sql: `
				CREATE INDEX compute_charge_network ON compute_charge (network_id, start_time)
			`,
		},
		{
			// today's partition, in UTC, made when the step runs; compute_rollup_day makes the rest. The parent is
			// this group's, so no partition stands before it, and the statement names no IF NOT EXISTS: server's
			// table patterns would read IF as the name of a table the group creates.
			Id: "compute_charge_today",
			Sql: `
				DO $$
				DECLARE
					today date := (now() AT TIME ZONE 'UTC')::date;
				BEGIN
					EXECUTE format(
						'CREATE TABLE %I PARTITION OF compute_charge FOR VALUES FROM (%L) TO (%L)',
						'compute_charge_' || to_char(today, 'YYYYMMDD'),
						to_char(today, 'YYYY-MM-DD') || ' 00:00:00+00',
						to_char(today + 1, 'YYYY-MM-DD') || ' 00:00:00+00'
					);
				END
				$$
			`,
		},
		{
			Id: "compute_charge_lot",
			Sql: `
				CREATE TABLE compute_charge_lot (
					charge_id uuid NOT NULL,
					draw_index smallint NOT NULL,
					lot_id uuid NOT NULL,
					amount_nano_usd bigint NOT NULL,
					PRIMARY KEY (charge_id, draw_index)
				)
			`,
		},
		{
			Id: "compute_charge_day",
			Sql: `
				CREATE TABLE compute_charge_day (
					network_id uuid NOT NULL,
					day date NOT NULL,
					kind smallint NOT NULL,
					sidecar_id uuid NOT NULL,
					agent_id uuid,
					catalog_id text,
					member_id uuid,
					provider smallint NOT NULL,
					enclave_id uuid,
					input_tokens bigint NOT NULL,
					output_tokens bigint NOT NULL,
					cached_tokens bigint NOT NULL,
					seconds bigint NOT NULL,
					egress_bytes bigint NOT NULL,
					searches bigint NOT NULL,
					amount_nano_usd bigint NOT NULL,
					refunded_nano_usd bigint NOT NULL,
					count bigint NOT NULL,
					UNIQUE NULLS NOT DISTINCT (network_id, day, kind, sidecar_id, agent_id, catalog_id, member_id, provider, enclave_id)
				)
			`,
		},
		{
			Id: "compute_charge_total",
			Sql: `
				CREATE TABLE compute_charge_total (
					network_id uuid NOT NULL,
					kind smallint NOT NULL,
					member_id uuid,
					catalog_id text,
					provider smallint NOT NULL,
					enclave_id uuid,
					input_tokens bigint NOT NULL,
					output_tokens bigint NOT NULL,
					cached_tokens bigint NOT NULL,
					seconds bigint NOT NULL,
					egress_bytes bigint NOT NULL,
					searches bigint NOT NULL,
					amount_nano_usd bigint NOT NULL,
					refunded_nano_usd bigint NOT NULL,
					count bigint NOT NULL,
					UNIQUE NULLS NOT DISTINCT (network_id, kind, member_id, catalog_id, provider, enclave_id)
				)
			`,
		},
		{
			Id: "compute_charge_pruned",
			Sql: `
				CREATE TABLE compute_charge_pruned (
					network_id uuid NOT NULL,
					kind smallint NOT NULL,
					amount_nano_usd bigint NOT NULL,
					count bigint NOT NULL,
					PRIMARY KEY (network_id, kind)
				)
			`,
		},
		{
			Id: "compute_op",
			Sql: `
				CREATE TABLE compute_op (
					op_key uuid NOT NULL,
					network_id uuid NOT NULL,
					shard smallint NOT NULL,
					state smallint NOT NULL,
					kind smallint NOT NULL,
					subject_ref uuid NOT NULL,
					attempt smallint,
					sidecar_id uuid NOT NULL,
					agent_id uuid,
					member_id uuid,
					enclave_id uuid,
					catalog_id text,
					catalog_version bigint,
					provider smallint NOT NULL,
					price_read bigint,
					provider_ref text,
					hold_nano_usd bigint NOT NULL,
					reserve_nano_usd bigint NOT NULL,
					start_time timestamptz NOT NULL,
					outcome jsonb,
					PRIMARY KEY (op_key)
				)
			`,
		},
		{
			// compute_settle's batches: a shard's settled rows
			Id: "compute_op_shard_state",
			Sql: `
				CREATE INDEX compute_op_shard_state ON compute_op (shard, state)
			`,
		},
		{
			// compute_op_recover's sweep: rows open or settled past their age
			Id: "compute_op_state_start",
			Sql: `
				CREATE INDEX compute_op_state_start ON compute_op (state, start_time)
			`,
		},
		{
			Id: "compute_auto_renew",
			Sql: `
				CREATE TABLE compute_auto_renew (
					network_id uuid NOT NULL,
					mode smallint NOT NULL,
					enabled boolean NOT NULL,
					market smallint NOT NULL,
					below_nano_usd bigint,
					pack_credits bigint,
					month_limit_nano_usd bigint,
					monthly_credits bigint,
					payer_member_id uuid,
					stripe_customer_id text,
					stripe_payment_method_id text,
					stripe_subscription_id text,
					off_reason smallint,
					top_up_day date,
					top_up_day_count integer NOT NULL DEFAULT 0,
					failure_day_count integer NOT NULL DEFAULT 0,
					failure_run_count integer NOT NULL DEFAULT 0,
					top_up_month date,
					top_up_month_nano_usd bigint NOT NULL DEFAULT 0,
					next_retry_time timestamptz,
					update_time timestamptz NOT NULL,
					PRIMARY KEY (network_id, mode)
				)
			`,
		},
		{
			// compute_auto_renew's job: the threshold rows due a retry
			Id: "compute_auto_renew_retry",
			Sql: `
				CREATE INDEX compute_auto_renew_retry ON compute_auto_renew (next_retry_time) WHERE next_retry_time IS NOT NULL
			`,
		},
		{
			Id: "compute_dispute",
			Sql: `
				CREATE TABLE compute_dispute (
					request_id uuid NOT NULL,
					network_id uuid NOT NULL,
					provider smallint NOT NULL,
					device_units jsonb NOT NULL,
					provider_units jsonb NOT NULL,
					charge_id uuid,
					state smallint NOT NULL,
					create_time timestamptz NOT NULL,
					update_time timestamptz NOT NULL,
					PRIMARY KEY (request_id)
				)
			`,
		},
		{
			// D-BAL-11's count: a network's disputes a UTC day
			Id: "compute_dispute_network",
			Sql: `
				CREATE INDEX compute_dispute_network ON compute_dispute (network_id, create_time)
			`,
		},
		{
			Id: "compute_budget_raise",
			Sql: `
				CREATE TABLE compute_budget_raise (
					approval_id uuid NOT NULL,
					approval_use integer NOT NULL,
					effect_key uuid NOT NULL,
					network_id uuid NOT NULL,
					subject_id uuid NOT NULL,
					period smallint NOT NULL,
					amount_nano_usd bigint NOT NULL,
					expire_time timestamptz NOT NULL,
					create_time timestamptz NOT NULL,
					PRIMARY KEY (approval_id, approval_use),
					UNIQUE (effect_key)
				)
			`,
		},
		{
			// the raises in force for a network's subjects, which the projection carries
			Id: "compute_budget_raise_subject",
			Sql: `
				CREATE INDEX compute_budget_raise_subject ON compute_budget_raise (network_id, subject_id, expire_time)
			`,
		},
		{
			Id: "compute_promo_code",
			Sql: `
				CREATE TABLE compute_promo_code (
					code_id uuid NOT NULL,
					code_hash bytea NOT NULL,
					campaign text NOT NULL,
					amount_nano_usd bigint NOT NULL,
					redeem_max_count bigint NOT NULL,
					redeem_count bigint NOT NULL DEFAULT 0,
					last_day date NOT NULL,
					paid_lot_required boolean NOT NULL,
					created_by text NOT NULL,
					reason text NOT NULL,
					create_time timestamptz NOT NULL,
					PRIMARY KEY (code_id),
					UNIQUE (code_hash)
				)
			`,
		},
		{
			Id: "compute_promo_redemption",
			Sql: `
				CREATE TABLE compute_promo_redemption (
					redemption_id uuid NOT NULL,
					code_id uuid NOT NULL,
					network_id uuid NOT NULL,
					lot_id uuid NOT NULL,
					sidecar_id uuid NOT NULL,
					redeem_time timestamptz NOT NULL,
					PRIMARY KEY (redemption_id),
					UNIQUE (code_id, network_id)
				)
			`,
		},
		{
			// §9.11's one code a network in 30 days
			Id: "compute_promo_redemption_network",
			Sql: `
				CREATE INDEX compute_promo_redemption_network ON compute_promo_redemption (network_id, redeem_time)
			`,
		},
		{
			Id: "compute_payer",
			Sql: `
				CREATE TABLE compute_payer (
					payer_hash bytea NOT NULL,
					first_purchase_day date NOT NULL,
					PRIMARY KEY (payer_hash)
				)
			`,
		},
		{
			Id: "compute_payer_day",
			Sql: `
				CREATE TABLE compute_payer_day (
					payer_hash bytea NOT NULL,
					day date NOT NULL,
					amount_nano_usd bigint NOT NULL,
					PRIMARY KEY (payer_hash, day)
				)
			`,
		},
		{
			Id: "compute_terms",
			Sql: `
				CREATE TABLE compute_terms (
					network_id uuid NOT NULL,
					clause text NOT NULL,
					terms_version bigint NOT NULL,
					user_id uuid NOT NULL,
					accept_time timestamptz NOT NULL,
					PRIMARY KEY (network_id, clause)
				)
			`,
		},
		{
			// compute_promo_lapse's run (BAL-M12-13): the promotions with something left, by expiry, so the hourly run
			// reads the ones past it and no other lot
			Id: "compute_lot_lapse",
			Sql: `
				CREATE INDEX compute_lot_lapse ON compute_lot (expire_time) WHERE kind = 3 AND remaining_nano_usd > 0
			`,
		},
		{
			// §9.9's grace age (BAL-M12-12): when the account entered its state, which compute_suspend sets with each
			// change it makes, so grace older than the settings' hour suspends; NULL where no change of it set one. A
			// reading: §9.4's SQL omits it, and compute-3's row names the account and its state (§9.9)
			Id: "compute_account_state_time",
			Sql: `
				ALTER TABLE compute_account ADD COLUMN state_time timestamptz
			`,
		},
		{
			// compute_suspend's cursor (BAL-M12-12): the accounts whose balance moved lately
			Id: "compute_account_update",
			Sql: `
				CREATE INDEX compute_account_update ON compute_account (update_time)
			`,
		},
		{
			// compute_suspend's cursor: the accounts neither active nor closed, which it examines every run
			Id: "compute_account_review",
			Sql: `
				CREATE INDEX compute_account_review ON compute_account (network_id) WHERE state <> 1 AND state <> 5
			`,
		},
		{
			// a store's monthly plan (§9.5, §9.8; BAL-M12-11, BAL-M12-14): the subscription its monthly row stands for,
			// the App Store's original transaction id or Play's purchase token, each kept across its renewals, so the
			// plan shows as the network's and a closure stops it as Pro's are stopped at deletion; NULL for a Stripe
			// plan and for threshold. A reading: §14.4 lists no column of compute_auto_renew, and compute-6's row names
			// the auto-renew settings, the Stripe plan's subscription among them
			Id: "compute_auto_renew_store_ref",
			Sql: `
				ALTER TABLE compute_auto_renew ADD COLUMN store_ref text
			`,
		},
		{
			// web search's rows by their minute (BAL-M13-02): what compute_search_purge deletes from 71 h 55 min and
			// pages on past 72 hours, and compute_search_tickets' open admissions, so neither walks the refunds and
			// adjustments kept beside them for 90 days; partial, so no call's row pays for it
			Id: "compute_op_search_start",
			Sql: `
				CREATE INDEX compute_op_search_start ON compute_op (start_time) WHERE kind = 6
			`,
		},
		{
			// a direct call's provider's costliest worst case as the broker read it at the call's admission (BAL-M12-21):
			// what the exposure rule counts the open call at, which a lost projection's rebuild takes back from the
			// row, since the rule reads the projection alone (§9.7); NULL for every other row. A reading: §9.4's SQL
			// omits it, and compute-1's row names the operation row's hold, budget reservation and the price read it
			// was admitted under, of which this is a figure (compute-7 names each direct provider's costliest worst
			// case), so it adds nothing the servers did not see
			Id: "compute_op_costliest",
			Sql: `
				ALTER TABLE compute_op ADD COLUMN costliest_nano_usd bigint
			`,
		},
	}
	steps = append(steps, ComputeDirectMismatchMigrations()...)
	steps = append(steps, computeChargeOverrunMigrations()...)
	steps = append(steps, computeTierLedgerMigrations()...)
	steps = append(steps, computeCreditExpiryMigrations()...)
	steps = append(steps, &operator.Migration{
		Id:  "compute_op_x402_topup",
		Sql: "CREATE INDEX compute_op_x402_topup ON compute_op (network_id, start_time) WHERE kind = 8",
	})
	steps = append(steps, computeStorageSuspendMigrations()...)
	steps = append(steps, computePaygoMigrations()...)
	steps = append(steps, computeOverrunMigrations()...)
	steps = append(steps, computeStorageDeleteMigrations()...)
	steps = append(steps, computeTierStoreSidecarMigrations()...)
	steps = append(steps, computeOtherPlanMigrations()...)
	steps = append(steps, computeCreditClosedMigrations()...)
	steps = append(steps, computeMonthlyStartMigrations()...)
	return append(steps, computeLotChargebackMigrations()...)
}

// What reversed a lot (§9.11, §9.12), after every earlier step: true for a chargeback, which suspends its network's
// compute until a person has looked, false for a refund, which doesn't. NULL while nothing reversed the lot, and for
// one reversed before the column or by a release that doesn't write it: nobody can tell which it was, so it is read as
// a chargeback, as every reversed Stripe lot was until then, and no network that a chargeback suspended is let in by
// the step (ComputeChargebackSuspendedInTx). So the column has no default: false would say refund of each of those.
func computeLotChargebackMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_lot_chargeback",
			Sql: `
				ALTER TABLE compute_lot ADD COLUMN chargeback boolean
			`,
		},
	}
}

// Which sidecar's app reported the store purchase a tier stands on (§48.6, TIER-2), after every earlier step: another
// device's sheet then says where the plan is changed, "in the App Store on Dana's iPhone". NULL for a Stripe tier, one
// no app has reported and every row written before the column. compute-6's row names it.
func computeTierStoreSidecarMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_tier_store_sidecar",
			Sql: `
				ALTER TABLE compute_tier ADD COLUMN store_sidecar_id uuid
			`,
		},
	}
}

// The overrun column (Q-BAL-16 by the owner, QD-1678; QD-1713), after the mismatch record's steps: what of a direct
// call's amount ran past its budget reservation, which its network was charged with the rest, so `ur compute charges`
// can say it was charged past the budget's room once the call's operation row, which held the reservation, is booked
// and gone; zero for every other charge, and for a direct call within its reservation. compute-3's row names it
// (QD-1713), beside the amount it is a part of.
func computeChargeOverrunMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_charge_overrun",
			Sql: `
				ALTER TABLE compute_charge ADD COLUMN overrun_nano_usd bigint NOT NULL DEFAULT 0
			`,
		},
	}
}

// Entries 23's and 25's steps (DESIGN-SECOND-PASS.md §48.17 and §50.11; tier-ledger-schema-1216), after the overrun
// column, in order:
//
//   - the rollups' cache_write_tokens, a typed count within compute-1's and compute-3's units, zero for every row
//     booked before it: what each kind 1 charge's units name as cache writes at every lifetime (§50.11's "a
//     cache_write_tokens column, so a statement adds up to what the provider billed");
//   - compute_tier, a network's tier: its market, as a lot's (1 stripe, 2 app_store, 3 google_play), the market's
//     reference (Stripe's subscription id, the store's original transaction or purchase), its period, ending at its
//     next renewal, and its state (ComputeTierState);
//   - compute_reserve, credit set aside, keyed by its own id: kind 1, an enclave's month, names its enclave, a period
//     that ends 30 days on or at the tier's next renewal, and that period's price as its amount, one a period by
//     UNIQUE (enclave_id, period_start); kind 2, a network's storage retention, names no enclave and no period's end,
//     its period_start when the hosted store first held bytes, its amount what it holds now, and its target and held
//     bytes at the last hourly recompute; both keep what their charges drew, what they returned, when they ended, the
//     source of their period (ComputeReserveSource) and whether they renew;
//   - compute_reserve_storage, the partial unique index that keeps one storage reserve a network (Q-TIER-32);
//   - compute_paygo, a network's pay as you go: its metered Stripe subscription (a Team's own), T, the billing
//     threshold, the month's cap, the period and its blocks so far, whether its first invoice was paid, and its state
//     (ComputePaygoState).
//
// §48.17 writes a column's PRIMARY KEY on its line; the steps write it as the table's constraint, as every MG-C1 step
// does, and §48.17's comments are the row types' (compute_rows.go). A reading: the rollups' column is a step of its
// own, NOT NULL with a zero default, as compute_charge's overrun is, since MG-C1's earlier steps never change.
func computeTierLedgerMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_charge_day_cache_write",
			Sql: `
				ALTER TABLE compute_charge_day ADD COLUMN cache_write_tokens bigint NOT NULL DEFAULT 0
			`,
		},
		{
			Id: "compute_charge_total_cache_write",
			Sql: `
				ALTER TABLE compute_charge_total ADD COLUMN cache_write_tokens bigint NOT NULL DEFAULT 0
			`,
		},
		{
			Id: "compute_tier",
			Sql: `
				CREATE TABLE compute_tier (
					network_id uuid NOT NULL,
					tier smallint NOT NULL,
					market smallint NOT NULL,
					market_ref text NOT NULL,
					period_start timestamptz NOT NULL,
					period_end timestamptz NOT NULL,
					state smallint NOT NULL,
					update_time timestamptz NOT NULL,
					PRIMARY KEY (network_id)
				)
			`,
		},
		{
			Id: "compute_reserve",
			Sql: `
				CREATE TABLE compute_reserve (
					reserve_id uuid NOT NULL,
					kind smallint NOT NULL,
					enclave_id uuid,
					period_start timestamptz NOT NULL,
					network_id uuid NOT NULL,
					period_end timestamptz,
					amount_nano_usd bigint NOT NULL,
					target_nano_usd bigint,
					held_bytes bigint,
					drawn_nano_usd bigint NOT NULL,
					returned_nano_usd bigint,
					end_time timestamptz,
					source smallint NOT NULL,
					renew boolean NOT NULL,
					PRIMARY KEY (reserve_id),
					UNIQUE (enclave_id, period_start)
				)
			`,
		},
		{
			// one storage retention reserve a network (§48.11, Q-TIER-32)
			Id: "compute_reserve_storage",
			Sql: `
				CREATE UNIQUE INDEX compute_reserve_storage ON compute_reserve (network_id) WHERE kind = 2
			`,
		},
		{
			Id: "compute_paygo",
			Sql: `
				CREATE TABLE compute_paygo (
					network_id uuid NOT NULL,
					stripe_sub text NOT NULL,
					threshold_nano_usd bigint NOT NULL,
					bill_at_nano_usd bigint NOT NULL,
					cap_nano_usd bigint NOT NULL,
					period_start timestamptz NOT NULL,
					period_blocks_nano_usd bigint NOT NULL,
					first_paid boolean NOT NULL,
					state smallint NOT NULL,
					update_time timestamptz NOT NULL,
					PRIMARY KEY (network_id)
				)
			`,
		},
	}
}

// Entry 23's 2026-12-16 amendment (DESIGN-SECOND-PASS.md §48.7, D-TIER-39, CO-140; DESIGN-COMPUTE fold item 10;
// tier-credit-expiry), after compute_paygo: compute_account.credit_expire_time, "a year after the last credit added",
// which a purchase, a plan's grant and a pay-as-you-go block move and compute_credit_expiry reads. Nullable, as
// state_time is: NULL for an account credited before the step, which takes the terms' floor (§48.7's "Credits sold
// before the rule"). A reading: fold item 10 prints the line inside §9.4's CREATE TABLE, and MG-C1's earlier steps
// never change, so it is a step of its own. compute_credit_expiry reads accounts by network id, so no index is added.
func computeCreditExpiryMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_account_credit_expire",
			Sql: `
				ALTER TABLE compute_account ADD COLUMN credit_expire_time timestamptz
			`,
		},
	}
}

// §48.11's "When the balance runs out" (DESIGN-SECOND-PASS.md, D-TIER-25, Q-TIER-22; tier-storage-suspend-warnings),
// after entry 23's steps: the warnings a suspended network's hosted storage is owed before its deletion, sent from the
// longest lead down, so the account holds the shortest lead sent so far and when it went out, for the suspension that
// state_time dates. Both NULL until the first warning, and set NULL again whenever the account's state changes, so a
// top-up forgets them and a later suspension warns afresh. A reading: §48.17 names no column for them, and compute-3's
// row names the account and its state (§9.9), of which these are the notices owed.
func computeStorageSuspendMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_account_storage_warned_lead_days",
			Sql: `
				ALTER TABLE compute_account ADD COLUMN storage_warned_lead_days integer
			`,
		},
		{
			Id: "compute_account_storage_warned_time",
			Sql: `
				ALTER TABLE compute_account ADD COLUMN storage_warned_time timestamptz
			`,
		},
	}
}

// Record completion for this suspension after all earlier BAL steps (QD-1898).
// A new account state clears the receipt along with both warning fields.
func computeStorageDeleteMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_account_storage_deleted_time",
			Sql: `
				ALTER TABLE compute_account ADD COLUMN storage_deleted_time timestamptz
			`,
		},
	}
}
