// GAMMA's part of MG-C2 (DESIGN-COMPUTE §10, §14.4; CONTRACTS C-30, C-49; GAMMA-M12-01): the treasury's tables,
// registered here at init as C-30 has every owner's part registered from this package. Since the owner's
// simplification of 2026-12-02 the treasury is an operator's work, not a pipeline of jobs (QD-1636, QD-1637): gamma's
// top-up buys TAO, mints it into the provider's deposit and spends it whole in one sitting, deposits left empty, so
// there is no compute_gamma_deposit; a provider without gamma is paid by hand when the balance check pages; and every
// payment, gamma's top-up among them, is one recorded row.
//
//	compute_provider_ledger  what URnetwork's account at each provider did as the treasury saw it: kind 1 a read of the
//	                         account's balance (§10.7's "balance as last read", the hourly check's, GAMMA-M12-10), the
//	                         amount the balance; kind 2 a review reconciliation opened for a provider's UTC day whose
//	                         gap passed 1% (§10.7, GAMMA-M12-06), the amount the gap, its day and the job's note, closed
//	                         by an operator's reference. One review a provider and day. A spend is compute_gamma_op's
//	                         row and a payment and its credit compute_payout's, so the ledger repeats neither
//	compute_gamma_op         each step of gamma's top-up once it is done (§10.4, GAMMA-M12-07): 1 a TAO buy at the venue
//	                         with its order, amount, USD and price; 2 its withdrawal to the mint coldkey, with the
//	                         chain's transfer once read; 3 a mint into a deposit; 4 a deposit's cap; 5 a spend at the
//	                         provider's service; each chain step with its block and extrinsic hash. Every step names the
//	                         top-up's compute_payout row, which the sitting draws before its first step
//	compute_payout           a payment URnetwork made to a provider, as the operator who made it recorded it: its
//	                         provider, method (card, TAO, USDC, or gamma's top-up), dollars paid, the payment's
//	                         reference, who recorded it and why, when it was paid and recorded, and once the provider
//	                         credited it, when and for how many dollars (`sidecarctl compute payout record`,
//	                         GAMMA-M12-12, and the top-up). One row a provider, method and reference, so a payment
//	                         recorded twice is kept once
//	compute_usdc_account     a prepaid account's newest balance and exposure in its own unit (compute-7, QD-1793)
//	compute_usdc_request     a call's reservation, served units and billing-id claim on that account (compute-1, QD-1793)
//	compute_direct_usd_account    a directly paid account's balance, exposure and payment pause (compute-7, QD-1797)
//	compute_direct_usd_request    a call's hold and served cost on that account (compute-1, QD-1797)
//
//	compute_chain_stop       the current payment stop, two operator clears and last signer acknowledgment (QD-1738)
//
// Every provider column is the provider's fixed code (compute_charge.provider's, §9.4). No row names a user, network,
// sidecar or device. The balance, hold and served units of a prepaid account use the unit that account declares.
// Treasury amounts elsewhere are nano-USD, a gamma unit being one, and TAO is rao. Hotkeys, coldkeys and hashes are
// 32 bytes, public on chain.
//
// Every step is additive, and the group's steps change no more once its Gn-out registers it (§19.7).

package model

import (
	operator "github.com/urnetwork/operator-core"
)

// GAMMA's part, registered once at init, before server builds its migrations slice.
func init() {
	RegisterComputeMigrationPart(ComputeMigrationGroupC2, ComputeMigrationOwnerGamma, ComputeGammaMigrations())
}

// MG-C2's treasury part, in order (CONTRACTS C-30), for CSRV's group registration.
func ComputeGammaMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_provider_ledger",
			Sql: `
				CREATE TABLE compute_provider_ledger (
					entry_id uuid NOT NULL,
					provider smallint NOT NULL,
					kind smallint NOT NULL,
					entry_time timestamptz NOT NULL,
					amount_nano_usd bigint NOT NULL,
					day date,
					note text,
					reviewed_time timestamptz,
					review_reference text,
					PRIMARY KEY (entry_id),
					CHECK (0 < provider),
					CHECK (kind IN (1, 2)),
					CHECK ((kind = 1 AND day IS NULL AND note IS NULL AND reviewed_time IS NULL) OR (kind = 2 AND day IS NOT NULL AND note IS NOT NULL)),
					CHECK ((reviewed_time IS NULL) = (review_reference IS NULL))
				)
			`,
		},
		{
			// a provider's entries by time: its balance as last read, the status commands' history
			Id: "compute_provider_ledger_provider_time",
			Sql: `
				CREATE INDEX compute_provider_ledger_provider_time ON compute_provider_ledger (provider, entry_time)
			`,
		},
		{
			// one review a provider and day, so reconciliation run twice opens one
			Id: "compute_provider_ledger_review",
			Sql: `
				CREATE UNIQUE INDEX compute_provider_ledger_review ON compute_provider_ledger (provider, day) WHERE kind = 2
			`,
		},
		{
			Id: "compute_gamma_op",
			Sql: `
				CREATE TABLE compute_gamma_op (
					op_id uuid NOT NULL,
					payment_id uuid NOT NULL,
					provider smallint NOT NULL,
					kind smallint NOT NULL,
					op_time timestamptz NOT NULL,
					venue smallint,
					venue_ref text,
					tao_rao bigint,
					amount_nano_usd bigint,
					price_nano_usd bigint,
					netuid integer,
					hotkey bytea,
					service bytea,
					coldkey bytea,
					gamma_units bigint,
					block_number bigint,
					extrinsic_hash bytea,
					PRIMARY KEY (op_id),
					CHECK (0 < provider),
					CHECK (kind IN (1, 2, 3, 4, 5)),
					CHECK ((kind IN (1, 2)) = (venue IS NOT NULL AND venue_ref IS NOT NULL)),
					CHECK ((kind IN (3, 4, 5)) = (netuid IS NOT NULL AND hotkey IS NOT NULL AND gamma_units IS NOT NULL AND block_number IS NOT NULL)),
					CHECK ((block_number IS NULL) = (extrinsic_hash IS NULL)),
					CHECK (hotkey IS NULL OR octet_length(hotkey) = 32),
					CHECK (service IS NULL OR octet_length(service) = 32),
					CHECK (coldkey IS NULL OR octet_length(coldkey) = 32),
					CHECK (extrinsic_hash IS NULL OR octet_length(extrinsic_hash) = 32),
					CHECK (0 <= tao_rao AND 0 <= amount_nano_usd AND 0 <= price_nano_usd AND 0 <= gamma_units)
				)
			`,
		},
		{
			// a top-up's steps, by its payment
			Id: "compute_gamma_op_payment",
			Sql: `
				CREATE INDEX compute_gamma_op_payment ON compute_gamma_op (payment_id)
			`,
		},
		{
			// the last top-ups, which the treasury's status lists
			Id: "compute_gamma_op_time",
			Sql: `
				CREATE INDEX compute_gamma_op_time ON compute_gamma_op (op_time)
			`,
		},
		{
			Id: "compute_payout",
			Sql: `
				CREATE TABLE compute_payout (
					payment_id uuid NOT NULL,
					provider smallint NOT NULL,
					method smallint NOT NULL,
					amount_nano_usd bigint NOT NULL,
					reference text NOT NULL,
					recorded_by text NOT NULL,
					reason text NOT NULL,
					paid_time timestamptz NOT NULL,
					record_time timestamptz NOT NULL,
					credited_time timestamptz,
					credited_nano_usd bigint,
					PRIMARY KEY (payment_id),
					CHECK (0 < provider),
					CHECK (method IN (1, 2, 3, 4)),
					CHECK (0 < amount_nano_usd),
					CHECK (reference <> '' AND recorded_by <> '' AND reason <> ''),
					CHECK ((credited_time IS NULL) = (credited_nano_usd IS NULL)),
					CHECK (credited_nano_usd IS NULL OR 0 <= credited_nano_usd)
				)
			`,
		},
		{
			// one row a provider, method and reference: a payment recorded twice is kept once
			Id: "compute_payout_reference",
			Sql: `
				CREATE UNIQUE INDEX compute_payout_reference ON compute_payout (provider, method, reference)
			`,
		},
		{
			// a provider's payments by when they were paid, which reconciliation's days and the status commands read
			Id: "compute_payout_provider_time",
			Sql: `
				CREATE INDEX compute_payout_provider_time ON compute_payout (provider, paid_time)
			`,
		},
		{
			Id: "compute_usdc_account",
			Sql: `
				CREATE TABLE compute_usdc_account (
					provider smallint NOT NULL CHECK (provider > 0),
					account_id text NOT NULL CHECK (account_id <> ''),
					unit_id text NOT NULL CHECK (unit_id <> ''),
					balance_units bigint CHECK (balance_units >= 0),
					balance_read_time timestamptz,
					held_units bigint NOT NULL DEFAULT 0 CHECK (held_units >= 0),
					unreflected_units bigint NOT NULL DEFAULT 0 CHECK (unreflected_units >= 0),
					PRIMARY KEY (provider, account_id),
					UNIQUE (provider, account_id, unit_id),
					CHECK ((balance_units IS NULL) = (balance_read_time IS NULL))
				)
			`,
		},
		{
			Id: "compute_usdc_request",
			Sql: `
				CREATE TABLE compute_usdc_request (
					request_id uuid NOT NULL PRIMARY KEY CHECK (request_id <> '00000000-0000-0000-0000-000000000000'),
					provider smallint NOT NULL,
					account_id text NOT NULL,
					unit_id text NOT NULL,
					held_units bigint NOT NULL CHECK (held_units > 0),
					served_units bigint NOT NULL DEFAULT 0 CHECK (served_units BETWEEN 0 AND held_units),
					state smallint NOT NULL CHECK (state IN (1, 2, 3)),
					billing_scope text CHECK (billing_scope <> ''),
					provider_request_id text CHECK (provider_request_id <> ''),
					reserve_time timestamptz NOT NULL,
					settle_time timestamptz,
					reflected_time timestamptz,
					FOREIGN KEY (provider, account_id, unit_id) REFERENCES compute_usdc_account (provider, account_id, unit_id),
					CHECK ((state = 1) = (settle_time IS NULL)),
					CHECK ((state = 2) = (billing_scope IS NOT NULL)),
					CHECK ((state = 2) = (provider_request_id IS NOT NULL)),
					CHECK (state = 2 OR (served_units = 0 AND reflected_time IS NULL))
				)
			`,
		},
		{
			// one provider billing claim per account and scope, even when the account changes units
			Id: "compute_usdc_request_billing",
			Sql: `
				CREATE UNIQUE INDEX compute_usdc_request_billing ON compute_usdc_request (provider, account_id, billing_scope, provider_request_id)
				WHERE provider_request_id IS NOT NULL
			`,
		},
		{
			// the settled and released requests by age, for compute-1's ttl (ComputeUsdcRequestPrune)
			Id: "compute_usdc_request_settle",
			Sql: `
				CREATE INDEX compute_usdc_request_settle ON compute_usdc_request (settle_time) WHERE settle_time IS NOT NULL
			`,
		},
		{
			// the open holds alone, which each reservation counts for its network's share (ComputeUsdcReserveWithin)
			Id: "compute_usdc_request_held",
			Sql: `
				CREATE INDEX compute_usdc_request_held ON compute_usdc_request (provider, account_id, unit_id) WHERE state = 1
			`,
		},
		{
			// the served requests no balance has taken in yet, which each balance read asks for (ComputeUsdcUnreflected)
			Id: "compute_usdc_request_unreflected",
			Sql: `
				CREATE INDEX compute_usdc_request_unreflected ON compute_usdc_request (provider, account_id, unit_id, settle_time)
				WHERE state = 2 AND reflected_time IS NULL
			`,
		},
		{
			Id: "compute_direct_usd_account",
			Sql: `
				CREATE TABLE compute_direct_usd_account (
					provider smallint NOT NULL CHECK (provider > 0),
					account_id text NOT NULL CHECK (account_id <> ''),
					balance_nano_usd bigint CHECK (balance_nano_usd >= 0),
					balance_read_time timestamptz,
					held_nano_usd bigint NOT NULL DEFAULT 0 CHECK (held_nano_usd >= 0),
					unreflected_nano_usd bigint NOT NULL DEFAULT 0 CHECK (unreflected_nano_usd >= 0),
					pause_payment_id uuid,
					pause_time timestamptz,
					PRIMARY KEY (provider, account_id),
					CHECK ((balance_nano_usd IS NULL) = (balance_read_time IS NULL)),
					CHECK (pause_payment_id IS NULL OR pause_time IS NOT NULL)
				)
			`,
		},
		{
			Id: "compute_direct_usd_request",
			Sql: `
				CREATE TABLE compute_direct_usd_request (
					request_id uuid NOT NULL PRIMARY KEY CHECK (request_id <> '00000000-0000-0000-0000-000000000000'),
					provider smallint NOT NULL,
					account_id text NOT NULL,
					held_nano_usd bigint NOT NULL CHECK (held_nano_usd > 0),
					served_nano_usd bigint NOT NULL DEFAULT 0 CHECK (served_nano_usd >= 0),
					state smallint NOT NULL CHECK (state IN (1, 2, 3)),
					hold_time timestamptz NOT NULL,
					settle_time timestamptz,
					reflected_time timestamptz,
					FOREIGN KEY (provider, account_id) REFERENCES compute_direct_usd_account (provider, account_id),
					CHECK ((state = 1) = (settle_time IS NULL)),
					CHECK (state = 2 OR (served_nano_usd = 0 AND reflected_time IS NULL))
				)
			`,
		},
		{
			Id: "compute_direct_usd_request_reflect",
			Sql: `
				CREATE INDEX compute_direct_usd_request_reflect ON compute_direct_usd_request (provider, account_id, settle_time)
				WHERE state = 2 AND reflected_time IS NULL
			`,
		},
		{
			Id: "compute_direct_usd_request_settle",
			Sql: `
				CREATE INDEX compute_direct_usd_request_settle ON compute_direct_usd_request (settle_time)
				WHERE settle_time IS NOT NULL
			`,
		},
		{
			// Seed with the DDL. A missing row after this migration means unreadable, never running.
			Id: "compute_chain_stop",
			Sql: `
				CREATE TABLE compute_chain_stop (
					singleton boolean NOT NULL,
					revision bigint NOT NULL,
					incident_id text NOT NULL,
					recorded_by text NOT NULL,
					reason text NOT NULL,
					set_time timestamptz,
					first_by text NOT NULL,
					first_key bytea,
					first_time timestamptz,
					second_by text NOT NULL,
					second_time timestamptz,
					signer_revision bigint NOT NULL,
					PRIMARY KEY (singleton),
					CHECK (singleton),
					CHECK (revision >= 0 AND signer_revision BETWEEN -1 AND revision),
					CHECK ((revision = 0) = (set_time IS NULL)),
					CHECK ((revision = 0) = (incident_id = '')),
					CHECK ((revision = 0) = (recorded_by = '')),
					CHECK ((revision = 0) = (reason = '')),
					CHECK ((first_by = '') = (first_time IS NULL)),
					CHECK ((first_key IS NULL) = (first_time IS NULL)),
					CHECK (first_key IS NULL OR octet_length(first_key) = 32),
					CHECK (first_time IS NULL OR (set_time IS NOT NULL AND set_time <= first_time)),
					CHECK ((second_by = '') = (second_time IS NULL)),
					CHECK ((revision > 0 AND revision % 2 = 0) = (second_time IS NOT NULL)),
					CHECK (second_time IS NULL OR (first_time IS NOT NULL AND first_by <> second_by))
				);
				INSERT INTO compute_chain_stop (singleton, revision, incident_id, recorded_by, reason, first_by, second_by, signer_revision) VALUES (true, 0, '', '', '', '', '', -1)
			`,
		},
	}
}
