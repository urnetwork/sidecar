// MG-S1, the search signer's own tables (DESIGN-COMPUTE §14.4, compute-10; SRCH-M13-03), in searchsigner's own
// database on hosts of its own: never a table of the broker's database. Server's migration runner applies one list to
// one database, so MG-S1 is a list of its own, which CSRV-M13-01 registers (server/db_migrations_searchsigner*.go,
// pending under sidecar_pending until M13's exit) and `sidecarctl searchsigner migrate` applies to the database the
// signer's environment names; the signer stays unready until its database is at that list's head
// (compute-plan-searchsigner-migrations, QD-1375). Every step is additive and works with the release running when it
// applies (connect/CODESTYLE.md's migration rules), and none changes once M13's exit registers the group.
//
//	search_signer_nonce        each nonce issued: its value, the search engine it pays, whether that engine is paid at
//	                           addresses the policy names, the authorization's minute and window, its outcome at the
//	                           finality cursor (open, settled, lapsed, out_of_band) with the block it went final in,
//	                           and the broker's answer to its report (unanswered, attributed, unattributed, released);
//	                           no ticket, payee or network. Kept a day past its window once answered
//	search_signer_day          each UTC day's authorizations by their minute: issued, settled, attributed and
//	                           unattributed, counts and values in the asset's units; no network, nonce or payee. Seven
//	                           years
//	search_signer_engine_day   each UTC day's issued count and value by search engine, which each engine's own daily cap
//	                           reads. Seven years
//	search_signer_cursor       the signer's positions on Base: the finalized block compute_search_settle has read to
//	                           (finalized), and the block a stop was found at with its reason (stop), which holds
//	                           signing stopped across a restart until an operator clears it
//	search_signer_facilitator  the facilitator's settlement addresses, which tell an out-of-band settlement
//	                           (G-SRCH-parallel's load test records them; a review extends them)
//	search_signer_screen       the screen's addresses, each with its list's source and fetch time (SRCH-M13-05)
//
//	search_signer_operator_stop the latest platform operator revision, apart from the watcher's stop (QD-2004)
//
//	search_signer_float        the payer's address and what it held at the last refill pass, in the asset's units, for
//	                           the operator's status; one row
//
// Every value is the signer's alone: the payee lives only in its Redis, with the ticket, until the broker answers the
// authorization's report (tickets.go).

package searchsigner

import (
	operator "github.com/urnetwork/operator-core"
)

// MG-S1, in order.
func SearchSignerMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "search_signer_nonce",
			Sql: `
				CREATE TABLE search_signer_nonce (
					nonce bytea NOT NULL,
					value bigint NOT NULL,
					engine text NOT NULL,
					address_named boolean NOT NULL,
					minute_time timestamptz NOT NULL,
					valid_after timestamptz NOT NULL,
					valid_before timestamptz NOT NULL,
					outcome smallint NOT NULL DEFAULT 0,
					final_block bigint,
					answer smallint NOT NULL DEFAULT 0,
					PRIMARY KEY (nonce),
					CHECK (octet_length(nonce) = 32),
					CHECK (0 < value),
					CHECK (octet_length(engine) BETWEEN 1 AND 32),
					CHECK (valid_after < valid_before),
					CHECK (outcome IN (0, 1, 2, 3)),
					CHECK ((outcome = 0) = (final_block IS NULL)),
					CHECK (answer IN (0, 1, 2, 3)),
					CHECK (outcome <> 0 OR answer = 0)
				)
			`,
		},
		{
			// the value not yet final, which max_unsettled bounds, and the lapses a finalized block makes
			Id: "search_signer_nonce_open",
			Sql: `
				CREATE INDEX search_signer_nonce_open ON search_signer_nonce (valid_before) WHERE outcome = 0
			`,
		},
		{
			// the final authorizations the broker has not answered: what a pull reports
			Id: "search_signer_nonce_unanswered",
			Sql: `
				CREATE INDEX search_signer_nonce_unanswered ON search_signer_nonce (final_block) WHERE outcome <> 0 AND answer = 0
			`,
		},
		{
			// the retention's sweep
			Id: "search_signer_nonce_window",
			Sql: `
				CREATE INDEX search_signer_nonce_window ON search_signer_nonce (valid_before)
			`,
		},
		{
			Id: "search_signer_day",
			Sql: `
				CREATE TABLE search_signer_day (
					day date NOT NULL,
					issued_count bigint NOT NULL DEFAULT 0,
					issued_value bigint NOT NULL DEFAULT 0,
					settled_count bigint NOT NULL DEFAULT 0,
					settled_value bigint NOT NULL DEFAULT 0,
					attributed_count bigint NOT NULL DEFAULT 0,
					attributed_value bigint NOT NULL DEFAULT 0,
					unattributed_count bigint NOT NULL DEFAULT 0,
					unattributed_value bigint NOT NULL DEFAULT 0,
					PRIMARY KEY (day),
					CHECK (0 <= issued_count AND 0 <= issued_value AND 0 <= settled_count AND 0 <= settled_value),
					CHECK (0 <= attributed_count AND 0 <= attributed_value AND 0 <= unattributed_count AND 0 <= unattributed_value)
				)
			`,
		},
		{
			Id: "search_signer_engine_day",
			Sql: `
				CREATE TABLE search_signer_engine_day (
					day date NOT NULL,
					engine text NOT NULL,
					issued_count bigint NOT NULL,
					issued_value bigint NOT NULL,
					PRIMARY KEY (day, engine),
					CHECK (octet_length(engine) BETWEEN 1 AND 32),
					CHECK (0 <= issued_count AND 0 <= issued_value)
				)
			`,
		},
		{
			Id: "search_signer_cursor",
			Sql: `
				CREATE TABLE search_signer_cursor (
					name text NOT NULL,
					block_number bigint NOT NULL,
					block_hash bytea NOT NULL,
					block_time timestamptz NOT NULL,
					reason smallint,
					update_time timestamptz NOT NULL,
					PRIMARY KEY (name),
					CHECK (name IN ('finalized', 'stop')),
					CHECK (0 <= block_number),
					CHECK (octet_length(block_hash) = 32),
					CHECK ((name = 'stop') = (reason IS NOT NULL))
				)
			`,
		},
		{
			Id: "search_signer_facilitator",
			Sql: `
				CREATE TABLE search_signer_facilitator (
					address bytea NOT NULL,
					add_time timestamptz NOT NULL,
					PRIMARY KEY (address),
					CHECK (octet_length(address) = 20)
				)
			`,
		},
		{
			Id: "search_signer_screen",
			Sql: `
				CREATE TABLE search_signer_screen (
					source text NOT NULL,
					address bytea NOT NULL,
					fetch_time timestamptz NOT NULL,
					PRIMARY KEY (source, address),
					CHECK (octet_length(address) = 20)
				)
			`,
		},
		{
			// the screen's lookup by address alone, whatever list holds it
			Id: "search_signer_screen_address",
			Sql: `
				CREATE INDEX search_signer_screen_address ON search_signer_screen (address)
			`,
		},
		{
			Id: "search_signer_operator_stop",
			Sql: `
                CREATE TABLE search_signer_operator_stop (
                    singleton boolean PRIMARY KEY CHECK (singleton),
                    revision bigint NOT NULL CHECK (revision >= 0),
                    reason text NOT NULL,
                    CHECK (reason = CASE WHEN revision % 2 = 1 THEN 'operator' ELSE '' END)
                );
                INSERT INTO search_signer_operator_stop (singleton, revision, reason) VALUES (true, 0, '')
            `,
		},
		{
			Id: "search_signer_float",
			Sql: `
				CREATE TABLE search_signer_float (
					singleton boolean PRIMARY KEY CHECK (singleton),
					payer bytea NOT NULL CHECK (octet_length(payer) = 20),
					balance bigint NOT NULL CHECK (0 <= balance),
					read_time timestamptz NOT NULL
				)
			`,
		},
	}
}
