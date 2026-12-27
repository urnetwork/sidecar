// ENC's part of MG-C3 (DESIGN-COMPUTE §11.6, §14.4; CONTRACTS C-30). The broker keeps an incarnation's room id and
// authorization even after it advances to a new incarnation. The first row also fences lease owners of the whole
// enclave. Its state and the corresponding event commit together. The rows hold compute-4 metadata. Beside them, the
// network's one MCP enclave and the count of MCP enclaves ever created (DESIGN-MCP.md §51.7, §51.27).

package model

import operator "github.com/urnetwork/operator-core"

func init() {
	RegisterComputeMigrationPart(ComputeMigrationGroupC3, ComputeMigrationOwnerEnc, computeEnclaveMigrations())
}

// Additive statements in the order server's pending migrations apply them.
func computeEnclaveMigrations() []*operator.Migration {
	return []*operator.Migration{
		{
			Id: "compute_enclave",
			Sql: `
				CREATE TABLE compute_enclave (
					enclave_id uuid NOT NULL,
					incarnation bigint NOT NULL CHECK (incarnation > 0),
					network_id uuid NOT NULL,
					sponsor_sidecar_id uuid NOT NULL,
					shape text NOT NULL,
					provider smallint NOT NULL,
					provider_vm_id text,
					vm_gone boolean NOT NULL DEFAULT false,
					role smallint NOT NULL CHECK (role BETWEEN 1 AND 2),
					label text NOT NULL,
					egress_mode text NOT NULL,
					price_per_hour_nano_usd bigint NOT NULL CHECK (price_per_hour_nano_usd > 0),
					bootstrap_sha256 bytea NOT NULL CHECK (octet_length(bootstrap_sha256) = 32),
					approval_id uuid,
					approval_use integer CHECK (approval_use >= 0),
					effect_key bytea CHECK (octet_length(effect_key) = 32),
					lease_fence bigint NOT NULL DEFAULT 0 CHECK (lease_fence >= 0),
					state smallint NOT NULL CHECK (state BETWEEN 1 AND 11),
					state_sequence bigint NOT NULL DEFAULT 1 CHECK (state_sequence > 0),
					state_cause smallint NOT NULL DEFAULT 0 CHECK (state_cause BETWEEN 0 AND 5),
					try_count integer NOT NULL CHECK (try_count > 0),
					state_time timestamptz NOT NULL,
					create_time timestamptz NOT NULL,
					last_seen_time timestamptz,
					catalog_out boolean NOT NULL DEFAULT false,
					removed_time timestamptz,
					PRIMARY KEY (enclave_id, incarnation),
					CHECK ((approval_id IS NULL) = (approval_use IS NULL)),
					CHECK ((approval_id IS NULL) = (effect_key IS NULL))
				)
			`,
		},
		{
			Id: "compute_enclave_effect_key",
			Sql: `
				CREATE UNIQUE INDEX compute_enclave_effect_key ON compute_enclave (network_id, effect_key)
				WHERE effect_key IS NOT NULL
			`,
		},
		{
			Id: "compute_enclave_approval_use",
			Sql: `
				CREATE UNIQUE INDEX compute_enclave_approval_use ON compute_enclave (approval_id, approval_use)
				WHERE approval_id IS NOT NULL
			`,
		},
		{
			Id: "compute_enclave_provider_vm",
			Sql: `
				CREATE UNIQUE INDEX compute_enclave_provider_vm ON compute_enclave (provider, provider_vm_id)
				WHERE provider_vm_id IS NOT NULL
			`,
		},
		{
			Id:  "compute_enclave_network_state",
			Sql: `CREATE INDEX compute_enclave_network_state ON compute_enclave (network_id, state)`,
		},
		{
			Id: "compute_enclave_removed",
			Sql: `
				CREATE INDEX compute_enclave_removed ON compute_enclave (removed_time, enclave_id, incarnation)
				WHERE removed_time IS NOT NULL
			`,
		},
		{
			Id: "compute_enclave_event",
			Sql: `
				CREATE TABLE compute_enclave_event (
					enclave_id uuid NOT NULL,
					incarnation bigint NOT NULL,
					state_sequence bigint NOT NULL CHECK (state_sequence > 0),
					state smallint NOT NULL CHECK (state BETWEEN 1 AND 11),
					cause smallint NOT NULL CHECK (cause BETWEEN 0 AND 5),
					state_time timestamptz NOT NULL,
					PRIMARY KEY (enclave_id, incarnation, state_sequence),
					FOREIGN KEY (enclave_id, incarnation) REFERENCES compute_enclave (enclave_id, incarnation) ON DELETE CASCADE
				)
			`,
		},
		{
			Id:  "compute_enclave_event_time",
			Sql: `CREATE INDEX compute_enclave_event_time ON compute_enclave_event (state, state_time)`,
		},
		// A network's one MCP enclave (DESIGN-MCP.md §51.6, §51.7): its enclave and current incarnation, that
		// incarnation's sidecar, whether the network is still agent-only, the idle stop, a make-before-break successor
		// and a birth's agent call, by its hash. No content, key or recovery code.
		{
			Id: "compute_mcp_enclave",
			Sql: `
				CREATE TABLE compute_mcp_enclave (
					network_id uuid NOT NULL PRIMARY KEY,
					enclave_id uuid NOT NULL,
					incarnation bigint NOT NULL CHECK (incarnation > 0),
					sidecar_id uuid NOT NULL,
					agent_only boolean NOT NULL,
					idle_stopped boolean NOT NULL DEFAULT false,
					successor_enclave_id uuid,
					successor_sidecar_id uuid,
					birth_key bytea CHECK (octet_length(birth_key) = 32),
					last_session_time timestamptz NOT NULL,
					create_time timestamptz NOT NULL,
					CHECK ((successor_enclave_id IS NULL) = (successor_sidecar_id IS NULL))
				)
			`,
		},
		{
			Id: "compute_mcp_enclave_idle",
			Sql: `
				CREATE INDEX compute_mcp_enclave_idle ON compute_mcp_enclave (last_session_time)
				WHERE NOT agent_only AND NOT idle_stopped
			`,
		},
		// Every MCP enclave ever created (§51.27): one row, one number, stepped in the claim's transaction and never
		// lowered; nothing about a network behind it.
		{
			Id: "compute_mcp_enclave_count",
			Sql: `
				CREATE TABLE compute_mcp_enclave_count (
					count_id smallint NOT NULL PRIMARY KEY CHECK (count_id = 1),
					created_count bigint NOT NULL CHECK (created_count >= 0)
				)
			`,
		},
		{
			Id: "compute_enclave_balance_stop",
			Sql: `ALTER TABLE compute_enclave
    ADD COLUMN balance_stop_time timestamptz,
    ADD COLUMN balance_restart boolean NOT NULL DEFAULT false`,
		},
		{
			// What an incarnation's charges are made by and the chip it was started on, written once with its row.
			Id: "compute_enclave_terms",
			Sql: `ALTER TABLE compute_enclave
    ADD COLUMN member_id uuid,
    ADD COLUMN catalog_version bigint,
    ADD COLUMN price_read bigint,
    ADD COLUMN cost_per_hour_nano_usd bigint,
    ADD COLUMN chip_id text`,
		},
		{
			// How an incarnation started and ended where no approval and no state shows it, and the one enrollment key
			// made for it (computeservice/enclave_indexer.go).
			Id: "compute_enclave_indexer",
			Sql: `ALTER TABLE compute_enclave
    ADD COLUMN keeper_start boolean NOT NULL DEFAULT false,
    ADD COLUMN stop_asked boolean NOT NULL DEFAULT false,
    ADD COLUMN auth_key_id uuid`,
		},
	}
}
