// compute_mcp_enclave and compute_mcp_enclave_count on the block's Postgres (DESIGN-MCP.md §51.7, §51.27; MG-C3's ENC
// part, model/compute_enclave_migrations.go): a network's one MCP enclave, and every MCP enclave ever created, one
// number with nothing behind it. A row's claim and the count's step commit together, so a retried claim counts once.
package computeservice

import (
	"context"
	"crypto/sha256"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
)

// The Postgres McpEnclaveStore.
type mcpEnclavePostgresStore struct {
	env operator.Env
}

// A store over env's database. The tables are MG-C3's, read only where the group is linked.
func NewMcpEnclaveStore(env operator.Env) McpEnclaveStore {
	return &mcpEnclavePostgresStore{env: env}
}

const mcpEnclaveColumns = `network_id, enclave_id, incarnation, sidecar_id, agent_only, idle_stopped,
	successor_enclave_id, successor_sidecar_id, birth_key, last_session_time, create_time,
	predecessor_enclave_id, predecessor_incarnation`

func mcpEnclaveRowQuery(ctx context.Context, db operator.DbQuerier, sql string, args ...any) (*McpEnclaveRow, error) {
	rows, err := mcpEnclaveRowsQuery(ctx, db, sql, args...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}

func mcpEnclaveRowsQuery(ctx context.Context, db operator.DbQuerier, sql string, args ...any) ([]*McpEnclaveRow, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*McpEnclaveRow{}
	for rows.Next() {
		row := &McpEnclaveRow{}
		var incarnation int64
		var successorEnclaveId, successorSidecarId, predecessorEnclaveId *sidecar.Id
		var predecessorIncarnation *int64
		var birthKey []byte
		err := rows.Scan(&row.NetworkId, &row.EnclaveId, &incarnation, &row.SidecarId, &row.AgentOnly, &row.IdleStopped,
			&successorEnclaveId, &successorSidecarId, &birthKey, &row.LastSessionTime, &row.CreateTime,
			&predecessorEnclaveId, &predecessorIncarnation)
		if err != nil {
			return nil, err
		}
		if incarnation <= 0 || (birthKey != nil && len(birthKey) != sha256.Size) {
			return nil, ErrMcpEnclaveInvalid
		}
		row.Incarnation = uint64(incarnation)
		if successorEnclaveId != nil && successorSidecarId != nil {
			row.SuccessorEnclaveId, row.SuccessorSidecarId = *successorEnclaveId, *successorSidecarId
		}
		if predecessorEnclaveId != nil && predecessorIncarnation != nil {
			row.PredecessorEnclaveId, row.PredecessorIncarnation = *predecessorEnclaveId, uint64(*predecessorIncarnation)
		}
		if birthKey != nil {
			row.BirthKey = [sha256.Size]byte(birthKey)
		}
		row.LastSessionTime = row.LastSessionTime.UTC()
		row.CreateTime = row.CreateTime.UTC()
		out = append(out, row)
	}
	return out, rows.Err()
}

// A nullable id: nil for the zero id.
func mcpEnclaveNullId(id sidecar.Id) *sidecar.Id {
	if id == (sidecar.Id{}) {
		return nil
	}
	return &id
}

// A nullable incarnation: nil for none.
func mcpEnclaveNullIncarnation(incarnation uint64) *int64 {
	if incarnation == 0 {
		return nil
	}
	value := int64(incarnation)
	return &value
}

// A nullable birth key: nil for none.
func mcpEnclaveNullKey(key [sha256.Size]byte) []byte {
	if key == ([sha256.Size]byte{}) {
		return nil
	}
	return key[:]
}

func (self *mcpEnclavePostgresStore) Claim(ctx context.Context, row *McpEnclaveRow) (*McpEnclaveRow, bool, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, false, err
	}
	var claimed *McpEnclaveRow
	created := false
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		inserted, err := tx.Exec(ctx, `
			INSERT INTO compute_mcp_enclave (`+mcpEnclaveColumns+`)
			VALUES ($1, $2, $3, $4, $5, false, NULL, NULL, $6, $7, $8, NULL, NULL)
			ON CONFLICT (network_id) DO NOTHING
		`, row.NetworkId, row.EnclaveId, int64(row.Incarnation), row.SidecarId, row.AgentOnly,
			mcpEnclaveNullKey(row.BirthKey), row.LastSessionTime, row.CreateTime)
		if err != nil {
			return err
		}
		if inserted.RowsAffected == 1 {
			if accounts := model.ComputeAgentAccounts(); accounts != nil {
				if err := accounts.EnclaveInTx(ctx, tx, row.NetworkId, row.EnclaveId, row.SidecarId, sidecar.Id{}); err != nil {
					return err
				}
			}
			created = true
			if _, err := tx.Exec(ctx, `
				INSERT INTO compute_mcp_enclave_count (count_id, created_count) VALUES (1, 1)
				ON CONFLICT (count_id) DO UPDATE SET created_count = compute_mcp_enclave_count.created_count + 1
			`); err != nil {
				return err
			}
		}
		claimed, err = mcpEnclaveRowQuery(ctx, tx, `SELECT `+mcpEnclaveColumns+` FROM compute_mcp_enclave WHERE network_id = $1`,
			row.NetworkId)
		if err == nil && claimed == nil {
			err = ErrMcpEnclaveNotFound
		}
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
	if err != nil {
		return nil, false, err
	}
	return claimed, created, nil
}

func (self *mcpEnclavePostgresStore) Read(ctx context.Context, networkId sidecar.Id) (*McpEnclaveRow, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var row *McpEnclaveRow
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		row, err = mcpEnclaveRowQuery(ctx, conn, `SELECT `+mcpEnclaveColumns+` FROM compute_mcp_enclave WHERE network_id = $1`,
			networkId)
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	if err == nil && row == nil {
		err = ErrMcpEnclaveNotFound
	}
	return row, err
}

func (self *mcpEnclavePostgresStore) Update(ctx context.Context, networkId sidecar.Id, change func(row *McpEnclaveRow) error) (*McpEnclaveRow, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var row *McpEnclaveRow
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		current, err := mcpEnclaveRowQuery(ctx, tx, `SELECT `+mcpEnclaveColumns+` FROM compute_mcp_enclave
			WHERE network_id = $1 FOR UPDATE`, networkId)
		if err != nil {
			return err
		}
		if current == nil {
			return ErrMcpEnclaveNotFound
		}
		before := current.EnclaveId
		if err := change(current); err != nil {
			return err
		}
		if accounts := model.ComputeAgentAccounts(); accounts != nil {
			if current.SuccessorEnclaveId != (sidecar.Id{}) {
				if err := accounts.EnclaveInTx(ctx, tx, networkId, current.SuccessorEnclaveId, current.SuccessorSidecarId, before); err != nil {
					return err
				}
			} else if before != current.EnclaveId {
				if err := accounts.EnclaveInTx(ctx, tx, networkId, current.EnclaveId, current.SidecarId, before); err != nil {
					return err
				}
			}
		}
		if _, err := tx.Exec(ctx, `
			UPDATE compute_mcp_enclave SET enclave_id = $2, incarnation = $3, sidecar_id = $4, agent_only = $5,
				idle_stopped = $6, successor_enclave_id = $7, successor_sidecar_id = $8, last_session_time = $9,
				predecessor_enclave_id = $10, predecessor_incarnation = $11
			WHERE network_id = $1
		`, networkId, current.EnclaveId, int64(current.Incarnation), current.SidecarId, current.AgentOnly,
			current.IdleStopped, mcpEnclaveNullId(current.SuccessorEnclaveId), mcpEnclaveNullId(current.SuccessorSidecarId),
			current.LastSessionTime, mcpEnclaveNullId(current.PredecessorEnclaveId),
			mcpEnclaveNullIncarnation(current.PredecessorIncarnation)); err != nil {
			return err
		}
		row = current
		return nil
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
	return row, err
}

func (self *mcpEnclavePostgresStore) Remove(ctx context.Context, networkId sidecar.Id, enclaveId sidecar.Id) error {
	db, err := self.env.Db()
	if err != nil {
		return err
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		removed, err := tx.Exec(ctx, `DELETE FROM compute_mcp_enclave WHERE network_id = $1 AND enclave_id = $2
			AND successor_enclave_id IS NULL AND predecessor_enclave_id IS NULL`, networkId, enclaveId)
		if err != nil || removed.RowsAffected == 1 {
			return err
		}
		kept, err := mcpEnclaveRowQuery(ctx, tx, `SELECT `+mcpEnclaveColumns+` FROM compute_mcp_enclave WHERE network_id = $1`,
			networkId)
		if err == nil && kept != nil {
			err = ErrEnclaveConflict
		}
		return err
	}, operator.DbIsolationReadCommitted, operator.DbReadWrite, operator.DbRetryNone)
}

func (self *mcpEnclavePostgresStore) Idle(ctx context.Context, before time.Time, limit int) ([]*McpEnclaveRow, error) {
	db, err := self.env.Db()
	if err != nil {
		return nil, err
	}
	var rows []*McpEnclaveRow
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		rows, err = mcpEnclaveRowsQuery(ctx, conn, `SELECT `+mcpEnclaveColumns+` FROM compute_mcp_enclave
			WHERE NOT agent_only AND last_session_time < $1 AND EXISTS (
				SELECT 1 FROM compute_enclave
				WHERE compute_enclave.enclave_id = compute_mcp_enclave.enclave_id
					AND compute_mcp_enclave.incarnation <= compute_enclave.incarnation
					AND compute_enclave.network_id = compute_mcp_enclave.network_id AND compute_enclave.state = $3
					AND compute_enclave.create_time < $1
			)
			ORDER BY last_session_time LIMIT $2`, before, limit, int16(enclaveRunning))
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	return rows, err
}

func (self *mcpEnclavePostgresStore) CreatedCount(ctx context.Context) (int64, error) {
	db, err := self.env.Db()
	if err != nil {
		return 0, err
	}
	var count int64
	err = db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, `SELECT created_count FROM compute_mcp_enclave_count WHERE count_id = 1`)
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			if err := rows.Scan(&count); err != nil {
				return err
			}
		}
		return rows.Err()
	}, operator.DbReadOnly, operator.DbRetryNone)
	return count, err
}
