// The payment stop lives on the primary, outside the charge ledger and the search signer's database (QD-1738).
package model

import (
	"context"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// Even revisions are running. A set or a second clear advances the revision, a first clear never does.
// Only an answer matching the current revision advances its acknowledgment. The signer never clears a stop.
type ComputeChainStopState struct {
	Revision       int64
	IncidentId     string
	RecordedBy     string
	Reason         string
	SetTime        *time.Time
	FirstBy        string
	FirstKey       []byte
	FirstTime      *time.Time
	SecondBy       string
	SecondTime     *time.Time
	SignerRevision int64
}

// The migration always installs the singleton. Neither readers nor writers recreate a lost decision.
var ErrComputeChainStopUnreadable = errors.New("payment stop unreadable")

// A paid admission needs only the current decision. Use a read-write connection to the primary every time.
func ComputeChainStopStanding(ctx context.Context, db operator.Db) (bool, error) {
	if db == nil {
		return true, ErrComputeChainStopUnreadable
	}
	var revision int64
	err := db.Db(ctx, func(conn operator.DbConn) error {
		rows, err := conn.Query(ctx, "SELECT revision FROM compute_chain_stop WHERE singleton")
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if rows.Err() != nil {
				return rows.Err()
			}
			return ErrComputeChainStopUnreadable
		}
		if err := rows.Scan(&revision); err != nil {
			return err
		}
		rows.Close()
		if revision < 0 {
			return ErrComputeChainStopUnreadable
		}
		return rows.Err()
	}, operator.DbReadWrite)
	return err != nil || revision%2 != 0, err
}

// Read the current incident. A change, if supplied, runs under the singleton's lock and may be retried.
// Keep disk reads, signature verification, network calls and calls to other stores outside this callback.
func ComputeChainStopRow(ctx context.Context, db operator.Db, change func(state *ComputeChainStopState, now time.Time) (bool, error)) (*ComputeChainStopState, error) {
	if db == nil {
		return nil, ErrComputeChainStopUnreadable
	}
	var result *ComputeChainStopState
	err := db.Tx(ctx, func(tx operator.DbTx) error {
		state := &ComputeChainStopState{}
		query := `SELECT revision, incident_id, recorded_by, reason, set_time, first_by, first_key, first_time,
            second_by, second_time, signer_revision FROM compute_chain_stop WHERE singleton`
		if change != nil {
			query += " FOR UPDATE"
		}
		found, err := computeUsdcQueryOne(ctx, tx, []any{
			&state.Revision, &state.IncidentId, &state.RecordedBy, &state.Reason, &state.SetTime,
			&state.FirstBy, &state.FirstKey, &state.FirstTime, &state.SecondBy, &state.SecondTime, &state.SignerRevision,
		}, query)
		if err != nil {
			return err
		}
		if !found {
			return ErrComputeChainStopUnreadable
		}
		result = state
		if change == nil {
			return nil
		}
		var now time.Time
		found, err = computeUsdcQueryOne(ctx, tx, []any{&now}, "SELECT clock_timestamp()")
		if err != nil {
			return err
		}
		if !found {
			return ErrComputeChainStopUnreadable
		}
		write, err := change(state, now.UTC())
		if err != nil || !write {
			return err
		}
		updated, err := tx.Exec(ctx, `UPDATE compute_chain_stop SET revision=$1,incident_id=$2,recorded_by=$3,
            reason=$4,set_time=$5,first_by=$6,first_key=$7,first_time=$8,second_by=$9,second_time=$10,
            signer_revision=$11 WHERE singleton`, state.Revision, state.IncidentId, state.RecordedBy, state.Reason,
			state.SetTime, state.FirstBy, state.FirstKey, state.FirstTime, state.SecondBy, state.SecondTime, state.SignerRevision)
		if err != nil {
			return err
		}
		if updated.RowsAffected != 1 {
			return ErrComputeChainStopUnreadable
		}
		return nil
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return result, nil
}
