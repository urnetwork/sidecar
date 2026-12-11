// Candidate discovery for the global enclave meter (DESIGN-COMPUTE §9.7, §11.6 and §14.5).
package computeservice

import (
	"context"
	"math"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// The last incarnation consumed by a meter page, bound to that pass's readiness cutoff.
type EnclaveMeterCandidateCursor struct {
	ref           EnclaveIncarnation
	runningBefore time.Time
}

// Requests start at sequence 1. The only path to running advances through each provisioning state.
const enclaveReadinessSequence = 1 + int64(enclaveRunning-enclaveRequested)

// Lists candidates across networks using the trusted meter's database authority. An incarnation qualifies
// once its committed readiness event predates runningBefore. Retained terminal incarnations stay eligible.
// Each page advances by up to limit incarnation keys. One lookahead confirms continuation, which
// can accompany an empty candidate page.
//
// Use the cursor only to continue this pass. Each page reads its own snapshot, and a fresh pass from nil
// can see commits skipped by an earlier cursor. ReadRunWindow must verify each candidate before billing.
func (self *EnclaveStore) ListMeterCandidates(ctx context.Context, runningBefore time.Time, limit int, after *EnclaveMeterCandidateCursor) ([]EnclaveIncarnation, *EnclaveMeterCandidateCursor, error) {
	if runningBefore.IsZero() || limit <= 0 || limit == math.MaxInt {
		return nil, nil, ErrEnclaveInvalid
	}
	runningBefore = runningBefore.UTC()
	var from EnclaveIncarnation
	if after != nil {
		if !after.ref.valid() || !after.runningBefore.Equal(runningBefore) {
			return nil, nil, ErrEnclaveInvalid
		}
		from = after.ref
	}
	db, err := self.env.Db()
	if err != nil {
		return nil, nil, err
	}
	var refs []EnclaveIncarnation
	var next *EnclaveMeterCandidateCursor
	err = db.Db(ctx, func(conn operator.DbConn) error {
		var err error
		refs, next, err = enclaveMeterCandidateQuery(ctx, conn, runningBefore, limit, from)
		return err
	}, operator.DbReadOnly, operator.DbRetryNone)
	if err != nil {
		return nil, nil, err
	}
	return refs, next, nil
}

// Seeks by the incarnation primary key before probing the journal. At most limit+1 incarnation keys
// reach the readiness check, which addresses one exact event primary key for each.
func enclaveMeterCandidateQuery(ctx context.Context, db operator.DbQuerier, runningBefore time.Time, limit int, from EnclaveIncarnation) ([]EnclaveIncarnation, *EnclaveMeterCandidateCursor, error) {
	// PostgreSQL stores these timestamps in microseconds. Round the exclusive bound up to preserve
	// the comparison with any stored time when the caller supplies sub-microsecond precision.
	cutoff := runningBefore.Truncate(time.Microsecond)
	if cutoff.Before(runningBefore) {
		cutoff = cutoff.Add(time.Microsecond)
	}
	rows, err := db.Query(ctx, `
		SELECT candidate.network_id, candidate.enclave_id, candidate.incarnation, readiness.eligible IS TRUE
		FROM (
			SELECT network_id, enclave_id, incarnation FROM compute_enclave
			WHERE (enclave_id, incarnation) > ($1, $2)
			ORDER BY enclave_id, incarnation
			LIMIT $3
		) AS candidate
		LEFT JOIN LATERAL (
			SELECT true AS eligible FROM compute_enclave_event AS event
			WHERE event.enclave_id = candidate.enclave_id AND event.incarnation = candidate.incarnation
				AND event.state_sequence = $5 AND event.state = $6 AND event.cause = $7
				AND event.state_time < $4
			LIMIT 1
		) AS readiness ON true
		ORDER BY candidate.enclave_id, candidate.incarnation
	`, from.EnclaveId, int64(from.Incarnation), limit+1, cutoff, enclaveReadinessSequence, int16(enclaveRunning), int16(EnclaveCauseNone))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var refs []EnclaveIncarnation
	var next *EnclaveMeterCandidateCursor
	scanned := 0
	previous := from
	for rows.Next() {
		if next != nil {
			return nil, nil, ErrEnclaveInvalid
		}
		var ref EnclaveIncarnation
		var incarnation int64
		var eligible bool
		if err := rows.Scan(&ref.NetworkId, &ref.EnclaveId, &incarnation, &eligible); err != nil {
			return nil, nil, err
		}
		ref.Incarnation = uint64(incarnation)
		order := ref.EnclaveId.Cmp(previous.EnclaveId)
		if !ref.valid() || order < 0 || order == 0 && ref.Incarnation <= previous.Incarnation {
			return nil, nil, ErrEnclaveInvalid
		}
		if scanned == limit {
			next = &EnclaveMeterCandidateCursor{ref: previous, runningBefore: runningBefore}
		} else if eligible {
			refs = append(refs, ref)
		}
		scanned++
		previous = ref
	}
	return refs, next, rows.Err()
}
