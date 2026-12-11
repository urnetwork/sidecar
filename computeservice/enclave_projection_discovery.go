// Durable lifecycle evidence for a BAL projection rebuild after cache loss (DESIGN-COMPUTE §9.7).
package computeservice

import (
	"context"
	"math"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
)

// The last verified incarnation returned for this network in the caller's rebuild transaction.
type EnclaveProjectionCursor struct {
	ref EnclaveIncarnation
}

// Reads a page of verified lifecycle evidence for one network, including new requests and retained
// terminal incarnations. The caller uses the same fenced transaction throughout the rebuild. Each
// journal is verified from one statement snapshot. Under Read Committed, lifecycle transitions can
// commit between statements. All reads use the supplied querier without taking ENC row locks.
//
// A zero RunningFrom is valid evidence of an incarnation that has not entered running. A missing
// record or invalid journal fails the page. Reserve amounts and interval disposition belong to BAL.
func ReadEnclaveProjectionPage(ctx context.Context, db operator.DbQuerier, networkId sidecar.Id, limit int, after *EnclaveProjectionCursor) ([]*EnclaveRunWindow, *EnclaveProjectionCursor, error) {
	if db == nil || networkId == (sidecar.Id{}) || limit <= 0 || limit == math.MaxInt {
		return nil, nil, ErrEnclaveInvalid
	}
	from := EnclaveIncarnation{NetworkId: networkId}
	if after != nil {
		if !after.ref.valid() || after.ref.NetworkId != networkId {
			return nil, nil, ErrEnclaveInvalid
		}
		from = after.ref
	}
	refs, err := enclaveProjectionPageRefs(ctx, db, from, limit+1)
	if err != nil {
		return nil, nil, err
	}

	var next *EnclaveProjectionCursor
	if len(refs) > limit {
		refs = refs[:limit]
		next = &EnclaveProjectionCursor{ref: refs[limit-1]}
	}
	windows := make([]*EnclaveRunWindow, 0, len(refs))
	// The key query has closed its rows. Each following query uses the same connection.
	for _, ref := range refs {
		window, err := enclaveRunWindowQuery(ctx, db, ref)
		if err != nil {
			return nil, nil, err
		}
		windows = append(windows, window)
	}
	return windows, next, nil
}

// Uses the network prefix of the enclave index and pages by the immutable incarnation key.
// One lookahead verifies continuation and bounds the number of journal queries.
func enclaveProjectionPageRefs(ctx context.Context, db operator.DbQuerier, from EnclaveIncarnation, limit int) ([]EnclaveIncarnation, error) {
	rows, err := db.Query(ctx, `
		SELECT network_id, enclave_id, incarnation FROM compute_enclave
		WHERE network_id = $1 AND (enclave_id, incarnation) > ($2, $3)
		ORDER BY enclave_id, incarnation
		LIMIT $4
	`, from.NetworkId, from.EnclaveId, int64(from.Incarnation), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var refs []EnclaveIncarnation
	previous := from
	for rows.Next() {
		var ref EnclaveIncarnation
		var incarnation int64
		if err := rows.Scan(&ref.NetworkId, &ref.EnclaveId, &incarnation); err != nil {
			return nil, err
		}
		ref.Incarnation = uint64(incarnation)
		order := ref.EnclaveId.Cmp(previous.EnclaveId)
		if len(refs) == limit || !ref.valid() || ref.NetworkId != from.NetworkId ||
			order < 0 || order == 0 && ref.Incarnation <= previous.Incarnation {
			return nil, ErrEnclaveInvalid
		}
		refs = append(refs, ref)
		previous = ref
	}
	return refs, rows.Err()
}
