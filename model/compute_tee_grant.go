// One-use TEE grants and the durable fence between admission, dispatch and settlement (QD-1966).
// A lost acknowledgement at any step leaves the grant closed to a second sender.
package model

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	operator "github.com/urnetwork/operator-core"
)

// An expired grant, a second claimant or a conflicting operation or receipt.
var ErrComputeTeeGrant = errors.New("compute: TEE grant unavailable")

// A prepared instance. No nonce, public key or request body is stored.
type ComputeTeeGrant struct {
	NonceDigest     [sha256.Size]byte
	AdmissionDigest [sha256.Size]byte
	KeyDigest       [sha256.Size]byte
	Issued          time.Time
	Expires         time.Time
}

// The immutable admission and, after the provider answers, the decision under one charge id.
type ComputeTeeReceipt struct {
	Operation  []byte
	Decision   []byte
	Dispatched bool
	Finished   bool
}

// Every mutation is conditional on the previous state. Each caller must see exactly one committed row.
func computeTeeWrite(ctx context.Context, tx operator.DbTx, query string, args ...any) error {
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected != 1 {
		return ErrComputeTeeGrant
	}
	return nil
}

// A duplicate on any instance rejects the whole batch, even if it came from another broker.
func ComputeTeeIssue(ctx context.Context, db operator.Db, grants []ComputeTeeGrant) error {
	if len(grants) == 0 {
		return ErrComputeTeeGrant
	}
	nonces := make([][]byte, 0, len(grants))
	admissions := make([][]byte, 0, len(grants))
	keys := make([][]byte, 0, len(grants))
	first := grants[0]
	if first.Issued.IsZero() || !first.Issued.Before(first.Expires) {
		return ErrComputeTeeGrant
	}
	for _, grant := range grants {
		if grant.NonceDigest == ([sha256.Size]byte{}) || grant.AdmissionDigest == ([sha256.Size]byte{}) ||
			grant.KeyDigest == ([sha256.Size]byte{}) || grant.Issued != first.Issued || grant.Expires != first.Expires {
			return ErrComputeTeeGrant
		}
		nonces = append(nonces, grant.NonceDigest[:])
		admissions = append(admissions, grant.AdmissionDigest[:])
		keys = append(keys, grant.KeyDigest[:])
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		tag, err := tx.Exec(ctx, `
			INSERT INTO compute_tee_grant (nonce_digest, admission_digest, key_digest, issued, expires)
			SELECT nonce, admission, key, $4, $5
			FROM unnest($1::bytea[], $2::bytea[], $3::bytea[]) AS grants(nonce, admission, key)
			ORDER BY nonce
			ON CONFLICT DO NOTHING
		`, nonces, admissions, keys, first.Issued, first.Expires)
		if err != nil {
			return err
		}
		if tag.RowsAffected != int64(len(grants)) {
			return ErrComputeTeeGrant
		}
		return nil
	}, operator.DbIsolationReadCommitted)
}

// Consume the exact admission and the network's request together before taking a hold. A claim
// stranded by a refused hold still forbids another submission. Check is a pure test of the locked row.
func ComputeTeeClaim(ctx context.Context, db operator.Db, nonce, admission, request [sha256.Size]byte,
	lookupId operator.Id, now func() time.Time, check func(ComputeTeeGrant, time.Time) bool) error {
	if lookupId == (operator.Id{}) || request == ([sha256.Size]byte{}) || check == nil || now == nil {
		return ErrComputeTeeGrant
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		grant := ComputeTeeGrant{NonceDigest: nonce, AdmissionDigest: admission}
		var key []byte
		rows, err := tx.Query(ctx, `
			SELECT key_digest, issued, expires FROM compute_tee_grant
			WHERE nonce_digest = $1 AND admission_digest = $2 AND request_digest IS NULL
			FOR UPDATE
		`, nonce[:], admission[:])
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return ErrComputeTeeGrant
		}
		if err := rows.Scan(&key, &grant.Issued, &grant.Expires); err != nil {
			return err
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(key) != len(grant.KeyDigest) {
			return ErrComputeTeeGrant
		}
		copy(grant.KeyDigest[:], key)
		grant.Issued, grant.Expires = grant.Issued.UTC(), grant.Expires.UTC()
		at := now()
		if at.Before(grant.Issued) || !at.Before(grant.Expires) || !check(grant, at) {
			return ErrComputeTeeGrant
		}
		return computeTeeWrite(ctx, tx, `
			UPDATE compute_tee_grant SET request_digest = $2, lookup_id = $3
			WHERE nonce_digest = $1 AND request_digest IS NULL
		`, nonce[:], request[:], lookupId)
	}, operator.DbIsolationReadCommitted)
}

// Bind the ledger's committed operation to the unique claim. Only this transition may name its key.
func ComputeTeeBind(ctx context.Context, db operator.Db, lookupId, opKey operator.Id, operation []byte) error {
	if opKey == (operator.Id{}) || len(operation) == 0 {
		return ErrComputeTeeGrant
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		return computeTeeWrite(ctx, tx, `
			UPDATE compute_tee_grant SET op_key = $2, operation = $3
			WHERE lookup_id = $1 AND op_key IS NULL
		`, lookupId, opKey, operation)
	}, operator.DbIsolationReadCommitted)
}

// Only a live and undecided operation may enter dispatch. Read the clock after acquiring its lock.
func ComputeTeeDispatch(ctx context.Context, db operator.Db, opKey operator.Id, operation []byte, now func() time.Time) error {
	return db.Tx(ctx, func(tx operator.DbTx) error {
		rows, err := tx.Query(ctx, `
			SELECT issued, expires FROM compute_tee_grant
			WHERE op_key = $1 AND operation = $2 AND NOT dispatched AND decision IS NULL
			FOR UPDATE
		`, opKey, operation)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return ErrComputeTeeGrant
		}
		var issued, expires time.Time
		if err := rows.Scan(&issued, &expires); err != nil {
			return err
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if at := now(); at.Before(issued) || !at.Before(expires) {
			return ErrComputeTeeGrant
		}
		return computeTeeWrite(ctx, tx, `
			UPDATE compute_tee_grant SET dispatched = true WHERE op_key = $1
		`, opKey)
	}, operator.DbIsolationReadCommitted)
}

// Fix one decision before moving either ledger. A repeated confirmation can only read the same bytes.
func ComputeTeeDecide(ctx context.Context, db operator.Db, opKey operator.Id, operation, decision []byte, release bool) (bool, error) {
	if len(decision) == 0 {
		return false, ErrComputeTeeGrant
	}
	var finished bool
	err := db.Tx(ctx, func(tx operator.DbTx) error {
		rows, err := tx.Query(ctx, `
			UPDATE compute_tee_grant SET decision = $3
			WHERE op_key = $1 AND operation = $2 AND (decision IS NULL OR decision = $3)
			AND (dispatched OR $4)
			RETURNING finished IS NOT NULL
		`, opKey, operation, decision, release)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return ErrComputeTeeGrant
		}
		return rows.Scan(&finished)
	}, operator.DbIsolationReadCommitted)
	return finished, err
}

// Mark a confirmed customer-ledger outcome. A repeated confirmation never extends retention.
func ComputeTeeFinish(ctx context.Context, db operator.Db, opKey operator.Id, operation, decision []byte, now time.Time) error {
	return db.Tx(ctx, func(tx operator.DbTx) error {
		return computeTeeWrite(ctx, tx, `
			UPDATE compute_tee_grant SET finished = COALESCE(finished, $4)
			WHERE op_key = $1 AND operation = $2 AND decision = $3
		`, opKey, operation, decision, now)
	}, operator.DbIsolationReadCommitted)
}

// Gives the network's request id back once its operation finished as decision, a release: nothing ran for it, so the
// device may send the same request to another instance under another grant. The row keeps its nonce, spent for good, and
// spent in the request's place, which must be a digest no request has.
func ComputeTeeReopen(ctx context.Context, db operator.Db, opKey operator.Id, decision []byte, request, spent [sha256.Size]byte) error {
	if len(decision) == 0 || request == spent || spent == ([sha256.Size]byte{}) {
		return ErrComputeTeeGrant
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		return computeTeeWrite(ctx, tx, `
			UPDATE compute_tee_grant SET request_digest = $4
			WHERE op_key = $1 AND decision = $2 AND request_digest = $3 AND finished IS NOT NULL
		`, opKey, decision, request[:], spent[:])
	}, operator.DbIsolationReadCommitted)
}

// Read a committed operation for reconciliation. A missing row proves nothing about execution.
func ComputeTeeRead(ctx context.Context, db operator.Db, opKey operator.Id) (*ComputeTeeReceipt, error) {
	receipt := &ComputeTeeReceipt{}
	err := db.Tx(ctx, func(tx operator.DbTx) error {
		rows, err := tx.Query(ctx, `
			SELECT operation, decision, dispatched, finished IS NOT NULL
			FROM compute_tee_grant WHERE op_key = $1
		`, opKey)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return ErrComputeTeeGrant
		}
		return rows.Scan(&receipt.Operation, &receipt.Decision, &receipt.Dispatched, &receipt.Finished)
	}, operator.DbIsolationReadCommitted)
	if err != nil {
		return nil, err
	}
	return receipt, nil
}

// Prune unused and finished grants only. Pending work keeps its receipts across restarts.
func ComputeTeePrune(ctx context.Context, db operator.Db, unusedBefore, finishedBefore time.Time) error {
	return db.Tx(ctx, func(tx operator.DbTx) error {
		_, err := tx.Exec(ctx, `
			DELETE FROM compute_tee_grant WHERE (op_key IS NULL AND expires < $1) OR finished < $2
		`, unusedBefore, finishedBefore)
		return err
	}, operator.DbIsolationReadCommitted)
}

// A bounded page of interrupted admissions. Use operation keys as the cursor so an
// unavailable billing record cannot starve later calls. New calls wait for the next run.
func ComputeTeePending(ctx context.Context, db operator.Db, before time.Time, after operator.Id, limit int) ([]operator.Id, error) {
	if limit <= 0 {
		return nil, ErrComputeTeeGrant
	}
	var keys []operator.Id
	err := db.Tx(ctx, func(tx operator.DbTx) error {
		rows, err := tx.Query(ctx, `
			SELECT op_key FROM compute_tee_grant
			WHERE finished IS NULL AND op_key > $1 AND expires < $2
			ORDER BY op_key LIMIT $3
		`, after, before, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		keys = nil
		for rows.Next() {
			var key operator.Id
			if err := rows.Scan(&key); err != nil {
				return err
			}
			keys = append(keys, key)
		}
		return rows.Err()
	}, operator.DbIsolationReadCommitted)
	return keys, err
}

// Freeze a recovery release only while the sender has not crossed the dispatch fence.
// Taking the same row lock as dispatch rules out a stale read of an expired grant.
func ComputeTeeCancelBeforeDispatch(ctx context.Context, db operator.Db, opKey operator.Id, operation, decision []byte, now time.Time) error {
	if len(decision) == 0 || now.IsZero() {
		return ErrComputeTeeGrant
	}
	return db.Tx(ctx, func(tx operator.DbTx) error {
		return computeTeeWrite(ctx, tx, `
			UPDATE compute_tee_grant SET decision = $3
			WHERE op_key = $1 AND operation = $2 AND NOT dispatched AND expires <= $4
				AND (decision IS NULL OR decision = $3)
		`, opKey, operation, decision, now)
	}, operator.DbIsolationReadCommitted)
}
