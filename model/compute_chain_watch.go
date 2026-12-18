// Count only distinct finalized extrinsics signed by the platform's own keys. A withdrawal signed by a venue
// credits the coldkey but does not consume its nonce.
package model

import (
	"context"
	"errors"

	operator "github.com/urnetwork/operator-core"
)

// The transaction count through the same finalized block the chain returned. Exclude later top-ups.
func ComputeGammaRecordedCount(ctx context.Context, db operator.Db, wallet [32]byte, head int64) (int64, error) {
	if db == nil || head < 0 {
		return 0, errors.New("wallet watch needs the primary and a finalized head")
	}
	var count int64
	err := db.Tx(ctx, func(tx operator.DbTx) error {
		ok, err := computeUsdcQueryOne(ctx, tx, []any{&count}, `
            SELECT count(DISTINCT extrinsic_hash) FROM compute_gamma_op
            WHERE block_number <= $1 AND ((kind IN (3,4) AND coldkey=$2) OR (kind=5 AND hotkey=$2))
        `, head, wallet[:])
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("no wallet count")
		}
		return nil
	}, operator.DbIsolationReadCommitted)
	return count, err
}
