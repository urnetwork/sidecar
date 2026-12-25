//go:build sidecar_testhooks

// A sender with a prover of its own, which proves what its witness doesn't satisfy (plan/MAIL-PROOF-TESTS.md B6):
// zk/vole's hook leaves out the honest prover's check of its witness, and every proof it writes must be refused.

package smtpproof

import (
	"bytes"
	"context"

	"github.com/urnetwork/sidecar/zk/vole"
)

func init() {
	testVoleLyingProof = func(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
		encoded, err := testVoleEncode(statement)
		if err != nil {
			return nil, err
		}
		claim, err := partClaim(statement, encoded, witness)
		if err != nil {
			return nil, err
		}
		var proof bytes.Buffer
		if err := vole.ProveUnchecked(ctx, vole.DefaultProveSettings(), claim, &proof); err != nil {
			return nil, err
		}
		return proof.Bytes(), nil
	}
}
