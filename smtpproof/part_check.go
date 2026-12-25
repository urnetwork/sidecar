package smtpproof

import (
	"context"
	"errors"
	"io"

	"github.com/urnetwork/sidecar/zk/vole"
)

// The edge's check of a part's proof by VOLE-in-the-head (PROOF-V2.md sections 2 and 12; owner decision 1214). Checking
// costs about what proving did, so a Verifier hands the part's canonical statement and its proof to a check that runs
// elsewhere: smtpedgeservice/proofprocess, whose child is cmd/smtpproofcheck and calls CheckPart.

// Whether a backend's parts carry hash commitments of 32 octets (PROOF-V2.md section 8) in place of Pedersen points of
// 64. The gate takes the form of its own backend and refuses the other: never the one a part's length suggests, which
// its sender chose.
func backendHashCommitments(backend any) bool {
	kind, ok := backend.(interface{ hashCommitments() bool })
	return ok && kind.hashCommitments()
}

// Verifies parts by a check of the caller's over their canonical statements. Safe for concurrent use, as check must be.
type partCheckBackend struct {
	check func(ctx context.Context, statement []byte, proof []byte) error
}

func (self *partCheckBackend) hashCommitments() bool {
	return true
}

// verifyPart of partVerifier.
func (self *partCheckBackend) verifyPart(ctx context.Context, statement *partStatement, proof []byte) error {
	encoded, err := encodePartStatement(statement)
	if err != nil {
		return err
	}
	return self.check(ctx, encoded, proof)
}

// What the edge's check process runs over a part: whether the proof, proofByteCount octets of it, holds for the
// statement's canonical octets. An error is none of the sender's doing and says nothing of the proof.
//
// The sender was charged for proofByteCount octets and chose the statement, so a proof whose head names more witness
// than those octets can carry is refused before any of the circuit runs. A proof is about two octets a witness bit and
// never less, so half its octets bounds the bits.
func CheckPart(ctx context.Context, settings *PartVerifySettings, statement []byte, proof io.Reader, proofByteCount int64) (bool, error) {
	if proofByteCount < vole.ProofByteCountFor(0) {
		return false, nil
	}
	voleSettings := *settings.Vole
	// whether the declared length is the limit that binds, so that a proof past it is a false length and not one that
	// this edge is too small for
	declaredBinds := proofByteCount/2 <= int64(voleSettings.WitnessBitMaxCount)
	if declaredBinds {
		voleSettings.WitnessBitMaxCount = int(proofByteCount / 2)
	}
	err := VerifyPartStatement(ctx, &PartVerifySettings{Proof: settings.Proof, Vole: &voleSettings}, statement, proof)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrPartStatement), errors.Is(err, vole.ErrMalformed), errors.Is(err, vole.ErrRefused):
		return false, nil
	case errors.Is(err, vole.ErrTooLarge) && declaredBinds:
		return false, nil
	}
	return false, err
}
