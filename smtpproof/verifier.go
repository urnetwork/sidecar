//go:build !smtpproof_part

package smtpproof

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// What the root's interfaces get: cli/ injects a Prover and server a Verifier (§14.9), of the one proof this release has,
// VOLE-in-the-head's (owner decision 1214).

var (
	_ sidecar.SmtpProver        = (*Prover)(nil)
	_ sidecar.SmtpProofVerifier = (*Verifier)(nil)
	_ sidecar.SmtpProofSession  = (*edgeSession)(nil)
)

// How a Verifier behaves. Start from DefaultVerifierSettings.
type VerifierSettings struct {
	// The proofs' limits, which the prover's must equal (DESIGN-DETAILS 3.2.8).
	Proof *ProofSettings
	// Client octets held for a part still proving.
	MaxHeldBytes int
	// Server octets kept for parts to cover.
	MaxServerBytes int
	// Handshake octets accepted.
	MaxHandshakeBytes int
}

func DefaultVerifierSettings() *VerifierSettings {
	settings := defaultEdgeSettings()
	return &VerifierSettings{
		Proof:             settings.proof,
		MaxHeldBytes:      settings.maxHeldBytes,
		MaxServerBytes:    settings.maxServerBytes,
		MaxHandshakeBytes: settings.maxHandshakeBytes,
	}
}

// Implements sidecar.SmtpProofVerifier. Safe for concurrent use.
type Verifier struct {
	settings *VerifierSettings
	// The one proof version this verifier takes, which a preamble names (PROOF-V2.md section 2).
	version []byte
	backend partVerifier
}

// A Verifier, which holds PartProofVersion and answers every other preamble ErrSmtpProofKeySet. check says whether a
// part's proof holds for its statement's canonical octets: nil when it does, sidecar.ErrSmtpPartUnchecked for a fault of
// its own, and any other error for a proof that doesn't. proofprocess.Checker's Check is one, over cmd/smtpproofcheck.
func NewPartVerifier(settings *VerifierSettings, check func(ctx context.Context, statement []byte, proof []byte) error) (*Verifier, error) {
	if check == nil {
		return nil, errors.New("smtpproof: a verifier with no check")
	}
	version := PartProofVersion()
	return &Verifier{settings: settings, version: version[:], backend: &partCheckBackend{check: check}}, nil
}

// HoldsKeySet of sidecar.SmtpProofVerifier: whether a preamble names this verifier's proof version.
func (self *Verifier) HoldsKeySet(keySet []byte) bool {
	return bytes.Equal(keySet, self.version)
}

// NewSmtpProofSession of sidecar.SmtpProofVerifier.
func (self *Verifier) NewSmtpProofSession(preamble *sidecar.SmtpProofPreamble) (sidecar.SmtpProofSession, error) {
	if preamble == nil || preamble.MxHost == "" {
		return nil, errors.New("smtpproof: preamble lacks the edge's own values")
	}
	if !self.HoldsKeySet(preamble.ProofKeySet) {
		return nil, sidecar.ErrSmtpProofKeySet
	}
	session := newSessionPreamble(preamble, self.settings.Proof)
	if err := checkSessionPreamble(session); err != nil {
		return nil, fmt.Errorf("smtpproof: %w", err)
	}
	settings := &edgeSettings{
		proof:             self.settings.Proof,
		maxHeldBytes:      self.settings.MaxHeldBytes,
		maxServerBytes:    self.settings.MaxServerBytes,
		maxHandshakeBytes: self.settings.MaxHandshakeBytes,
	}
	edge := newEdgeSession(settings, session, preamble.MxHost, self.backend)
	edge.keySet = bytes.Clone(self.version)
	return edge, nil
}
