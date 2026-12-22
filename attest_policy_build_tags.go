//go:build !ios_extension && !sidecar_http

// The two files that let anyone work out a picker's tag again, as the owner signs them with the compute-policy key
// (DESIGN-COMPUTE §40.12, D-PICK-8): a release's projections and a measurement's results. sidecarctl's compute tags
// commands (server/sidecarctl/cmd_compute_tags.go) run these checks before and after the key signs.
package sidecar

import (
	"fmt"

	"golang.org/x/crypto/ssh"
)

// What a published file of the picker's holds.
type ComputePolicyTagFile string

const (
	// A release's projections.json: its prices, and what each combination is projected to do.
	ComputePolicyTagProjections ComputePolicyTagFile = "projections"
	// A bench release's results: the digest of each task, and what each run came to.
	ComputePolicyTagResults ComputePolicyTagFile = "results"
)

// Whether document may be signed as a file of this kind: its text held to the operator's registry as a policy's is,
// and its shape to what a reader takes.
func (self *ComputePolicyBuilder) CheckTagFile(kind ComputePolicyTagFile, document []byte) error {
	if err := self.CheckProductionPolicyText(document); err != nil {
		return err
	}
	var err error
	switch kind {
	case ComputePolicyTagProjections:
		_, err = parseProjections(document, self.settings.Attest)
	case ComputePolicyTagResults:
		_, err = ParseTagResults(document, self.settings.Attest)
	default:
		return computePolicyBuildError(errComputePolicyBuildFormat, "%q is no kind of published file", string(kind))
	}
	if err != nil {
		return fmt.Errorf("%w: %w: %w", ErrComputePolicyBuildRefused, errComputePolicyBuildFormat, err)
	}
	return nil
}

// Verifies document under its detached armored signature as a reader who pins the release key does now, and, where
// certificate is given, that this certificate's key signed it and no other.
func (self *ComputePolicyBuilder) VerifyTagFile(kind ComputePolicyTagFile, document []byte, signature []byte, certificate *ssh.Certificate) error {
	var err error
	switch kind {
	case ComputePolicyTagProjections:
		_, err = self.verifier.VerifyProjections(document, signature, self.clock.Now())
	case ComputePolicyTagResults:
		_, err = self.verifier.VerifyTagResults(document, signature, self.clock.Now())
	default:
		return computePolicyBuildError(errComputePolicyBuildFormat, "%q is no kind of published file", string(kind))
	}
	if err != nil || certificate == nil {
		return err
	}
	return computePolicySignedBy(signature, certificate)
}
