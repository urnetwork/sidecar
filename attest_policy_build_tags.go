//go:build !ios_extension && !sidecar_http

// The two files that let anyone work out a picker's tag again, as the owner signs them with the release keys
// (DESIGN-COMPUTE §40.12, D-PICK-8): a release's projections and a measurement's results. sidecarctl's compute tags
// commands (server/sidecarctl/cmd_compute_policy_sitting.go) run these checks before and after the keys sign.
package sidecar

import "fmt"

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

// Verifies document under its detached signature as a reader who pins the release keys does now, and that the owner's
// keys signed it: the build machine's sign policies and tickets alone.
func (self *ComputePolicyBuilder) VerifyTagFile(kind ComputePolicyTagFile, document []byte, signature []byte) error {
	now := self.clock.Now()
	var err error
	switch kind {
	case ComputePolicyTagProjections:
		_, err = self.verifier.VerifyProjections(document, signature, now)
	case ComputePolicyTagResults:
		_, err = self.verifier.VerifyTagResults(document, signature, now)
	default:
		return computePolicyBuildError(errComputePolicyBuildFormat, "%q is no kind of published file", string(kind))
	}
	if err != nil {
		return err
	}
	signer, err := self.verifier.verifySignature(document, signature, now)
	if err != nil {
		return err
	}
	if signer.Builder {
		return computePolicyBuildError(errComputePolicyBuildFormat, "the build machine's keys signed it, not the owner's")
	}
	return nil
}
