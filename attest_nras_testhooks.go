//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The NRAS verifier alone, for a test of a fake NRAS. A remote provider's evidence never passes on its GPUs' word: the
// verifier's placement check refuses a CPU report that commits to none of theirs (attest_gpu_placement.go), so only this
// seam can show what NRAS's answer earned.

package sidecar

import (
	"context"
	"time"
)

// What VerifyGpusForTest checks one machine's GPUs against.
type AttestGpuVerifyTestArgs struct {
	Evidence *AttestGpuEvidence
	// The nonce the GPUs' reports answer.
	Nonce []byte
	// The policy whose roots line pins NRAS and which revokes serials.
	Policy *ComputePolicy
	// The profile naming the GPUs' model and count.
	Profile *ComputePolicyProfile
	Now     time.Time
}

// Each GPU's claims as the verifier reads them from NRAS's answer, before any placement check.
func (self *AttestNrasClient) VerifyGpusForTest(ctx context.Context, args *AttestGpuVerifyTestArgs) ([]*AttestGpuClaims, error) {
	claims, _, err := self.verifyGpus(ctx, &attestGpuArgs{Evidence: args.Evidence, Nonce: args.Nonce, Policy: args.Policy, Profile: args.Profile, Now: args.Now})
	return claims, err
}
