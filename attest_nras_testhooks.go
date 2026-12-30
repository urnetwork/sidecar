//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The NRAS verifier alone, for a test of a fake NRAS: what its answer earned, before the checks of the machine's topology
// and of what the CPU's report commits to (attest_verifier.go, attest_gpu_placement.go), which only a whole machine's
// evidence passes.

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

// Each GPU's claims as the verifier reads them from NRAS's answers for the evidence's GPUs and NVSwitches.
func (self *AttestNrasClient) VerifyGpusForTest(ctx context.Context, args *AttestGpuVerifyTestArgs) ([]*AttestGpuClaims, error) {
	verdict, err := self.verifyGpus(ctx, &attestGpuArgs{Evidence: args.Evidence, Count: len(args.Evidence.Items), Nonce: args.Nonce, Policy: args.Policy, Profile: args.Profile, Now: args.Now})
	if err != nil {
		return nil, err
	}
	return verdict.gpus, nil
}
