//go:build js && !ios_extension && !sidecar_http

// The js legs run the same CPU evidence checks as the native legs (QD-1526).

package sidecar

import (
	"context"
	"testing"
)

// Each verifier reaches its evidence-format check on js when given malformed evidence.
func TestTeeVerifiersRefuseMalformedEvidenceOnJs(t *testing.T) {
	ctx := context.Background()
	policy := &ComputePolicy{}
	provider := &ComputePolicyProvider{
		Cpus: []string{ComputePolicyCpuTdx, ComputePolicyCpuSnp},
		Profiles: []*ComputePolicyProfile{
			{Cpu: ComputePolicyCpuTdx},
			{Cpu: ComputePolicyCpuSnp},
		},
	}
	collateral, err := NewAttestCollateralClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	tdxClaims, err := attestVerifyTdx(ctx, &attestTdxArgs{
		Quote:      []byte("a quote"),
		Policy:     policy,
		Provider:   provider,
		Collateral: collateral,
	})
	if tdxClaims != nil || AttestTeeCheckOf(err) != AttestTeeCheckFormat {
		t.Fatalf("malformed TDX quote yielded claims %t and error %v", tdxClaims != nil, err)
	}
	snpClaims, err := attestVerifySnp(ctx, &attestSnpArgs{
		Report:     []byte("a report"),
		Policy:     policy,
		Provider:   provider,
		Collateral: collateral,
	})
	if snpClaims != nil || AttestTeeCheckOf(err) != AttestTeeCheckFormat {
		t.Fatalf("malformed SEV-SNP report yielded claims %t and error %v", snpClaims != nil, err)
	}
}
