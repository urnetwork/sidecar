//go:build js && !ios_extension && !sidecar_http

// §5.3's CPU verifiers on the js legs, ur.io's page Worker's among them (DESIGN-COMPUTE §6.5, CO-48): the vendored
// go-tdx-guest's verify and go-sev-guest log through github.com/google/logger, whose v1.1.1, the version both require,
// builds no js target, so neither verifier links here. Each quote and report is refused unverifiable, so nothing passes
// on a leg that cannot check it (R-ATTEST-4), and the page Worker's TEE path waits on a logger that builds for js or a
// pin of the libraries that drops it.

package sidecar

import (
	"context"
)

// Refuses every quote: this leg links no TDX verifier.
func attestVerifyTdx(ctx context.Context, args *attestTdxArgs) (*AttestTdxClaims, error) {
	return nil, attestTeeRefusal(ComputePolicyCpuTdx, AttestTeeCheckUnverifiable, "this leg links no TDX verifier")
}

// Refuses every report: this leg links no SEV-SNP verifier.
func attestVerifySnp(ctx context.Context, args *attestSnpArgs) (*AttestSnpClaims, error) {
	return nil, attestTeeRefusal(ComputePolicyCpuSnp, AttestTeeCheckUnverifiable, "this leg links no SEV-SNP verifier")
}
