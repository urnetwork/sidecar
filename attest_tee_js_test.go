//go:build js && !ios_extension && !sidecar_http

// The js legs' stand-ins for §5.3's CPU verifiers refuse every quote and report as unverifiable (ATTEST-M14-01,
// ATTEST-M14-02).

package sidecar

import (
	"context"
	"testing"
)

// A quote and a report, whatever they hold, are refused unverifiable on js.
func TestTeeVerifiersRefuseUnverifiableOnJs(t *testing.T) {
	_, err := attestVerifyTdx(context.Background(), &attestTdxArgs{Quote: []byte("a quote")})
	if AttestTeeCheckOf(err) != AttestTeeCheckUnverifiable {
		t.Fatalf("a TDX quote on js: %v", err)
	}
	_, err = attestVerifySnp(context.Background(), &attestSnpArgs{Report: []byte("a report")})
	if AttestTeeCheckOf(err) != AttestTeeCheckUnverifiable {
		t.Fatalf("an SEV-SNP report on js: %v", err)
	}
}
