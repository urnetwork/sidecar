//go:build js && !ios_extension && !sidecar_http

// The js legs' stand-in for §5.3's TDX verifier refuses every quote as unverifiable (ATTEST-M14-01).

package sidecar

import (
	"context"
	"testing"
)

// A quote, whatever it holds, is refused unverifiable on js.
func TestTeeVerifiersRefuseUnverifiableOnJs(t *testing.T) {
	_, err := attestVerifyTdx(context.Background(), &attestTdxArgs{Quote: []byte("a quote")})
	if AttestTeeCheckOf(err) != AttestTeeCheckUnverifiable {
		t.Fatalf("a TDX quote on js: %v", err)
	}
}
