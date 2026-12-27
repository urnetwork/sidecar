package gkmservice

// §22.4's CROSSSLOT lint on gkm (KEYS-M2-17), which keeps no Redis family of its own: every Redis call its source
// comes to make names keys under one hash tag, so a multi-key call across two groups, or a key outside its tag, fails
// here as it would on 3 masters.

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/crossslot"
)

func TestGkmRedisCallsPassTheCrossslotLint(t *testing.T) {
	findings, err := crossslot.Check(".", ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		t.Errorf("CROSSSLOT: %s", finding)
	}
}
