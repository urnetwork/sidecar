package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/urnetwork/sidecar/smtpproof"
)

// ur's prover needs nothing fetched: it names this release's one proof version from the start and is ready for a suite of
// each family, so a computer that is its member's only device sends its mail itself.
func TestTheDaemonsProverIsReadyWithNothingToFetch(t *testing.T) {
	prover := newSmtpProver()
	version := smtpproof.PartProofVersion()
	if keySet := prover.KeySet(); !bytes.Equal(keySet, version[:]) {
		t.Errorf("KeySet %x, want the proof version %x", keySet, version)
	}
	readiness, err := prover.PrepareKeys(context.Background())
	if err != nil || !readiness.Done || len(readiness.KeySets) != 1 {
		t.Fatalf("readiness %+v, %v", readiness, err)
	}
	if ready := readiness.KeySets[0]; !bytes.Equal(ready.Id, version[:]) || len(ready.ReadySuites) == 0 {
		t.Errorf("ready is %x for %d suites", ready.Id, len(ready.ReadySuites))
	}
}
