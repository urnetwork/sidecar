// The one proof version a build proves and verifies, in place of a key set (PROOF-V2.md section 2).

package smtpproof

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A prover names its own proof version and has nothing to fetch or prepare; a job that names another ends before an octet
// goes out, and a verifier answers a preamble that names another KEYS.
func TestAnotherProofVersionIsRefusedBeforeAnOctetGoesOut(t *testing.T) {
	version := PartProofVersion()
	prover := NewProverF2(DefaultProverSettings(), nil)
	if keySet := prover.KeySet(); !bytes.Equal(keySet, version[:]) {
		t.Errorf("the prover names %x, not this build's proof version", keySet)
	}
	readiness, err := prover.PrepareKeys(context.Background())
	if err != nil || !readiness.Done || len(readiness.KeySets) != 1 || !bytes.Equal(readiness.KeySets[0].Id, version[:]) ||
		!slices.Equal(readiness.KeySets[0].ReadySuites, defaultTlsSuiteOrder()) {
		t.Errorf("PrepareKeys %+v, %v", readiness, err)
	}
	other := bytes.Repeat([]byte{5}, sha256.Size)
	for _, keySet := range [][]byte{other, version[:len(version)-1], append(bytes.Clone(version[:]), 0)} {
		job := testJob("body\r\n", "bob")
		job.KeySet = keySet
		client, server := net.Pipe()
		written := make(chan int, 1)
		go func() {
			buffer := make([]byte, 1)
			n, _ := server.Read(buffer)
			written <- n
		}()
		if _, err := prover.SendSmtp(context.Background(), client, job, nil); !errors.Is(err, sidecar.ErrSmtpProofKeySet) {
			t.Errorf("a job naming %x: %v", keySet, err)
		}
		client.Close()
		if n := <-written; n != 0 {
			t.Error("a refused job wrote to the MX")
		}
		server.Close()
	}

	if _, err := NewPartVerifier(DefaultVerifierSettings(), nil); err == nil {
		t.Error("a verifier with no check was made")
	}
	verifier, err := NewPartVerifier(DefaultVerifierSettings(), func(ctx context.Context, statement []byte, proof []byte) error {
		return errors.New("a preamble asks for no check")
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		keySet []byte
		holds  bool
	}{
		{keySet: version[:], holds: true}, {keySet: nil}, {keySet: other}, {keySet: version[:len(version)-1]},
	} {
		if holds := verifier.HoldsKeySet(c.keySet); holds != c.holds {
			t.Errorf("a verifier holds %x: %t", c.keySet, holds)
		}
		preamble := *testJob("body\r\n", "bob").Preamble
		preamble.MxHost = testMxHost
		preamble.ProofKeySet = c.keySet
		if _, err := verifier.NewSmtpProofSession(&preamble); errors.Is(err, sidecar.ErrSmtpProofKeySet) == c.holds || c.holds && err != nil {
			t.Errorf("a session under %x: %v", c.keySet, err)
		}
	}
}
