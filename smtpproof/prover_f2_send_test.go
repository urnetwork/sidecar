package smtpproof

import (
	"bytes"
	"context"
	"runtime"
	"testing"
	"time"
)

// The test edge's verifier under the new proof: each part's statement encoded and checked by
// VerifyPartStatement in this process, as the edge's check process does with the same call.
type testF2Verifier struct{}

func (testF2Verifier) verifyPart(ctx context.Context, statement *partStatement, proof []byte) error {
	encoded, err := encodePartStatement(statement)
	if err != nil {
		return err
	}
	return VerifyPartStatement(ctx, DefaultPartVerifySettings(), encoded, bytes.NewReader(proof))
}

func (testF2Verifier) hashCommitments() bool {
	return true
}

// The first whole proof of a real message (PROOF-V2.md 12.3c): a send of one message over each TLS leg,
// every part proven by the F2 prover through vole and verified at the edge, and the MX holds exactly the
// one transaction. Time and memory are logged for PROOF-V2.md.
func TestF2ProverSendsOneRealMessageThroughTheEdge(t *testing.T) {
	for _, leg := range testTlsLegs() {
		job := testJob("one line\r\n", "bob", "carol")
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		send := testRunSendWith(t, leg, testMxDefaults(), DefaultProverSettings(), job, newF2PartProver(nil), testF2Verifier{})
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		testExpectOneTransaction(t, leg, send, job)
		t.Logf("%s: the send proven and verified in %v, %d MiB allocated, heap peak at most %d MiB", leg.name, elapsed,
			(after.TotalAlloc-before.TotalAlloc)>>20, after.HeapSys>>20)
	}
}
