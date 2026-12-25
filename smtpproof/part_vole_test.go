package smtpproof

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/zk/vole"
)

// Every honest part of a real connection in each suite, proven and verified through vole from its
// statement's canonical bytes alone; a proof under another statement, a proof one octet off, cut short or
// trailing an octet, and a statement that does not decode are refused.
func TestPartProofsVerifyFromTheStatementBytes(t *testing.T) {
	ctx := context.Background()
	settings := DefaultPartVerifySettings()
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		var proofs [][]byte
		var statements [][]byte
		for i, statement := range capture.statements {
			hashedStatement, hashedWitness := testCloneProven(statement, capture.witnesses[i])
			hashedStatement.session.sendId = []byte("synthetic-id")
			var proof bytes.Buffer
			proveStart := time.Now()
			encoded, err := provePartF2(ctx, vole.DefaultProveSettings(), hashedStatement, hashedWitness, &proof)
			if err != nil {
				t.Fatalf("%s: %s: %v", leg.name, testFormat(statement), err)
			}
			proveTime := time.Since(proveStart)
			witnessBits, constraints, proofBytes, err := partCost(ctx, settings, encoded)
			if err != nil {
				t.Fatalf("%s: %s: %v", leg.name, testFormat(statement), err)
			}
			if int64(proof.Len()) != proofBytes {
				t.Errorf("%s: %s: a proof of %d octets, partCost says %d", leg.name, testFormat(statement), proof.Len(), proofBytes)
			}
			t.Logf("%s: %s: %d witness bits, %d constraints, %d proof octets", leg.name, testFormat(statement), witnessBits, constraints, proofBytes)
			verifyStart := time.Now()
			if err := VerifyPartStatement(ctx, settings, encoded, bytes.NewReader(proof.Bytes())); err != nil {
				t.Errorf("%s: %s: the honest proof: %v", leg.name, testFormat(statement), err)
			}
			verifyTime := time.Since(verifyStart)
			// wall time on whatever load the machine has; section 7 reads them
			t.Logf("%s: %s: proven in %v, the honest proof verified in %v", leg.name, testFormat(statement), proveTime, verifyTime)
			// the head's counts past the verifier's limit: not checked, whoever is at fault
			tight := DefaultPartVerifySettings()
			tight.Vole.WitnessBitMaxCount = witnessBits - 1
			if err := VerifyPartStatement(ctx, tight, encoded, bytes.NewReader(proof.Bytes())); !errors.Is(err, vole.ErrTooLarge) {
				t.Errorf("%s: %s: the honest proof one bit past the limit: %v", leg.name, testFormat(statement), err)
			}
			proofs = append(proofs, proof.Bytes())
			statements = append(statements, encoded)
		}
		for i, encoded := range statements {
			proof := proofs[i]
			flipped := bytes.Clone(proof)
			flipped[len(flipped)/2] ^= 1
			if err := VerifyPartStatement(ctx, settings, encoded, bytes.NewReader(flipped)); err == nil {
				t.Errorf("%s: part %d: a proof one bit off: accepted", leg.name, i)
			}
			if err := VerifyPartStatement(ctx, settings, encoded, bytes.NewReader(proof[:len(proof)-1])); !errors.Is(err, vole.ErrMalformed) {
				t.Errorf("%s: part %d: a proof one octet short: %v", leg.name, i, err)
			}
			if err := VerifyPartStatement(ctx, settings, encoded, bytes.NewReader(append(bytes.Clone(proof), 0))); !errors.Is(err, vole.ErrMalformed) {
				t.Errorf("%s: part %d: an octet past the proof: %v", leg.name, i, err)
			}
			// the same bytes under another statement: another send_id
			other, err := decodePartStatement(settings.Proof, encoded)
			if err != nil {
				t.Fatal(err)
			}
			other.session.sendId = []byte("another-id-1")
			otherEncoded, err := encodePartStatement(other)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyPartStatement(ctx, settings, otherEncoded, bytes.NewReader(proof)); !errors.Is(err, vole.ErrRefused) {
				t.Errorf("%s: part %d: the proof under another send_id: %v", leg.name, i, err)
			}
			if err := VerifyPartStatement(ctx, settings, encoded[:len(encoded)-1], bytes.NewReader(proof)); !errors.Is(err, ErrPartStatement) {
				t.Errorf("%s: part %d: a statement cut short: %v", leg.name, i, err)
			}
		}
	}
}

// partCost stops at the settings' witness bit limit with vole.ErrTooLarge, and with ctx's error once ctx
// has ended; neither counts against the sender. Its time and allocation for each part are logged.
func TestPartCostStopsAtTheLimitAndAtCtx(t *testing.T) {
	for _, leg := range testTlsLegs() {
		capture := testBdatCapture(t, leg)
		for i, statement := range capture.statements {
			hashedStatement, _ := testCloneProven(statement, capture.witnesses[i])
			hashedStatement.session.sendId = []byte("synthetic-id")
			encoded, err := encodePartStatement(hashedStatement)
			if err != nil {
				t.Fatal(err)
			}
			settings := DefaultPartVerifySettings()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			witnessBits, _, _, err := partCost(context.Background(), settings, encoded)
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			if err != nil {
				t.Fatalf("%s: %s: %v", leg.name, testFormat(statement), err)
			}
			t.Logf("%s: %s: partCost %d witness bits in %v, %d octets allocated", leg.name, testFormat(statement), witnessBits, elapsed, after.TotalAlloc-before.TotalAlloc)

			settings.Vole.WitnessBitMaxCount = witnessBits - 1
			if _, _, _, err := partCost(context.Background(), settings, encoded); !errors.Is(err, vole.ErrTooLarge) {
				t.Errorf("%s: %s: one bit past the limit: %v", leg.name, testFormat(statement), err)
			}
			if 1<<16 < witnessBits {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				if _, _, _, err := partCost(ctx, DefaultPartVerifySettings(), encoded); !errors.Is(err, context.Canceled) {
					t.Errorf("%s: %s: after ctx ended: %v", leg.name, testFormat(statement), err)
				}
			}
		}
	}
}
