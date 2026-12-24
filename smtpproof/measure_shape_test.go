package smtpproof

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"testing"
	"time"
)

// What one production circuit costs a prover computer, in a process of its own so that its peak memory is the
// circuit's: the keys loaded as a prover host loads them, then three proofs one after another of an honest part.
// SMTPPROOF_REAL_PROOFS names a throwaway key set (throwaway_keys_test.go) and SMTPPROOF_MEASURE_SHAPE the
// circuit. The one line of JSON it logs is a row of a report's table, so a changed circuit is measured by the
// same command.
func TestMeasureAShape(t *testing.T) {
	name := os.Getenv("SMTPPROOF_MEASURE_SHAPE")
	if name == "" || !testProofs().production() {
		t.Skip("set SMTPPROOF_REAL_PROOFS to a throwaway key set and SMTPPROOF_MEASURE_SHAPE to a circuit's name")
	}
	statement, witness, shape := testPartOfShape(t, name)
	runtime.GC()
	before := testPeakResidentBytes(t)
	started := time.Now()
	keys, err := testProofs().keysFor(shape)
	if err != nil {
		t.Fatal(err)
	}
	loadSeconds := time.Since(started).Seconds()
	runtime.GC()
	loaded := testPeakResidentBytes(t)
	proveSeconds, cpuSeconds := []float64{}, []float64{}
	var encoded []byte
	for range 3 {
		cpuStart := testCpuTime(t)
		started := time.Now()
		if encoded, err = proveWithKeys(keys, shape, statement, witness); err != nil {
			t.Fatal(err)
		}
		proveSeconds = append(proveSeconds, time.Since(started).Seconds())
		cpuSeconds = append(cpuSeconds, (testCpuTime(t) - cpuStart).Seconds())
		// a prover host collects after each proof
		runtime.GC()
	}
	peak := testPeakResidentBytes(t)
	started = time.Now()
	if err := testProofs().verifyPart(context.Background(), statement, encoded); err != nil {
		t.Fatal(err)
	}
	row, err := json.Marshal(map[string]any{
		"shape": name, "constraints": keys.compiled.GetNbConstraints(), "public_inputs": keys.compiled.GetNbPublicVariables(),
		"load_seconds": loadSeconds, "prove_seconds": proveSeconds, "cpu_seconds": cpuSeconds, "verify_seconds": time.Since(started).Seconds(),
		"process_mib": before >> 20, "loaded_peak_mib": loaded >> 20, "proving_peak_mib": peak >> 20, "proof_bytes": len(encoded),
		"threads": runtime.GOMAXPROCS(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("shape-cost: %s", row)
}

// An honest part that the edge would pick the named circuit for, from the fixed connections.
func testPartOfShape(t *testing.T, name string) (*partStatement, *partWitness, *partShape) {
	t.Helper()
	for _, connection := range testVectorConnections() {
		statements, witnesses := testReplayStatements(t, connection.capture(t))
		for i, statement := range statements {
			shape, err := partShapeFor(DefaultProofSettings(), statement)
			if err != nil {
				t.Fatal(err)
			}
			if partShapeName(shape) == name {
				return statement, witnesses[i], shape
			}
		}
	}
	t.Fatalf("no part of the fixed connections takes circuit %q", name)
	return nil, nil, nil
}

// Every production circuit has a part to measure it with.
func TestEveryShapeHasAPartToMeasure(t *testing.T) {
	for _, entry := range DefaultProofSettings().Shapes {
		testPartOfShape(t, entry.Name())
	}
}
