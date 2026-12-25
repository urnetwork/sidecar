package f2

import (
	"testing"
)

// A circuit under test: it builds its gates against the builder and asserts what it computes equals public
// values, so an honest run passes and any lie must fail some constraint.
type testCircuit func(builder Builder)

// Runs the circuit honestly and returns its counts; fails the test if a constraint fails.
func testHonest(t *testing.T, circuit testCircuit) *Evaluator {
	t.Helper()
	evaluator := NewEvaluator()
	circuit(evaluator)
	if err := evaluator.Err(); err != nil {
		t.Fatalf("an honest witness was refused: %v", err)
	}
	return evaluator
}

// Lies about witness bits one at a time, the first and last 16 and lieCount more spread evenly between,
// and expects each lie to be refused: a flipped AND output or hint fails its own constraint, and a flipped
// secret changes what the circuit compares with public values.
func testLiesRefused(t *testing.T, circuit testCircuit, lieCount int) {
	t.Helper()
	inputCount := testHonest(t, circuit).InputCount
	if inputCount == 0 {
		t.Fatal("the circuit has no witness bit to lie about")
	}
	stride := max(1, inputCount/lieCount)
	lies := 0
	for i := 0; i < inputCount; i++ {
		if i%stride != 0 && 16 <= i && i < inputCount-16 {
			continue
		}
		evaluator := NewLyingEvaluator(i)
		circuit(evaluator)
		if evaluator.Err() == nil {
			t.Fatalf("a lie about witness bit %d of %d was accepted", i, inputCount)
		}
		lies += 1
	}
	t.Logf("%d lies of %d witness bits refused", lies, inputCount)
}

// Deterministic octets for tests, so a failure reproduces: a fixed-seed generator is fine here.
func testOctets(seed uint64, count int) []byte {
	octets := make([]byte, count)
	state := seed*0x9e3779b97f4a7c15 + 1
	for i := range octets {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		octets[i] = byte(state >> 32)
	}
	return octets
}
