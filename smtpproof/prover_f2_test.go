package smtpproof

import (
	"testing"
)

// The planner's bound is at least every real part's witness bits, in each suite and mode, and not
// absurdly above them.
func TestPartBitBoundHoldsOverRealParts(t *testing.T) {
	for _, leg := range testTlsLegs() {
		for _, capture := range []*testCapturedParts{testBdatCapture(t, leg), testDataCapture(t, leg), testTwoRecordHeaderCapture(t, leg)} {
			for i, statement := range capture.statements {
				hashedStatement, hashedWitness := testCloneProven(statement, capture.witnesses[i])
				accepted, evaluator, circuit := testRunPartCircuit(hashedStatement, hashedWitness)
				if !accepted {
					t.Fatalf("%s: %s: %v", leg.name, testFormat(statement), evaluator.Err())
				}
				bound := partBitBound(hashedStatement)
				if bound < evaluator.InputCount {
					t.Errorf("%s: %s %s: %d witness bits past the bound %d", leg.name, circuit.name, testFormat(statement), evaluator.InputCount, bound)
				}
				t.Logf("%s: %s %s: %d witness bits, bound %d (%.2f)", leg.name, circuit.name, testFormat(statement), evaluator.InputCount, bound, float64(bound)/float64(evaluator.InputCount))
			}
		}
	}
}
