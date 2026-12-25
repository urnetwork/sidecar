// What a prover gains by a private value that isn't the honest one: nothing. Every witness bit tried is flipped alone,
// with everything the circuit works out after it following the lie, as a cheating prover's would, and some constraint
// must fail. Secrets, hints, products and the commitments' blinds are all witness bits. zk/f2's own tests take every
// position of each gadget; these take whole parts, which are too long for that.

package smtpproof

import (
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/zk/f2"
)

// The lies tried on each part in an ordinary run.
const testLiesPerPart = 32

// A lying evaluator that ends the circuit's run at the first constraint that fails.
type testLieEvaluator struct {
	*f2.Evaluator
}

type testLieRefused struct{}

func (self *testLieEvaluator) stop() {
	if self.Err() != nil {
		panic(testLieRefused{})
	}
}

func (self *testLieEvaluator) AssertProduct(a f2.Wire, b f2.Wire, c f2.Wire) {
	self.Evaluator.AssertProduct(a, b, c)
	self.stop()
}

func (self *testLieEvaluator) AssertZero(a f2.Wire) {
	self.Evaluator.AssertZero(a)
	self.stop()
}

func (self *testLieEvaluator) AssertGf8Product(a *[8]f2.Wire, b *[8]f2.Wire, c *[8]f2.Wire) {
	self.Evaluator.AssertGf8Product(a, b, c)
	self.stop()
}

// Whether the circuit refuses the witness with the Input numbered at flipped.
func testLieIsRefused(circuit *f2PartCircuit, witness *partWitness, at int) (refused bool) {
	defer func() {
		if stopped := recover(); stopped != nil {
			if _, ok := stopped.(testLieRefused); !ok {
				panic(stopped)
			}
			refused = true
		}
	}()
	circuit.define(&testLieEvaluator{Evaluator: f2.NewLyingEvaluator(at)}, witness)
	return false
}

// count positions of size, or all: the first and the last, and one from each of as many equal stretches between.
func testLiePositions(random *rand.Rand, size int, count int) []int {
	positions := []int{}
	if size <= count {
		for at := range size {
			positions = append(positions, at)
		}
		return positions
	}
	for i := range count {
		from, to := i*size/count, (i+1)*size/count
		positions = append(positions, from+random.IntN(to-from))
	}
	positions[0], positions[count-1] = 0, size-1
	return positions
}

// Every part of whole sends in each suite and mode, the two-record header block's among them. SMTPPROOF_LIES sets how
// many positions a part (MAIL-PROOF-TESTS A5: 4096), SMTPPROOF_REAL_PROOFS_LEGS the legs, as "tls13 aes,tls12 aes",
// and SMTPPROOF_REAL_PROOFS_PART="2/3" a share of the parts.
func TestPartCircuitsRefuseALieAnywhere(t *testing.T) {
	count := testLiesPerPart
	if named := os.Getenv("SMTPPROOF_LIES"); named != "" {
		var err error
		if count, err = strconv.Atoi(named); err != nil || count < 2 {
			t.Fatalf("SMTPPROOF_LIES %q", named)
		}
	}
	legs := os.Getenv("SMTPPROOF_REAL_PROOFS_LEGS")
	random := rand.New(rand.NewPCG(1224, 5))
	part, parts, lies := 0, 0, 0
	for _, leg := range testTlsLegs() {
		if legs != "" && !slices.Contains(strings.Split(legs, ","), leg.name) {
			continue
		}
		for _, one := range []struct {
			name    string
			capture *testCapturedParts
		}{{"bdat", testBdatCapture(t, leg)}, {"data", testDataCapture(t, leg)}, {"two header records", testTwoRecordHeaderCapture(t, leg)}} {
			for i, honest := range one.capture.statements {
				part += 1
				if !ExportProofPartTakes(t, part-1) {
					continue
				}
				statement, witness := testCloneProven(honest, one.capture.witnesses[i])
				circuit := newF2PartCircuit(statement)
				evaluator := f2.NewEvaluator()
				circuit.define(evaluator, witness)
				if err := evaluator.Err(); err != nil {
					t.Fatalf("%s, %s: %s: %v", leg.name, one.name, testFormat(statement), err)
				}
				positions := testLiePositions(random, evaluator.InputCount, count)
				for _, at := range positions {
					if !testLieIsRefused(circuit, witness, at) {
						t.Errorf("%s, %s: %s: a lie about witness bit %d of %d was accepted", leg.name, one.name, testFormat(statement), at, evaluator.InputCount)
					}
				}
				parts, lies = parts+1, lies+len(positions)
			}
		}
	}
	if parts == 0 {
		t.Fatal("no part was tried")
	}
	t.Logf("%d parts, %d lies, each refused unless named above", parts, lies)
}
