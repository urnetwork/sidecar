// The values a forger chooses freely. A proof's private wires are the prover's own: nothing but the
// circuit's constraints makes a bit a bit, and nothing but them makes the prover's solver answer its
// hints honestly. The breaks of mutate_test.go change octets, so every wire they give still holds a bit;
// here the wires themselves hold what no octet gives, and the hints lie.

package smtpproof

import (
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
)

// One part of an honest DATA send on a small shape of its kind, with its circuit and its assignment.
type testPrivatePart struct {
	name     string
	shape    *partShape
	compiled constraint.ConstraintSystem
	assign   func() *partCircuit
}

// Every kind of part over ChaCha20, and what differs under AES and under TLS 1.2: the cipher, the key
// part's derivation and the server's records.
func testPrivateParts(t *testing.T) []*testPrivatePart {
	t.Helper()
	testNeedCircuits(t)
	system := &testProofSystem{}
	parts := []*testPrivatePart{}
	for _, leg := range testTlsLegs() {
		settings := DefaultProverSettings()
		settings.ForceData = true
		settings.testDataRecordByteCount = 12
		capture := testCapture(t, leg, testMxDefaults(), settings, testJob("one line\r\nanother line\r\nand a third\r\n", "bob", "carol"))
		seen := map[partShape]bool{}
		for i, statement := range capture.statements {
			chacha := leg.suites[0] == tlsSuiteChacha20Poly1305Sha256
			tls12 := statement.session.version == tlsVersion12
			if !chacha && !(statement.index == 2 || (tls12 && statement.index == 1)) {
				continue
			}
			shape, err := system.shapeFor(statement)
			if err != nil {
				t.Fatalf("%s: part %d: %v", leg.name, statement.index, err)
			}
			if seen[*shape] {
				continue
			}
			seen[*shape] = true
			witness := capture.witnesses[i]
			parts = append(parts, &testPrivatePart{
				name:     fmt.Sprintf("%s, part %d on %s", leg.name, statement.index, partShapeName(shape)),
				shape:    shape,
				compiled: testCompileShape(t, shape),
				assign:   func() *partCircuit { return testPartAssignment(t, shape, statement, witness) },
			})
		}
	}
	return parts
}

// An assignment's private wires by the field that holds them.
func testPrivateWires(circuit *partCircuit) map[string][]*frontend.Variable {
	wires := map[string][]*frontend.Variable{}
	add := func(name string, values []frontend.Variable) {
		for i := range values {
			wires[name] = append(wires[name], &values[i])
		}
	}
	add("HandshakeSecret", circuit.HandshakeSecret)
	add("MasterSecret", circuit.MasterSecret)
	add("ClientKey", circuit.ClientKey)
	add("ClientIv", circuit.ClientIv)
	add("ServerKey", circuit.ServerKey)
	add("ServerIv", circuit.ServerIv)
	add("KeyBlind", circuit.KeyBlind)
	add("CarryInState", circuit.CarryInState)
	add("CarryInBlind", circuit.CarryInBlind)
	add("CarryOutBlind", circuit.CarryOutBlind)
	if circuit.Head != nil {
		add("FromAngle", circuit.Head.FromAngle)
		add("FromAt", circuit.Head.FromAt)
	}
	for _, block := range circuit.Server {
		wires["Ticket"] = append(wires["Ticket"], &block.Ticket)
	}
	return wires
}

// The private wires no constraint holds to 0 and 1: a constraint does whose only wires are the constant and
// this one, and which 0 and 1 satisfy and 2 does not. By their place after the public ones.
func testWiresThatMayBeNoBit(t *testing.T, compiled constraint.ConstraintSystem) []int {
	t.Helper()
	system, ok := compiled.(*cs.R1CS)
	if !ok {
		t.Fatalf("%T is no R1CS over BN254", compiled)
	}
	first := uint32(compiled.GetNbPublicVariables())
	end := first + uint32(compiled.GetNbSecretVariables())
	bits := map[uint32]bool{}
	for _, r1c := range system.GetR1Cs() {
		wire := uint32(0)
		alone := true
		for _, expression := range []constraint.LinearExpression{r1c.L, r1c.R, r1c.O} {
			for _, term := range expression {
				if term.VID == 0 {
					continue
				}
				alone = alone && (wire == 0 || wire == term.VID)
				wire = term.VID
			}
		}
		if !alone || wire < first || end <= wire || bits[wire] {
			continue
		}
		holds := func(value uint64) bool {
			sides := [3]fr.Element{}
			for i, expression := range []constraint.LinearExpression{r1c.L, r1c.R, r1c.O} {
				for _, term := range expression {
					factor := system.Coefficients[term.CID]
					if term.VID != 0 {
						var held fr.Element
						held.SetUint64(value)
						factor.Mul(&factor, &held)
					}
					sides[i].Add(&sides[i], &factor)
				}
			}
			sides[0].Mul(&sides[0], &sides[1])
			return sides[0].Equal(&sides[2])
		}
		bits[wire] = holds(0) && holds(1) && !holds(2)
	}
	unheld := []int{}
	for wire := first; wire < end; wire += 1 {
		if !bits[wire] {
			unheld = append(unheld, int(wire-first))
		}
	}
	return unheld
}

func TestEveryPrivateWireIsHeldToABit(t *testing.T) {
	t.Parallel()
	for _, part := range testPrivateParts(t) {
		if unheld := testWiresThatMayBeNoBit(t, part.compiled); len(unheld) != 0 {
			t.Errorf("%s: %d of %d private wires may hold no bit, the first at %d", part.name, len(unheld), part.compiled.GetNbSecretVariables(), unheld[0])
		}
		counted := 0
		for _, wires := range testPrivateWires(part.assign()) {
			counted += len(wires)
		}
		if counted != part.compiled.GetNbSecretVariables() {
			t.Errorf("%s: %d private wires here and %d in the circuit", part.name, counted, part.compiled.GetNbSecretVariables())
		}
	}
}

// A witness whose private wires hold no bit, or another bit than the honest one, satisfies no circuit: one
// wire of each field at a time, the first, the middle one and the last.
func TestNoPrivateWireTakesAnotherValue(t *testing.T) {
	t.Parallel()
	minusOne := new(big.Int).Sub(ecc.BN254.ScalarField(), big.NewInt(1))
	for _, part := range testPrivateParts(t) {
		if err := testSolved(t, part.compiled, part.assign()); err != nil {
			t.Errorf("%s: an honest part is refused: %v", part.name, err)
			continue
		}
		tried := 0
		for name, wires := range testPrivateWires(part.assign()) {
			if len(wires) == 0 {
				continue
			}
			for i, position := range []int{0, len(wires) / 2, len(wires) - 1} {
				circuit := part.assign()
				wire := testPrivateWires(circuit)[name][position]
				value := []frontend.Variable{2, minusOne, testOtherBit(t, *wire)}[i]
				if name == "Ticket" && i == 2 {
					// the first block, which every shape uses: a block without a record holds nothing to claim
					wire = testPrivateWires(circuit)[name][0]
					value = testOtherBit(t, *wire)
				}
				*wire = value
				tried += 1
				if testSolved(t, part.compiled, circuit) == nil {
					t.Errorf("%s: %s wire %d holds %v and the circuit is satisfied", part.name, name, position, value)
				}
			}
		}
		if tried == 0 {
			t.Errorf("%s: no private wire was tried", part.name)
		}
	}
}

func testOtherBit(t *testing.T, value frontend.Variable) frontend.Variable {
	t.Helper()
	switch fmt.Sprint(value) {
	case "0":
		return 1
	case "1":
		return 0
	}
	t.Fatalf("an honest private wire holds %v", value)
	return nil
}

// One lie a prover's solver can tell in place of a hint's answer. It returns false where the answer leaves
// no room for it.
type testHintLie struct {
	hint string
	name string
	tell func(field *big.Int, inputs []*big.Int, outputs []*big.Int) bool
}

func testHintLies() []*testHintLie {
	half := func(field *big.Int) *big.Int { return new(big.Int).ModInverse(big.NewInt(2), field) }
	return []*testHintLie{
		{hint: "identity", name: "another value", tell: func(field *big.Int, inputs []*big.Int, outputs []*big.Int) bool {
			outputs[0].Mod(outputs[0].Add(outputs[0], big.NewInt(1)), field)
			return true
		}},
		{hint: "high bits", name: "another bit, so the parity is no bit", tell: func(field *big.Int, inputs []*big.Int, outputs []*big.Int) bool {
			outputs[0].Xor(outputs[0], big.NewInt(1))
			return true
		}},
		{hint: "high bits", name: "no bit, so the parity is the other bit", tell: func(field *big.Int, inputs []*big.Int, outputs []*big.Int) bool {
			// parity = sum - 2 high - ..: half more in high takes one from it, half less adds one
			change := half(field)
			if inputs[0].Bit(0) == 0 {
				change.Neg(change)
			}
			outputs[0].Mod(outputs[0].Add(outputs[0], change), field)
			return true
		}},
		{hint: "bits of a value", name: "another bit", tell: func(field *big.Int, inputs []*big.Int, outputs []*big.Int) bool {
			outputs[0].Xor(outputs[0], big.NewInt(1))
			return true
		}},
		{hint: "bits of a value", name: "two wires that are no bits and give the same value", tell: func(field *big.Int, inputs []*big.Int, outputs []*big.Int) bool {
			if len(outputs) < 2 {
				return false
			}
			outputs[0].Add(outputs[0], big.NewInt(2))
			outputs[1].Mod(outputs[1].Sub(outputs[1], big.NewInt(1)), field)
			return true
		}},
	}
}

// The hints a circuit's solver asks, by the names above. gnark's own, the bits of a value, has an id made of
// its function's name.
func testHintIds(t *testing.T) map[string]solver.HintID {
	t.Helper()
	ids := map[string]solver.HintID{"identity": hintIdIdentity, "high bits": hintIdHighBits}
	for _, hint := range solver.GetRegisteredHints() {
		if strings.HasSuffix(solver.GetHintName(hint), "bits.nBits") {
			ids["bits of a value"] = solver.GetHintID(hint)
		}
	}
	if len(ids) != 3 {
		t.Fatal("gnark's hint for the bits of a value isn't registered under that name")
	}
	return ids
}

// The honest answer to each hint, which a lie starts from.
func testHonestHint(t *testing.T, name string) solver.Hint {
	t.Helper()
	switch name {
	case "identity":
		return hintIdentity
	case "high bits":
		return hintHighBits
	}
	id := testHintIds(t)[name]
	for _, hint := range solver.GetRegisteredHints() {
		if solver.GetHintID(hint) == id {
			return hint
		}
	}
	t.Fatalf("no hint %s", name)
	return nil
}

// A solver that lies once, at the first, a middle or the last answer of a hint, satisfies no circuit, and one
// that lies at every answer satisfies none either.
func TestNoLyingHintSatisfiesACircuit(t *testing.T) {
	t.Parallel()
	ids := testHintIds(t)
	told := map[string]int{}
	for _, part := range testPrivateParts(t) {
		witness, err := frontend.NewWitness(part.assign(), ecc.BN254.ScalarField())
		if err != nil {
			t.Fatal(err)
		}
		// solves with one hint's answers changed by tell from the asked-th on, or at it alone, and says how often
		// the hint was asked and how many lies were told
		solve := func(name string, tell func(field *big.Int, inputs []*big.Int, outputs []*big.Int) bool, at int64) (int64, int64, error) {
			honest := testHonestHint(t, name)
			var asked, lies atomic.Int64
			err := part.compiled.IsSolved(witness, solver.OverrideHint(ids[name], func(field *big.Int, inputs []*big.Int, outputs []*big.Int) error {
				number := asked.Add(1)
				if err := honest(field, inputs, outputs); err != nil {
					return err
				}
				if tell != nil && (at == 0 || number == at) && tell(field, inputs, outputs) {
					lies.Add(1)
				}
				return nil
			}))
			return asked.Load(), lies.Load(), err
		}
		counts := map[string]int64{}
		for name := range ids {
			count, _, err := solve(name, nil, 0)
			if err != nil {
				t.Fatalf("%s: an honest solver is refused: %v", part.name, err)
			}
			counts[name] = count
		}
		for _, lie := range testHintLies() {
			count := counts[lie.hint]
			if count == 0 {
				continue
			}
			for _, at := range []int64{0, 1, count/2 + 1, count} {
				_, lies, err := solve(lie.hint, lie.tell, min(at, count))
				if lies == 0 {
					// the answer asked for there is one wire, which leaves no room for this lie
					continue
				}
				told[lie.hint+": "+lie.name] += 1
				if err == nil {
					t.Errorf("%s: %s, answered with %s at %d of %d, and the circuit is satisfied", part.name, lie.hint, lie.name, at, count)
				}
			}
		}
	}
	for _, lie := range testHintLies() {
		if told[lie.hint+": "+lie.name] == 0 {
			t.Errorf("%s: %s was never told", lie.hint, lie.name)
		}
	}
}
