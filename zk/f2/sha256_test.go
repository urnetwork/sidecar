package f2

import (
	"crypto/sha256"
	"testing"
)

// Parity with crypto/sha256 over private and public messages of every length that changes the padding's
// block count, and over messages part public and part private.
func TestSha256MatchesCryptoSha256(t *testing.T) {
	for length := range 200 {
		message := testOctets(uint64(length), length)
		want := sha256.Sum256(message)
		for _, kind := range []string{"private", "public", "mixed"} {
			evaluator := NewEvaluator()
			var octets []Octet
			switch kind {
			case "private":
				octets = InputOctets(evaluator, message)
			case "public":
				octets = PublicOctets(message)
			default:
				octets = append(PublicOctets(message[:length/2]), InputOctets(evaluator, message[length/2:])...)
			}
			got := OctetValues(Sha256(evaluator, octets))
			if string(got) != string(want[:]) {
				t.Fatalf("%s message of %d octets: %x, want %x", kind, length, got, want)
			}
			if err := evaluator.Err(); err != nil {
				t.Fatalf("%s message of %d octets: %v", kind, length, err)
			}
			if kind == "public" && evaluator.InputCount != 0 {
				t.Fatalf("a public message of %d octets cost %d witness bits", length, evaluator.InputCount)
			}
		}
	}
}

// A compression of private state and block: no more than the prototype's 22,696 witness bits, which public
// round constants lower a little.
func TestSha256CompressionCost(t *testing.T) {
	evaluator := NewEvaluator()
	var state Sha256State
	for i := range state {
		var wires [32]Wire
		for bit := range wires {
			wires[bit] = evaluator.Input(uint64(sha256InitialValues[i]>>bit) & 1)
		}
		state[i] = PrivateWord(wires)
	}
	block := InputOctets(evaluator, testOctets(1, Sha256BlockBytes))
	before := evaluator.InputCount
	Sha256Compress(evaluator, state, block)
	cost := evaluator.InputCount - before
	t.Logf("SHA-256 compression, private state and block: %d witness bits, %d constraints", cost, evaluator.ConstraintCount())
	if 22696 < cost || cost < 22000 {
		t.Fatalf("a private compression cost %d witness bits, outside 22,000 to 22,696", cost)
	}

	// a public block: the message schedule is free
	evaluator = NewEvaluator()
	for i := range state {
		var wires [32]Wire
		for bit := range wires {
			wires[bit] = evaluator.Input(uint64(sha256InitialValues[i]>>bit) & 1)
		}
		state[i] = PrivateWord(wires)
	}
	before = evaluator.InputCount
	Sha256Compress(evaluator, state, PublicOctets(testOctets(2, Sha256BlockBytes)))
	publicBlockCost := evaluator.InputCount - before
	t.Logf("SHA-256 compression, private state and public block: %d witness bits", publicBlockCost)
	if cost-4000 < publicBlockCost {
		t.Fatalf("a public block's schedule was not folded: %d witness bits against %d", publicBlockCost, cost)
	}
}

// Lies about witness bits of a private two-block message's hash are refused: the message's own bits
// change the digest, and every carry and product fails its constraint.
func TestSha256RefusesLies(t *testing.T) {
	message := testOctets(3, 70)
	want := sha256.Sum256(message)
	testLiesRefused(t, func(builder Builder) {
		AssertOctetsEqual(builder, Sha256(builder, InputOctets(builder, message)), want[:])
	}, 300)
}

// A digest compared with another public value is refused.
func TestSha256RefusesAnotherDigest(t *testing.T) {
	message := testOctets(4, 40)
	want := sha256.Sum256(message)
	want[31] ^= 1
	evaluator := NewEvaluator()
	AssertOctetsEqual(evaluator, Sha256(evaluator, InputOctets(evaluator, message)), want[:])
	if evaluator.Err() == nil {
		t.Fatal("a digest one bit off was accepted")
	}
}
