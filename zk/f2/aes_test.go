package f2

import (
	"crypto/aes"
	"testing"
)

// The S-box built from its definition is FIPS 197's: a few published entries, and a permutation.
func TestAesSboxIsFips197s(t *testing.T) {
	for input, want := range map[byte]byte{0x00: 0x63, 0x01: 0x7c, 0x53: 0xed, 0xff: 0x16, 0x10: 0xca} {
		if aesSbox[input] != want {
			t.Fatalf("S(%02x) = %02x, want %02x", input, aesSbox[input], want)
		}
	}
	seen := map[byte]bool{}
	for _, value := range aesSbox {
		seen[value] = true
	}
	if len(seen) != 256 {
		t.Fatal("the S-box is not a permutation")
	}
}

// The gadget's S-box over every private octet, 0 among them, at 8 witness bits each.
func TestAesSubOctetCostsEightBitsForEveryOctet(t *testing.T) {
	for x := range 256 {
		evaluator := NewEvaluator()
		input := InputOctet(evaluator, byte(x))
		got := AesSubOctet(evaluator, input).Value()
		if got != aesSbox[x] || evaluator.Err() != nil {
			t.Fatalf("S(%02x) = %02x, want %02x (%v)", x, got, aesSbox[x], evaluator.Err())
		}
		if evaluator.InputCount != 16 || evaluator.Gf8ProductCount != 2 {
			t.Fatalf("S(%02x) took %d witness bits and %d field products", x, evaluator.InputCount-8, evaluator.Gf8ProductCount)
		}
	}
}

// A lying inverse are refused, for every octet and every value but the true inverse: the two field products
// admit only x^-1, and 0 for 0.
func TestAesSubOctetRefusesEveryOtherInverse(t *testing.T) {
	for x := range 256 {
		for y := range 256 {
			evaluator := NewEvaluator()
			xWires := InputOctet(evaluator, byte(x)).wires
			yWires := InputOctet(evaluator, byte(y)).wires
			xSquare := gf8Square(evaluator, &xWires)
			ySquare := gf8Square(evaluator, &yWires)
			evaluator.AssertGf8Product(&xSquare, &yWires, &xWires)
			evaluator.AssertGf8Product(&xWires, &ySquare, &yWires)
			accepted := evaluator.Err() == nil
			if accepted != (byte(y) == Gf8Inverse(byte(x))) {
				t.Fatalf("x %02x, y %02x: accepted %v", x, y, accepted)
			}
		}
	}
}

// Parity with crypto/aes over keys and blocks, a key with zero octets among them so that S-box inputs of 0
// occur in the schedule, and the costs: 320 witness bits for a schedule, 1,280 for a block.
func TestAesEncryptMatchesCryptoAes(t *testing.T) {
	keys := [][]byte{testOctets(10, 16), make([]byte, 16), {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}}
	for i, key := range keys {
		block := testOctets(uint64(20+i), 16)
		reference, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		want := make([]byte, 16)
		reference.Encrypt(want, block)
		evaluator := NewEvaluator()
		keyOctets := InputOctets(evaluator, key)
		blockOctets := InputOctets(evaluator, block)
		start := evaluator.InputCount
		roundKeys := AesExpandKey(evaluator, keyOctets)
		scheduleCost := evaluator.InputCount - start
		start = evaluator.InputCount
		got := OctetValues(AesEncrypt(evaluator, roundKeys, blockOctets))
		blockCost := evaluator.InputCount - start
		if string(got) != string(want) || evaluator.Err() != nil {
			t.Fatalf("key %x: %x, want %x (%v)", key, got, want, evaluator.Err())
		}
		if scheduleCost != 320 || blockCost != 1280 {
			t.Fatalf("a schedule took %d witness bits and a block %d, not 320 and 1,280", scheduleCost, blockCost)
		}
	}
}

// Lies in an AES encryption under a private key are refused.
func TestAesRefusesLies(t *testing.T) {
	key := testOctets(11, 16)
	block := testOctets(12, 16)
	reference, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 16)
	reference.Encrypt(want, block)
	testLiesRefused(t, func(builder Builder) {
		roundKeys := AesExpandKey(builder, InputOctets(builder, key))
		AssertOctetsEqual(builder, AesEncrypt(builder, roundKeys, PublicOctets(block)), want)
	}, 300)
}
