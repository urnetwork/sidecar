//go:build sidecar_testhooks

package vole

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/urnetwork/sidecar/zk/f2"
)

// A claim the witness fails: the load's circuit with one more constraint, 1 = 0, last.
func falseClaim(load *testLoad, prover bool) *Claim {
	claim := load.claim(prover)
	inner := claim.Define
	claim.Define = func(builder f2.Builder) {
		inner(builder)
		builder.AssertZero(builder.Constant(1))
	}
	return claim
}

func TestTheFieldsOfAProofEncodeToTheSameBytes(t *testing.T) {
	load := newTestLoad(1, 1, 1, 30)
	shape := measureForTest(t, load.claim(false))
	proof := proveForTest(t, DefaultProveSettings(), load.claim(true))
	fields, err := DecodeProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fields.Encode(), proof) {
		t.Fatal("decoding and encoding changed the proof")
	}
	if int(fields.WitnessBitCount) != shape.WitnessBitCount || len(fields.MaskedWitness) != maskedWitnessOctets(shape.WitnessBitCount) {
		t.Fatal("the decoded counts are not the shape's")
	}
	// the first challenge from its fields, as the verifier computes it
	input := Chall1Input(load.claim(false), shape, fields)
	transcript := newTranscript(labelChall1)
	for _, field := range input {
		transcript.field(field)
	}
	params, _ := ParamsFor(fields.ParamsId)
	commitmentsHash := [32]byte(input[8])
	want := firstChallenge(params, load.claim(false), shape.WitnessBitCount, shape.ConstraintCount, &shape.opDigest, &fields.Iv, &commitmentsHash, &fields.CorrectionsHash)
	if transcript.sum() != want {
		t.Fatal("Chall1Input's fields don't hash to the first challenge")
	}
	if _, err := DecodeProof(proof[:len(proof)-1]); err == nil {
		t.Fatal("a short proof decoded")
	}
}

func TestALyingProverIsRefused(t *testing.T) {
	load := newTestLoad(1, 1, 0, 31)
	shape := measureForTest(t, falseClaim(load, false))
	var out bytes.Buffer
	if err := ProveUnchecked(context.Background(), DefaultProveSettings(), falseClaim(load, true), &out); err != nil {
		t.Fatal(err)
	}
	if err := verifyForTest(falseClaim(load, false), shape, out.Bytes()); !errors.Is(err, ErrRefused) {
		t.Fatalf("a proof of a false witness: %v", err)
	}
}

// B8's canary: against ParamsWeak4 the forger must win, at about the rate the parameters predict, or the forgery tests
// are blind. Against a release set it must lose, and its proof is refused.
func TestTheForgerWinsOnlyAgainstTheWeakSet(t *testing.T) {
	load := newTestLoad(0, 1, 0, 32)
	shape := measureForTest(t, falseClaim(load, false))
	weak := DefaultProveSettings()
	weak.Params = ParamsWeak4
	weakVerify := DefaultVerifySettings()
	weakVerify.ParamsIds = append(weakVerify.ParamsIds, ParamsWeak4.id)
	const proofs = 40
	tries, accepted := 0, 0
	for range proofs {
		var out bytes.Buffer
		n, guessed, err := ProveForged(context.Background(), weak, falseClaim(load, true), &out)
		if err != nil {
			t.Fatal(err)
		}
		tries += n
		err = Verify(context.Background(), weakVerify, falseClaim(load, false), shape, bytes.NewReader(out.Bytes()))
		if guessed != (err == nil) {
			t.Fatalf("the forger guessed %v and the weak verifier said %v", guessed, err)
		}
		if err == nil {
			accepted++
		}
		// a release verifier doesn't take the weak set's id
		if err := verifyForTest(falseClaim(load, false), shape, out.Bytes()); !errors.Is(err, ErrMalformed) {
			t.Fatalf("a release verifier took the weak set: %v", err)
		}
	}
	// each try wins with 1/16: tries until a win are geometric, mean 16 and deviation about 15.5 a proof
	expected := 16.0 * proofs
	deviation := math.Sqrt(proofs * 16 * 15)
	report := fmt.Sprintf("%d of %d tries won, expected %d (1 in 16)", accepted, tries, int(math.Round(float64(tries)/16)))
	t.Log(report)
	if accepted != proofs || math.Abs(float64(tries)-expected) > 5*deviation {
		t.Fatalf("the canary is off: %s; %d tries is more than 5 deviations from %.0f", report, tries, expected)
	}

	// a release set: 2^12 tries, none wins, and the proof is refused
	var out bytes.Buffer
	n, guessed, err := ProveForged(context.Background(), DefaultProveSettings(), falseClaim(load, true), &out)
	if err != nil {
		t.Fatal(err)
	}
	if guessed || n != forgeryTryLimit {
		t.Fatalf("against a release set the forger guessed Δ after %d tries", n)
	}
	if err := verifyForTest(falseClaim(load, false), shape, out.Bytes()); !errors.Is(err, ErrRefused) {
		t.Fatalf("a forged proof against a release set: %v", err)
	}
}

// B7: a correction changed before it is hashed. Refused, unless Δ's octet for that tree is 0, when the verifier never
// applies it and the proof is the honest one in effect.
func TestAnInconsistentVoleIsRefused(t *testing.T) {
	load := newTestLoad(1, 1, 1, 33)
	shape := measureForTest(t, load.claim(false))
	length := voleLength(shape.WitnessBitCount) / 8
	cases := map[string]func(tree int, at int, correction []byte){
		// the hashed area, a witness position
		"tree 3, the first octet": func(tree int, at int, correction []byte) {
			if tree == 3 && at == 0 {
				correction[0] ^= 1
			}
		},
		// the QuickSilver mask's block, the last the hash covers
		"tree 15, the QuickSilver mask": func(tree int, at int, correction []byte) {
			if offset := length - 48 - at; tree == 15 && 0 <= offset && offset < len(correction) {
				correction[offset] ^= 0x10
			}
		},
		// a hash mask only, outside the hashed area
		"tree 1, a hash mask": func(tree int, at int, correction []byte) {
			if offset := length - 1 - at; tree == 1 && 0 <= offset && offset < len(correction) {
				correction[offset] ^= 0x80
			}
		},
	}
	trees := map[string]int{"tree 3, the first octet": 3, "tree 15, the QuickSilver mask": 15, "tree 1, a hash mask": 1}
	for name, tamper := range cases {
		for _, keep := range []bool{true, false} {
			var out bytes.Buffer
			delta, err := ProveTampered(context.Background(), settingsFor(ParamsAes, keep), load.claim(true), &out, tamper)
			if err != nil {
				t.Fatal(err)
			}
			err = verifyForTest(load.claim(false), shape, out.Bytes())
			if delta[trees[name]] == 0 {
				if err != nil {
					t.Fatalf("%s: Δ hides leaf 0, so the change has no effect, and the proof was refused: %v", name, err)
				}
				continue
			}
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("%s, keep=%v: %v", name, keep, err)
			}
		}
	}
}
