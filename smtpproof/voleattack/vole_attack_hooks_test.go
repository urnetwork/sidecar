//go:build sidecar_testhooks

// The attacks that need zk/vole's test hooks (plan/PROOF-V2.md section 11; plan/MAIL-PROOF-TESTS.md B6 to B8):
// a prover that proves what its witness doesn't satisfy, corrections changed before they are hashed, and a
// forger who guesses Δ, which must win as often as the weak parameters predict and never under a release set.

package voleattack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/zk/vole"
)

// B6: the honest prover refuses each lie and writes nothing; the lying prover's proofs of it are refused, in
// both release sets.
func TestVoleRefusesALyingProver(t *testing.T) {
	for _, lie := range testVoleLies() {
		c := newTestVoleCase(t, 64, lie)
		var written bytes.Buffer
		if err := vole.Prove(context.Background(), testVoleSettings(nil), c.prover, &written); !errors.Is(err, vole.ErrUnsatisfied) || written.Len() != 0 {
			t.Errorf("%s: the honest prover gave %v and wrote %d octets", lie.name, err, written.Len())
		}
		for _, params := range []*vole.Params{vole.ParamsAes, vole.ParamsChacha12} {
			for try := range 8 {
				var proof bytes.Buffer
				if err := vole.ProveUnchecked(context.Background(), testVoleSettings(params), c.prover, &proof); err != nil {
					t.Fatalf("%s: %v", lie.name, err)
				}
				if err := c.verify(proof.Bytes()); !errors.Is(err, vole.ErrRefused) {
					t.Errorf("%s, set %d, try %d: %v, want refused", lie.name, params.Id(), try, err)
				}
			}
		}
	}
}

// B6: the honest circuit with its true witness is the control: each lie's statement has an honest proof.
func TestVoleLiesHaveHonestProofs(t *testing.T) {
	for _, lie := range testVoleLies() {
		c := newTestVoleCase(t, 64, &testVoleLie{first: lie.first, and: -1})
		if err := c.verify(c.prove(t, testVoleSettings(nil))); err != nil {
			t.Errorf("%s's statement, the true witness: %v", lie.name, err)
		}
	}
}

// B7: a correction of tree 1 to 15 changed before it is hashed, so the challenges are the changed proof's own.
// The verifier applies tree i's correction times Δ's octet i, so the proof passes exactly where that octet is
// 0, about 1 time in 256, and is refused everywhere else.
func TestVoleRefusesACorrectionChangedBeforeItIsHashed(t *testing.T) {
	c := newTestVoleCase(t, 64, nil)
	const tries = 1024
	accepted, zero := 0, 0
	for try := range tries {
		target, changes := 1+try%15, 0
		var proof bytes.Buffer
		delta, err := vole.ProveTampered(context.Background(), testVoleSettings(nil), c.prover, &proof, func(tree int, at int, correction []byte) {
			if tree == target && changes == 0 {
				correction[(try*131)%len(correction)] ^= 1 << (try % 8)
				changes += 1
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if changes != 1 {
			t.Fatalf("try %d: the hook changed %d corrections of tree %d", try, changes, target)
		}
		err = c.verify(proof.Bytes())
		if delta[target] == 0 {
			zero += 1
		}
		switch {
		case err == nil && delta[target] != 0:
			t.Errorf("try %d: tree %d's correction changed, Δ's octet %#x: ACCEPTED", try, target, delta[target])
		case err != nil && delta[target] == 0:
			t.Errorf("try %d: tree %d's correction changed where Δ's octet is 0: %v; the hook's account of the verifier is wrong", try, target, err)
		case err == nil:
			accepted += 1
		}
	}
	t.Logf("tampered corrections: %d of %d accepted, all where Δ's octet was 0 (%d times), expected %.1f (1 in 256)", accepted, tries, zero, float64(tries)/256)
}

// The forger's calls, and the bounds on their tries together. Each call tries until it guesses Δ's 4 bits, 1 in
// 16 a try, so 64 calls take 1,024 tries on average, and fewer than 613 or more than 1,581 happen by chance less
// than once in 10^4 runs (the negative binomial's tails, each below 5e-5).
const (
	testVoleCanaryCalls     = 64
	testVoleCanaryOddsOne   = 16
	testVoleCanaryLeastTry  = 613
	testVoleCanaryMostTries = 1581
)

// B8: under ParamsWeak4, whose Δ keeps 4 bits from the transcript, a forger of a false witness wins about once
// in 16 tries. So the forgery tests can see a forgery get through, and what stops one at the release sets is
// their size. Every proof the forger calls a win passes the weak verifier, and the same proof fails the release
// verifier, in its own set's label and relabeled as each release set. The run reports the measured rate beside
// the expected one.
func TestVoleCanaryForgesUnderWeakParameters(t *testing.T) {
	c := newTestVoleCase(t, 64, testVoleLies()[0])
	weak := vole.DefaultVerifySettings()
	weak.ParamsIds = []byte{vole.ParamsWeak4.Id()}
	tries, wins := 0, 0
	for call := range testVoleCanaryCalls {
		var proof bytes.Buffer
		n, guessed, err := vole.ProveForged(context.Background(), testVoleSettings(vole.ParamsWeak4), c.prover, &proof)
		if err != nil {
			t.Fatal(err)
		}
		tries += n
		forged := proof.Bytes()
		err = testVoleVerifyBoth(weak, c.verifier, c.shape, forged)
		switch {
		case guessed && err != nil:
			t.Errorf("call %d: the forger says it guessed Δ, the weak verifier says %v", call, err)
		case !guessed && err == nil:
			t.Errorf("call %d: the forger gave up after %d tries, the weak verifier ACCEPTED", call, n)
		case guessed:
			wins += 1
		}
		if err := c.verify(forged); !errors.Is(err, vole.ErrMalformed) {
			t.Errorf("call %d: a weak proof to the release verifier: %v, want malformed", call, err)
		}
		for _, params := range []*vole.Params{vole.ParamsAes, vole.ParamsChacha12} {
			relabeled := bytes.Clone(forged)
			relabeled[testVoleParams] = params.Id()
			if err := c.verify(relabeled); err == nil {
				t.Fatalf("call %d: a forged proof relabeled as set %d: ACCEPTED by the release verifier", call, params.Id())
			}
		}
	}
	t.Logf("canary: %d wins in %d tries, 1 in %.1f; expected %d tries, 1 in %d", wins, tries, float64(tries)/float64(max(wins, 1)), testVoleCanaryCalls*testVoleCanaryOddsOne, testVoleCanaryOddsOne)
	if wins != testVoleCanaryCalls {
		t.Errorf("%d of %d calls won: the forger gave up, which at 1 in 16 a try and 4,096 tries should never happen", wins, testVoleCanaryCalls)
	}
	if tries < testVoleCanaryLeastTry || testVoleCanaryMostTries < tries {
		t.Errorf("%d tries for %d wins, outside %d to %d: forgeries get through at another rate than the parameters predict", tries, wins, testVoleCanaryLeastTry, testVoleCanaryMostTries)
	}
}

// B8: the honest prover in the weak set is accepted by the weak verifier and malformed to the release one, so
// the canary's wins are the weak set's and not a verifier that takes anything.
func TestVoleWeakSetTakesAnHonestProof(t *testing.T) {
	c := newTestVoleCase(t, 64, nil)
	proof := c.prove(t, testVoleSettings(vole.ParamsWeak4))
	weak := vole.DefaultVerifySettings()
	weak.ParamsIds = []byte{vole.ParamsWeak4.Id()}
	if err := testVoleVerifyBoth(weak, c.verifier, c.shape, proof); err != nil {
		t.Errorf("an honest weak proof to the weak verifier: %v", err)
	}
	if err := c.verify(proof); !errors.Is(err, vole.ErrMalformed) {
		t.Errorf("an honest weak proof to the release verifier: %v, want malformed", err)
	}
}

// A hash of PROOF-V2.md section 4: SHA-256 over the label, then each field as its 8-octet length, little endian,
// and its octets.
func testVoleHash(label string, fields ...[]byte) [32]byte {
	hash := sha256.New()
	hash.Write([]byte(label))
	for _, field := range fields {
		hash.Write(binary.LittleEndian.AppendUint64(nil, uint64(len(field))))
		hash.Write(field)
	}
	return [32]byte(hash.Sum(nil))
}

// B4 (hook 3): chall_1 takes the fields PROOF-V2.md section 4 names, in order: format, parameter set, the
// circuit's name, the statement, both counts, iv, h_com and h_corr. From them and the proof's own octets chall_2
// follows, and Δ from chall_2, a0, a1 and the op digest of the verifier's own run (changed 2026-12-24 from chall_1).
// The Δ computed here must be the proof's, in both release sets. So the transcript binds what the plan says it
// binds, computed from the plan and not from the package's code; h_com alone is taken from the hook, since it
// hashes leaves the proof doesn't carry.
func TestVoleTranscriptIsThePlans(t *testing.T) {
	c := newTestVoleCase(t, testVoleOctets, nil)
	for _, params := range []*vole.Params{vole.ParamsAes, vole.ParamsChacha12} {
		proof := c.prove(t, testVoleSettings(params))
		fields, err := vole.DecodeProof(proof)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(fields.Encode(), proof) {
			t.Fatal("DecodeProof and Encode don't give back the proof")
		}
		chall1 := vole.Chall1Input(c.verifier, c.shape, fields)
		count := func(field []byte) uint64 {
			var wide [8]byte
			copy(wide[:], field)
			return binary.LittleEndian.Uint64(wide[:])
		}
		want := []struct {
			name  string
			check func(field []byte) bool
		}{
			{"format", func(field []byte) bool { return bytes.Equal(field, proof[testVoleFormat:testVoleFormat+1]) }},
			{"parameter set", func(field []byte) bool { return bytes.Equal(field, []byte{params.Id()}) }},
			{"the circuit's name", func(field []byte) bool { return bytes.Equal(field, []byte(c.verifier.Circuit)) }},
			{"the statement", func(field []byte) bool { return bytes.Equal(field, c.statement) }},
			{"the witness bit count", func(field []byte) bool { return len(field) <= 8 && count(field) == uint64(c.shape.WitnessBitCount) }},
			{"the constraint count", func(field []byte) bool { return len(field) <= 8 && count(field) == uint64(c.shape.ConstraintCount) }},
			{"iv", func(field []byte) bool { return bytes.Equal(field, proof[testVoleIv:testVoleIv+16]) }},
			{"h_com", func(field []byte) bool { return len(field) == 32 }},
			{"h_corr", func(field []byte) bool { return bytes.Equal(field, proof[testVoleCorrections:testVoleCorrections+32]) }},
		}
		if len(chall1) != len(want) {
			t.Fatalf("set %d: chall_1 takes %d fields, the plan names %d", params.Id(), len(chall1), len(want))
		}
		for i, field := range chall1 {
			if !want[i].check(field) {
				t.Errorf("set %d: chall_1's field %d is not %s: %x", params.Id(), i, want[i].name, field)
			}
		}
		opDigest := c.shape.OpDigest()
		challenge1 := testVoleHash("urnetwork vole 1 chall1", chall1...)
		challenge2 := testVoleHash("urnetwork vole 1 chall2", challenge1[:],
			proof[testVoleUHash:testVoleUHash+32], proof[testVoleVHash:testVoleQuickSilver], proof[testVoleWitnessHash:testVoleWitnessHash+32])
		challenge3 := testVoleHash("urnetwork vole 1 chall3", challenge2[:],
			proof[testVoleQuickSilver:testVoleQuickSilver+16], proof[testVoleQuickSilver+16:testVoleQuickSilver+32], opDigest[:])
		if !bytes.Equal(challenge3[:16], proof[testVoleDelta:testVoleDelta+16]) {
			t.Errorf("set %d: Δ computed from the plan's transcript is %x, the proof's %x", params.Id(), challenge3[:16], proof[testVoleDelta:testVoleDelta+16])
		}
	}
}
