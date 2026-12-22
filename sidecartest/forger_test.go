package sidecartest

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One statement §22.8's FS-150 row has F try, as the purpose and type its verifier checks.
type forgerTestStatement struct {
	kind       string
	purpose    string
	signedType bridge.SignedType
}

// F's admission, revocation, ReaderKey, GenRotate, push, record entry, approval, share and delegation: each config
// statement under the purpose its registry gives, the rest under their verifiers' purposes (gkm_delivery.go's
// reader-key, gkm_keys.go's gen-rotate, evs_statement.go's evs-push, record_hash.go's, share_cert.go's).
func forgerTestStatements(t *testing.T) []*forgerTestStatement {
	t.Helper()
	configPurpose := func(signedType bridge.SignedType) string {
		purpose, ok := sidecar.ConfigStatementPurpose(signedType)
		if !ok {
			t.Fatalf("%s is no config statement", signedType)
		}
		return purpose
	}
	return []*forgerTestStatement{
		{kind: "admission", purpose: configPurpose(bridge.SignedType_SIGNED_SIDECAR_ADMIT), signedType: bridge.SignedType_SIGNED_SIDECAR_ADMIT},
		{kind: "member admission", purpose: configPurpose(bridge.SignedType_SIGNED_MEMBER_ADMIT), signedType: bridge.SignedType_SIGNED_MEMBER_ADMIT},
		{kind: "revocation", purpose: configPurpose(bridge.SignedType_SIGNED_SIDECAR_REVOKE), signedType: bridge.SignedType_SIGNED_SIDECAR_REVOKE},
		{kind: "ReaderKey", purpose: "reader-key", signedType: bridge.SignedType_SIGNED_READER_KEY},
		{kind: "GenRotate", purpose: "gen-rotate", signedType: bridge.SignedType_SIGNED_GEN_ROTATE},
		{kind: "push", purpose: "evs-push", signedType: bridge.SignedType_SIGNED_EVS_PUSH},
		{kind: "record entry", purpose: sidecar.RecordEntryPurpose, signedType: bridge.SignedType_SIGNED_RECORD_HEADER},
		{kind: "approval", purpose: sidecar.ApprovalPurpose, signedType: bridge.SignedType_SIGNED_APPROVAL_DECISION},
		{kind: "share", purpose: configPurpose(bridge.SignedType_SIGNED_EVS_SHARE), signedType: bridge.SignedType_SIGNED_EVS_SHARE},
		{kind: "share certificate", purpose: bridge.SignedPurposeWindowDelegation, signedType: bridge.SignedType_SIGNED_SHARE_CERT},
		{kind: "delegation", purpose: configPurpose(bridge.SignedType_SIGNED_DELEGATION), signedType: bridge.SignedType_SIGNED_DELEGATION},
	}
}

// A forger of holds holding the victim's half, having served the victim's true statements a half is taken from: one
// over another body as each statement, and one over each statement's body as the next statement's type.
func testForgerServing(t *testing.T, holds ForgerHolds, victim *bridge.SigningSeamKey, statements []*forgerTestStatement, body []byte) *Forger {
	t.Helper()
	forger, err := NewForger(holds, nil)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := forger.HoldSeed(victim.Seed())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(publicKey, victim.PublicKey()) {
		t.Fatal("the held key's public key is not the victim's")
	}
	otherBody := append(bytes.Clone(body), " and more"...)
	for i, statement := range statements {
		next := statements[(i+1)%len(statements)]
		for _, served := range []struct {
			purpose    string
			signedType bridge.SignedType
			body       []byte
		}{
			{statement.purpose, statement.signedType, otherBody},
			{next.purpose, next.signedType, body},
		} {
			signature := victim.Sign(served.purpose, served.signedType, served.body)
			if err := forger.Observe(victim.PublicKey(), served.purpose, served.signedType, served.body, signature); err != nil {
				t.Fatal(err)
			}
		}
	}
	return forger
}

// Whether a double check under publicKey refuses signature over the statement, as the key itself and as its hash with
// the key carried, each through VerifySigned; the reason when it does not.
func testForgerRefused(statement *forgerTestStatement, publicKey []byte, body []byte, signature []byte) error {
	if err := bridge.Verify(publicKey, statement.purpose, statement.signedType, body, signature); err == nil {
		return errors.New("bridge.Verify took it")
	}
	signed := &bridge.Signed{Body: body, Signature: signature, Type: uint32(statement.signedType)}
	if err := bridge.VerifySigned(signed, statement.purpose, statement.signedType, bridge.SignedKeyAlgDouble, publicKey); !errors.Is(err, bridge.ErrSignedSignature) {
		return errors.New("VerifySigned under the key: " + errorText(err))
	}
	keyHash := bridge.SigningKeyHash(publicKey)
	signed.PublicKey = bytes.Clone(publicKey)
	if err := bridge.VerifySigned(signed, statement.purpose, statement.signedType, bridge.SignedKeyAlgDouble, keyHash[:]); !errors.Is(err, bridge.ErrSignedSignature) {
		return errors.New("VerifySigned under the key's hash: " + errorText(err))
	}
	return nil
}

func errorText(err error) string {
	if err == nil {
		return "took it"
	}
	return err.Error()
}

// F's own statements, and each true statement F served with the half F lacks changed, are refused by the double check
// for every statement kind, every change and both forgers, while the true statement beside them verifies.
func TestForgerStatementsAreRefusedByTheDoubleCheck(t *testing.T) {
	victim := TestSigningKey("fs150 victim")
	statements := forgerTestStatements(t)
	body := []byte("fs150 a statement F wants to stand")
	trueBody := []byte("fs150 a statement the victim made")
	for _, holds := range []ForgerHolds{ForgerHoldsClassical, ForgerHoldsMlDsa} {
		forger := testForgerServing(t, holds, victim, statements, body)
		// the true statements F serves for Mutate, each with its own another-body and another-type sources
		trueForger := testForgerServing(t, holds, victim, statements, trueBody)
		for _, statement := range statements {
			trueSignature := victim.Sign(statement.purpose, statement.signedType, trueBody)
			if err := bridge.Verify(victim.PublicKey(), statement.purpose, statement.signedType, trueBody, trueSignature); err != nil {
				t.Fatalf("%s's true %s: %v", holds, statement.kind, err)
			}
			for _, mutation := range ForgeMutations {
				forged, err := forger.Forge(victim.PublicKey(), statement.purpose, statement.signedType, body, mutation)
				if err != nil {
					t.Fatalf("%s forger's %s, %s: %v", holds, statement.kind, mutation, err)
				}
				if err := testForgerRefused(statement, victim.PublicKey(), body, forged); err != nil {
					t.Errorf("%s forger's own %s, its other half %s: %v", holds, statement.kind, mutation, err)
				}
				mutated, err := trueForger.Mutate(victim.PublicKey(), statement.purpose, statement.signedType, trueBody, trueSignature, mutation)
				if err != nil {
					t.Fatalf("%s forger's true %s, %s: %v", holds, statement.kind, mutation, err)
				}
				if err := testForgerRefused(statement, victim.PublicKey(), trueBody, mutated); err != nil {
					t.Errorf("%s forger's true %s, its other half %s: %v", holds, statement.kind, mutation, err)
				}
				// the half F keeps is the true statement's own
				keptForged, _ := trueForger.split(trueSignature)
				if dropped := len(mutated) == len(keptForged); mutation == ForgeHalfDropped && !dropped {
					t.Errorf("%s forger's dropped %s is %d bytes", holds, statement.kind, len(mutated))
				}
				if !bytes.Contains(mutated, keptForged) {
					t.Errorf("%s forger's true %s, %s: the held half changed", holds, statement.kind, mutation)
				}
			}
		}
	}
}

// The half F holds is the key's own over the bytes asked: beside the true other half it verifies, so what refuses
// F's statements is the half F lacks, and the ML-DSA context F signs under is bridge's.
func TestForgerHeldHalfIsTrue(t *testing.T) {
	victim := TestSigningKey("fs150 victim")
	for _, holds := range []ForgerHolds{ForgerHoldsClassical, ForgerHoldsMlDsa} {
		forger, err := NewForger(holds, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := forger.HoldSeed(victim.Seed()); err != nil {
			t.Fatal(err)
		}
		for _, statement := range forgerTestStatements(t) {
			body := []byte("fs150 " + statement.kind)
			forged, err := forger.Forge(victim.PublicKey(), statement.purpose, statement.signedType, body, ForgeHalfDropped)
			if err != nil {
				t.Fatal(err)
			}
			_, trueOther := forger.split(victim.Sign(statement.purpose, statement.signedType, body))
			spliced := forger.assemble(forged, trueOther)
			if err := bridge.Verify(victim.PublicKey(), statement.purpose, statement.signedType, body, spliced); err != nil {
				t.Errorf("%s forger's %s half beside the true other half: %v", holds, statement.kind, err)
			}
		}
	}
}

// A forger keeps the one half it holds and nothing of the other, takes no classical key when it is the mirror, and
// signs for no key it holds no half of.
func TestForgerHoldsOneHalfOnly(t *testing.T) {
	victim := TestSigningKey("fs150 victim")
	stranger := TestSigningKey("fs150 stranger")
	classical, err := NewForger(ForgerHoldsClassical, nil)
	if err != nil {
		t.Fatal(err)
	}
	mirror, err := NewForger(ForgerHoldsMlDsa, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, forger := range []*Forger{classical, mirror} {
		if _, err := forger.HoldSeed(victim.Seed()); err != nil {
			t.Fatal(err)
		}
		if _, err := forger.Forge(stranger.PublicKey(), bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_ADMIT, []byte("x"), ForgeHalfZeroed); !errors.Is(err, ErrForgerKey) {
			t.Errorf("%s forger signs for a key it holds nothing of: %v", forger.Holds(), err)
		}
		if _, err := forger.HoldSeed(victim.Seed()[:16]); !errors.Is(err, ErrForgerKey) {
			t.Errorf("%s forger takes a short seed: %v", forger.Holds(), err)
		}
	}
	if len(classical.ed25519Halves) != 1 || len(classical.mlDsaHalves) != 0 {
		t.Errorf("the classical forger holds %d Ed25519 and %d ML-DSA-65 halves", len(classical.ed25519Halves), len(classical.mlDsaHalves))
	}
	if len(mirror.ed25519Halves) != 0 || len(mirror.mlDsaHalves) != 1 {
		t.Errorf("the mirror holds %d Ed25519 and %d ML-DSA-65 halves", len(mirror.ed25519Halves), len(mirror.mlDsaHalves))
	}
	clientKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x15}, ed25519.SeedSize))
	if err := mirror.HoldEd25519(clientKey); !errors.Is(err, ErrForgerKey) {
		t.Errorf("the mirror takes a ClientKey: %v", err)
	}
	if err := mirror.HoldPresenceKey(NewFixturePresenceKey("fs150 passkey", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)); !errors.Is(err, ErrForgerKey) {
		t.Errorf("the mirror takes a presence key: %v", err)
	}
	if _, err := NewForger(ForgerHolds(0), nil); err == nil {
		t.Error("a forger holding nothing named")
	}
}

// A half from another body or type is one F served: with none served F cannot make it, a statement that does not
// verify is never kept, and past its bound the oldest kept goes first.
func TestForgerTakesHalvesOnlyFromWhatItServed(t *testing.T) {
	victim := TestSigningKey("fs150 victim")
	settings := DefaultForgerSettings()
	settings.MaxObservedCount = 2
	forger, err := NewForger(ForgerHoldsClassical, settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := forger.HoldSeed(victim.Seed()); err != nil {
		t.Fatal(err)
	}
	purpose := bridge.SignedPurposeAuthority
	signedType := bridge.SignedType_SIGNED_SIDECAR_ADMIT
	for _, mutation := range []ForgeMutation{ForgeHalfFromAnotherBody, ForgeHalfFromAnotherType} {
		if _, err := forger.Forge(victim.PublicKey(), purpose, signedType, []byte("b"), mutation); !errors.Is(err, ErrForgerUnobserved) {
			t.Errorf("%s with nothing served: %v", mutation, err)
		}
	}
	forged, err := forger.Forge(victim.PublicKey(), purpose, signedType, []byte("a"), ForgeHalfZeroed)
	if err != nil {
		t.Fatal(err)
	}
	if err := forger.Observe(victim.PublicKey(), purpose, signedType, []byte("a"), forged); !errors.Is(err, ErrForgerNotTrue) {
		t.Errorf("a forged statement observed: %v", err)
	}
	for _, body := range []string{"a", "c", "d"} {
		if err := forger.Observe(victim.PublicKey(), purpose, signedType, []byte(body), victim.Sign(purpose, signedType, []byte(body))); err != nil {
			t.Fatal(err)
		}
	}
	if len(forger.observed) != 2 || !slices.ContainsFunc(forger.observed, func(observed *forgerObserved) bool { return string(observed.body) == "d" }) ||
		slices.ContainsFunc(forger.observed, func(observed *forgerObserved) bool { return string(observed.body) == "a" }) {
		t.Errorf("past the bound of 2 the forger keeps %d, the oldest among them", len(forger.observed))
	}
	if _, err := forger.Forge(victim.PublicKey(), purpose, signedType, []byte("b"), ForgeHalfFromAnotherBody); err != nil {
		t.Errorf("another body with one served: %v", err)
	}
	if _, err := forger.Mutate(victim.PublicKey(), purpose, signedType, []byte("b"), forged[:ed25519.SignatureSize], ForgeHalfZeroed); !errors.Is(err, ErrForgerSignature) {
		t.Errorf("a lone half mutated: %v", err)
	}
}

// A passkey's or a chip's signature alone decides nothing: VerifySigned refuses either profile for every statement F
// tries, each with the key itself in the record.
func TestForgerPresenceKeyAloneDecidesNothing(t *testing.T) {
	forger, err := NewForger(ForgerHoldsClassical, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[bridge.SignedKeyAlg]*FixturePresenceKey{
		bridge.SignedKeyAlgEcdsaP256:     NewFixturePresenceKey("fs150 chip", bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256),
		bridge.SignedKeyAlgWebAuthnEs256: NewFixturePresenceKey("fs150 passkey", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256),
	}
	for _, key := range keys {
		if err := forger.HoldPresenceKey(key); err != nil {
			t.Fatal(err)
		}
	}
	for keyAlg, key := range keys {
		for _, statement := range forgerTestStatements(t) {
			signed, err := forger.SignWithPresence(key.KeyId, statement.purpose, statement.signedType, []byte("fs150 "+statement.kind))
			if err != nil {
				t.Fatal(err)
			}
			if err := bridge.VerifySigned(signed, statement.purpose, statement.signedType, keyAlg, key.PublicKey); !errors.Is(err, bridge.ErrSignedKey) {
				t.Errorf("%s alone, a %s: %v", key.Alg, statement.kind, err)
			}
		}
	}
	if _, err := forger.SignWithPresence([]byte("no such key"), bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_ADMIT, nil); !errors.Is(err, ErrForgerKey) {
		t.Errorf("a presence key F does not hold: %v", err)
	}
}

// A key that stays Ed25519, a ClientKey, is no double key: its signature, or its key in a record, is refused wherever a
// double signature is checked.
func TestForgerClientKeyIsNoDoubleKey(t *testing.T) {
	victim := TestSigningKey("fs150 victim")
	forger, err := NewForger(ForgerHoldsClassical, nil)
	if err != nil {
		t.Fatal(err)
	}
	clientKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x15}, ed25519.SeedSize))
	if err := forger.HoldEd25519(clientKey); err != nil {
		t.Fatal(err)
	}
	clientPublicKey := []byte(clientKey.Public().(ed25519.PublicKey))
	for _, statement := range forgerTestStatements(t) {
		body := []byte("fs150 " + statement.kind)
		signature, err := forger.SignEd25519(clientPublicKey, bridge.SignedBytes(statement.purpose, statement.signedType, body))
		if err != nil {
			t.Fatal(err)
		}
		signed := &bridge.Signed{Body: body, Signature: signature, Type: uint32(statement.signedType)}
		if err := bridge.VerifySigned(signed, statement.purpose, statement.signedType, bridge.SignedKeyAlgDouble, victim.PublicKey()); !errors.Is(err, bridge.ErrSignedSignature) {
			t.Errorf("a ClientKey's signature as the victim's %s: %v", statement.kind, err)
		}
		if err := bridge.VerifySigned(signed, statement.purpose, statement.signedType, bridge.SignedKeyAlgDouble, clientPublicKey); !errors.Is(err, bridge.ErrSignedKey) {
			t.Errorf("a ClientKey as a double key's record for a %s: %v", statement.kind, err)
		}
	}
	if _, err := forger.SignEd25519(victim.PublicKey()[:ed25519.PublicKeySize], []byte("x")); !errors.Is(err, ErrForgerKey) {
		t.Errorf("an Ed25519 key F does not hold: %v", err)
	}
}

// Settings out of their ranges are refused.
func TestForgerSettingsRefused(t *testing.T) {
	for _, change := range []func(settings *ForgerSettings){
		func(settings *ForgerSettings) { settings.TruncatedByteCount = 0 },
		func(settings *ForgerSettings) { settings.TruncatedByteCount = ed25519.SignatureSize },
		func(settings *ForgerSettings) { settings.MaxObservedCount = 0 },
		func(settings *ForgerSettings) { settings.OwnKeyLabel = "" },
	} {
		settings := DefaultForgerSettings()
		change(settings)
		if _, err := NewForger(ForgerHoldsClassical, settings); err == nil {
			t.Errorf("settings %+v taken", settings)
		}
	}
}
