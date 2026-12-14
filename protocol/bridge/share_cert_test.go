// VerifyShareCert and a share link's delegation (§17.9's share signers, D-BRIDGE-17) under double keys (§6.9; owner
// decision 821): the admit row's checks each alone beside a positive twin; a ShareCert or a delegation with one half of
// its signature or of its signer's key changed, dropped or swapped for another key's refused, and the form before the
// switch with them; and testdata/bridge/delegation/share_vectors.json, fixed vectors a verifier on any leg reads as a
// consumer does, their ML-DSA-65 halves deterministic, held to their bytes so a change to the layout cannot pass by
// changing signer and verifier together.
//
// To rewrite the file after a deliberate format change, with its diff reviewed:
//
//	go test ./protocol/bridge -run '^TestShareDelegationVectorsAreByteEqual$' -update-delegation-vectors

package bridge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"
)

// Relative to this package, as go test runs it on every leg.
const testShareVectorsPath = "../../testdata/bridge/delegation/share_vectors.json"

// Where a double signature's and a double key's halves meet: the Ed25519 half comes first.
const (
	testShareEd25519SignatureSize = SigningSignatureSize - signingMlDsaSignatureSize
	testShareEd25519KeySize       = SigningPublicKeySize - signingMlDsaPublicKeySize
)

// A share's keys, fixed for the tests, each the double key of a repeated-byte seed: the ShareKey, a generation's
// ShareSigner, and another key.
var (
	testShareId         = bytes.Repeat([]byte{0x5e}, 16)
	testShareSeed       = bytes.Repeat([]byte{0x61}, SigningKeySeedSize)
	testShareKey        = testShareSigningKey(testShareSeed)
	testShareSignerSeed = bytes.Repeat([]byte{0x62}, SigningKeySeedSize)
	testShareSignerKey  = testShareSigningKey(testShareSignerSeed)
	testShareOtherSeed  = bytes.Repeat([]byte{0x63}, SigningKeySeedSize)
	testShareOtherKey   = testShareSigningKey(testShareOtherSeed)
)

// The double signing key of seed.
func testShareSigningKey(seed []byte) *SigningKey {
	key, err := NewSigningKey(seed)
	if err != nil {
		panic(err)
	}
	return key
}

// A cert's body of generation g certifying signerPublicKey, running lifetimeMs from the tests' now.
func testShareCertBody(generation uint64, signerPublicKey []byte, lifetimeMs int64) *ShareCert {
	return &ShareCert{
		ShareId: testShareId, ConfigGeneration: generation, SignerPublicKey: signerPublicKey,
		NotAfterMs: testDelegationNowMs + lifetimeMs,
	}
}

// A cert of generation g for the signer seed's key, running lifetimeMs from the tests' now, signed by the ShareKey as
// its holder signs one.
func testShareCert(t testing.TB, generation uint64, signerSeed []byte, lifetimeMs int64) []byte {
	t.Helper()
	signed, err := ShareCertSigned(testShareCertBody(generation, testShareSigningKey(signerSeed).PublicKey(), lifetimeMs), testShareSeed, nil)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func testShareCertCheck(generation uint64) *ShareCertCheck {
	return &ShareCertCheck{
		ShareId: testShareId, ShareKeySha256: testShareKeyId(testShareKey.PublicKey()), NowMs: testDelegationNowMs, Generation: generation,
	}
}

// A share link's delegation, signed by the signer seed under cert.
func testShareDelegation(t testing.TB, cert []byte, signerSeed []byte, edit func(delegation *WindowDelegation)) []byte {
	t.Helper()
	delegation := testDelegation()
	delegation.ShareId, delegation.ShareCert = testShareId, cert
	if edit != nil {
		edit(delegation)
	}
	signed, err := WindowDelegationSigned(delegation, func(purpose string, signedType SignedType, body []byte) (*Signed, error) {
		return ShareSignerSign(testShareId, signerSeed, body)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// The check a share host makes: the same-network row's values, and the share's pinned key and ratchet.
func testShareDelegationCheck(generation uint64) *WindowDelegationCheck {
	check := testDelegationCheck()
	check.Share = func(shareId []byte) (*WindowDelegationShare, bool) {
		if !bytes.Equal(shareId, testShareId) {
			return nil, false
		}
		return &WindowDelegationShare{ShareKeySha256: testShareKeyId(testShareKey.PublicKey()), Generation: generation}, true
	}
	return check
}

// §17.9's admit row, its first half: a ShareCert verifies under the pinned ShareKey for its share, with not_after
// ahead and at most 7 days and §8.6's skew away, at a generation no lower than the share's ratchet.
func TestVerifyShareCertHoldsItsRow(t *testing.T) {
	week := int64(testDelegationWeekMs)
	cert, err := VerifyShareCert(testShareCert(t, 7, testShareSignerSeed, week), testShareCertCheck(7))
	if err != nil || cert.GetConfigGeneration() != 7 || !bytes.Equal(cert.GetSignerPublicKey(), testShareSignerKey.PublicKey()) {
		t.Fatalf("a current certificate: %v", err)
	}
	if _, err := VerifyShareCert(testShareCert(t, 8, testShareSignerSeed, week+60_000), testShareCertCheck(7)); err != nil {
		t.Errorf("a newer generation inside the skew: %v", err)
	}

	otherShare := testShareCertCheck(7)
	otherShare.ShareId = testDelegationOtherId
	otherKey := testShareCertCheck(7)
	otherKey.ShareKeySha256 = testShareKeyId(testShareOtherKey.PublicKey())
	byOther, _ := ShareCertSigned(testShareCertBody(7, testShareSignerKey.PublicKey(), week), testShareOtherSeed, nil)
	// another key's signature under the pinned key's key_id
	underPinnedName := testShareSpoiled(t, byOther, func(signed *Signed) {
		signed.KeyId = testShareKeyId(testShareKey.PublicKey())
		signed.PublicKey = testShareKey.PublicKey()
	})
	valid := testShareCert(t, 7, testShareSignerSeed, week)
	withEvidence := testShareSpoiled(t, valid, func(signed *Signed) {
		signed.Webauthn = &WebAuthnEvidence{KeyId: testShareId}
	})
	zeroGeneration := testShareSpoiled(t, valid, func(signed *Signed) {
		signed.Body = testDelegationMarshal(t, testShareCertBody(0, testShareSignerKey.PublicKey(), week))
		signature, err := testShareKey.Sign(SignedPurposeWindowDelegation, SignedType_SIGNED_SHARE_CERT, signed.GetBody())
		if err != nil {
			t.Fatal(err)
		}
		signed.Signature = signature
	})
	flipped := testShareCert(t, 7, testShareSignerSeed, week)
	flipped[len(flipped)/2] ^= 0x01
	small := testShareCertCheck(7)
	small.Settings = &ShareCertSettings{MaxByteCount: 32, Lifetime: DefaultShareCertSettings().Lifetime, Skew: DefaultShareCertSettings().Skew}
	// the bound is a setting: the 1 KiB the format held before its keys were double refuses a cert now
	pastOldBound := testShareCertCheck(7)
	pastOldBound.Settings = &ShareCertSettings{MaxByteCount: 1024, Lifetime: DefaultShareCertSettings().Lifetime, Skew: DefaultShareCertSettings().Skew}
	shortPin := testShareCertCheck(7)
	shortPin.ShareKeySha256 = shortPin.ShareKeySha256[:SigningKeyHashSize-1]
	plainPin := testShareCertCheck(7)
	plainHash := sha256.Sum256(testShareKey.PublicKey())
	plainPin.ShareKeySha256 = plainHash[:]
	for _, c := range []struct {
		name  string
		bytes []byte
		check *ShareCertCheck
		want  error
	}{
		{"below the ratchet", testShareCert(t, 6, testShareSignerSeed, week), testShareCertCheck(7), ErrShareCertGeneration},
		{"expired", testShareCert(t, 7, testShareSignerSeed, 0), testShareCertCheck(7), ErrShareCertExpired},
		{"over 7 days out", testShareCert(t, 7, testShareSignerSeed, week+60_001), testShareCertCheck(7), ErrShareCertLifetime},
		{"another share's check", testShareCert(t, 7, testShareSignerSeed, week), otherShare, ErrShareCertSigner},
		{"not the pinned ShareKey", testShareCert(t, 7, testShareSignerSeed, week), otherKey, ErrShareCertSigner},
		{"signed by another key under its own name", byOther, testShareCertCheck(7), ErrShareCertSigner},
		{"signed by another key under the pinned key's name", underPinnedName, testShareCertCheck(7), ErrSignedSignature},
		{"with identity-only evidence", withEvidence, testShareCertCheck(7), ErrSignedEvidence},
		{"at generation zero on a fresh host", zeroGeneration, testShareCertCheck(0), ErrShareCertGeneration},
		{"past the bound", testShareCert(t, 7, testShareSignerSeed, week), small, ErrShareCertMalformed},
		{"past the bound before the switch", testShareCert(t, 7, testShareSignerSeed, week), pastOldBound, ErrShareCertMalformed},
		{"a short pin", testShareCert(t, 7, testShareSignerSeed, week), shortPin, ErrShareCertSigner},
		{"a plain SHA-256 pin", testShareCert(t, 7, testShareSignerSeed, week), plainPin, ErrShareCertSigner},
		{"no bytes", nil, testShareCertCheck(7), ErrShareCertMalformed},
		{"no check", testShareCert(t, 7, testShareSignerSeed, week), &ShareCertCheck{}, ErrShareCertSigner},
	} {
		if _, err := VerifyShareCert(c.bytes, c.check); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := VerifyShareCert(flipped, testShareCertCheck(7)); err == nil {
		t.Error("a flipped byte verified")
	}
	// another statement of the ShareKey's is no certificate: past the cert's bound, and under a bound it fits
	delegation := testShareDelegation(t, testShareCert(t, 7, testShareSignerSeed, week), testShareSeed, nil)
	if _, err := VerifyShareCert(delegation, testShareCertCheck(7)); !errors.Is(err, ErrShareCertMalformed) {
		t.Errorf("a delegation as a certificate: %v", err)
	}
	large := testShareCertCheck(7)
	large.Settings = &ShareCertSettings{MaxByteCount: 16 * 1024, Lifetime: DefaultShareCertSettings().Lifetime, Skew: DefaultShareCertSettings().Skew}
	if _, err := VerifyShareCert(delegation, large); !errors.Is(err, ErrSignedTypeMismatch) {
		t.Errorf("a delegation as a certificate within the bound: %v", err)
	}
}

// The ShareKey's holder signs only a cert it can verify: a double key's seed, and a signer key of a double key's
// length, never the 32 bytes of the form before the switch. Its signatures are hedged.
func TestShareCertSignedTakesOnlyDoubleKeys(t *testing.T) {
	week := int64(testDelegationWeekMs)
	for _, c := range []struct {
		name string
		cert *ShareCert
		seed []byte
	}{
		{"a 32-byte signer key", testShareCertBody(7, testShareSignerKey.PublicKey()[:testShareEd25519KeySize], week), testShareSeed},
		{"a signer key one byte short", testShareCertBody(7, testShareSignerKey.PublicKey()[:SigningPublicKeySize-1], week), testShareSeed},
		{"a ShareKey seed one byte short", testShareCertBody(7, testShareSignerKey.PublicKey(), week), testShareSeed[:SigningKeySeedSize-1]},
		{"no generation", testShareCertBody(0, testShareSignerKey.PublicKey(), week), testShareSeed},
	} {
		if _, err := ShareCertSigned(c.cert, c.seed, nil); !errors.Is(err, ErrShareCertMalformed) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := ShareSignerSign(testShareId, testShareSignerSeed[:SigningKeySeedSize-1], testBody); !errors.Is(err, ErrWindowDelegationMalformed) {
		t.Errorf("a signer seed one byte short: %v", err)
	}
	// two certs of one body differ, and each verifies
	first := testShareCert(t, 7, testShareSignerSeed, week)
	second := testShareCert(t, 7, testShareSignerSeed, week)
	if bytes.Equal(first, second) {
		t.Error("two certs of one body share their bytes")
	}
	for _, cert := range [][]byte{first, second} {
		if _, err := VerifyShareCert(cert, testShareCertCheck(7)); err != nil {
			t.Fatal(err)
		}
	}
}

// The admit row whole: a ShareSigner-signed delegation verifies under the cert's signer key, the cert under the
// pinned ShareKey, and the admission carries the cert, whose generation the host raises its ratchet to and whose
// not_after bounds the principal.
func TestAShareDelegationVerifiesUnderItsCertifiedSigner(t *testing.T) {
	week := int64(testDelegationWeekMs)
	cert := testShareCert(t, 7, testShareSignerSeed, week-1000)
	admission, err := VerifyWindowDelegationAdmission(testShareDelegation(t, cert, testShareSignerSeed, nil), testShareDelegationCheck(7))
	if err != nil {
		t.Fatal(err)
	}
	if admission.ShareCert.GetConfigGeneration() != 7 || !bytes.Equal(admission.ShareCertSigned, cert) || len(admission.ForwardDelegationId) != 0 {
		t.Fatalf("the admission: %+v", admission)
	}
	if !bytes.Equal(admission.Delegation.GetShareId(), testShareId) || admission.ShareCert.GetNotAfterMs() >= admission.Delegation.GetNotAfterMs() {
		t.Errorf("the delegation and its cert: %v, %v", admission.Delegation, admission.ShareCert)
	}

	otherSignerCert := testShareCert(t, 7, testShareOtherSeed, week)
	for _, c := range []struct {
		name  string
		bytes []byte
		check *WindowDelegationCheck
		want  error
	}{
		{"no share admitted", testShareDelegation(t, cert, testShareSignerSeed, nil), testDelegationCheck(), ErrWindowDelegationShare},
		{"a cert below the ratchet", testShareDelegation(t, cert, testShareSignerSeed, nil), testShareDelegationCheck(8), ErrShareCertGeneration},
		{"an expired cert", testShareDelegation(t, testShareCert(t, 7, testShareSignerSeed, 0), testShareSignerSeed, nil), testShareDelegationCheck(7), ErrShareCertExpired},
		{"a cert over 7 days out", testShareDelegation(t, testShareCert(t, 7, testShareSignerSeed, week+61_000), testShareSignerSeed, nil), testShareDelegationCheck(7), ErrShareCertLifetime},
		{"a signer the cert does not certify", testShareDelegation(t, otherSignerCert, testShareSignerSeed, nil), testShareDelegationCheck(7), ErrWindowDelegationSigner},
		{"another window client", testShareDelegation(t, cert, testShareSignerSeed, func(delegation *WindowDelegation) {
			delegation.WindowClientId = testDelegationOtherId
		}), testShareDelegationCheck(7), ErrWindowDelegationMismatch},
		{"another target", testShareDelegation(t, cert, testShareSignerSeed, func(delegation *WindowDelegation) {
			delegation.TargetSidecarId = testDelegationOtherId
		}), testShareDelegationCheck(7), ErrWindowDelegationMismatch},
		{"another network", testShareDelegation(t, cert, testShareSignerSeed, func(delegation *WindowDelegation) {
			delegation.NetworkId = testDelegationOtherNetwork
		}), testShareDelegationCheck(7), ErrWindowDelegationMismatch},
		{"an expired delegation", testShareDelegation(t, cert, testShareSignerSeed, func(delegation *WindowDelegation) {
			delegation.NotAfterMs = testDelegationNowMs
		}), testShareDelegationCheck(7), ErrWindowDelegationExpired},
	} {
		if _, err := VerifyWindowDelegationAdmission(c.bytes, c.check); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	// a cert signed by a key that is not the pinned ShareKey certifies nothing, whatever it names
	forged, _ := ShareCertSigned(testShareCertBody(9, testShareOtherKey.PublicKey(), week), testShareOtherSeed, nil)
	if _, err := VerifyWindowDelegationAdmission(testShareDelegation(t, forged, testShareOtherSeed, nil), testShareDelegationCheck(7)); !errors.Is(err, ErrShareCertSigner) {
		t.Errorf("a cert not by the pinned ShareKey: %v", err)
	}
	// a flipped byte of the delegation's signature fails it
	flipped := testShareSpoiled(t, testShareDelegation(t, cert, testShareSignerSeed, nil), func(signed *Signed) {
		signed.Signature[3] ^= 0x01
	})
	if _, err := VerifyWindowDelegationAdmission(flipped, testShareDelegationCheck(7)); !errors.Is(err, ErrSignedSignature) {
		t.Errorf("a flipped signature: %v", err)
	}
	withEvidence := testShareSpoiled(t, testShareDelegation(t, cert, testShareSignerSeed, nil), func(signed *Signed) {
		signed.Webauthn = &WebAuthnEvidence{KeyId: testShareId}
	})
	if _, err := VerifyWindowDelegationAdmission(withEvidence, testShareDelegationCheck(7)); !errors.Is(err, ErrSignedEvidence) {
		t.Errorf("a share delegation with identity-only evidence: %v", err)
	}
}

// A share link's delegation carries its ShareCert and its signer's public key and double signature. QD-1730 puts the
// ShareKey in the certificate, bringing the certificate to about 7.4 KB and the delegation to about 13 KB.
func TestAShareDelegationFitsItsBound(t *testing.T) {
	cert := testShareCert(t, 7, testShareSignerSeed, testDelegationWeekMs)
	if len(cert) < 7*1024 || DefaultShareCertSettings().MaxByteCount < len(cert) {
		t.Errorf("a cert of %d bytes", len(cert))
	}
	delegation := testShareDelegation(t, cert, testShareSignerSeed, nil)
	if len(delegation) < 12*1024 || DefaultWindowDelegationSettings().MaxByteCount < len(delegation) {
		t.Errorf("a delegation of %d bytes", len(delegation))
	}
	signed := &Signed{}
	if err := proto.Unmarshal(delegation, signed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signed.GetPublicKey(), testShareSignerKey.PublicKey()) || len(signed.GetSignature()) != SigningSignatureSize {
		t.Errorf("a delegation carrying a key of %d bytes and a signature of %d", len(signed.GetPublicKey()), len(signed.GetSignature()))
	}
	if !bytes.Equal(signed.GetKeyId(), testShareKeyId(testShareSignerKey.PublicKey())) {
		t.Error("a key_id that is not the signer's hash")
	}

	certificate := &Signed{}
	if err := proto.Unmarshal(cert, certificate); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(certificate.GetPublicKey(), testShareKey.PublicKey()) {
		t.Error("the certificate did not carry the ShareKey")
	}
	if _, err := VerifyWindowDelegationAdmission(delegation, testShareDelegationCheck(7)); err != nil {
		t.Errorf("a share delegation carrying both keys: %v", err)
	}

	before := &WindowDelegationSettings{MaxByteCount: 2 * 1024}
	delegationBody := testDelegation()
	delegationBody.ShareId, delegationBody.ShareCert = testShareId, cert
	if _, err := WindowDelegationSigned(delegationBody, func(purpose string, signedType SignedType, body []byte) (*Signed, error) {
		return ShareSignerSign(testShareId, testShareSignerSeed, body)
	}, before); !errors.Is(err, ErrWindowDelegationMalformed) {
		t.Errorf("signed past a 2 KiB bound: %v", err)
	}
	check := testShareDelegationCheck(7)
	check.Settings = before
	if _, err := VerifyWindowDelegationAdmission(delegation, check); !errors.Is(err, ErrWindowDelegationMalformed) {
		t.Errorf("verified past a 2 KiB bound: %v", err)
	}
}

// A share's fields ride only a share signer's delegation: an identity key's delegation that names a share is refused
// at the signer and at the verifier, a share signer's delegation without its certificate at both, and a share's
// delegation signed under another share's name at the signer.
func TestAShareRidesOnlyAShareSignersDelegation(t *testing.T) {
	cert := testShareCert(t, 7, testShareSignerSeed, testDelegationWeekMs)
	identitySign := func(purpose string, signedType SignedType, body []byte) (*Signed, error) {
		return &Signed{
			Body: body, SignerId: testDelegationSubjectId, Type: uint32(signedType),
			Signature: testDelegationSubjectKey.Sign(purpose, signedType, body),
		}, nil
	}
	shareSign := func(shareId []byte) func(purpose string, signedType SignedType, body []byte) (*Signed, error) {
		return func(purpose string, signedType SignedType, body []byte) (*Signed, error) {
			return ShareSignerSign(shareId, testShareSignerSeed, body)
		}
	}
	withShare := testDelegation()
	withShare.ShareId, withShare.ShareCert = testShareId, cert
	noCert := testDelegation()
	noCert.ShareId = testShareId
	for name, err := range map[string]error{
		"an identity key signing a share":   testDelegationSignError(WindowDelegationSigned(withShare, identitySign, nil)),
		"a share without its certificate":   testDelegationSignError(WindowDelegationSigned(noCert, shareSign(testShareId), nil)),
		"a share signed under another name": testDelegationSignError(WindowDelegationSigned(withShare, shareSign(testDelegationOtherId), nil)),
		"a share signer naming no share":    testDelegationSignError(WindowDelegationSigned(testDelegation(), shareSign(testShareId), nil)),
	} {
		if !errors.Is(err, ErrWindowDelegationShare) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the verifier refuses an identity-signed delegation that carries a share, built past the signer's own check
	body, _ := proto.MarshalOptions{Deterministic: true}.Marshal(withShare)
	signed, _ := identitySign(SignedPurposeWindowDelegation, SignedType_SIGNED_WINDOW_DELEGATION, body)
	signedBytes, _ := proto.Marshal(signed)
	if _, err := VerifyWindowDelegationAdmission(signedBytes, testShareDelegationCheck(7)); !errors.Is(err, ErrWindowDelegationShare) {
		t.Errorf("an identity key's delegation carrying a share: %v", err)
	}
}

func testDelegationSignError(_ []byte, err error) error {
	return err
}

// A Signed's bytes over body as signedType under purpose window-delegation, by key with its ML-DSA-65 half
// deterministic, under signerId and keyId, carrying carried in public_key where it is set.
func testShareSign(t testing.TB, key *SigningKey, signerId []byte, keyId []byte, signedType SignedType, body []byte, carried []byte) []byte {
	t.Helper()
	signature, err := key.signDeterministic(SignedPurposeWindowDelegation, signedType, body)
	if err != nil {
		t.Fatal(err)
	}
	return testDelegationMarshal(t, &Signed{
		Body: body, SignerId: signerId, KeyId: keyId, Signature: signature, Type: uint32(signedType), PublicKey: carried,
	})
}

// A key's hash, as a key_id holds it.
func testShareKeyId(publicKey []byte) []byte {
	keyHash := SigningKeyHash(publicKey)
	return keyHash[:]
}

// signedBytes with mutate applied to its Signed.
func testShareSpoiled(t testing.TB, signedBytes []byte, mutate func(signed *Signed)) []byte {
	t.Helper()
	signed := &Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		t.Fatal(err)
	}
	mutate(signed)
	return testDelegationMarshal(t, signed)
}

// A public key of one key's Ed25519 half and another's ML-DSA-65 half.
func testShareSplicedKey(ed25519Of *SigningKey, mlDsaOf *SigningKey) []byte {
	return append(bytes.Clone(ed25519Of.PublicKey()[:testShareEd25519KeySize]), mlDsaOf.PublicKey()[testShareEd25519KeySize:]...)
}

// One way a double signature arrives with a half that is not its signer's.
type testShareHalfFault struct {
	name   string
	mutate func(signed *Signed)
}

// Each half of a double signature dropped, changed, or swapped for the same half of other, another key's signature
// over the same bytes.
func testShareHalfFaults(other []byte) []testShareHalfFault {
	split := testShareEd25519SignatureSize
	return []testShareHalfFault{
		{"the ed25519 half dropped", func(signed *Signed) { signed.Signature = bytes.Clone(signed.Signature[split:]) }},
		{"the ml-dsa-65 half dropped", func(signed *Signed) { signed.Signature = bytes.Clone(signed.Signature[:split]) }},
		{"the ed25519 half changed", func(signed *Signed) { signed.Signature[3] ^= 0x01 }},
		{"the ml-dsa-65 half changed", func(signed *Signed) { signed.Signature[split+100] ^= 0x01 }},
		{"the ed25519 half another key's", func(signed *Signed) {
			signed.Signature = append(bytes.Clone(other[:split]), signed.Signature[split:]...)
		}},
		{"the ml-dsa-65 half another key's", func(signed *Signed) {
			signed.Signature = append(bytes.Clone(signed.Signature[:split]), other[split:]...)
		}},
	}
}

// The refusal an error names, as the share vector file writes it: a cert's own checks apart from the delegation's.
func testShareRefusal(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrShareCertMalformed):
		return "cert malformed"
	case errors.Is(err, ErrShareCertSigner) && errors.Is(err, ErrSignedSignature):
		return "cert signature"
	case errors.Is(err, ErrShareCertSigner) && errors.Is(err, ErrSignedKey):
		return "cert key"
	case errors.Is(err, ErrShareCertSigner):
		return "cert signer"
	case errors.Is(err, ErrShareCertExpired), errors.Is(err, ErrShareCertLifetime), errors.Is(err, ErrShareCertGeneration):
		return "cert time"
	case errors.Is(err, ErrSignedKey):
		return "key"
	default:
		return testDelegationRefusal(err)
	}
}

// The file. Every bytes value is lowercase hex.
type testShareVectors struct {
	Comment string `json:"comment"`
	NowMs   int64  `json:"now_ms"`
	// The share the host serves, its pinned ShareKey hash, and its ratchet.
	ShareId         string `json:"share_id"`
	ShareKeySha256  string `json:"share_key_sha256"`
	Generation      uint64 `json:"generation"`
	NetworkId       string `json:"network_id"`
	WindowClientId  string `json:"window_client_id"`
	WindowClientKey string `json:"window_client_public_key"`
	TargetSidecarId string `json:"target_sidecar_id"`
	// Signed ShareCerts, each verified alone
	Certs []*testDelegationCase `json:"certs"`
	// share link delegations, each verified whole, its cert within
	Cases []*testDelegationCase `json:"cases"`
}

// The cert cases, from fixed seeds: the positive twins first, then each fault alone.
func testShareCertVectorCases(t testing.TB) []*testDelegationCase {
	t.Helper()
	cases := []*testDelegationCase{}
	add := func(name string, signedBytes []byte, refusal string) {
		cases = append(cases, &testDelegationCase{Name: name, Signed: hex.EncodeToString(signedBytes), Refusal: refusal})
	}
	body := testDelegationMarshal(t, testShareCertBody(7, testShareSignerKey.PublicKey(), testDelegationWeekMs))
	pinnedKeyId := testShareKeyId(testShareKey.PublicKey())
	good := testShareSign(t, testShareKey, testShareId, pinnedKeyId, SignedType_SIGNED_SHARE_CERT, body, testShareKey.PublicKey())
	other := &Signed{}
	if err := proto.Unmarshal(testShareSign(t, testShareOtherKey, testShareId, pinnedKeyId, SignedType_SIGNED_SHARE_CERT, body, testShareKey.PublicKey()), other); err != nil {
		t.Fatal(err)
	}

	add("valid", good, "")
	add("no ShareKey carried", testShareSpoiled(t, good, func(signed *Signed) { signed.PublicKey = nil }), "cert key")
	for _, fault := range testShareHalfFaults(other.GetSignature()) {
		add(fault.name, testShareSpoiled(t, good, fault.mutate), "cert signature")
	}
	add("another key carried", testShareSpoiled(t, good, func(signed *Signed) { signed.PublicKey = testShareOtherKey.PublicKey() }), "cert key")
	add("another key's signature under the pinned key's key_id", testDelegationMarshal(t, other), "cert signature")
	// the form before owner decision 821: a ShareSigner of an Ed25519 key alone
	ed25519Signer := testShareCertBody(7, testShareSignerKey.PublicKey()[:testShareEd25519KeySize], testDelegationWeekMs)
	add("a signer key of 32 bytes", testShareSign(t, testShareKey, testShareId, pinnedKeyId, SignedType_SIGNED_SHARE_CERT,
		testDelegationMarshal(t, ed25519Signer), testShareKey.PublicKey()), "cert malformed")
	return cases
}

// The delegation cases, from fixed seeds: the positive twins first, then each fault alone.
func testShareDelegationVectorCases(t testing.TB) []*testDelegationCase {
	t.Helper()
	cases := []*testDelegationCase{}
	add := func(name string, signedBytes []byte, refusal string) {
		cases = append(cases, &testDelegationCase{Name: name, Signed: hex.EncodeToString(signedBytes), Refusal: refusal})
	}
	pinnedKeyId := testShareKeyId(testShareKey.PublicKey())
	// a cert of generation 7 by the ShareKey for signerPublicKey
	certFor := func(signerPublicKey []byte) []byte {
		return testShareSign(t, testShareKey, testShareId, pinnedKeyId, SignedType_SIGNED_SHARE_CERT,
			testDelegationMarshal(t, testShareCertBody(7, signerPublicKey, testDelegationWeekMs)), testShareKey.PublicKey())
	}
	bodyWith := func(cert []byte) []byte {
		delegation := testDelegation()
		delegation.ShareId, delegation.ShareCert = testShareId, cert
		return testDelegationBody(t, delegation)
	}
	cert := certFor(testShareSignerKey.PublicKey())
	body := bodyWith(cert)
	signerPublicKey := testShareSignerKey.PublicKey()
	signerKeyId := testShareKeyId(signerPublicKey)
	good := testShareSign(t, testShareSignerKey, testShareId, signerKeyId, SignedType_SIGNED_WINDOW_DELEGATION, body, signerPublicKey)
	other := &Signed{}
	if err := proto.Unmarshal(testShareSign(t, testShareOtherKey, testShareId, signerKeyId, SignedType_SIGNED_WINDOW_DELEGATION, body, nil), other); err != nil {
		t.Fatal(err)
	}

	add("valid", good, "")
	add("no key carried, the cert's in its place", testShareSpoiled(t, good, func(signed *Signed) { signed.PublicKey = nil }), "")
	for _, fault := range testShareHalfFaults(other.GetSignature()) {
		add(fault.name, testShareSpoiled(t, good, fault.mutate), "signature")
	}
	add("another key carried", testShareSpoiled(t, good, func(signed *Signed) { signed.PublicKey = testShareOtherKey.PublicKey() }), "key")

	// the cert certifies a key one of whose halves is another key's, and the delegation names and carries that key
	for _, spliced := range []struct {
		name string
		key  []byte
	}{
		{"a certified key whose ed25519 half is another key's", testShareSplicedKey(testShareOtherKey, testShareSignerKey)},
		{"a certified key whose ml-dsa-65 half is another key's", testShareSplicedKey(testShareSignerKey, testShareOtherKey)},
	} {
		add(spliced.name, testShareSign(t, testShareSignerKey, testShareId, testShareKeyId(spliced.key), SignedType_SIGNED_WINDOW_DELEGATION,
			bodyWith(certFor(spliced.key)), spliced.key), "signature")
	}

	// the cert within with its ML-DSA-65 half changed, the delegation signed over it as it is
	spoiledCert := testShareSpoiled(t, cert, func(signed *Signed) { signed.Signature[testShareEd25519SignatureSize+100] ^= 0x01 })
	add("a cert whose ml-dsa-65 half is changed", testShareSign(t, testShareSignerKey, testShareId, signerKeyId,
		SignedType_SIGNED_WINDOW_DELEGATION, bodyWith(spoiledCert), signerPublicKey), "cert signature")
	bareCert := testShareSpoiled(t, cert, func(signed *Signed) { signed.PublicKey = nil })
	add("a cert that carries no ShareKey", testShareSign(t, testShareSignerKey, testShareId, signerKeyId,
		SignedType_SIGNED_WINDOW_DELEGATION, bodyWith(bareCert), signerPublicKey), "cert key")

	// the form before owner decision 821: a ShareSigner of an Ed25519 key alone, certified and signing alone, the raw key
	// of its seed, which nothing signs with any more
	singleSigner := ed25519.NewKeyFromSeed(testShareSignerSeed)
	singlePublicKey := singleSigner.Public().(ed25519.PublicKey)
	singleKeyId := sha256.Sum256(singlePublicKey)
	singleBody := bodyWith(certFor(singlePublicKey))
	add("an Ed25519 signer alone", testDelegationMarshal(t, &Signed{
		Body: singleBody, SignerId: testShareId, KeyId: singleKeyId[:], Type: uint32(SignedType_SIGNED_WINDOW_DELEGATION),
		Signature: ed25519.Sign(singleSigner, SignedBytes(SignedPurposeWindowDelegation, SignedType_SIGNED_WINDOW_DELEGATION, singleBody)),
	}), "cert malformed")
	return cases
}

// The whole file's bytes, built on this leg.
func testShareVectorBytes(t testing.TB) []byte {
	t.Helper()
	check := testDelegationCheck()
	vectors := &testShareVectors{
		Comment: "Share link vectors (sidecar design §17.9's share signers, D-BRIDGE-17, under owner decision 821's " +
			"double keys): each of certs is a Signed ShareCert verified alone, and each of cases a Signed " +
			"WindowDelegation a contract carries, its ShareCert within, verified against the host below at now_ms, " +
			"which serves share_id under the pinned ShareKey hash share_key_sha256 with generation its ratchet; refusal " +
			"names the check that refuses it, empty for one that verifies, cert naming the ShareCert's own checks. " +
			"Every key is a double key (Ed25519 || ML-DSA-65, 1,984 B; signatures 3,373 B, the ML-DSA-65 half " +
			"deterministic here) from a fixed seed, apart from the Ed25519 signer of the form before the switch, " +
			"which is refused. Synthetic ids and keys.",
		NowMs:           check.NowMs,
		ShareId:         hex.EncodeToString(testShareId),
		ShareKeySha256:  hex.EncodeToString(testShareKeyId(testShareKey.PublicKey())),
		Generation:      7,
		NetworkId:       hex.EncodeToString(check.NetworkId),
		WindowClientId:  hex.EncodeToString(check.WindowClientId),
		WindowClientKey: hex.EncodeToString(check.WindowClientPublicKey),
		TargetSidecarId: hex.EncodeToString(check.TargetSidecarId),
		Certs:           testShareCertVectorCases(t),
		Cases:           testShareDelegationVectorCases(t),
	}
	encoded, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(encoded, '\n')
}

func TestShareDelegationVectorsAreByteEqual(t *testing.T) {
	built := testShareVectorBytes(t)
	if *testUpdateDelegationVectors {
		if err := os.WriteFile(testShareVectorsPath, built, 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	held, err := os.ReadFile(testShareVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(built, held) {
		t.Fatalf("%s differs from what this leg builds; rewrite it with -update-delegation-vectors and read the diff", testShareVectorsPath)
	}
}

// The file read as a consumer reads it, with the keys it holds and nothing else: the positive twins verify, and a
// cert or delegation with one half of its signature or of its signer's key changed, dropped or swapped is refused,
// as is the form before the switch, each by the check the file names.
func TestShareDelegationVectorsVerify(t *testing.T) {
	held, err := os.ReadFile(testShareVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	vectors := &testShareVectors{}
	if err := json.Unmarshal(held, vectors); err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		decoded, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	for _, cases := range [][]*testDelegationCase{vectors.Certs, vectors.Cases} {
		if len(cases) < 2 || cases[0].Refusal != "" {
			t.Fatal("the file holds no positive twin first")
		}
	}
	shareId, shareKeyHash := decode(vectors.ShareId), decode(vectors.ShareKeySha256)
	certCheck := &ShareCertCheck{ShareId: shareId, ShareKeySha256: shareKeyHash, NowMs: vectors.NowMs, Generation: vectors.Generation}
	for _, testCase := range vectors.Certs {
		cert, err := VerifyShareCert(decode(testCase.Signed), certCheck)
		if got := testShareRefusal(err); got != testCase.Refusal {
			t.Errorf("%s: refusal %q, want %q", testCase.Name, got, testCase.Refusal)
		}
		if (err == nil) != (cert != nil) {
			t.Errorf("%s: a cert beside the error %v", testCase.Name, err)
		}
	}
	check := &WindowDelegationCheck{
		NetworkId:             decode(vectors.NetworkId),
		WindowClientId:        decode(vectors.WindowClientId),
		WindowClientPublicKey: decode(vectors.WindowClientKey),
		TargetSidecarId:       decode(vectors.TargetSidecarId),
		NowMs:                 vectors.NowMs,
		// the file's host admits no identity, so only a share's signer can pass
		IdentityKey: func(sidecarId []byte) ([]byte, bool) { return nil, false },
		Share: func(id []byte) (*WindowDelegationShare, bool) {
			return &WindowDelegationShare{ShareKeySha256: shareKeyHash, Generation: vectors.Generation}, bytes.Equal(id, shareId)
		},
	}
	for _, testCase := range vectors.Cases {
		admission, err := VerifyWindowDelegationAdmission(decode(testCase.Signed), check)
		if got := testShareRefusal(err); got != testCase.Refusal {
			t.Errorf("%s: refusal %q, want %q", testCase.Name, got, testCase.Refusal)
		}
		if (err == nil) != (admission != nil) {
			t.Errorf("%s: an admission beside the error %v", testCase.Name, err)
		}
		if admission != nil && admission.ShareCert.GetConfigGeneration() != vectors.Generation {
			t.Errorf("%s: admitted without its cert", testCase.Name)
		}
	}
}
