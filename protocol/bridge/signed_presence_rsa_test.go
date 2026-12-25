// §16.6's webauthn-rs256, where it is not webauthn-es256's: which modulus is a key, the one padding, and that a key of
// one kind never verifies as another. What the profiles share runs on this one too, in signed_presence_test.go and
// signed_test.go.

package bridge

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"math/big"
	"slices"
	"sync"
	"testing"
)

// The RSA keys of this run, the fixture key and one no record holds. Nothing here is a vector, so they need not be fixed.
var testRsaKeys = sync.OnceValues(func() ([]*rsa.PrivateKey, error) {
	keys := []*rsa.PrivateKey{}
	for range 2 {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
})

// The run's RSA key, with its public half as VerifySigned takes it: its modulus.
func testRsaKey(t testing.TB) (*rsa.PrivateKey, []byte) {
	keys, err := testRsaKeys()
	if err != nil {
		t.Fatal(err)
	}
	return keys[0], keys[0].N.Bytes()
}

// A second RSA key, as a key the signer never registered would be.
func testOtherRsaKey(t testing.TB) (*rsa.PrivateKey, []byte) {
	keys, err := testRsaKeys()
	if err != nil {
		t.Fatal(err)
	}
	return keys[1], keys[1].N.Bytes()
}

// A key of a WebAuthn profile.
type testWebAuthnKey struct {
	alg       SignedKeyAlg
	key       crypto.Signer
	publicKey []byte
}

// One key of each WebAuthn profile.
func testWebAuthnKeys(t testing.TB) []*testWebAuthnKey {
	p256Key, p256Public := testP256Key(t)
	rsaKey, rsaPublic := testRsaKey(t)
	return []*testWebAuthnKey{
		{alg: SignedKeyAlgWebAuthnEs256, key: p256Key, publicKey: p256Public},
		{alg: SignedKeyAlgWebAuthnRs256, key: rsaKey, publicKey: rsaPublic},
	}
}

// A modulus of bitCount bits, odd with its top bit set, which is all a check of its form reads.
func testRsaModulus(bitCount int) []byte {
	return bytes.Repeat([]byte{0xa5}, bitCount/8)
}

// Exactly one form is a key: 2,048 to 4,096 bits, big-endian, the top bit set, odd. A shorter key, one longer than a
// check should cost, a zero in front, and the forms another library writes are each refused, before a signature is read.
func TestPresenceRsaKeyTakesOneForm(t *testing.T) {
	origins := testFixtureOrigins(t)
	key, publicKey := testRsaKey(t)
	even := bytes.Clone(publicKey)
	even[len(even)-1] &^= 0x01
	topClear := bytes.Clone(publicKey)
	topClear[0] &^= 0x80
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	_, p256Public := testP256Key(t)
	refused := map[string][]byte{
		"no key":                  nil,
		"1,024 bits":              testRsaModulus(1024),
		"2,040 bits":              testRsaModulus(2040),
		"4,104 bits":              testRsaModulus(4104),
		"16,384 bits":             testRsaModulus(16384),
		"2,047 bits in 256 bytes": topClear,
		"a zero in front":         append([]byte{0x00}, publicKey...),
		"an even modulus":         even,
		"PKCS #1's DER":           x509.MarshalPKCS1PublicKey(&key.PublicKey),
		"a SubjectPublicKeyInfo":  spki,
		"a P-256 point":           p256Public,
		"an identity key":         testIdentityPublic(),
	}
	statement := testActStatements(1)[0]
	proof := testGoodWebAuthnAssertion(t, testProofPurpose, testProofType, testBody).
		sign(t, key, testProofPurpose, testProofType, testBody)
	countersigned := testCountersignedAct(t, []*testActStatement{statement}, testWebAuthnPresenceCheck(t, key, nil))[0]
	for name, refusedKey := range refused {
		if err := CheckPresencePublicKey(SignedKeyAlgWebAuthnRs256, refusedKey); !errors.Is(err, ErrSignedKey) {
			t.Errorf("%s: %v", name, err)
		}
		err := verifySigned(proof, testProofPurpose, testProofType, SignedKeyAlgWebAuthnRs256, refusedKey, origins)
		if !errors.Is(err, ErrSignedKey) {
			t.Errorf("%s under a proof: %v", name, err)
		}
		err = verifyPresenceCountersign(countersigned, statement.purpose, SignedKeyAlgWebAuthnRs256, refusedKey, origins)
		if !errors.Is(err, ErrSignedKey) {
			t.Errorf("%s under a countersignature: %v", name, err)
		}
	}
	for _, bitCount := range []int{2048, 3072, 4096} {
		if err := CheckPresencePublicKey(SignedKeyAlgWebAuthnRs256, testRsaModulus(bitCount)); err != nil {
			t.Errorf("%d bits: %v", bitCount, err)
		}
	}
}

// A countersignature by webauthn-rs256 of statement, with sign making the signature over the evidence's digest in place
// of the key's own way.
func testRsaCountersigned(
	t testing.TB,
	statement *testActStatement,
	key *rsa.PrivateKey,
	sign func(signedData []byte) ([]byte, error),
) *Signed {
	signed := testCountersignedAct(t, []*testActStatement{statement}, testWebAuthnPresenceCheck(t, key, nil))[0]
	clientDataHash := sha256.Sum256(signed.Webauthn.ClientDataJson)
	signature, err := sign(slices.Concat(signed.Webauthn.AuthenticatorData, clientDataHash[:]))
	if err != nil {
		t.Fatal(err)
	}
	signed.Webauthn.Signature = signature
	return signed
}

// One padding and one hash: a signature by the right key over the right bytes is refused in any other, PSS among them,
// which api's own tokens use, and so is a signature of another length.
func TestPresenceRsaSignatureTakesOnePadding(t *testing.T) {
	origins := testFixtureOrigins(t)
	statement := testActStatements(1)[0]
	key, publicKey := testRsaKey(t)
	pkcs1 := func(signedData []byte) ([]byte, error) {
		digest := sha256.Sum256(signedData)
		return rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	}
	cases := []struct {
		name string
		sign func(signedData []byte) ([]byte, error)
		want error
	}{
		{name: "PKCS #1 v1.5 with SHA-256", sign: pkcs1},
		{
			name: "PSS with SHA-256",
			sign: func(signedData []byte) ([]byte, error) {
				digest := sha256.Sum256(signedData)
				return rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], nil)
			},
			want: ErrSignedSignature,
		},
		{
			name: "PKCS #1 v1.5 with SHA-512",
			sign: func(signedData []byte) ([]byte, error) {
				digest := sha512.Sum512(signedData)
				return rsa.SignPKCS1v15(nil, key, crypto.SHA512, digest[:])
			},
			want: ErrSignedSignature,
		},
		{
			name: "PKCS #1 v1.5 with no hash named",
			sign: func(signedData []byte) ([]byte, error) {
				digest := sha256.Sum256(signedData)
				return rsa.SignPKCS1v15(nil, key, 0, digest[:])
			},
			want: ErrSignedSignature,
		},
		{
			name: "a zero in front",
			sign: func(signedData []byte) ([]byte, error) {
				signature, err := pkcs1(signedData)
				return append([]byte{0x00}, signature...), err
			},
			want: ErrSignedSignature,
		},
		{
			name: "a byte short",
			sign: func(signedData []byte) ([]byte, error) {
				signature, err := pkcs1(signedData)
				return signature[:len(signature)-1], err
			},
			want: ErrSignedSignature,
		},
		{
			name: "none",
			sign: func(signedData []byte) ([]byte, error) { return nil, nil },
			want: ErrSignedSignature,
		},
		{
			name: "the signature plus the modulus",
			sign: func(signedData []byte) ([]byte, error) {
				signature, err := pkcs1(signedData)
				sum := new(big.Int).Add(new(big.Int).SetBytes(signature), key.N)
				return sum.Bytes(), err
			},
			want: ErrSignedSignature,
		},
	}
	for _, c := range cases {
		signed := testRsaCountersigned(t, statement, key, c.sign)
		err := verifyPresenceCountersign(signed, statement.purpose, SignedKeyAlgWebAuthnRs256, publicKey, origins)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

// The record fixes a key's kind, never the message: what a key of one kind signed is refused under every other kind's
// algorithm and key, with the algorithm alone changed, the key alone, or both, at a proof and beside a decision.
func TestPresenceKeyOfOneKindNeverVerifiesAsAnother(t *testing.T) {
	origins := testFixtureOrigins(t)
	statement := testActStatements(1)[0]
	profiles := testPresenceProfiles(t)
	for _, signer := range profiles {
		countersigned := testCountersignedAct(t, []*testActStatement{statement}, signer.check)[0]
		for _, record := range profiles {
			for _, keyed := range profiles {
				err := verifyPresenceCountersign(countersigned, statement.purpose, record.alg, keyed.publicKey, origins)
				fits := record.alg == signer.alg && bytes.Equal(keyed.publicKey, signer.publicKey)
				if fits != (err == nil) {
					t.Errorf("%s's countersignature under %s with %s's key: %v", signer.name, record.name, keyed.name, err)
				}
			}
		}
	}
	webAuthnKeys := testWebAuthnKeys(t)
	for _, signer := range webAuthnKeys {
		proof := testGoodWebAuthnAssertion(t, testProofPurpose, testProofType, testBody).
			sign(t, signer.key, testProofPurpose, testProofType, testBody)
		for _, record := range webAuthnKeys {
			for _, keyed := range webAuthnKeys {
				err := verifySigned(proof, testProofPurpose, testProofType, record.alg, keyed.publicKey, origins)
				if fits := record.alg == signer.alg && keyed.alg == signer.alg; fits != (err == nil) {
					t.Errorf("alg %d's proof under alg %d with alg %d's key: %v", signer.alg, record.alg, keyed.alg, err)
				}
			}
		}
	}
}

// Another RSA key's signature is refused under the record's, and the record's own passes under no other.
func TestPresenceRsaSignatureOfAnotherKeyIsRefused(t *testing.T) {
	origins := testFixtureOrigins(t)
	statement := testActStatements(1)[0]
	key, publicKey := testRsaKey(t)
	otherKey, otherPublicKey := testOtherRsaKey(t)
	signed := testCountersignedAct(t, []*testActStatement{statement}, testWebAuthnPresenceCheck(t, key, nil))[0]
	otherSigned := testCountersignedAct(t, []*testActStatement{statement}, testWebAuthnPresenceCheck(t, otherKey, nil))[0]
	for name, err := range map[string]error{
		"another key's signature under the record's":   verifyPresenceCountersign(otherSigned, statement.purpose, SignedKeyAlgWebAuthnRs256, publicKey, origins),
		"the record's key's signature under another's": verifyPresenceCountersign(signed, statement.purpose, SignedKeyAlgWebAuthnRs256, otherPublicKey, origins),
	} {
		if !errors.Is(err, ErrSignedSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// CheckPresencePublicKey answers for the profiles' algorithms alone: a double key's is no presence key's.
func TestCheckPresencePublicKeyRefusesOtherAlgorithms(t *testing.T) {
	_, p256Public := testP256Key(t)
	_, rsaPublic := testRsaKey(t)
	for _, alg := range []SignedKeyAlg{0, testWithdrawnEd25519KeyAlg, SignedKeyAlgDouble, SignedKeyAlgWebAuthnRs256 + 1, -1} {
		for _, publicKey := range [][]byte{p256Public, rsaPublic, testIdentityPublic()} {
			if err := CheckPresencePublicKey(alg, publicKey); !errors.Is(err, ErrSignedKey) {
				t.Errorf("alg %d with a key of %d bytes: %v", alg, len(publicKey), err)
			}
		}
	}
	for _, alg := range []SignedKeyAlg{SignedKeyAlgEcdsaP256, SignedKeyAlgWebAuthnEs256} {
		if err := CheckPresencePublicKey(alg, p256Public); err != nil {
			t.Errorf("alg %d with a point: %v", alg, err)
		}
		if err := CheckPresencePublicKey(alg, rsaPublic); !errors.Is(err, ErrSignedKey) {
			t.Errorf("alg %d with a modulus: %v", alg, err)
		}
	}
}
