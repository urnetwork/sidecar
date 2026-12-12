package bridge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"
)

// A fixed synthetic double key.
func testDoubleKey(t testing.TB, label string) *SigningKey {
	seed := sha256.Sum256([]byte("sig-key test seed " + label))
	key, err := NewSigningKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// A Signed by key, its ML-DSA half deterministic.
func testSignDouble(t testing.TB, key *SigningKey, purpose string, signedType SignedType, body []byte) *Signed {
	signature, err := key.signDeterministic(purpose, signedType, body)
	if err != nil {
		t.Fatal(err)
	}
	return &Signed{Body: body, Signature: signature, Type: uint32(signedType)}
}

func TestSigningKeySizesAndDerivation(t *testing.T) {
	key := testDoubleKey(t, "a")
	publicKey := key.PublicKey()
	if len(publicKey) != 1984 || SigningPublicKeySize != 1984 || SigningSignatureSize != 3373 {
		t.Fatalf("sizes %d %d %d", len(publicKey), SigningPublicKeySize, SigningSignatureSize)
	}
	again := testDoubleKey(t, "a")
	if !bytes.Equal(again.PublicKey(), publicKey) {
		t.Error("one seed, two keys")
	}
	if bytes.Equal(testDoubleKey(t, "b").PublicKey(), publicKey) {
		t.Error("two seeds, one key")
	}
	// The halves are distinct derivations: the Ed25519 half is not the seed's own Ed25519 key.
	seed := sha256.Sum256([]byte("sig-key test seed a"))
	if bytes.Equal(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey), publicKey[:32]) {
		t.Error("the Ed25519 half is the raw seed's key")
	}
	for _, size := range []int{0, 31, 33} {
		if _, err := NewSigningKey(make([]byte, size)); !errors.Is(err, ErrSigningKeySeed) {
			t.Errorf("seed of %d: %v", size, err)
		}
	}
	hash := SigningKeyHash(publicKey)
	want := sha256.Sum256(append([]byte("urnetwork-sidecar-v1/signing-key\x00"), publicKey...))
	if hash != want {
		t.Error("key hash")
	}
}

func TestSigningKeySignsAndVerifies(t *testing.T) {
	key := testDoubleKey(t, "a")
	publicKey := key.PublicKey()
	signature, err := key.Sign("authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody)
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != SigningSignatureSize {
		t.Fatalf("signature of %d", len(signature))
	}
	if err := Verify(publicKey, "authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody, signature); err != nil {
		t.Fatal(err)
	}
	deterministic, _ := key.signDeterministic("authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody)
	again, _ := key.signDeterministic("authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody)
	if !bytes.Equal(deterministic, again) {
		t.Error("deterministic signing differs")
	}
	if err := Verify(publicKey, "authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody, deterministic); err != nil {
		t.Fatal(err)
	}
	if _, err := key.Sign("presence-act", SignedType_SIGNED_SIDECAR_REVOKE, testBody); !errors.Is(err, ErrSignedPurpose) {
		t.Errorf("presence-act signed: %v", err)
	}
	otherKey := testDoubleKey(t, "b").PublicKey()
	otherSignature, _ := testDoubleKey(t, "b").signDeterministic("authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody)

	spoil := func(index int) []byte {
		spoiled := bytes.Clone(signature)
		spoiled[index] ^= 0x01
		return spoiled
	}
	mixed := append(bytes.Clone(otherSignature[:64]), signature[64:]...)
	mixed2 := append(bytes.Clone(signature[:64]), otherSignature[64:]...)
	for name, tc := range map[string]struct {
		key, signature []byte
		want           error
	}{
		"ed25519 half only":   {publicKey, signature[:64], ErrSignedSignature},
		"ml-dsa half only":    {publicKey, signature[64:], ErrSignedSignature},
		"short":               {publicKey, signature[:len(signature)-1], ErrSignedSignature},
		"long":                {publicKey, append(bytes.Clone(signature), 0), ErrSignedSignature},
		"ed25519 half wrong":  {publicKey, spoil(3), ErrSignedSignature},
		"ml-dsa half wrong":   {publicKey, spoil(100), ErrSignedSignature},
		"another's ed25519":   {publicKey, mixed, ErrSignedSignature},
		"another's ml-dsa":    {publicKey, mixed2, ErrSignedSignature},
		"another key":         {otherKey, signature, ErrSignedSignature},
		"ed25519 key only":    {publicKey[:32], signature, ErrSignedKey},
		"key short":           {publicKey[:1983], signature, ErrSignedKey},
		"key half swapped":    {append(bytes.Clone(otherKey[:32]), publicKey[32:]...), signature, ErrSignedSignature},
		"ml-dsa half swapped": {append(bytes.Clone(publicKey[:32]), otherKey[32:]...), signature, ErrSignedSignature},
	} {
		if err := Verify(tc.key, "authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody, tc.signature); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := Verify(publicKey, "acl", SignedType_SIGNED_SIDECAR_REVOKE, testBody, signature); !errors.Is(err, ErrSignedSignature) {
		t.Errorf("another purpose: %v", err)
	}
}

func TestVerifySignedDouble(t *testing.T) {
	key := testDoubleKey(t, "a")
	publicKey := key.PublicKey()
	keyHash := SigningKeyHash(publicKey)
	otherKey := testDoubleKey(t, "b").PublicKey()
	signed := testSignDouble(t, key, "authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody)
	carrying := proto.CloneOf(signed)
	carrying.PublicKey = publicKey
	carryingOther := proto.CloneOf(signed)
	carryingOther.PublicKey = otherKey
	withAssertion := proto.CloneOf(signed)
	withAssertion.Webauthn = &WebAuthnEvidence{AuthenticatorData: []byte{1}}

	for name, tc := range map[string]struct {
		signed *Signed
		key    []byte
		want   error
	}{
		"by key":                      {signed, publicKey, nil},
		"by key, carrying it":         {carrying, publicKey, nil},
		"by key, carrying another":    {carryingOther, publicKey, ErrSignedKey},
		"by hash":                     {carrying, keyHash[:], nil},
		"by hash, carrying none":      {signed, keyHash[:], ErrSignedKey},
		"by hash, carrying another":   {carryingOther, keyHash[:], ErrSignedKey},
		"a record of another length":  {carrying, publicKey[:32], ErrSignedKey},
		"an assertion with no key_id": {withAssertion, publicKey, ErrSignedEvidence},
	} {
		err := VerifySigned(tc.signed, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgDouble, tc.key)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A double Signed is no Ed25519 one, and the reverse.
	if err := VerifySigned(signed, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgEd25519, publicKey[:32]); err == nil {
		t.Error("double passed as ed25519")
	}
	ed := testSignEd25519("authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody)
	if err := VerifySigned(ed, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgDouble, publicKey); err == nil {
		t.Error("ed25519 passed as double")
	}
}

func TestVerifySignedIdentityFromUsesTheExactOriginalSection(t *testing.T) {
	const purpose = "evs-path-epoch"
	const kind = SignedType_SIGNED_EVS_PATH_MAP
	body := []byte{0x08, 0x81, 0x00, 0x98, 0x01, 0x07}
	raw := append([]byte("outside"), body...)
	raw = append(raw, 0xff)
	section := io.NewSectionReader(bytes.NewReader(raw), int64(len("outside")), int64(len(body)))
	if _, err := section.Seek(2, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	double := testDoubleKey(t, "detached")
	key := double.PublicKey()
	keyHash := SigningKeyHash(key)
	carried := testSignDouble(t, double, purpose, kind, body)
	carried.PublicKey = key
	ed := testSignEd25519(purpose, kind, body)
	ed.PublicKey = []byte("ignored by Ed25519")
	for _, tc := range []struct {
		signed *Signed
		alg    SignedKeyAlg
		key    []byte
	}{
		{signed: ed, alg: SignedKeyAlgEd25519, key: testEd25519Public()},
		{signed: carried, alg: SignedKeyAlgDouble, key: key},
		{signed: carried, alg: SignedKeyAlgDouble, key: keyHash[:]},
	} {
		if err := VerifySigned(tc.signed, purpose, kind, tc.alg, tc.key); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySignedIdentityFrom(tc.signed, purpose, kind, tc.alg, tc.key, section); err == nil {
			t.Fatal("accepted two body sources")
		}
		envelope := proto.CloneOf(tc.signed)
		envelope.Body = nil
		got, err := VerifySignedIdentityFrom(envelope, purpose, kind, tc.alg, tc.key, section)
		if err != nil || got != SignedBytesSha256(purpose, kind, body) {
			t.Fatalf("algorithm %d, key size %d: %x %v", tc.alg, len(tc.key), got, err)
		}
		short := io.NewSectionReader(bytes.NewReader(body[:len(body)-1]), 0, int64(len(body)))
		if _, err := VerifySignedIdentityFrom(envelope, purpose, kind, tc.alg, tc.key, short); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("partial body: %v", err)
		}
		if _, err := VerifySignedIdentityFrom(envelope, "other", kind, tc.alg, tc.key, section); !errors.Is(err, ErrSignedSignature) {
			t.Fatalf("another domain: %v", err)
		}
		if _, err := VerifySignedIdentityFrom(envelope, purpose, SignedType_SIGNED_SIDECAR_REVOKE, tc.alg, tc.key, section); !errors.Is(err, ErrSignedTypeMismatch) {
			t.Fatalf("another type: %v", err)
		}
		for _, at := range []int{0, len(envelope.Signature) - 1} {
			envelope.Signature[at] ^= 1
			if _, err := VerifySignedIdentityFrom(envelope, purpose, kind, tc.alg, tc.key, section); !errors.Is(err, ErrSignedSignature) {
				t.Fatalf("changed signature at %d: %v", at, err)
			}
			envelope.Signature[at] ^= 1
		}
		if tc.alg == SignedKeyAlgDouble {
			envelope.PublicKey[0] ^= 1
			if _, err := VerifySignedIdentityFrom(envelope, purpose, kind, tc.alg, tc.key, section); !errors.Is(err, ErrSignedKey) {
				t.Fatalf("unbound carried key: %v", err)
			}
		}
	}
}

func TestSignedCheckCache(t *testing.T) {
	if _, err := NewSignedCheckCache(&SignedCheckCacheSettings{}); err == nil {
		t.Error("a zero limit")
	}
	cache, err := NewSignedCheckCache(&SignedCheckCacheSettings{MaxEntryCount: 2})
	if err != nil {
		t.Fatal(err)
	}
	key := testDoubleKey(t, "a")
	publicKey := key.PublicKey()
	encode := func(signed *Signed) []byte {
		encoded, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	first := encode(testSignDouble(t, key, "authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody))
	if _, err := cache.VerifySigned(first, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgDouble, publicKey); err != nil {
		t.Fatal(err)
	}
	if cache.Len() != 1 {
		t.Fatalf("kept %d", cache.Len())
	}
	// A kept pass answers only the check it was: another key or purpose checks afresh and refuses.
	if _, err := cache.VerifySigned(first, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgDouble, testDoubleKey(t, "b").PublicKey()); err == nil {
		t.Error("a kept pass answered for another key")
	}
	if _, err := cache.VerifySigned(first, "acl", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgDouble, publicKey); err == nil {
		t.Error("a kept pass answered for another purpose")
	}
	bad := bytes.Clone(first)
	bad[len(bad)-10] ^= 0x01
	if _, err := cache.VerifySigned(bad, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgDouble, publicKey); err == nil {
		t.Error("a spoiled signature passed")
	}
	if cache.Len() != 1 {
		t.Errorf("refusals kept: %d", cache.Len())
	}
	for i := range 3 {
		body := []byte{byte(i)}
		encoded := encode(testSignDouble(t, key, "authority", SignedType_SIGNED_SIDECAR_REVOKE, body))
		if _, err := cache.VerifySigned(encoded, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgDouble, publicKey); err != nil {
			t.Fatal(err)
		}
	}
	if cache.Len() != 2 {
		t.Errorf("past the limit: %d", cache.Len())
	}

	// Concurrent readers of one Signed, released together by a barrier.
	var start, done sync.WaitGroup
	start.Add(1)
	for range 8 {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()
			if _, err := cache.VerifySigned(first, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgDouble, publicKey); err != nil {
				t.Error(err)
			}
		}()
	}
	start.Done()
	done.Wait()
	if cache.Len() != 2 {
		t.Errorf("after concurrent checks: %d", cache.Len())
	}
}

// The seam is the double key since the identity key switched (sig-switch-identity): a seam key is NewSigningKey's key
// of its seed, to the byte, its signatures both halves, hedged in the product and deterministic in tests, and every
// seam size and algorithm the double key's.
func TestSigningSeamIsTheDoubleKey(t *testing.T) {
	seed := sha256.Sum256([]byte("seam"))
	key, err := SigningKeyFromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	doubleKey, err := NewSigningKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key.PublicKey(), doubleKey.PublicKey()) || !bytes.Equal(key.Seed(), seed[:]) || key.SigningKey() == nil ||
		!bytes.Equal(key.SigningKey().PublicKey(), doubleKey.PublicKey()) {
		t.Fatal("seam key is not the seed's double key")
	}
	if bytes.Equal(key.PublicKey()[:ed25519.PublicKeySize], ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)) {
		t.Fatal("the seam's Ed25519 half is the raw seed's key, not its HKDF half's")
	}
	signature := key.Sign("authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody)
	if len(signature) != SigningSignatureSize ||
		Verify(doubleKey.PublicKey(), "authority", SignedType_SIGNED_SIDECAR_REVOKE, testBody, signature) != nil {
		t.Fatal("seam signature is not the double key's")
	}
	signed := &Signed{Body: testBody, Signature: signature, Type: uint32(SignedType_SIGNED_SIDECAR_REVOKE)}
	if err := VerifySigned(signed, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgSigning, key.PublicKey()); err != nil {
		t.Fatal(err)
	}
	// either half alone refuses
	for _, half := range []func([]byte) []byte{
		func(signature []byte) []byte {
			return append(make([]byte, ed25519.SignatureSize), signature[ed25519.SignatureSize:]...)
		},
		func(signature []byte) []byte {
			return append(bytes.Clone(signature[:ed25519.SignatureSize]), make([]byte, len(signature)-ed25519.SignatureSize)...)
		},
	} {
		halved := &Signed{Body: testBody, Signature: half(signature), Type: uint32(SignedType_SIGNED_SIDECAR_REVOKE)}
		if err := VerifySigned(halved, "authority", SignedType_SIGNED_SIDECAR_REVOKE, SignedKeyAlgSigning, key.PublicKey()); err == nil {
			t.Error("a seam signature with one half zeroed verified")
		}
	}
	// the product's key signs hedged, a test key deterministically
	if message := []byte("m"); bytes.Equal(key.SignMessage(message), key.SignMessage(message)) {
		t.Error("a product seam key signed one message twice to the same bytes")
	}
	testKey, err := TestSigningKeyFromSeed(seed[:])
	if err != nil || !bytes.Equal(testKey.PublicKey(), key.PublicKey()) ||
		!bytes.Equal(testKey.SignMessage([]byte("m")), testKey.SignMessage([]byte("m"))) {
		t.Errorf("a test seam key: %v", err)
	}
	if !VerifySigningMessage(key.PublicKey(), []byte("m"), key.SignMessage([]byte("m"))) ||
		VerifySigningMessage(key.PublicKey()[:31], []byte("m"), key.SignMessage([]byte("m"))) ||
		VerifySigningMessage(key.PublicKey(), []byte("m"), key.SignMessage([]byte("m"))[:ed25519.SignatureSize]) {
		t.Error("VerifySigningMessage")
	}
	if SigningPublicKeyByteCount != SigningPublicKeySize || SigningSignatureByteCount != SigningSignatureSize ||
		SigningSeedByteCount != SigningKeySeedSize || SignedKeyAlgSigning != SignedKeyAlgDouble {
		t.Error("seam sizes")
	}
	if SigningPublicKeyHash(key.PublicKey()) != sha256.Sum256(key.PublicKey()) || SigningPublicKeyHash(key.PublicKey()) == SigningKeyHash(key.PublicKey()) {
		t.Error("seam hash")
	}
	if !bytes.Equal(TestSigningKey("x").PublicKey(), TestSigningKey("x").PublicKey()) ||
		bytes.Equal(TestSigningKey("x").PublicKey(), TestSigningKey("y").PublicKey()) {
		t.Error("TestSigningKey")
	}
}
