package sidecar

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The Worker leg has no file system, so the vectors are embedded.
//
//go:embed testdata/binding/vectors.json
var bindingVectorsJson []byte

// testdata/binding/vectors.json: a binding's seeds and fields, and the wrapper bytes they sign to, the same on
// every leg: the ClientKey's Ed25519 signs deterministically, and the vectors sign the identity key's ML-DSA half
// deterministically too (newSidecarIdentityBinding's test form), where a sidecar's own binding is hedged.
type bindingVector struct {
	Name              string `json:"name"`
	IdentitySeed      string `json:"identity_seed"`
	ClientKeySeed     string `json:"client_key_seed"`
	NetworkId         string `json:"network_id"`
	SidecarId         string `json:"sidecar_id"`
	ClientId          string `json:"client_id"`
	Generation        int64  `json:"generation"`
	IssuedAtMs        int64  `json:"issued_at_ms"`
	IdentityPublicKey string `json:"identity_public_key"`
	ClientPublicKey   string `json:"client_public_key"`
	SignedBinding     string `json:"signed_binding"`
}

var updateBindingVectors = flag.Bool("update-binding-vectors", false, "rewrite testdata/binding/vectors.json")

// Fixed synthetic seeds: identity 0x11.., ClientKey 0x51...
func testBindingSeeds() ([]byte, []byte) {
	return countingBytes(0x11, bridge.SigningSeedByteCount), countingBytes(0x51, ed25519.SeedSize)
}

// A binding of generation 1 with fixed synthetic ids and time.
func testBindingFields() *SidecarIdentityBinding {
	networkId, _ := IdFromBytes(countingBytes(0x01, 16))
	sidecarId, _ := IdFromBytes(countingBytes(0x21, 16))
	clientId, _ := IdFromBytes(countingBytes(0x31, 16))
	return &SidecarIdentityBinding{
		NetworkId:  networkId,
		SidecarId:  sidecarId,
		ClientId:   clientId,
		Generation: 1,
		IssuedAt:   time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC),
	}
}

// The synthetic binding's wrapper bytes, its identity signature deterministic.
func testSignedBinding(t *testing.T) []byte {
	t.Helper()
	identitySeed, clientKeySeed := testBindingSeeds()
	signedBinding, err := newSidecarIdentityBinding(testBindingFields(), identitySeed, clientKeySeed, true)
	if err != nil {
		t.Fatal(err)
	}
	return signedBinding
}

// The wrapper and body of signedBinding, decoded, for a test that breaks one part.
func splitTestBinding(t *testing.T, signedBinding []byte) (*bridge.SignedSidecarIdentityBinding, *bridge.SidecarIdentityBinding) {
	t.Helper()
	signed := &bridge.SignedSidecarIdentityBinding{}
	if err := proto.Unmarshal(signedBinding, signed); err != nil {
		t.Fatal(err)
	}
	body := &bridge.SidecarIdentityBinding{}
	if err := proto.Unmarshal(signed.Body, body); err != nil {
		t.Fatal(err)
	}
	return signed, body
}

// message's canonical bytes.
func marshalCanonical(t *testing.T, message proto.Message) []byte {
	t.Helper()
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A binding of both keys verifies, and answers exactly what was signed.
func TestBindingVerifiesBothSignatures(t *testing.T) {
	identitySeed, clientKeySeed := testBindingSeeds()
	binding, err := VerifySidecarIdentityBinding(testSignedBinding(t))
	if err != nil {
		t.Fatal(err)
	}
	want := testBindingFields()
	if binding.NetworkId != want.NetworkId || binding.SidecarId != want.SidecarId || binding.ClientId != want.ClientId ||
		binding.Generation != 1 || !binding.IssuedAt.Equal(want.IssuedAt) {
		t.Errorf("fields differ: %+v", binding)
	}
	if !bytes.Equal(binding.IdentityPublicKey, testIdentitySigningKey(t, identitySeed).PublicKey()) ||
		!bytes.Equal(binding.ClientPublicKey, ed25519.NewKeyFromSeed(clientKeySeed).Public().(ed25519.PublicKey)) {
		t.Error("public keys differ")
	}
}

// The byte bound applies to the enclosing binding while both signature widths stay fixed.
func TestBindingVerificationUsesItsSizeSetting(t *testing.T) {
	signed := testSignedBinding(t)
	settings := DefaultSidecarIdentityBindingSettings()
	settings.MaxByteCount = len(signed) - 1
	if _, err := settings.Verify(signed); !errors.Is(err, ErrSidecarBindingInvalid) {
		t.Fatalf("a binding past the configured limit: %v", err)
	}
	settings.MaxByteCount = len(signed)
	if _, err := settings.Verify(signed); err != nil {
		t.Fatalf("a binding at the configured limit: %v", err)
	}
	settings.MaxByteCount = 0
	if _, err := settings.Verify(signed); err != nil {
		t.Fatalf("the default limit: %v", err)
	}
}

// Each signature alone, a signature moved to the other slot, or one key signing both, is refused: a copied token's
// holder cannot bind a key without the identity key, nor the identity key bind without the ClientKey (§5.7). The
// identity signature is the double signature, so either half of it alone is refused too, the Ed25519 half of the
// identity seed's own key included (§6.9).
func TestBindingRefusesEitherSignatureAlone(t *testing.T) {
	signed, body := splitTestBinding(t, testSignedBinding(t))
	identitySeed, clientKeySeed := testBindingSeeds()
	identityKey := testIdentitySigningKey(t, identitySeed)
	otherKey := testIdentitySigningKey(t, countingBytes(0x91, bridge.SigningSeedByteCount))
	signIdentity := func(purpose string) []byte {
		return identityKey.Sign(purpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.Body)
	}
	signClient := func(purpose string) []byte {
		return ed25519.Sign(ed25519.NewKeyFromSeed(clientKeySeed), bridge.SignedBytes(purpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.Body))
	}
	identitySignedBytes := bridge.SignedBytes(sidecarBindingIdentityPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.Body)
	// the identity seed's Ed25519 key, the single key it would have made before the double key, which is not its half
	identitySeedEd25519 := ed25519.Sign(ed25519.NewKeyFromSeed(identitySeed), identitySignedBytes)
	ed25519Half := signed.IdentitySignature[:ed25519.SignatureSize]
	mlDsaHalf := signed.IdentitySignature[ed25519.SignatureSize:]
	cases := map[string]*bridge.SignedSidecarIdentityBinding{
		"the ClientKey's alone":      {Body: signed.Body, ClientSignature: signed.ClientSignature},
		"the identity key's alone":   {Body: signed.Body, IdentitySignature: signed.IdentitySignature},
		"the two slots swapped":      {Body: signed.Body, ClientSignature: signed.IdentitySignature, IdentitySignature: signed.ClientSignature},
		"the identity key as client": {Body: signed.Body, ClientSignature: signIdentity(sidecarBindingClientPurpose), IdentitySignature: signed.IdentitySignature},
		"the ClientKey as identity":  {Body: signed.Body, ClientSignature: signed.ClientSignature, IdentitySignature: signClient(sidecarBindingIdentityPurpose)},
		// the right keys under each other's purposes
		"each under the other's purpose": {Body: signed.Body, ClientSignature: signClient(sidecarBindingIdentityPurpose), IdentitySignature: signIdentity(sidecarBindingClientPurpose)},
		"another identity key": {Body: signed.Body, ClientSignature: signed.ClientSignature,
			IdentitySignature: otherKey.Sign(sidecarBindingIdentityPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.Body)},
		// one half of the double signature dropped, or zeroed in place
		"the Ed25519 half alone":     {Body: signed.Body, ClientSignature: signed.ClientSignature, IdentitySignature: bytes.Clone(ed25519Half)},
		"the ML-DSA-65 half alone":   {Body: signed.Body, ClientSignature: signed.ClientSignature, IdentitySignature: bytes.Clone(mlDsaHalf)},
		"the Ed25519 half zeroed":    {Body: signed.Body, ClientSignature: signed.ClientSignature, IdentitySignature: append(make([]byte, ed25519.SignatureSize), mlDsaHalf...)},
		"the ML-DSA-65 half zeroed":  {Body: signed.Body, ClientSignature: signed.ClientSignature, IdentitySignature: append(bytes.Clone(ed25519Half), make([]byte, len(mlDsaHalf))...)},
		"the seed's own Ed25519 key": {Body: signed.Body, ClientSignature: signed.ClientSignature, IdentitySignature: identitySeedEd25519},
	}
	for name, c := range cases {
		if _, err := VerifySidecarIdentityBinding(marshalCanonical(t, c)); !errors.Is(err, ErrSidecarBindingInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a body naming another identity key than the one that signed it
	body.IdentityPublicKey = otherKey.PublicKey()
	swapped := &bridge.SignedSidecarIdentityBinding{Body: marshalCanonical(t, body), ClientSignature: signed.ClientSignature, IdentitySignature: signed.IdentitySignature}
	if _, err := VerifySidecarIdentityBinding(marshalCanonical(t, swapped)); !errors.Is(err, ErrSidecarBindingInvalid) {
		t.Errorf("a body with another key: %v", err)
	}
}

// The verifier checks the bytes as received: a body or wrapper written another way, with the same fields, is
// refused, whether or not the signatures would cover a re-marshal.
func TestBindingRefusesReencodedBytes(t *testing.T) {
	signedBinding := testSignedBinding(t)
	signed, _ := splitTestBinding(t, signedBinding)

	// the body's fields in another order: the same message, other bytes, which the signatures do not cover
	reordered := []byte{}
	fieldsByNumber := map[protowire.Number][]byte{}
	numbers := []protowire.Number{}
	rest := signed.Body
	for 0 < len(rest) {
		number, wireType, length := protowire.ConsumeTag(rest)
		valueLength := protowire.ConsumeFieldValue(number, wireType, rest[length:])
		fieldsByNumber[number] = rest[:length+valueLength]
		numbers = append(numbers, number)
		rest = rest[length+valueLength:]
	}
	for i := len(numbers) - 1; 0 <= i; i -= 1 {
		reordered = append(reordered, fieldsByNumber[numbers[i]]...)
	}
	bodyReordered := marshalCanonical(t, &bridge.SignedSidecarIdentityBinding{Body: reordered, ClientSignature: signed.ClientSignature, IdentitySignature: signed.IdentitySignature})
	// an unknown field appended to the body, and one appended to the wrapper
	bodyExtended := marshalCanonical(t, &bridge.SignedSidecarIdentityBinding{
		Body:            protowire.AppendVarint(protowire.AppendTag(bytes.Clone(signed.Body), 15, protowire.VarintType), 1),
		ClientSignature: signed.ClientSignature, IdentitySignature: signed.IdentitySignature,
	})
	wrapperExtended := protowire.AppendVarint(protowire.AppendTag(bytes.Clone(signedBinding), 15, protowire.VarintType), 1)
	// the wrapper's fields in another order
	wrapperReordered := []byte{}
	wrapperReordered = protowire.AppendTag(wrapperReordered, 3, protowire.BytesType)
	wrapperReordered = protowire.AppendBytes(wrapperReordered, signed.IdentitySignature)
	wrapperReordered = protowire.AppendTag(wrapperReordered, 1, protowire.BytesType)
	wrapperReordered = protowire.AppendBytes(wrapperReordered, signed.Body)
	wrapperReordered = protowire.AppendTag(wrapperReordered, 2, protowire.BytesType)
	wrapperReordered = protowire.AppendBytes(wrapperReordered, signed.ClientSignature)

	for name, encoded := range map[string][]byte{
		"body reordered":    bodyReordered,
		"body extended":     bodyExtended,
		"wrapper extended":  wrapperExtended,
		"wrapper reordered": wrapperReordered,
	} {
		if _, err := VerifySidecarIdentityBinding(encoded); !errors.Is(err, ErrSidecarBindingInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A field out of its format is refused even under good signatures, which NewSidecarIdentityBinding will not make.
func TestBindingRefusesFieldsOutOfFormat(t *testing.T) {
	identitySeed, clientKeySeed := testBindingSeeds()
	breaks := map[string]func(binding *SidecarIdentityBinding){
		"no network":      func(binding *SidecarIdentityBinding) { binding.NetworkId = Id{} },
		"no sidecar":      func(binding *SidecarIdentityBinding) { binding.SidecarId = Id{} },
		"no client":       func(binding *SidecarIdentityBinding) { binding.ClientId = Id{} },
		"generation zero": func(binding *SidecarIdentityBinding) { binding.Generation = 0 },
		"no time":         func(binding *SidecarIdentityBinding) { binding.IssuedAt = time.Unix(0, 0) },
		"another identity key": func(binding *SidecarIdentityBinding) {
			binding.IdentityPublicKey = ed25519.NewKeyFromSeed(clientKeySeed).Public().(ed25519.PublicKey)
		},
	}
	for name, edit := range breaks {
		binding := testBindingFields()
		edit(binding)
		if _, err := NewSidecarIdentityBinding(binding, identitySeed, clientKeySeed); !errors.Is(err, ErrSidecarBindingInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// one seed as both keys
	binding := testBindingFields()
	if _, err := NewSidecarIdentityBinding(binding, identitySeed, identitySeed); !errors.Is(err, ErrSidecarBindingInvalid) {
		t.Errorf("one seed as both: %v", err)
	}
	// the identity key's own Ed25519 half as the ClientKey, both signatures good, which a hand-made binding could
	// carry: the ClientKey would stand for half the identity key (D-CORE-6)
	forms, err := bridge.SigningKeySecretForms(identitySeed)
	if err != nil {
		t.Fatal(err)
	}
	halfKey := ed25519.PrivateKey(forms[2])
	identityKey := testIdentitySigningKey(t, identitySeed)
	signed, body := splitTestBinding(t, testSignedBinding(t))
	body.ClientPublicKey = bytes.Clone(identityKey.PublicKey()[:ed25519.PublicKeySize])
	if !bytes.Equal(body.ClientPublicKey, halfKey.Public().(ed25519.PublicKey)) {
		t.Fatal("the secret forms' Ed25519 key is not the identity key's half")
	}
	signed.Body = marshalCanonical(t, body)
	signed.ClientSignature = ed25519.Sign(halfKey, bridge.SignedBytes(sidecarBindingClientPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.Body))
	signed.IdentitySignature = identityKey.Sign(sidecarBindingIdentityPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.Body)
	if _, err := VerifySidecarIdentityBinding(marshalCanonical(t, signed)); !errors.Is(err, ErrSidecarBindingInvalid) {
		t.Errorf("the identity key's half as the ClientKey: %v", err)
	}
	if _, err := VerifySidecarIdentityBinding(nil); !errors.Is(err, ErrSidecarBindingInvalid) {
		t.Errorf("nothing: %v", err)
	}
	if _, err := VerifySidecarIdentityBinding(make([]byte, DefaultSidecarIdentityBindingSettings().MaxByteCount+1)); !errors.Is(err, ErrSidecarBindingInvalid) {
		t.Errorf("past the bound: %v", err)
	}
}

func readBindingVectors(t *testing.T) []bindingVector {
	t.Helper()
	encoded := bindingVectorsJson
	vectors := []bindingVector{}
	if err := json.Unmarshal(encoded, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	return vectors
}

// The vectors sign to the same bytes on every leg, and verify to their fields. -update-binding-vectors rewrites each
// vector's keys and bytes from its seeds and fields.
func TestBindingVectors(t *testing.T) {
	if *updateBindingVectors {
		writeBindingVectors(t)
	}
	for _, vector := range readBindingVectors(t) {
		decodeHex := func(text string) []byte {
			value, err := hex.DecodeString(text)
			if err != nil {
				t.Fatalf("%s: %v", vector.Name, err)
			}
			return value
		}
		parseId := func(text string) Id {
			id, err := ParseId(text)
			if err != nil {
				t.Fatalf("%s: %v", vector.Name, err)
			}
			return id
		}
		binding := &SidecarIdentityBinding{
			NetworkId:  parseId(vector.NetworkId),
			SidecarId:  parseId(vector.SidecarId),
			ClientId:   parseId(vector.ClientId),
			Generation: vector.Generation,
			IssuedAt:   time.UnixMilli(vector.IssuedAtMs),
		}
		signedBinding, err := newSidecarIdentityBinding(binding, decodeHex(vector.IdentitySeed), decodeHex(vector.ClientKeySeed), true)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if hex.EncodeToString(signedBinding) != vector.SignedBinding {
			t.Errorf("%s: signs to other bytes", vector.Name)
		}
		// a sidecar's own binding of the same fields is hedged: other bytes, which verify to the same fields
		hedged, err := NewSidecarIdentityBinding(binding, decodeHex(vector.IdentitySeed), decodeHex(vector.ClientKeySeed))
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if hedgedBinding, err := VerifySidecarIdentityBinding(hedged); err != nil || bytes.Equal(hedged, signedBinding) ||
			hex.EncodeToString(hedgedBinding.IdentityPublicKey) != vector.IdentityPublicKey {
			t.Errorf("%s: the hedged binding: %v", vector.Name, err)
		}
		verified, err := VerifySidecarIdentityBinding(decodeHex(vector.SignedBinding))
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if hex.EncodeToString(verified.IdentityPublicKey) != vector.IdentityPublicKey ||
			hex.EncodeToString(verified.ClientPublicKey) != vector.ClientPublicKey || verified.Generation != vector.Generation ||
			verified.IssuedAt.UnixMilli() != vector.IssuedAtMs || verified.ClientId != binding.ClientId {
			t.Errorf("%s: verifies to other fields", vector.Name)
		}
	}
}

// Signs each vector of testdata/binding/vectors.json again from its seeds and fields, deterministically, and writes
// the file. The embedded copy is the one read until the next build.
func writeBindingVectors(t *testing.T) {
	t.Helper()
	vectors := readBindingVectors(t)
	for i := range vectors {
		vector := &vectors[i]
		identitySeed, err := hex.DecodeString(vector.IdentitySeed)
		if err != nil {
			t.Fatal(err)
		}
		clientKeySeed, err := hex.DecodeString(vector.ClientKeySeed)
		if err != nil {
			t.Fatal(err)
		}
		binding := &SidecarIdentityBinding{Generation: vector.Generation, IssuedAt: time.UnixMilli(vector.IssuedAtMs)}
		for _, field := range []struct {
			text string
			id   *Id
		}{
			{text: vector.NetworkId, id: &binding.NetworkId},
			{text: vector.SidecarId, id: &binding.SidecarId},
			{text: vector.ClientId, id: &binding.ClientId},
		} {
			if *field.id, err = ParseId(field.text); err != nil {
				t.Fatal(err)
			}
		}
		signedBinding, err := newSidecarIdentityBinding(binding, identitySeed, clientKeySeed, true)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		verified, err := VerifySidecarIdentityBinding(signedBinding)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		vector.IdentityPublicKey = hex.EncodeToString(verified.IdentityPublicKey)
		vector.ClientPublicKey = hex.EncodeToString(verified.ClientPublicKey)
		vector.SignedBinding = hex.EncodeToString(signedBinding)
	}
	encoded, err := json.MarshalIndent(vectors, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("testdata/binding/vectors.json", append(encoded, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Skip("rewrote testdata/binding/vectors.json; run again to check it")
}

// The first vector is the synthetic binding, so the file is not stale.
func TestBindingVectorsAreTheSyntheticBinding(t *testing.T) {
	if readBindingVectors(t)[0].SignedBinding != hex.EncodeToString(testSignedBinding(t)) {
		t.Fatal("testdata/binding/vectors.json is not the synthetic binding")
	}
}
