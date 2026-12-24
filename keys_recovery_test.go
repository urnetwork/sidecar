package sidecar

// CORE-M2-05's recovery code: the embedded list is BIP-39's, the 12-word codec meets BIP-39's own vectors, a code's
// two public keys derive as keys_recovery.go writes, the signing key a double key (§6.9; owner decision 821), and
// testdata/recovery/ pins a code to both public keys and a genesis_sig, byte-equal on every leg (QD-010).
//
//	SIDECAR_REGENERATE_RECOVERY_VECTORS=1 go test -run '^TestRecoveryVectors$' .
//
// writes the vectors while the file holds none, and never changes one already there: a printed code outlives any
// software. The file is embedded, since the Worker leg has no files.

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The list is bitcoin/bips' bip-0039/english.txt, word for word, in its order.
func TestRecoveryWordListIsBip39(t *testing.T) {
	words := recoveryWordList()
	if len(words) != recoveryWordCount {
		t.Fatalf("%d words", len(words))
	}
	digest := sha256.Sum256([]byte(strings.Join(words, "\n") + "\n"))
	if hex.EncodeToString(digest[:]) != "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda" {
		t.Errorf("the list's hash is %x", digest)
	}
	for index, word := range words {
		if len(word) < 3 || 8 < len(word) || (0 < index && word <= words[index-1]) {
			t.Fatalf("word %d %q", index, word)
		}
	}
}

// BIP-39's own test vectors for 128 bits (trezor/python-mnemonic's vectors.json): entropy to words and back.
func TestRecoveryCodeBip39Vectors(t *testing.T) {
	vectors := [][2]string{
		{"00000000000000000000000000000000", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
		{"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", "legal winner thank year wave sausage worth useful legal winner thank yellow"},
		{"80808080808080808080808080808080", "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"},
		{"ffffffffffffffffffffffffffffffff", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"},
		{"9e885d952ad362caeb4efe34a8e91bd2", "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic"},
		{"77c2b00716cec7213839159e404db50d", "jelly better achieve collect unaware mountain thought cargo oxygen act hood bridge"},
		{"0460ef47585604c5660618db2e6a7e7f", "afford alter spike radar gate glance object seek swamp infant panel yellow"},
		{"18ab19a9f54a9274f03e5209a2ac8a91", "board flee heavy tunnel powder denial science ski answer betray cargo cat"},
	}
	for _, vector := range vectors {
		entropy, _ := hex.DecodeString(vector[0])
		code, err := NewRecoveryCode(bytes.NewReader(entropy))
		if err != nil {
			t.Fatal(err)
		}
		words, err := code.Words()
		if err != nil || strings.Join(words, " ") != vector[1] {
			t.Errorf("%s encodes to %q, %v", vector[0], strings.Join(words, " "), err)
		}
		parsed, err := ParseRecoveryCode("  " + strings.ToUpper(vector[1]) + "\n")
		if err != nil || !bytes.Equal(parsed.entropy[:], entropy) {
			t.Errorf("%q does not parse to its entropy: %v", vector[1], err)
		}
	}
}

// A count that is not 12, a word no list holds and a failed checksum each refuse at entry, and no error repeats what
// was typed.
func TestRecoveryCodeRefusesBadEntry(t *testing.T) {
	good := "legal winner thank year wave sausage worth useful legal winner thank yellow"
	cases := []struct {
		text string
		want error
	}{
		{text: "", want: ErrRecoveryCodeWords},
		{text: strings.TrimSuffix(good, " yellow"), want: ErrRecoveryCodeWords},
		{text: good + " yellow", want: ErrRecoveryCodeWords},
		{text: strings.Replace(good, "sausage", "sausagez", 1), want: ErrRecoveryCodeWords},
		{text: strings.Replace(good, "yellow", "year", 1), want: ErrRecoveryCodeChecksum},
		// two words changed places
		{text: "winner legal thank year wave sausage worth useful legal winner thank yellow", want: ErrRecoveryCodeChecksum},
	}
	for _, testCase := range cases {
		_, err := ParseRecoveryCode(testCase.text)
		if !errors.Is(err, testCase.want) {
			t.Errorf("%q: %v", testCase.text, err)
		}
		if err != nil && testCase.text != "" && strings.Contains(err.Error(), "sausage") {
			t.Errorf("the error repeats the entry: %v", err)
		}
	}
}

// The first word off the list is named by its place, so a person knows which to look at again.
func TestRecoveryCodeNamesTheWordByItsPlace(t *testing.T) {
	_, err := ParseRecoveryCode("legal winner thank year wave sausagez worth useful legal winner thank yelow")
	wordErr := (*RecoveryCodeWordError)(nil)
	if !errors.As(err, &wordErr) || wordErr.Position != 6 || !errors.Is(err, ErrRecoveryCodeWords) || strings.Contains(err.Error(), "sausagez") {
		t.Fatal(err)
	}
	if _, err := ParseRecoveryCode("legal winner"); !errors.Is(err, ErrRecoveryCodeWords) || errors.As(err, &wordErr) {
		t.Fatalf("a short entry: %v", err)
	}
}

// Typed bytes stay the caller's to clear, and read as the same text does.
func TestRecoveryCodeReadsTypedBytes(t *testing.T) {
	text := "Legal winner\tthank YEAR wave sausage worth useful legal winner thank yellow"
	fromText, err := ParseRecoveryCode(text)
	if err != nil {
		t.Fatal(err)
	}
	typed := []byte(text)
	fromBytes, err := ParseRecoveryCodeBytes(typed)
	if err != nil || fromBytes.entropy != fromText.entropy || string(typed) != text {
		t.Fatalf("%v, the typed bytes changed: %t", err, string(typed) != text)
	}
	for _, word := range recoveryWordList() {
		if recoveryWordMaxByteCount < len(word) {
			t.Fatalf("%q can never be entered", word)
		}
	}
}

// One vector of testdata/recovery/vectors.json.
type recoveryVector struct {
	Entropy          string `json:"entropy"`
	Words            string `json:"words"`
	SigningPublicKey string `json:"signing_public_key"`
	KeySha256        string `json:"key_sha256"`
	XwingPublicKey   string `json:"xwing_public_key"`
	NetworkId        string `json:"network_id"`
	GenesisSha256    string `json:"genesis_sha256"`
	GenesisSig       string `json:"genesis_sig"`
}

const recoveryVectorsPath = "testdata/recovery/vectors.json"

//go:embed testdata/recovery/vectors.json
var recoveryVectorsJson []byte

// What the derivation gives for one entropy, as a vector.
func deriveRecoveryVector(t *testing.T, entropy []byte, networkId Id, genesisSha256 []byte) recoveryVector {
	t.Helper()
	code, err := NewRecoveryCode(bytes.NewReader(entropy))
	if err != nil {
		t.Fatal(err)
	}
	words, err := code.Words()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := code.Keys()
	if err != nil {
		t.Fatal(err)
	}
	// the vectors' genesis_sig is deterministic, so every leg rebuilds it to the byte
	genesisSig, err := keys.signGenesis(networkId, genesisSha256, true)
	if err != nil {
		t.Fatal(err)
	}
	return recoveryVector{
		Entropy:          hex.EncodeToString(entropy),
		Words:            strings.Join(words, " "),
		SigningPublicKey: hex.EncodeToString(keys.SigningPublicKey()),
		KeySha256:        hex.EncodeToString(keys.KeySha256()),
		XwingPublicKey:   hex.EncodeToString(keys.XwingPublicKey()),
		NetworkId:        hex.EncodeToString(networkId.Bytes()),
		GenesisSha256:    hex.EncodeToString(genesisSha256),
		GenesisSig:       hex.EncodeToString(genesisSig),
	}
}

// QD-010's derivation, pinned: each code derives exactly the public keys and the genesis_sig the vectors hold, on
// every leg. A genesis_sig's ML-DSA half is hedged in the product, so the vectors sign it deterministically (FIPS
// 204's deterministic variant) and the signature is a vector too; the product's own hedged genesis_sig verifies
// under the vector's key as well.
func TestRecoveryVectors(t *testing.T) {
	networkId, _ := IdFromBytes(countingBytes(0x01, 16))
	genesisSha256 := sha256.Sum256([]byte("a synthetic Signed Genesis"))
	entropies := [][]byte{
		make([]byte, 16),
		bytes.Repeat([]byte{0xff}, 16),
		countingBytes(0x10, 16),
		countingBytes(0xa5, 16),
	}
	encoded := recoveryVectorsJson
	if len(bytes.TrimSpace(encoded)) <= len("[]") && os.Getenv("SIDECAR_REGENERATE_RECOVERY_VECTORS") == "1" {
		vectors := []recoveryVector{}
		for _, entropy := range entropies {
			vectors = append(vectors, deriveRecoveryVector(t, entropy, networkId, genesisSha256[:]))
		}
		generated, err := json.MarshalIndent(vectors, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		encoded = append(generated, '\n')
		if err := os.WriteFile(recoveryVectorsPath, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vectors := []recoveryVector{}
	if err := json.Unmarshal(encoded, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != len(entropies) {
		t.Fatalf("%d vectors", len(vectors))
	}
	for index, vector := range vectors {
		entropy, _ := hex.DecodeString(vector.Entropy)
		if !bytes.Equal(entropy, entropies[index]) {
			t.Fatalf("vector %d is of another code", index)
		}
		derived := deriveRecoveryVector(t, entropy, networkId, genesisSha256[:])
		if derived != vector {
			t.Errorf("vector %d: derived %+v", index, derived)
		}
		publicKey, _ := hex.DecodeString(vector.SigningPublicKey)
		keySha256, _ := hex.DecodeString(vector.KeySha256)
		genesisSig, _ := hex.DecodeString(vector.GenesisSig)
		keyHash := bridge.SigningKeyHash(publicKey)
		if len(publicKey) != bridge.SigningPublicKeySize || len(genesisSig) != bridge.SigningSignatureSize ||
			!bytes.Equal(keySha256, keyHash[:]) {
			t.Errorf("vector %d: a key of %d bytes, a genesis_sig of %d, and a key hash that is not §6.9's", index, len(publicKey), len(genesisSig))
		}
		if err := VerifyRecoveryGenesisSig(publicKey, networkId, genesisSha256[:], genesisSig); err != nil {
			t.Errorf("vector %d: %v", index, err)
		}
		keys, err := deriveRecoveryKeys(entropy)
		if err != nil {
			t.Fatal(err)
		}
		hedged, err := keys.SignGenesis(networkId, genesisSha256[:])
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyRecoveryGenesisSig(publicKey, networkId, genesisSha256[:], hedged); err != nil {
			t.Errorf("vector %d, the product's genesis_sig: %v", index, err)
		}
	}
}

// The seeds a code's entropy derives (QD-010), as a reader of keys_recovery.go would compute them: no key keeps them,
// and tests look for them where they must not be.
func testRecoverySeed(t *testing.T, entropy []byte, info string) []byte {
	t.Helper()
	seed, err := hkdf.Key(sha256.New, entropy, nil, info, 32)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

// What a code is and derives that no store may hold (QD-010): E, the words and their start, and each seed E derives,
// the signing key's two halves' seeds as §6.9 derives them from the sign seed among them, raw and in hex.
func testRecoverySecretNeedles(t *testing.T, entropy []byte, words []string) map[string][]byte {
	t.Helper()
	signSeed := testRecoverySeed(t, entropy, "urnetwork-sidecar-v1/recovery-sign")
	needles := map[string][]byte{
		"the words":       []byte(strings.Join(words, " ")),
		"the first words": []byte(strings.Join(words[:4], " ")),
	}
	for name, needle := range map[string][]byte{
		"the entropy":               entropy,
		"the sign seed":             signSeed,
		"the Ed25519 half's seed":   testRecoverySeed(t, signSeed, "urnetwork-sidecar-v1/sig-ed25519"),
		"the ML-DSA-65 half's seed": testRecoverySeed(t, signSeed, "urnetwork-sidecar-v1/sig-mldsa65"),
		"the X-Wing seed":           testRecoverySeed(t, entropy, "urnetwork-sidecar-v1/recovery-xwing"),
	} {
		needles[name] = needle
		needles[name+" in hex"] = []byte(hex.EncodeToString(needle))
	}
	return needles
}

// A code's two public keys, each from E alone: the signing key is the double key (§6.9) of
// HKDF-SHA256(E, "urnetwork-sidecar-v1/recovery-sign"), whose Ed25519 and ML-DSA-65 halves derive from that seed as
// every double key's do, and the X-Wing key is crypto/hpke's of HKDF-SHA256(E, "urnetwork-sidecar-v1/recovery-xwing").
// The binding's name is §6.9's key hash of the 1,984-byte key, never a plain SHA-256, and each code has its own keys.
func TestARecoveryCodesTwoPublicKeys(t *testing.T) {
	entropy := countingBytes(0x5a, 16)
	keys, err := deriveRecoveryKeys(entropy)
	if err != nil {
		t.Fatal(err)
	}
	signingKey, err := bridge.NewSigningKey(testRecoverySeed(t, entropy, "urnetwork-sidecar-v1/recovery-sign"))
	if err != nil {
		t.Fatal(err)
	}
	signingPublicKey := keys.SigningPublicKey()
	if len(signingPublicKey) != bridge.SigningPublicKeySize || !bytes.Equal(signingPublicKey, signingKey.PublicKey()) {
		t.Errorf("the signing key, %d bytes, is not the double key of the recovery-sign seed", len(signingPublicKey))
	}
	xwingKey, err := hpke.MLKEM768X25519().NewPrivateKey(testRecoverySeed(t, entropy, "urnetwork-sidecar-v1/recovery-xwing"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys.XwingPublicKey(), xwingKey.PublicKey().Bytes()) || len(keys.XwingPublicKey()) != recoveryXwingPublicKeyByteCount {
		t.Errorf("the X-Wing key, %d bytes, is not the recovery-xwing seed's", len(keys.XwingPublicKey()))
	}

	keyHash := bridge.SigningKeyHash(signingPublicKey)
	plainSha256 := sha256.Sum256(signingPublicKey)
	if !bytes.Equal(keys.KeySha256(), keyHash[:]) || !bytes.Equal(RecoveryKeySha256(signingPublicKey), keyHash[:]) ||
		bytes.Equal(keys.KeySha256(), plainSha256[:]) {
		t.Errorf("the binding's name %x is not the key hash %x", keys.KeySha256(), keyHash)
	}
	// a key of another length, its Ed25519 half alone among them, names no binding
	for _, size := range []int{0, 32, bridge.SigningPublicKeySize - 1, bridge.SigningPublicKeySize + 1} {
		if keySha256 := RecoveryKeySha256(make([]byte, size)); keySha256 != nil {
			t.Errorf("a key of %d bytes is named %x", size, keySha256)
		}
	}

	other, err := deriveRecoveryKeys(countingBytes(0x5b, 16))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(other.SigningPublicKey(), signingPublicKey) || bytes.Equal(other.XwingPublicKey(), keys.XwingPublicKey()) ||
		bytes.Equal(other.KeySha256(), keys.KeySha256()) {
		t.Error("two codes share a key")
	}
	// the two seeds are apart: the signing key is no double key of the X-Wing seed
	crossed, err := bridge.NewSigningKey(testRecoverySeed(t, entropy, "urnetwork-sidecar-v1/recovery-xwing"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(crossed.PublicKey(), signingPublicKey) {
		t.Error("the signing key derives from the X-Wing seed")
	}
	keys.Erase()
	if keys.SigningPublicKey() != nil || keys.KeySha256() != nil {
		t.Error("erased keys still name a signing key")
	}
}

// A genesis_sig is the double signature over the anchor's bytes, both halves: a half alone, a half wrong, another
// key's half, or the right signature under a wrong key refuses, and a key of another length is refused before any
// signature is read.
func TestARecoveryGenesisSigNeedsBothHalves(t *testing.T) {
	keys, err := deriveRecoveryKeys(countingBytes(0x44, 16))
	if err != nil {
		t.Fatal(err)
	}
	other, err := deriveRecoveryKeys(countingBytes(0x45, 16))
	if err != nil {
		t.Fatal(err)
	}
	networkId := NewId()
	genesisSha256 := sha256.Sum256([]byte("genesis"))
	genesisSig, err := keys.SignGenesis(networkId, genesisSha256[:])
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := other.SignGenesis(networkId, genesisSha256[:])
	if err != nil {
		t.Fatal(err)
	}
	if len(genesisSig) != bridge.SigningSignatureSize {
		t.Fatalf("a genesis_sig of %d bytes", len(genesisSig))
	}
	publicKey := keys.SigningPublicKey()
	if err := VerifyRecoveryGenesisSig(publicKey, networkId, genesisSha256[:], genesisSig); err != nil {
		t.Fatal(err)
	}
	spoiled := func(mutate func(signature []byte) []byte) []byte {
		return mutate(bytes.Clone(genesisSig))
	}
	for name, signature := range map[string][]byte{
		"the ed25519 half alone":       spoiled(func(signature []byte) []byte { return signature[:64] }),
		"the ml-dsa-65 half alone":     spoiled(func(signature []byte) []byte { return signature[64:] }),
		"one byte short":               spoiled(func(signature []byte) []byte { return signature[:len(signature)-1] }),
		"one byte long":                spoiled(func(signature []byte) []byte { return append(signature, 0) }),
		"the ed25519 half wrong":       spoiled(func(signature []byte) []byte { signature[0] ^= 0x01; return signature }),
		"the ml-dsa-65 half wrong":     spoiled(func(signature []byte) []byte { signature[100] ^= 0x01; return signature }),
		"the ml-dsa-65 half another's": spoiled(func(signature []byte) []byte { return append(signature[:64], otherSig[64:]...) }),
		"the ed25519 half another's":   spoiled(func(signature []byte) []byte { return append(bytes.Clone(otherSig[:64]), signature[64:]...) }),
		"another key's signature":      otherSig,
	} {
		if err := VerifyRecoveryGenesisSig(publicKey, networkId, genesisSha256[:], signature); !errors.Is(err, ErrRecoveryGenesisSig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	requireError(t, VerifyRecoveryGenesisSig(other.SigningPublicKey(), networkId, genesisSha256[:], genesisSig), ErrRecoveryGenesisSig)
	for _, size := range []int{0, 32, bridge.SigningPublicKeySize - 1, bridge.SigningPublicKeySize + 1} {
		requireError(t, VerifyRecoveryGenesisSig(make([]byte, size), networkId, genesisSha256[:], genesisSig), ErrRecoveryGenesisSig)
	}
	// the Ed25519 half of the key alone, as the binding's key was before decision 821, verifies nothing
	requireError(t, VerifyRecoveryGenesisSig(publicKey[:32], networkId, genesisSha256[:], genesisSig[:64]), ErrRecoveryGenesisSig)
}

// A genesis_sig holds for its own network and genesis and no other, and the keys erase.
func TestRecoveryGenesisSigBindsItsNetwork(t *testing.T) {
	code, err := NewRecoveryCode(bytes.NewReader(countingBytes(0x33, 16)))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := code.Keys()
	if err != nil {
		t.Fatal(err)
	}
	// the code erased itself once its keys were derived
	if _, err := code.Keys(); !errors.Is(err, ErrRecoveryCodeErased) {
		t.Errorf("a second derivation: %v", err)
	}
	if _, err := code.Words(); !errors.Is(err, ErrRecoveryCodeErased) || code.entropy != [recoveryCodeByteCount]byte{} {
		t.Errorf("the code was not erased: %v", err)
	}
	networkId, otherNetworkId := NewId(), NewId()
	genesisSha256 := sha256.Sum256([]byte("genesis"))
	otherGenesisSha256 := sha256.Sum256([]byte("another genesis"))
	genesisSig, err := keys.SignGenesis(networkId, genesisSha256[:])
	if err != nil {
		t.Fatal(err)
	}
	publicKey := keys.SigningPublicKey()
	if err := VerifyRecoveryGenesisSig(publicKey, networkId, genesisSha256[:], genesisSig); err != nil {
		t.Error(err)
	}
	requireError(t, VerifyRecoveryGenesisSig(publicKey, otherNetworkId, genesisSha256[:], genesisSig), ErrRecoveryGenesisSig)
	requireError(t, VerifyRecoveryGenesisSig(publicKey, networkId, otherGenesisSha256[:], genesisSig), ErrRecoveryGenesisSig)

	// the key signs what §7.9's Recovery lets it, as its member, and verifies as the carrier rule says: key_id the
	// key's hash, public_key the key, both halves signing
	memberId := NewId()
	signed, err := keys.Sign(memberId, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, []byte("a synthetic cosign body"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signed.GetSignerId(), memberId.Bytes()) || !bytes.Equal(signed.GetKeyId(), keys.KeySha256()) ||
		!bytes.Equal(signed.GetPublicKey(), publicKey) || len(signed.GetSignature()) != bridge.SigningSignatureSize {
		t.Errorf("the statement's signer: %x, %x, a key of %d bytes", signed.GetSignerId(), signed.GetKeyId(), len(signed.GetPublicKey()))
	}
	if err := bridge.VerifyRecoverySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, keys.KeySha256()); err != nil {
		t.Error(err)
	}
	// another code's binding refuses it, and the plain SHA-256 of the key is no binding's name
	otherKeys, err := deriveRecoveryKeys(countingBytes(0x34, 16))
	if err != nil {
		t.Fatal(err)
	}
	plainSha256 := sha256.Sum256(publicKey)
	for _, keySha256 := range [][]byte{otherKeys.KeySha256(), plainSha256[:]} {
		if err := bridge.VerifyRecoverySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_COSIGN, keySha256); !errors.Is(err, bridge.ErrSignedKey) {
			t.Errorf("under %x: %v", keySha256, err)
		}
	}
	if _, err := keys.Sign(memberId, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_REVOKE, []byte("body")); !errors.Is(err, ErrSidecarSignRefused) {
		t.Errorf("a recovery key signed a revocation: %v", err)
	}
	keys.Erase()
	if _, err := keys.SignGenesis(networkId, genesisSha256[:]); !errors.Is(err, ErrRecoveryKeys) {
		t.Errorf("erased keys signed: %v", err)
	}
}
