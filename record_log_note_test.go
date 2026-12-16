// RECORD.md section 10.2's log key, owner decision 821's second key of the verifiable log: each note carries the log
// key's Ed25519 signature and its own ML-DSA-44 cosignature (c2sp.org/tlog-cosignature's type 0x06), and a verifier
// needs both. The halves and their key ids are held to section 10.2's derivations, each half is refused alone, and a
// witness's ML-DSA-44 cosignature now verifies.

package sidecar_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A log key from a label, and its two verifier keys under origin.
func testRecordLogKey(t *testing.T, label string, origin string) (*sidecar.RecordLogKey, *sidecar.RecordLogVerifierKey, *sidecar.RecordLogVerifierKey) {
	t.Helper()
	seed := sha256.Sum256([]byte("record log key " + label))
	key, err := sidecar.NewRecordLogKey(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	ed25519Key, mlDsaKey, err := key.VerifierKeys(origin)
	if err != nil {
		t.Fatal(err)
	}
	return key, ed25519Key, mlDsaKey
}

// A note's body, its newline kept, and its signature lines, each with its newline.
func testRecordLogNoteLines(t *testing.T, note []byte) (string, []string) {
	t.Helper()
	body, lines, ok := strings.Cut(string(note), "\n\n")
	if !ok || !strings.HasSuffix(lines, "\n") {
		t.Fatalf("no signature block in %q", note)
	}
	// each line keeps its newline, and the last one leaves an empty string after it
	signatures := strings.SplitAfter(lines, "\n")
	return body + "\n", signatures[:len(signatures)-1]
}

// The note of body and lines, as a log or a forger would write it.
func testRecordLogNoteOf(body string, lines ...string) []byte {
	return []byte(body + "\n" + strings.Join(lines, ""))
}

// A signature line with its raw bytes, the key id and then the signature, changed.
func testRecordLogAlteredLine(t *testing.T, line string, change func(raw []byte)) string {
	t.Helper()
	name, encoded, ok := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(line, "— "), "\n"), " ")
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if !ok || err != nil {
		t.Fatalf("not a signature line: %q", line)
	}
	change(raw)
	return "— " + name + " " + base64.StdEncoding.EncodeToString(raw) + "\n"
}

// A log key's halves are HKDF-SHA256 of its one seed under their own infos, the Ed25519 half 32 bytes and the
// ML-DSA-44 half 1,312, and each half's key id is SHA-256(origin || 0x0A || type || key)[:4], the Ed25519 half's
// under 0x01 and the ML-DSA-44 half's under 0x06; each vkey reads back as the same key.
func TestRecordLogKeyHalvesAndIdsAreSection10_2s(t *testing.T) {
	origin := sidecar.RecordLogOrigin(sidecar.Id(bytes.Repeat([]byte{0xaa}, 16)))
	seed := bytes.Repeat([]byte{0x5c}, sidecar.RecordLogKeySeedByteCount)
	key, err := sidecar.NewRecordLogKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	ed25519Seed, err := hkdf.Key(sha256.New, seed, nil, "urnetwork-sidecar-v1/record-log-ed25519", ed25519.SeedSize)
	if err != nil {
		t.Fatal(err)
	}
	if want := ed25519.NewKeyFromSeed(ed25519Seed).Public().(ed25519.PublicKey); !bytes.Equal(key.Ed25519PublicKey(), want) {
		t.Fatalf("the Ed25519 half is %x, want %x", key.Ed25519PublicKey(), want)
	}
	mlDsaSeed, err := hkdf.Key(sha256.New, seed, nil, "urnetwork-sidecar-v1/record-log-mldsa44", mldsa.PrivateKeySize)
	if err != nil {
		t.Fatal(err)
	}
	mlDsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), mlDsaSeed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key.MlDsa44PublicKey(), mlDsaKey.PublicKey().Bytes()) || len(key.MlDsa44PublicKey()) != mldsa.MLDSA44PublicKeySize {
		t.Fatalf("the ML-DSA-44 half is not its seed's: %d bytes", len(key.MlDsa44PublicKey()))
	}
	if !bytes.Equal(key.Seed(), seed) {
		t.Fatal("the key does not answer its seed")
	}
	again, err := sidecar.NewRecordLogKey(seed)
	if err != nil || !bytes.Equal(again.MlDsa44PublicKey(), key.MlDsa44PublicKey()) || !bytes.Equal(again.Ed25519PublicKey(), key.Ed25519PublicKey()) {
		t.Fatalf("one seed made two keys: %v", err)
	}
	for _, length := range []int{0, 31, 33, 64} {
		if _, err := sidecar.NewRecordLogKey(make([]byte, length)); !errors.Is(err, sidecar.ErrRecordLogNote) {
			t.Errorf("a seed of %d bytes: %v", length, err)
		}
	}

	ed25519Key, mlDsaVerifier, err := key.VerifierKeys(origin)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		verifier  *sidecar.RecordLogVerifierKey
		keyType   byte
		publicKey []byte
	}{
		{ed25519Key, sidecar.RecordLogKeyTypeEd25519, key.Ed25519PublicKey()},
		{mlDsaVerifier, sidecar.RecordLogKeyTypeCosignMlDsa44, key.MlDsa44PublicKey()},
	} {
		hash := sha256.Sum256(append(append([]byte(origin), '\n', c.keyType), c.publicKey...))
		if c.verifier.Name != origin || c.verifier.Type != c.keyType || !bytes.Equal(c.verifier.KeyId[:], hash[:4]) || !bytes.Equal(c.verifier.PublicKey, c.publicKey) {
			t.Errorf("the type %#x half's verifier key: %s", c.keyType, c.verifier)
		}
		parsed, err := sidecar.ParseRecordLogVerifierKey(c.verifier.String())
		if err != nil || parsed.String() != c.verifier.String() || parsed.Type != c.keyType {
			t.Errorf("the type %#x half's vkey does not read back: %v", c.keyType, err)
		}
	}
	if ed25519Key.KeyId == mlDsaVerifier.KeyId {
		t.Fatal("the two halves share a key id")
	}
	// an ML-DSA-44 key of another length is no verifier key
	for _, publicKey := range [][]byte{key.Ed25519PublicKey(), key.MlDsa44PublicKey()[1:], append(key.MlDsa44PublicKey(), 0)} {
		if _, err := sidecar.NewRecordLogVerifierKey(origin, sidecar.RecordLogKeyTypeCosignMlDsa44, publicKey); !errors.Is(err, sidecar.ErrRecordLogNote) {
			t.Errorf("an ML-DSA-44 key of %d bytes: %v", len(publicKey), err)
		}
	}
}

// A note carries the log key's two lines, the Ed25519 half's first: each under the origin and its half's key id, the
// ML-DSA-44 one a cosignature over the C2SP binary checkpoint message at the given time, and both verify.
func TestRecordLogNoteCarriesBothHalves(t *testing.T) {
	origin := "example.com/log"
	key, ed25519Key, mlDsaKey := testRecordLogKey(t, "both", origin)
	root := sha256.Sum256([]byte("a root"))
	note, err := sidecar.SignRecordLogNote(origin, 7, root, key, 1762387200)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := sidecar.ParseRecordLogNote(note)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Origin != origin || parsed.Size != 7 || parsed.Root != root || len(parsed.Signatures) != 2 {
		t.Fatalf("the note: %q", note)
	}
	first, second := parsed.Signatures[0], parsed.Signatures[1]
	if first.Name != origin || first.KeyId != ed25519Key.KeyId || len(first.Signature) != ed25519.SignatureSize {
		t.Fatalf("the first line is not the Ed25519 half's: %s, %d bytes", first.Name, len(first.Signature))
	}
	if second.Name != origin || second.KeyId != mlDsaKey.KeyId || len(second.Signature) != 8+mldsa.MLDSA44SignatureSize {
		t.Fatalf("the second line is not the ML-DSA-44 half's: %s, %d bytes", second.Name, len(second.Signature))
	}
	if !ed25519.Verify(key.Ed25519PublicKey(), parsed.Body, first.Signature) {
		t.Fatal("the Ed25519 line does not sign the body")
	}
	// C2SP's CosignedSubtree for example.com/log, seconds 1762387200, and the range [0, 7).
	signed, err := hex.DecodeString("737562747265652f76310a00" +
		"0f6578616d706c652e636f6d2f6c6f6700000000690be500" +
		"0f6578616d706c652e636f6d2f6c6f6700000000000000000000000000000007" +
		"50b312f5cbc716759f5620d73a7cc11415707349f41b0ce0b7cf7b7807ec31da")
	if err != nil {
		t.Fatal(err)
	}
	timeSeconds := binary.BigEndian.Uint64(second.Signature[:8])
	publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), key.MlDsa44PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if timeSeconds != 1762387200 || mldsa.Verify(publicKey, signed, second.Signature[8:], nil) != nil {
		t.Fatalf("the ML-DSA-44 line at %d does not cosign the body", timeSeconds)
	}
	if got, err := parsed.SignedBy(mlDsaKey); err != nil || got != 1762387200 {
		t.Fatalf("the ML-DSA-44 cosignature: %d %v", got, err)
	}
	signedEd25519, signedMlDsa, err := parsed.SignedByLog([]*sidecar.RecordLogVerifierKey{mlDsaKey, ed25519Key})
	if err != nil || signedEd25519 != ed25519Key || signedMlDsa != mlDsaKey {
		t.Fatalf("both halves: %v", err)
	}
	// the lines' order is no part of it
	body, lines := testRecordLogNoteLines(t, note)
	swapped, err := sidecar.ParseRecordLogNote(testRecordLogNoteOf(body, lines[1], lines[0]))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := swapped.SignedByLog([]*sidecar.RecordLogVerifierKey{ed25519Key, mlDsaKey}); err != nil {
		t.Fatalf("the halves' lines swapped: %v", err)
	}
	if _, err := sidecar.SignRecordLogNote(origin, 7, root, nil, 1); !errors.Is(err, sidecar.ErrRecordLogNote) {
		t.Fatalf("a note with no log key: %v", err)
	}
}

// A verifier needs both halves: a note that lost either line, or carries a half's line from another key, fails as
// unsigned; one with a byte or the time of a line changed fails as invalid; and keys that hold one half alone, another
// origin's or a witness's, verify nothing.
func TestRecordLogNoteNeedsBothHalves(t *testing.T) {
	origin := sidecar.RecordLogOrigin(sidecar.NewId())
	key, ed25519Key, mlDsaKey := testRecordLogKey(t, "needs both", origin)
	other, otherEd25519, otherMlDsa := testRecordLogKey(t, "another", origin)
	root := sha256.Sum256([]byte("a root"))
	note, err := sidecar.SignRecordLogNote(origin, 3, root, key, 1762387200)
	if err != nil {
		t.Fatal(err)
	}
	otherNote, err := sidecar.SignRecordLogNote(origin, 3, root, other, 1762387200)
	if err != nil {
		t.Fatal(err)
	}
	body, lines := testRecordLogNoteLines(t, note)
	_, otherLines := testRecordLogNoteLines(t, otherNote)
	flipLast := func(raw []byte) { raw[len(raw)-1] ^= 1 }
	flipTime := func(raw []byte) { raw[4+7] ^= 1 }
	both := []*sidecar.RecordLogVerifierKey{ed25519Key, mlDsaKey}

	unsigned := []struct {
		name string
		note []byte
	}{
		{"the Ed25519 line alone", testRecordLogNoteOf(body, lines[0])},
		{"the ML-DSA-44 line alone", testRecordLogNoteOf(body, lines[1])},
		{"the ML-DSA-44 line twice", testRecordLogNoteOf(body, lines[1], lines[1])},
		{"another key's ML-DSA-44 line", testRecordLogNoteOf(body, lines[0], otherLines[1])},
		{"another key's Ed25519 line", testRecordLogNoteOf(body, otherLines[0], lines[1])},
	}
	for _, c := range unsigned {
		parsed, err := sidecar.ParseRecordLogNote(c.note)
		if err != nil {
			t.Fatal(err)
		}
		for _, pins := range [][]*sidecar.RecordLogVerifierKey{both, {ed25519Key, mlDsaKey, otherEd25519, otherMlDsa}} {
			if _, _, err := parsed.SignedByLog(pins); !errors.Is(err, sidecar.ErrRecordLogNoteUnsigned) {
				t.Errorf("%s under %d pinned halves: %v", c.name, len(pins), err)
			}
		}
	}
	invalid := []struct {
		name string
		note []byte
	}{
		{"an ML-DSA-44 signature byte", testRecordLogNoteOf(body, lines[0], testRecordLogAlteredLine(t, lines[1], flipLast))},
		{"the ML-DSA-44 cosignature's time", testRecordLogNoteOf(body, lines[0], testRecordLogAlteredLine(t, lines[1], flipTime))},
		{"an Ed25519 signature byte", testRecordLogNoteOf(body, testRecordLogAlteredLine(t, lines[0], flipLast), lines[1])},
		{"the size line", testRecordLogNoteOf(strings.Replace(body, "\n3\n", "\n4\n", 1), lines[0], lines[1])},
	}
	for _, c := range invalid {
		parsed, err := sidecar.ParseRecordLogNote(c.note)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := parsed.SignedByLog(both); err == nil || errors.Is(err, sidecar.ErrRecordLogNoteUnsigned) || !errors.Is(err, sidecar.ErrRecordLogNote) {
			t.Errorf("%s changed: %v", c.name, err)
		}
	}

	parsed, err := sidecar.ParseRecordLogNote(note)
	if err != nil {
		t.Fatal(err)
	}
	renamed := []*sidecar.RecordLogVerifierKey{}
	for _, half := range both {
		key, err := sidecar.NewRecordLogVerifierKey("ur.io/app/log/another", half.Type, half.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		renamed = append(renamed, key)
	}
	for name, keys := range map[string][]*sidecar.RecordLogVerifierKey{
		"the Ed25519 half alone":    {ed25519Key},
		"the ML-DSA-44 half alone":  {mlDsaKey},
		"another key's halves":      {otherEd25519, otherMlDsa},
		"one half of each key":      {ed25519Key, otherMlDsa},
		"the halves of another log": renamed,
		"none":                      nil,
	} {
		if _, _, err := parsed.SignedByLog(keys); !errors.Is(err, sidecar.ErrRecordLogNoteUnsigned) {
			t.Errorf("under %s: %v", name, err)
		}
	}

	// a witness's ML-DSA-44 cosignature on the note is no log key's half, whatever keys the verifier holds
	witnessKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	witnessLine, err := sidecar.RecordLogCosignMlDsa44([]byte(body), "auditor", witnessKey, 1762387201)
	if err != nil {
		t.Fatal(err)
	}
	witnessVerifier, err := sidecar.NewRecordLogVerifierKey("auditor", sidecar.RecordLogKeyTypeCosignMlDsa44, witnessKey.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	cosigned, err := sidecar.ParseRecordLogNote(testRecordLogNoteOf(body, lines[0], string(witnessLine)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cosigned.SignedByLog([]*sidecar.RecordLogVerifierKey{ed25519Key, witnessVerifier}); !errors.Is(err, sidecar.ErrRecordLogNoteUnsigned) {
		t.Fatalf("a witness's ML-DSA-44 line stood in for the log's: %v", err)
	}
}

// RECORD.md section 10.2's cosign row: a witness's ML-DSA-44 cosignature (type 0x06) verifies under its vkey with its
// time, as an Ed25519 one (type 0x04) does, over that note's body and no other.
func TestRecordLogWitnessMlDsa44CosignatureVerifies(t *testing.T) {
	origin := sidecar.RecordLogOrigin(sidecar.NewId())
	key, _, _ := testRecordLogKey(t, "witnessed", origin)
	note, err := sidecar.SignRecordLogNote(origin, 5, sha256.Sum256([]byte("a root")), key, 1762387200)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := sidecar.ParseRecordLogNote(note)
	if err != nil {
		t.Fatal(err)
	}
	witnessKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	line, err := sidecar.RecordLogCosignMlDsa44(parsed.Body, "auditor", witnessKey, 1762387260)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := sidecar.NewRecordLogVerifierKey("auditor", sidecar.RecordLogKeyTypeCosignMlDsa44, witnessKey.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	vkey, err := sidecar.ParseRecordLogVerifierKey(verifier.String())
	if err != nil {
		t.Fatal(err)
	}
	signatures, err := sidecar.ParseRecordLogSignatureLines(line)
	if err != nil || len(signatures) != 1 {
		t.Fatalf("the witness's answer: %v", err)
	}
	if got, err := vkey.Verify(parsed.Body, signatures[0]); err != nil || got != 1762387260 {
		t.Fatalf("the witness's ML-DSA-44 cosignature: %d %v", got, err)
	}
	if _, err := vkey.Verify(sidecar.RecordLogNoteBody(origin, 6, parsed.Root), signatures[0]); !errors.Is(err, sidecar.ErrRecordLogNote) {
		t.Fatalf("a cosignature over another note: %v", err)
	}
	noncanonicalBody := bytes.Replace(parsed.Body, []byte("=\n"), []byte("=\r\n"), 1)
	if _, err := vkey.Verify(noncanonicalBody, signatures[0]); !errors.Is(err, sidecar.ErrRecordLogNote) {
		t.Fatalf("a checkpoint with noncanonical base64: %v", err)
	}
	otherName, err := sidecar.NewRecordLogVerifierKey("another-auditor", sidecar.RecordLogKeyTypeCosignMlDsa44, vkey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongName := *signatures[0]
	wrongName.Name, wrongName.KeyId = otherName.Name, otherName.KeyId
	if _, err := otherName.Verify(parsed.Body, &wrongName); !errors.Is(err, sidecar.ErrRecordLogNote) {
		t.Fatalf("a cosignature under the same key with another name: %v", err)
	}
	if _, err := sidecar.RecordLogCosignMlDsa44(parsed.Body, strings.Repeat("a", 256), witnessKey, 1762387260); !errors.Is(err, sidecar.ErrRecordLogNote) {
		t.Fatalf("a cosignature with a name longer than 255 bytes: %v", err)
	}
	withLine, err := sidecar.ParseRecordLogNote(append(bytes.Clone(note), line...))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := withLine.SignedBy(vkey); err != nil || got != 1762387260 {
		t.Fatalf("the cosigned note: %d %v", got, err)
	}
	// an ML-DSA-65 key is no ML-DSA-44 witness's
	wrong, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.RecordLogCosignMlDsa44(parsed.Body, "auditor", wrong, 1); !errors.Is(err, sidecar.ErrRecordLogNote) {
		t.Fatalf("an ML-DSA-65 witness key: %v", err)
	}
	if _, err := sidecar.RecordLogCosignMlDsa44(parsed.Body, "auditor", nil, 1); !errors.Is(err, sidecar.ErrRecordLogNote) {
		t.Fatalf("no witness key: %v", err)
	}
}
