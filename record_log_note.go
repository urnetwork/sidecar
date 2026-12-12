// RECORD.md section 10.2's checkpoint, on every leg: a c2sp.org/tlog-checkpoint note, signed as c2sp.org/signed-note
// says, and the cosignatures witnesses add to it (c2sp.org/tlog-cosignature).
//
//	body        origin, the tree's size in decimal and its root in standard base64, a line each, and no extension line
//	signed      the body, an empty line, then a line a signature: an em dash, a space, the key's name, a space, and
//	            base64 of its 4-byte key id and the signature
//	key id      SHA-256(name || 0x0A || type || public key)[:4]
//	log key     two lines on each note, both of which a verifier needs (owner decision 821), each under the key's
//	            name, the origin, and its half's own key id: type 0x01, the Ed25519 half over the body, then type 0x06,
//	            the ML-DSA-44 half's own cosignature; one 32-byte seed holds both halves, each half's seed
//	            HKDF-SHA256(seed, salt empty, its info, 32 B), as §6.9's double key draws its halves
//	cosignature type 0x04, Ed25519 over "cosignature/v1" || 0x0A || "time " || seconds || 0x0A || the body, the line's
//	            signature being the time as 8 big-endian bytes and then the 64-byte signature; type 0x06, ML-DSA-44
//	            (FIPS 204, empty context) over the binary CosignedSubtree, the time and then the 2,420-byte signature
//	vkey        name, '+', the key id in hex, '+', base64 of the type byte and the public key
//
// Everything here is pure, so the offline verifier needs nothing else, and safe for concurrent use. A log key is no
// key of decision 821's double form: its halves sign c2sp's formats, never §6.9's Signed, so it signs through
// crypto/ed25519 and crypto/mldsa here and not through protocol/bridge.

package sidecar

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
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The note formats' values.
const (
	recordLogOriginPrefix = "ur.io/app/log/"
	// c2sp.org/signed-note's signature types
	RecordLogKeyTypeEd25519           = 0x01
	RecordLogKeyTypeCosignatureV1     = 0x04
	RecordLogKeyTypeCosignMlDsa44     = 0x06
	recordLogKeyIdByteCount           = 4
	recordLogCosignatureHeader        = "cosignature/v1\n"
	recordLogCosignatureTimePrefix    = "time "
	recordLogMlDsa44SubtreeHeader     = "subtree/v1\n\x00"
	recordLogCosignatureTimeByteCount = 8
	// A cosigner name and log origin each take a one-byte length in CosignedSubtree.
	recordLogKeyNameMaxByteCount = 255
	recordLogSignaturePrefix     = "— "
	// c2sp.org/signed-note bounds a note's signature lines
	recordLogNoteSignatureCount = 100
	// a note here holds three lines and its signatures, the log key's two about 3.4 KB: far under this
	recordLogNoteByteCount = 64 * 1024
	// A log key's seed: all the record component's state keeps of it.
	RecordLogKeySeedByteCount = 32
	// FIPS 204's ML-DSA-44: a log key's second half, and a witness's ML-DSA-44 key
	recordLogMlDsa44PublicKeyByteCount = mldsa.MLDSA44PublicKeySize
	recordLogMlDsa44SignatureByteCount = mldsa.MLDSA44SignatureSize
)

// The HKDF infos of a log key's two halves.
const (
	recordLogKeyEd25519Info = "urnetwork-sidecar-v1/record-log-ed25519"
	recordLogKeyMlDsa44Info = "urnetwork-sidecar-v1/record-log-mldsa44"
)

var (
	// A note, a signature line or a verifier key that does not parse.
	ErrRecordLogNote = errors.New("record log note invalid")
	// A note or a cosignature that no given key signed.
	ErrRecordLogNoteUnsigned = errors.New("record log note not signed by a given key")
)

// The log's origin (LogSettingsBody.origin): a name, never dialed.
func RecordLogOrigin(logId Id) string {
	return recordLogOriginPrefix + hex.EncodeToString(logId[:])
}

// A log key (RECORD.md section 10.2): a key of its own, never the identity key, whose Ed25519 half signs each note and
// whose ML-DSA-44 half cosigns it. Safe for concurrent use.
type RecordLogKey struct {
	seed       []byte
	ed25519Key ed25519.PrivateKey
	mlDsaKey   *mldsa.PrivateKey
}

// The log key a 32-byte seed holds.
func NewRecordLogKey(seed []byte) (*RecordLogKey, error) {
	if len(seed) != RecordLogKeySeedByteCount {
		return nil, fmt.Errorf("%w: a log key seed of %d bytes", ErrRecordLogNote, len(seed))
	}
	ed25519Seed, err := hkdf.Key(sha256.New, seed, nil, recordLogKeyEd25519Info, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(ed25519Seed)
	mlDsaSeed, err := hkdf.Key(sha256.New, seed, nil, recordLogKeyMlDsa44Info, mldsa.PrivateKeySize)
	if err != nil {
		return nil, err
	}
	defer clear(mlDsaSeed)
	mlDsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), mlDsaSeed)
	if err != nil {
		return nil, err
	}
	return &RecordLogKey{seed: bytes.Clone(seed), ed25519Key: ed25519.NewKeyFromSeed(ed25519Seed), mlDsaKey: mlDsaKey}, nil
}

// The seed, which the record component's state keeps. A copy.
func (self *RecordLogKey) Seed() []byte {
	return bytes.Clone(self.seed)
}

// The Ed25519 half's public key, 32 B: LogSettingsBody.note_public_key.
func (self *RecordLogKey) Ed25519PublicKey() []byte {
	return bytes.Clone(self.ed25519Key.Public().(ed25519.PublicKey))
}

// The ML-DSA-44 half's public key, 1,312 B: LogSettingsBody.note_mldsa_public_key.
func (self *RecordLogKey) MlDsa44PublicKey() []byte {
	return self.mlDsaKey.PublicKey().Bytes()
}

// The key's two verifier keys under name, the origin: the Ed25519 half's, type 0x01, then the ML-DSA-44 half's, type
// 0x06. What a log_settings names and a recipient pins, both.
func (self *RecordLogKey) VerifierKeys(name string) (*RecordLogVerifierKey, *RecordLogVerifierKey, error) {
	ed25519Key, err := NewRecordLogVerifierKey(name, RecordLogKeyTypeEd25519, self.Ed25519PublicKey())
	if err != nil {
		return nil, nil, err
	}
	mlDsaKey, err := NewRecordLogVerifierKey(name, RecordLogKeyTypeCosignMlDsa44, self.MlDsa44PublicKey())
	if err != nil {
		return nil, nil, err
	}
	return ed25519Key, mlDsaKey, nil
}

// A key that verifies signature lines: a log's or a witness's.
type RecordLogVerifierKey struct {
	Name      string
	KeyId     [recordLogKeyIdByteCount]byte
	Type      byte
	PublicKey []byte
	// type 0x06's key as parsed, nil for every other type
	mlDsaKey *mldsa.PublicKey
}

// SHA-256(name || 0x0A || type || public key)[:4].
func recordLogKeyId(name string, keyType byte, publicKey []byte) [recordLogKeyIdByteCount]byte {
	hash := sha256.New()
	hash.Write([]byte(name))
	hash.Write([]byte{'\n', keyType})
	hash.Write(publicKey)
	return [recordLogKeyIdByteCount]byte(hash.Sum(nil)[:recordLogKeyIdByteCount])
}

// Whether name can identify a log or cosigner under the C2SP checkpoint formats.
func recordLogKeyNameValid(name string) bool {
	if name == "" || recordLogKeyNameMaxByteCount < len(name) || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsSpace(r) || r == '+' || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// A verifier key of a name, a type and a public key. An Ed25519 type's key is 32 bytes, and an ML-DSA-44 key 1,312
// bytes that FIPS 204 reads.
func NewRecordLogVerifierKey(name string, keyType byte, publicKey []byte) (*RecordLogVerifierKey, error) {
	if !recordLogKeyNameValid(name) {
		return nil, fmt.Errorf("%w: a key name", ErrRecordLogNote)
	}
	key := &RecordLogVerifierKey{Name: name, KeyId: recordLogKeyId(name, keyType, publicKey), Type: keyType, PublicKey: bytes.Clone(publicKey)}
	switch keyType {
	case RecordLogKeyTypeEd25519, RecordLogKeyTypeCosignatureV1:
		if len(publicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: an Ed25519 key of %d bytes", ErrRecordLogNote, len(publicKey))
		}
	case RecordLogKeyTypeCosignMlDsa44:
		if len(publicKey) != recordLogMlDsa44PublicKeyByteCount {
			return nil, fmt.Errorf("%w: an ML-DSA-44 key of %d bytes", ErrRecordLogNote, len(publicKey))
		}
		mlDsaKey, err := mldsa.NewPublicKey(mldsa.MLDSA44(), publicKey)
		if err != nil {
			return nil, fmt.Errorf("%w: an ML-DSA-44 key: %v", ErrRecordLogNote, err)
		}
		key.mlDsaKey = mlDsaKey
	}
	return key, nil
}

// Parses a vkey, holding its key id to its name, type and key.
func ParseRecordLogVerifierKey(vkey string) (*RecordLogVerifierKey, error) {
	name, rest, ok := strings.Cut(vkey, "+")
	keyIdText, keyText, ok2 := strings.Cut(rest, "+")
	if !ok || !ok2 {
		return nil, fmt.Errorf("%w: a verifier key is name+id+key", ErrRecordLogNote)
	}
	keyId, err := hex.DecodeString(keyIdText)
	keyBytes, err2 := base64.StdEncoding.DecodeString(keyText)
	if err != nil || err2 != nil || len(keyId) != recordLogKeyIdByteCount || len(keyBytes) < 2 {
		return nil, fmt.Errorf("%w: a verifier key's id or key", ErrRecordLogNote)
	}
	key, err := NewRecordLogVerifierKey(name, keyBytes[0], keyBytes[1:])
	if err != nil {
		return nil, err
	}
	if key.KeyId != [recordLogKeyIdByteCount]byte(keyId) {
		return nil, fmt.Errorf("%w: a verifier key whose id is not its key's", ErrRecordLogNote)
	}
	return key, nil
}

// A witness has a cosigning key of its own. Renaming a log key or changing the Ed25519 signature type
// does not make that key an independent witness.
func (self *RecordLogVerifierKey) independentWitness(origin string, logPublicKeys ...[]byte) bool {
	if self.Name == origin || (self.Type != RecordLogKeyTypeCosignatureV1 && self.Type != RecordLogKeyTypeCosignMlDsa44) {
		return false
	}
	return !slices.ContainsFunc(logPublicKeys, func(publicKey []byte) bool {
		return bytes.Equal(self.PublicKey, publicKey)
	})
}

// The key as a vkey.
func (self *RecordLogVerifierKey) String() string {
	return self.Name + "+" + hex.EncodeToString(self.KeyId[:]) + "+" + base64.StdEncoding.EncodeToString(append([]byte{self.Type}, self.PublicKey...))
}

// One signature line of a note.
type RecordLogNoteSignature struct {
	Name  string
	KeyId [recordLogKeyIdByteCount]byte
	// What follows the key id: a log key's Ed25519 half's 64 bytes, or a cosignature's 8-byte time and its
	// signature, 64 bytes under Ed25519 and 2,420 under ML-DSA-44.
	Signature []byte
}

// The line as a note carries it, newline included.
func (self *RecordLogNoteSignature) line() []byte {
	return []byte(recordLogSignaturePrefix + self.Name + " " + base64.StdEncoding.EncodeToString(append(bytes.Clone(self.KeyId[:]), self.Signature...)) + "\n")
}

// A checkpoint as parsed.
type RecordLogNote struct {
	Origin string
	Size   uint64
	Root   [sha256.Size]byte
	// The signed text: the three lines, each with its newline.
	Body       []byte
	Signatures []*RecordLogNoteSignature
}

// The checkpoint's body: what a log key and every cosignature sign.
func RecordLogNoteBody(origin string, size uint64, root [sha256.Size]byte) []byte {
	return []byte(origin + "\n" + strconv.FormatUint(size, 10) + "\n" + base64.StdEncoding.EncodeToString(root[:]) + "\n")
}

// Signature lines as given, one a line: a witness's answer, or a cosigned row's lines.
func ParseRecordLogSignatureLines(lines []byte) ([]*RecordLogNoteSignature, error) {
	signatures := []*RecordLogNoteSignature{}
	if len(lines) == 0 {
		return signatures, nil
	}
	if recordLogNoteByteCount < len(lines) || lines[len(lines)-1] != '\n' || !utf8.Valid(lines) {
		return nil, fmt.Errorf("%w: signature lines", ErrRecordLogNote)
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(lines), "\n"), "\n") {
		rest, ok := strings.CutPrefix(line, recordLogSignaturePrefix)
		name, encoded, ok2 := strings.Cut(rest, " ")
		if !ok || !ok2 || !recordLogKeyNameValid(name) {
			return nil, fmt.Errorf("%w: a signature line", ErrRecordLogNote)
		}
		signature, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(signature) <= recordLogKeyIdByteCount {
			return nil, fmt.Errorf("%w: a signature line's signature", ErrRecordLogNote)
		}
		signatures = append(signatures, &RecordLogNoteSignature{
			Name: name, KeyId: [recordLogKeyIdByteCount]byte(signature[:recordLogKeyIdByteCount]), Signature: signature[recordLogKeyIdByteCount:],
		})
	}
	if recordLogNoteSignatureCount < len(signatures) {
		return nil, fmt.Errorf("%w: %d signature lines", ErrRecordLogNote, len(signatures))
	}
	return signatures, nil
}

// Parses a signed checkpoint: exactly the three lines c2sp.org/tlog-checkpoint names, no extension line, an empty
// line, and at least one signature line. Nothing is verified.
func ParseRecordLogNote(note []byte) (*RecordLogNote, error) {
	if recordLogNoteByteCount < len(note) || !utf8.Valid(note) {
		return nil, fmt.Errorf("%w: a note of %d bytes", ErrRecordLogNote, len(note))
	}
	split := bytes.Index(note, []byte("\n\n"))
	if split < 0 {
		return nil, fmt.Errorf("%w: no signature block", ErrRecordLogNote)
	}
	body := note[:split+1]
	checkpoint, err := parseRecordLogNoteBody(body)
	if err != nil {
		return nil, err
	}
	signatures, err := ParseRecordLogSignatureLines(note[split+2:])
	if err != nil {
		return nil, err
	}
	if len(signatures) == 0 {
		return nil, fmt.Errorf("%w: no signature", ErrRecordLogNote)
	}
	checkpoint.Body = bytes.Clone(body)
	checkpoint.Signatures = signatures
	return checkpoint, nil
}

// Reads the three canonical checkpoint lines used to build an ML-DSA-44 cosignature.
func parseRecordLogNoteBody(body []byte) (*RecordLogNote, error) {
	if recordLogNoteByteCount < len(body) {
		return nil, fmt.Errorf("%w: a checkpoint body of %d bytes", ErrRecordLogNote, len(body))
	}
	text, terminated := strings.CutSuffix(string(body), "\n")
	lines := strings.SplitN(text, "\n", 4)
	if !terminated || len(lines) != 3 {
		return nil, fmt.Errorf("%w: a checkpoint's three lines", ErrRecordLogNote)
	}
	if !recordLogKeyNameValid(lines[0]) {
		return nil, fmt.Errorf("%w: a checkpoint's origin", ErrRecordLogNote)
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || strconv.FormatUint(size, 10) != lines[1] {
		return nil, fmt.Errorf("%w: a checkpoint's size", ErrRecordLogNote)
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(root) != sha256.Size || base64.StdEncoding.EncodeToString(root) != lines[2] {
		return nil, fmt.Errorf("%w: a checkpoint's root", ErrRecordLogNote)
	}
	return &RecordLogNote{Origin: lines[0], Size: size, Root: [sha256.Size]byte(root)}, nil
}

// Signs a checkpoint with a log key, whose name is the origin: the Ed25519 half's line, then the ML-DSA-44 half's
// cosignature at timeSeconds. The note a checkpoint entry holds.
func SignRecordLogNote(origin string, size uint64, root [sha256.Size]byte, logKey *RecordLogKey, timeSeconds uint64) ([]byte, error) {
	if logKey == nil {
		return nil, fmt.Errorf("%w: no log key", ErrRecordLogNote)
	}
	ed25519Key, mlDsaKey, err := logKey.VerifierKeys(origin)
	if err != nil {
		return nil, err
	}
	body := RecordLogNoteBody(origin, size, root)
	signature := &RecordLogNoteSignature{Name: origin, KeyId: ed25519Key.KeyId, Signature: ed25519.Sign(logKey.ed25519Key, body)}
	checkpoint := &RecordLogNote{Origin: origin, Size: size, Root: root}
	cosignature, err := recordLogCosignMlDsa44(checkpoint, mlDsaKey, logKey.mlDsaKey, timeSeconds)
	if err != nil {
		return nil, err
	}
	note := append(append(body, '\n'), signature.line()...)
	return append(note, cosignature.line()...), nil
}

// The bytes a cosignature at timeSeconds signs over a checkpoint's body: type 0x04's.
func recordLogCosignedBytes(body []byte, timeSeconds uint64) []byte {
	return append([]byte(recordLogCosignatureHeader+recordLogCosignatureTimePrefix+strconv.FormatUint(timeSeconds, 10)+"\n"), body...)
}

// The binary CosignedSubtree from c2sp.org/tlog-cosignature. A checkpoint covers the range from zero to its tree size.
func recordLogMlDsa44CosignedBytes(checkpoint *RecordLogNote, cosignerName string, timeSeconds uint64) []byte {
	message := append([]byte(recordLogMlDsa44SubtreeHeader), byte(len(cosignerName)))
	message = append(message, cosignerName...)
	message = binary.BigEndian.AppendUint64(message, timeSeconds)
	message = append(message, byte(len(checkpoint.Origin)))
	message = append(message, checkpoint.Origin...)
	message = binary.BigEndian.AppendUint64(message, 0)
	message = binary.BigEndian.AppendUint64(message, checkpoint.Size)
	return append(message, checkpoint.Root[:]...)
}

// The ML-DSA-44 cosignature over a checkpoint, under the verifier key's name and id.
func recordLogCosignMlDsa44(checkpoint *RecordLogNote, verifierKey *RecordLogVerifierKey, key *mldsa.PrivateKey, timeSeconds uint64) (*RecordLogNoteSignature, error) {
	signed, err := key.Sign(nil, recordLogMlDsa44CosignedBytes(checkpoint, verifierKey.Name, timeSeconds), nil)
	if err != nil {
		return nil, err
	}
	signature := binary.BigEndian.AppendUint64(make([]byte, 0, recordLogCosignatureTimeByteCount+len(signed)), timeSeconds)
	return &RecordLogNoteSignature{Name: verifierKey.Name, KeyId: verifierKey.KeyId, Signature: append(signature, signed...)}, nil
}

// A witness's cosignature line over a checkpoint's body at timeSeconds: what a witness answers, and a test's witness
// makes.
func RecordLogCosign(body []byte, name string, witnessKey ed25519.PrivateKey, timeSeconds uint64) ([]byte, error) {
	publicKey, ok := witnessKey.Public().(ed25519.PublicKey)
	if !ok || len(witnessKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: a witness key", ErrRecordLogNote)
	}
	key, err := NewRecordLogVerifierKey(name, RecordLogKeyTypeCosignatureV1, publicKey)
	if err != nil {
		return nil, err
	}
	signature := binary.BigEndian.AppendUint64(nil, timeSeconds)
	signature = append(signature, ed25519.Sign(witnessKey, recordLogCosignedBytes(body, timeSeconds))...)
	return (&RecordLogNoteSignature{Name: name, KeyId: key.KeyId, Signature: signature}).line(), nil
}

// RecordLogCosign under an ML-DSA-44 witness key, type 0x06.
func RecordLogCosignMlDsa44(body []byte, name string, witnessKey *mldsa.PrivateKey, timeSeconds uint64) ([]byte, error) {
	if witnessKey == nil || witnessKey.PublicKey().Parameters() != mldsa.MLDSA44() {
		return nil, fmt.Errorf("%w: a witness key", ErrRecordLogNote)
	}
	key, err := NewRecordLogVerifierKey(name, RecordLogKeyTypeCosignMlDsa44, witnessKey.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	checkpoint, err := parseRecordLogNoteBody(body)
	if err != nil {
		return nil, err
	}
	signature, err := recordLogCosignMlDsa44(checkpoint, key, witnessKey, timeSeconds)
	if err != nil {
		return nil, err
	}
	return signature.line(), nil
}

// Whether the line is key's signature over body: a log key's Ed25519 half's over the body itself, or a
// cosignature, the log key's own ML-DSA-44 one or a witness's, whose time, in Unix seconds, is answered. A line under
// another name or key id is ErrRecordLogNoteUnsigned, and so is one under a key type with no verifier here.
func (self *RecordLogVerifierKey) Verify(body []byte, signature *RecordLogNoteSignature) (uint64, error) {
	if signature.Name != self.Name || signature.KeyId != self.KeyId {
		return 0, ErrRecordLogNoteUnsigned
	}
	switch self.Type {
	case RecordLogKeyTypeEd25519:
		if len(signature.Signature) == ed25519.SignatureSize && ed25519.Verify(self.PublicKey, body, signature.Signature) {
			return 0, nil
		}
	case RecordLogKeyTypeCosignatureV1:
		if len(signature.Signature) == recordLogCosignatureTimeByteCount+ed25519.SignatureSize {
			timeSeconds := binary.BigEndian.Uint64(signature.Signature[:recordLogCosignatureTimeByteCount])
			if ed25519.Verify(self.PublicKey, recordLogCosignedBytes(body, timeSeconds), signature.Signature[recordLogCosignatureTimeByteCount:]) {
				return timeSeconds, nil
			}
		}
	case RecordLogKeyTypeCosignMlDsa44:
		if self.mlDsaKey != nil && len(signature.Signature) == recordLogCosignatureTimeByteCount+recordLogMlDsa44SignatureByteCount {
			checkpoint, err := parseRecordLogNoteBody(body)
			if err != nil {
				return 0, err
			}
			timeSeconds := binary.BigEndian.Uint64(signature.Signature[:recordLogCosignatureTimeByteCount])
			message := recordLogMlDsa44CosignedBytes(checkpoint, self.Name, timeSeconds)
			if mldsa.Verify(self.mlDsaKey, message, signature.Signature[recordLogCosignatureTimeByteCount:], nil) == nil {
				return timeSeconds, nil
			}
		}
	default:
		return 0, fmt.Errorf("%w: no verifier for key type %#x", ErrRecordLogNoteUnsigned, self.Type)
	}
	return 0, fmt.Errorf("%w: a signature that does not verify under %s", ErrRecordLogNote, self.Name)
}

// Whether one of the note's signature lines is key's and verifies: nil, with a cosignature's time. A line that names
// the key and does not verify is an error, never passed over for another.
func (self *RecordLogNote) SignedBy(key *RecordLogVerifierKey) (uint64, error) {
	for _, signature := range self.Signatures {
		timeSeconds, err := key.Verify(self.Body, signature)
		if errors.Is(err, ErrRecordLogNoteUnsigned) {
			continue
		}
		return timeSeconds, err
	}
	return 0, ErrRecordLogNoteUnsigned
}

// Each consecutive pair pins one log key, its Ed25519 and ML-DSA-44 halves in either order. The origin
// survives rotation, so it cannot tell a verifier which halves belong together. Both lines must verify under
// one pair (RECORD.md section 10.2). A bad signature naming a pinned key remains an error.
func (self *RecordLogNote) SignedByLog(keys []*RecordLogVerifierKey) (*RecordLogVerifierKey, *RecordLogVerifierKey, error) {
	var matchedEd25519, matchedMlDsa *RecordLogVerifierKey
	var sawEd25519, sawMlDsa bool
	for pair := range slices.Chunk(keys, 2) {
		if len(pair) != 2 {
			missing := "ML-DSA-44"
			if pair[0] != nil && pair[0].Type == RecordLogKeyTypeCosignMlDsa44 {
				missing = "Ed25519"
			}
			return nil, nil, fmt.Errorf("%w: no %s half in the last log key pair", ErrRecordLogNoteUnsigned, missing)
		}
		ed25519Key, mlDsaKey := pair[0], pair[1]
		if ed25519Key == nil || mlDsaKey == nil {
			return nil, nil, ErrRecordLogNoteUnsigned
		}
		if ed25519Key.Type == RecordLogKeyTypeCosignMlDsa44 {
			ed25519Key, mlDsaKey = mlDsaKey, ed25519Key
		}
		if ed25519Key.Type != RecordLogKeyTypeEd25519 || mlDsaKey.Type != RecordLogKeyTypeCosignMlDsa44 || ed25519Key.Name != mlDsaKey.Name {
			return nil, nil, fmt.Errorf("%w: each log key pair needs Ed25519 and ML-DSA-44 keys for one origin", ErrRecordLogNoteUnsigned)
		}
		if ed25519Key.Name != self.Origin {
			continue
		}
		_, edErr := self.SignedBy(ed25519Key)
		if edErr != nil && !errors.Is(edErr, ErrRecordLogNoteUnsigned) {
			return nil, nil, edErr
		}
		_, mlErr := self.SignedBy(mlDsaKey)
		if mlErr != nil && !errors.Is(mlErr, ErrRecordLogNoteUnsigned) {
			return nil, nil, mlErr
		}
		sawEd25519 = sawEd25519 || edErr == nil
		sawMlDsa = sawMlDsa || mlErr == nil
		if edErr == nil && mlErr == nil && matchedEd25519 == nil {
			matchedEd25519, matchedMlDsa = ed25519Key, mlDsaKey
		}
	}
	switch {
	case matchedEd25519 != nil:
		return matchedEd25519, matchedMlDsa, nil
	case sawEd25519 && sawMlDsa:
		return nil, nil, fmt.Errorf("%w: the signatures belong to different log key pairs", ErrRecordLogNoteUnsigned)
	case sawEd25519:
		return nil, nil, fmt.Errorf("%w: no ML-DSA-44 cosignature by the log key, only its Ed25519 signature", ErrRecordLogNoteUnsigned)
	case sawMlDsa:
		return nil, nil, fmt.Errorf("%w: no Ed25519 signature by the log key, only its ML-DSA-44 cosignature", ErrRecordLogNoteUnsigned)
	default:
		return nil, nil, ErrRecordLogNoteUnsigned
	}
}
