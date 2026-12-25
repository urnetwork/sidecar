// The authenticator data of a create ceremony (presence_auth_data.go) and the canonical CBOR it is written in
// (record_presence_cbor.go; MCP-M3-08): every canonical form read as it was encoded, every other form refused, and the
// data itself refused for another relying party, without user presence or verification, and with a key that is no ES256
// key or bytes after it. The credentials are fixture keys from fixed seeds.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The fixture authenticator's model and the credential id it gives.
var (
	testAttestAaguid       = bytes.Repeat([]byte{0xa6}, 16)
	testAttestCredentialId = []byte("a synthetic credential id")
)

// The bounds every check here runs under.
func testAttestSettings() *PresenceAttestationSettings {
	return DefaultPresenceAttestationSettings()
}

// A map for the test encoder, in any order: it sorts keys as canonical form does.
type testCborMap []testCborPair

type testCborPair struct {
	key   any
	value any
}

// A CBOR head in its shortest form.
func testCborHead(majorType byte, argument uint64) []byte {
	switch {
	case argument < 24:
		return []byte{majorType<<5 | byte(argument)}
	case argument < 0x100:
		return []byte{majorType<<5 | 24, byte(argument)}
	case argument < 0x10000:
		return binary.BigEndian.AppendUint16([]byte{majorType<<5 | 25}, uint16(argument))
	case argument < 0x100000000:
		return binary.BigEndian.AppendUint32([]byte{majorType<<5 | 26}, uint32(argument))
	}
	return binary.BigEndian.AppendUint64([]byte{majorType<<5 | 27}, argument)
}

// value in CTAP2's canonical form: int64 or int, []byte, string, []any, testCborMap, bool or nil.
func testCborEncode(value any) []byte {
	switch v := value.(type) {
	case int:
		return testCborEncode(int64(v))
	case int64:
		if 0 <= v {
			return testCborHead(0, uint64(v))
		}
		return testCborHead(1, uint64(-1-v))
	case []byte:
		return append(testCborHead(2, uint64(len(v))), v...)
	case string:
		return append(testCborHead(3, uint64(len(v))), v...)
	case []any:
		encoded := testCborHead(4, uint64(len(v)))
		for _, element := range v {
			encoded = append(encoded, testCborEncode(element)...)
		}
		return encoded
	case testCborMap:
		type encodedPair struct{ key, value []byte }
		pairs := []encodedPair{}
		for _, pair := range v {
			pairs = append(pairs, encodedPair{key: testCborEncode(pair.key), value: testCborEncode(pair.value)})
		}
		slices.SortFunc(pairs, func(a encodedPair, b encodedPair) int {
			if presenceCborKeyBefore(a.key, b.key) {
				return -1
			}
			return 1
		})
		encoded := testCborHead(5, uint64(len(pairs)))
		for _, pair := range pairs {
			encoded = append(append(encoded, pair.key...), pair.value...)
		}
		return encoded
	case bool:
		if v {
			return []byte{0xf5}
		}
		return []byte{0xf4}
	case nil:
		return []byte{0xf6}
	}
	panic("no encoding")
}

// The canonical forms the reader takes, each decoding to what was encoded and keeping its bytes.
func TestPresenceCborReadsCanonicalForms(t *testing.T) {
	values := []any{
		0, 23, 24, 255, 256, 65535, 65536, int64(1) << 32, int64(-1), int64(-24), int64(-25), int64(-1) << 40,
		[]byte{}, []byte("bytes"), "", "text", "ü", []any{}, []any{1, "two", []byte{3}},
		testCborMap{{key: "authData", value: []byte{1}}, {key: "fmt", value: "none"}, {key: "attStmt", value: testCborMap{}}},
		testCborMap{{key: -3, value: []byte{3}}, {key: 1, value: 2}, {key: -1, value: 1}, {key: 3, value: -7}, {key: -2, value: []byte{2}}},
		true, false, nil,
	}
	for _, value := range values {
		encoded := testCborEncode(value)
		item, err := presenceCborDecodeAll(encoded, testAttestSettings().CborMaxDepth)
		if err != nil {
			t.Errorf("%x: %v", encoded, err)
			continue
		}
		if !bytes.Equal(item.encoded, encoded) {
			t.Errorf("%x kept as %x", encoded, item.encoded)
		}
		if number, ok := value.(int); ok {
			if got, ok := item.int64Value(); !ok || got != int64(number) {
				t.Errorf("%x: %d, want %d", encoded, got, number)
			}
		}
	}
	// the attestation object's keys come out in canonical order whatever order they went in
	object, err := presenceCborDecodeAll(testCborEncode(values[19]), testAttestSettings().CborMaxDepth)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for _, key := range object.keys {
		keys = append(keys, string(key.content))
	}
	if !slices.Equal(keys, []string{"fmt", "attStmt", "authData"}) {
		t.Errorf("key order %q", keys)
	}
}

// Decoders refuse non-canonical CBOR (MCP-M3-08's tests): every form that is not the one encoding of its value, and
// what bounds work.
func TestPresenceCborRefusesNonCanonicalForms(t *testing.T) {
	nested := bytes.Repeat([]byte{0x81}, testAttestSettings().CborMaxDepth)
	nested = append(nested, 0x00)
	cases := []struct {
		name    string
		encoded string
	}{
		{name: "5 in a one-byte argument", encoded: "1805"},
		{name: "16 in a two-byte argument", encoded: "190010"},
		{name: "255 in a four-byte argument", encoded: "1a000000ff"},
		{name: "a length in a long form", encoded: "5801ff"},
		{name: "an indefinite byte string", encoded: "5f41ff ff"},
		{name: "an indefinite array", encoded: "9fff"},
		{name: "an indefinite map", encoded: "bfff"},
		{name: "reserved additional information", encoded: "1c"},
		{name: "a tag", encoded: "c000"},
		{name: "a half float", encoded: "f90000"},
		{name: "a double", encoded: "fb0000000000000000"},
		{name: "undefined", encoded: "f7"},
		{name: "a simple value", encoded: "f820"},
		{name: "text that is not UTF-8", encoded: "61ff"},
		{name: "keys out of order", encoded: "a263736967016361 6c6702"},
		{name: "a repeated key", encoded: "a263666d740163666d7402"},
		{name: "a negative key before an unsigned one", encoded: "a2200101 02"},
		{name: "a longer key first", encoded: "a2636162630161 6102"},
		{name: "an array longer than its bytes", encoded: "9bffffffffffffffff"},
		{name: "a map longer than its bytes", encoded: "bb7fffffffffffffff"},
		{name: "a string longer than its bytes", encoded: "5a0000ffff00"},
		{name: "truncated", encoded: "82 01"},
		{name: "empty", encoded: ""},
		{name: "a byte after the item", encoded: "0000"},
		{name: "nested too deep", encoded: hex.EncodeToString(nested)},
	}
	for _, c := range cases {
		encoded, err := hex.DecodeString(stringsWithoutSpaces(c.encoded))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, err := presenceCborDecodeAll(encoded, testAttestSettings().CborMaxDepth); !errors.Is(err, ErrPresenceCbor) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// s with its spaces dropped, so a case can space out its bytes.
func stringsWithoutSpaces(s string) string {
	return string(bytes.ReplaceAll([]byte(s), []byte(" "), nil))
}

// The credential's authenticator data, rp ur.io, with UP, UV and attested credential data unless flags says otherwise.
func testAttestAuthData(credential *testPresenceKey, flags byte) []byte {
	rpIdHash := sha256.Sum256([]byte("ur.io"))
	authData := append(rpIdHash[:], flags)
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, testAttestAaguid...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(testAttestCredentialId)))
	authData = append(authData, testAttestCredentialId...)
	coseKey := testCborMap{
		{key: 1, value: presenceCoseKeyTypeEc2},
		{key: 3, value: presenceCoseAlgEs256},
		{key: -1, value: presenceCoseCurveP256},
		{key: -2, value: credential.publicKey[1:33]},
		{key: -3, value: credential.publicKey[33:65]},
	}
	return append(authData, testCborEncode(coseKey)...)
}

// The flags a registration's authenticator data carries.
const testAttestFlags = presenceAuthFlagUserPresent | presenceAuthFlagUserVerified | presenceAuthFlagAttestedData

// An attestation object of format over authData.
func testAttestObject(format string, statement testCborMap, authData []byte) []byte {
	return testCborEncode(testCborMap{
		{key: "fmt", value: format},
		{key: "attStmt", value: statement},
		{key: "authData", value: authData},
	})
}

// The credential the create ceremonies here make, and another.
func testAttestCredentials(t testing.TB) (*testPresenceKey, *testPresenceKey) {
	return newTestPresenceKey(t, "webauthn-es256 key a", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256),
		newTestPresenceKey(t, "another key", bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
}

// The one credential the data holds is read, with and without extensions after it. Another rp, UP, UV or attested data
// unset, extensions flagged and absent, a credential key that is no ES256 key, and bytes after it are each refused.
func TestPresenceAuthDataIsOneVerifiedCredentials(t *testing.T) {
	credential, _ := testAttestCredentials(t)
	good := testAttestAuthData(credential, testAttestFlags)
	extended := append(
		testAttestAuthData(credential, testAttestFlags|presenceAuthFlagExtensionData),
		testCborEncode(testCborMap{{key: "credProtect", value: 2}})...,
	)
	for i, authData := range [][]byte{good, extended} {
		parsed, err := parsePresenceAuthData(authData, testAttestSettings())
		if err != nil {
			t.Fatalf("data %d: %v", i, err)
		}
		if !bytes.Equal(parsed.credentialId, testAttestCredentialId) || !bytes.Equal(parsed.credentialPublicKey, credential.publicKey) {
			t.Errorf("data %d: id %x, key %x", i, parsed.credentialId, parsed.credentialPublicKey)
		}
	}

	otherRp := slices.Clone(good)
	otherRp[0] ^= 0x01
	// COSE's RS256 in the place of ES256
	rs256Key := slices.Concat(good[:presenceAuthDataFixedSize+presenceAuthAaguidSize+2+len(testAttestCredentialId)], testCborEncode(testCborMap{
		{key: 1, value: presenceCoseKeyTypeEc2},
		{key: 3, value: -257},
		{key: -1, value: presenceCoseCurveP256},
		{key: -2, value: credential.publicKey[1:33]},
		{key: -3, value: credential.publicKey[33:65]},
	}))
	for _, c := range []struct {
		name     string
		authData []byte
	}{
		{name: "another rp", authData: otherRp},
		{name: "UP unset", authData: testAttestAuthData(credential, testAttestFlags&^presenceAuthFlagUserPresent)},
		{name: "UV unset", authData: testAttestAuthData(credential, testAttestFlags&^presenceAuthFlagUserVerified)},
		{name: "no attested data", authData: testAttestAuthData(credential, testAttestFlags&^presenceAuthFlagAttestedData)},
		{name: "extensions flagged and absent", authData: testAttestAuthData(credential, testAttestFlags|presenceAuthFlagExtensionData)},
		{name: "a byte after", authData: append(slices.Clone(good), 0x00)},
		{name: "an RS256 alg", authData: rs256Key},
		{name: "truncated", authData: good[:40]},
	} {
		if parsed, err := parsePresenceAuthData(c.authData, testAttestSettings()); !errors.Is(err, ErrPresenceAttestation) || parsed != nil {
			t.Errorf("%s: %+v, %v", c.name, parsed, err)
		}
	}
}
