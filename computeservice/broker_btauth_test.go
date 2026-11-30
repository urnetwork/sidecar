package computeservice

// btauth/1's message and the settlement tag (INFER-M12-04; DESIGN-COMPUTE §6.6): the vectors in testdata/infer/btauth,
// which an encoder apart from this one made, the guide's golden vector among them; the message's refusals of a field
// that could add a line; and the settlement tag across a key rotation, on the times a test names.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/infer/btauth/vectors.json.
type testBtauthVectorFile struct {
	Comment []string `json:"comment"`
	Checks  struct {
		AliceSeed   string `json:"alice_seed"`
		AlicePublic string `json:"alice_public"`
		AliceSs58   string `json:"alice_ss58"`
		BobPublic   string `json:"bob_public"`
		BobSs58     string `json:"bob_ss58"`
	} `json:"checks"`
	Vectors []*testBtauthVector `json:"vectors"`
}

type testBtauthVector struct {
	Name       string `json:"name"`
	Scheme     string `json:"scheme"`
	Method     string `json:"method"`
	Target     string `json:"target"`
	BodyHex    string `json:"body_hex"`
	BodySha256 string `json:"body_sha256"`
	Nonce      int64  `json:"nonce"`
	Sender     string `json:"sender"`
	Receiver   string `json:"receiver"`
	Message    string `json:"message"`
	SenderSeed string `json:"sender_seed"`
	Signature  string `json:"signature"`
}

func testReadJson(t *testing.T, path string, value any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, value); err != nil {
		t.Fatal(err)
	}
}

// The guide's vectors (§18's names and direct path row): each message byte for byte, each Ed25519 signature as the
// guide's and the independent encoder's, and the golden vector's hash and signature as the guide quotes them.
func TestBtauthMessageVectors(t *testing.T) {
	file := &testBtauthVectorFile{}
	testReadJson(t, "../testdata/infer/btauth/vectors.json", file)
	if len(file.Vectors) < 4 {
		t.Fatalf("%d vectors", len(file.Vectors))
	}
	aliceSeed, err := hex.DecodeString(file.Checks.AliceSeed)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(ed25519.NewKeyFromSeed(aliceSeed).Public().(ed25519.PublicKey)); got != file.Checks.AlicePublic {
		t.Errorf("//Alice's public key %s, want %s", got, file.Checks.AlicePublic)
	}
	golden := false
	for _, vector := range file.Vectors {
		body, err := hex.DecodeString(vector.BodyHex)
		if err != nil {
			t.Fatal(err)
		}
		bodySha256 := sha256.Sum256(body)
		if hex.EncodeToString(bodySha256[:]) != vector.BodySha256 {
			t.Errorf("%s: the body's hash", vector.Name)
		}
		message, err := computeBtauthMessage(vector.Scheme, vector.Method, vector.Target, bodySha256[:], vector.Nonce, vector.Sender, vector.Receiver)
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		if string(message) != vector.Message {
			t.Errorf("%s: message %q, want %q", vector.Name, message, vector.Message)
		}
		if strings.Count(string(message), "\n") != 7 || strings.HasSuffix(string(message), "\n") {
			t.Errorf("%s: not eight lines with no trailing newline", vector.Name)
		}
		if vector.SenderSeed == "" {
			continue
		}
		seed, err := hex.DecodeString(vector.SenderSeed)
		if err != nil {
			t.Fatal(err)
		}
		signature := "0x" + hex.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), message))
		if signature != vector.Signature {
			t.Errorf("%s: signature %s, want %s", vector.Name, signature, vector.Signature)
		}
		if vector.Name == "guide-golden" {
			golden = true
			// the guide's own quotes of its vector (research_notes' all_inference_providers.md, section 1)
			if !strings.HasPrefix(vector.BodySha256, "341c5744") || !strings.HasSuffix(vector.BodySha256, "23c3cc") {
				t.Errorf("the golden body's hash %s is not the guide's", vector.BodySha256)
			}
			if !strings.HasPrefix(signature, "0x1a6b6319") || !strings.HasSuffix(signature, "12f704") {
				t.Errorf("the golden signature %s is not the guide's", signature)
			}
			if vector.Sender != file.Checks.AliceSs58 || vector.Nonce != 1752076800000000000 {
				t.Errorf("the golden vector's sender or nonce")
			}
		}
	}
	if !golden {
		t.Error("no golden vector")
	}
}

// A field that could add or hide a line is refused, never written.
func TestBtauthMessageRefusesFieldsThatAddLines(t *testing.T) {
	hash := sha256.Sum256(nil)
	good := func() (string, string, string, []byte, int64, string, string) {
		return ComputeBtauthSchemeEd25519, "POST", "/v1/chat/completions", hash[:], 1752076800000000000, "5Sender", "5Receiver"
	}
	scheme, method, target, bodySha256, nonce, sender, receiver := good()
	if _, err := computeBtauthMessage(scheme, method, target, bodySha256, nonce, sender, receiver); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		edit func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string)
	}{
		{name: "scheme", edit: func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string) {
			*scheme = "rsa"
		}},
		{name: "method digits", edit: func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string) {
			*method = "P0ST"
		}},
		{name: "target newline", edit: func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string) {
			*target = "/v1/chat\n/completions"
		}},
		{name: "target space", edit: func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string) {
			*target = "/a b"
		}},
		{name: "target relative", edit: func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string) {
			*target = "v1/chat/completions"
		}},
		{name: "short hash", edit: func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string) {
			*bodySha256 = (*bodySha256)[:31]
		}},
		{name: "nonce", edit: func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string) {
			*nonce = 0
		}},
		{name: "sender newline", edit: func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string) {
			*sender = "5Sender\n5Other"
		}},
		{name: "receiver newline", edit: func(scheme *string, method *string, target *string, bodySha256 *[]byte, nonce *int64, sender *string, receiver *string) {
			*receiver = "5Receiver\r"
		}},
	} {
		scheme, method, target, bodySha256, nonce, sender, receiver := good()
		c.edit(&scheme, &method, &target, &bodySha256, &nonce, &sender, &receiver)
		if _, err := computeBtauthMessage(scheme, method, target, bodySha256, nonce, sender, receiver); !errors.Is(err, errComputeBtauthMessage) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// X-Bittensor-Crypto names a scheme, and is left out for sr25519, as the guide's SDK sends it.
func TestBtauthHeadersLeaveCryptoOutForSr25519(t *testing.T) {
	signed, err := computeBtauthHeaders(&ComputeHotkey{Ss58: "5Kp", PublicKey: []byte{1}, Scheme: ComputeBtauthSchemeSr25519}, "5Receiver", 7, []byte{0xab, 0xcd})
	if err != nil {
		t.Fatal(err)
	}
	if signed.crypto != "" || signed.signature != "0xabcd" || signed.version != ComputeBtauthVersion {
		t.Errorf("%+v", signed)
	}
	signed, err = computeBtauthHeaders(&ComputeHotkey{Ss58: "5Kp", PublicKey: []byte{1}, Scheme: ComputeBtauthSchemeEd25519}, "5Receiver", 7, []byte{0xab})
	if err != nil || signed.crypto != ComputeBtauthSchemeEd25519 {
		t.Errorf("%+v %v", signed, err)
	}
	if _, err := computeBtauthHeaders(&ComputeHotkey{Ss58: "5Kp", Scheme: ComputeBtauthSchemeEd25519}, "5Receiver", 7, nil); err == nil {
		t.Error("an empty signature")
	}
}

// testdata/infer/btauth/settlement_tags.json.
type testSettlementTagFile struct {
	Comment         []string `json:"comment"`
	VaultKey        string   `json:"vault_key"`
	RotationSeconds int64    `json:"rotation_seconds"`
	Vectors         []*struct {
		Name            string `json:"name"`
		UnixSeconds     int64  `json:"unix_seconds"`
		Epoch           uint64 `json:"epoch"`
		EpochKey        string `json:"epoch_key"`
		OpKey           string `json:"op_key"`
		BodySha256      string `json:"body_sha256"`
		Nonce           int64  `json:"nonce"`
		HotkeyPublicKey string `json:"hotkey_public_key"`
		Tag             string `json:"tag"`
	} `json:"vectors"`
}

// The vault file's bytes for key.
func testSettlementKeyFile(key []byte) []byte {
	return []byte("key: " + base64.StdEncoding.EncodeToString(key) + "\n")
}

func testHexBytes(t *testing.T, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Each epoch's key and each tag as the independent encoder made them.
func TestSettlementTagVectors(t *testing.T) {
	file := &testSettlementTagFile{}
	testReadJson(t, "../testdata/infer/btauth/settlement_tags.json", file)
	settings := DefaultComputeBrokerSettings()
	settings.SettlementKeyRotation = time.Duration(file.RotationSeconds) * time.Second
	keys, err := newComputeSettlementKeys(testSettlementKeyFile(testHexBytes(t, file.VaultKey)), settings)
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) < 2 {
		t.Fatalf("%d vectors", len(file.Vectors))
	}
	for _, vector := range file.Vectors {
		at := time.Unix(vector.UnixSeconds, 0)
		if epoch := keys.epoch(at); epoch != vector.Epoch {
			t.Errorf("%s: epoch %d, want %d", vector.Name, epoch, vector.Epoch)
		}
		if got := hex.EncodeToString(keys.epochKey(vector.Epoch)); got != vector.EpochKey {
			t.Errorf("%s: epoch key %s, want %s", vector.Name, got, vector.EpochKey)
		}
		tag, err := keys.tag(vector.Epoch, testHexBytes(t, vector.OpKey), testHexBytes(t, vector.BodySha256), vector.Nonce, testHexBytes(t, vector.HotkeyPublicKey))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(tag) != vector.Tag {
			t.Errorf("%s: tag %x, want %s", vector.Name, tag, vector.Tag)
		}
		if !keys.check(at, vector.Epoch, tag, testHexBytes(t, vector.OpKey), testHexBytes(t, vector.BodySha256), vector.Nonce, testHexBytes(t, vector.HotkeyPublicKey)) {
			t.Errorf("%s: the tag does not check in its epoch", vector.Name)
		}
	}
}

// A tag checks through its epoch and SettlementKeyRetiredGrace past it, never after, never under a later epoch, and
// never for another call's fields or another vault key (§6.6: rotated monthly and kept 48 hours past each rotation).
func TestSettlementTagAcrossRotation(t *testing.T) {
	settings := DefaultComputeBrokerSettings()
	vaultKey := bytes.Repeat([]byte{0x42}, 32)
	keys, err := newComputeSettlementKeys(testSettlementKeyFile(vaultKey), settings)
	if err != nil {
		t.Fatal(err)
	}
	opKey := bytes.Repeat([]byte{0x01}, 16)
	bodySha256 := bytes.Repeat([]byte{0x02}, 32)
	hotkey := bytes.Repeat([]byte{0x03}, 32)
	const nonce = int64(1764460800123456789)
	signedAt := time.Unix(1764460800, 0)
	epoch := keys.epoch(signedAt)
	tag, err := keys.tag(epoch, opKey, bodySha256, nonce, hotkey)
	if err != nil {
		t.Fatal(err)
	}
	end := keys.epochEnd(epoch)
	for _, c := range []struct {
		name string
		at   time.Time
		want bool
	}{
		{name: "signed", at: signedAt, want: true},
		{name: "epoch's last second", at: end.Add(-time.Second), want: true},
		{name: "next epoch", at: end, want: true},
		{name: "within the grace", at: end.Add(settings.SettlementKeyRetiredGrace - time.Second), want: true},
		{name: "past the grace", at: end.Add(settings.SettlementKeyRetiredGrace), want: false},
		{name: "a rotation later", at: end.Add(settings.SettlementKeyRotation), want: false},
	} {
		if got := keys.check(c.at, epoch, tag, opKey, bodySha256, nonce, hotkey); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if keys.check(signedAt, epoch+1, tag, opKey, bodySha256, nonce, hotkey) {
		t.Error("a later epoch checked")
	}
	for _, c := range []struct {
		name       string
		opKey      []byte
		bodySha256 []byte
		nonce      int64
		hotkey     []byte
	}{
		{name: "another call's key", opKey: bytes.Repeat([]byte{0x09}, 16), bodySha256: bodySha256, nonce: nonce, hotkey: hotkey},
		{name: "another body", opKey: opKey, bodySha256: bytes.Repeat([]byte{0x09}, 32), nonce: nonce, hotkey: hotkey},
		{name: "another nonce", opKey: opKey, bodySha256: bodySha256, nonce: nonce + 1, hotkey: hotkey},
		{name: "another K_P", opKey: opKey, bodySha256: bodySha256, nonce: nonce, hotkey: bytes.Repeat([]byte{0x09}, 32)},
	} {
		if keys.check(signedAt, epoch, tag, c.opKey, c.bodySha256, c.nonce, c.hotkey) {
			t.Errorf("%s checked", c.name)
		}
	}
	other, err := newComputeSettlementKeys(testSettlementKeyFile(bytes.Repeat([]byte{0x43}, 32)), settings)
	if err != nil {
		t.Fatal(err)
	}
	if other.check(signedAt, epoch, tag, opKey, bodySha256, nonce, hotkey) {
		t.Error("another vault key checked")
	}
	if bytes.Equal(keys.epochKey(epoch), keys.epochKey(epoch+1)) {
		t.Error("two epochs share a key")
	}
}

// A key file that is not its form, or is past its bound, gives no key.
func TestSettlementKeyFileRefused(t *testing.T) {
	settings := DefaultComputeBrokerSettings()
	for _, c := range []struct {
		name string
		file []byte
	}{
		{name: "empty", file: nil},
		{name: "short key", file: testSettlementKeyFile(bytes.Repeat([]byte{1}, 16))},
		{name: "not base64", file: []byte("key: !!!\n")},
		{name: "another member", file: []byte("key: " + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)) + "\nold: x\n")},
		{name: "past the bound", file: append(testSettlementKeyFile(bytes.Repeat([]byte{1}, 32)), bytes.Repeat([]byte{'#'}, settings.SettlementKeyFileMaxByteCount)...)},
	} {
		if _, err := newComputeSettlementKeys(c.file, settings); !errors.Is(err, errComputeSettlementKey) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
