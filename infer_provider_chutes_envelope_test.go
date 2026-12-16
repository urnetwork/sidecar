//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"compress/gzip"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"golang.org/x/crypto/chacha20poly1305"
)

// The local fixture uses the offsets and labels in chutes-e2ee-transport
// 874061f0089b0024b0bd8e3baaeeebec215c1415 directly. To reproduce the wire
// independently, take an ML-KEM-768 ciphertext and shared secret for the same
// public key and 32 coins of 0x3c from a FIPS 203 reference. Apply HKDF-SHA256
// with ciphertext[:16] as salt and the role label as info, then ChaCha20-Poly1305
// with the fixture nonce and no AAD. The fixture's gzip bytes use an RFC 1951
// stored block and RFC 1952 header and trailer. The fixture shares Go's ML-KEM
// and ChaCha20-Poly1305 implementations with the envelope. Independent provider
// interoperability also requires a provider capture.
func testInferChutesAEAD(t *testing.T, secret []byte, ciphertext []byte, info string) cipher.AEAD {
	t.Helper()
	extract := hmac.New(sha256.New, ciphertext[:16])
	extract.Write(secret)
	prk := extract.Sum(nil)
	defer clear(prk)
	expand := hmac.New(sha256.New, prk)
	expand.Write([]byte(info))
	expand.Write([]byte{1})
	key := expand.Sum(nil)
	defer clear(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

// Chutes' reader's container depth, the root included: the default the settings carry.
const testInferChutesJsonDepth = 1024

// A deterministic ML-KEM-768 key from a repeated seed byte.
func testInferChutesKey(t *testing.T, seed byte) *mlkem.DecapsulationKey768 {
	t.Helper()
	key, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{seed}, 64))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// body as one gzip member holding one stored DEFLATE block.
func testInferChutesGzip(t *testing.T, body []byte) []byte {
	t.Helper()
	if len(body) > 65535 {
		t.Fatal("test fixture exceeds one DEFLATE stored block")
	}
	// Gzip header, followed by a final, uncompressed DEFLATE block.
	compressed := []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255, 1}
	compressed = binary.LittleEndian.AppendUint16(compressed, uint16(len(body)))
	compressed = binary.LittleEndian.AppendUint16(compressed, ^uint16(len(body)))
	compressed = append(compressed, body...)
	compressed = binary.LittleEndian.AppendUint32(compressed, crc32.ChecksumIEEE(body))
	return binary.LittleEndian.AppendUint32(compressed, uint32(len(body)))
}

// A buffered response frame sealing compressed to publicKey under info, from fixed coins and a fixed AEAD nonce.
func testInferChutesResponse(t *testing.T, publicKey *mlkem.EncapsulationKey768, compressed []byte, info string) []byte {
	t.Helper()
	secret, ciphertext, err := mlkemtest.Encapsulate768(publicKey, bytes.Repeat([]byte{0x3c}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	nonce := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	sealed := testInferChutesAEAD(t, secret, ciphertext, info).Seal(nil, nonce, compressed, nil)
	return append(append(ciphertext, nonce...), sealed...)
}

func TestInferChutesRequestFraming(t *testing.T) {
	limits := inferChutesEnvelopeLimits{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: 4096, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth}
	instance := testInferChutesKey(t, 0x21)
	request := []byte("\n { " + `"messages":[{"role":"user","content":"hello"}],"seed":9007199254740993,"stream":false` + " }\n")
	frame, opener, err := inferSealChutesRequest(instance.EncapsulationKey().Bytes(), request, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer opener.discard()
	if len(frame) <= 1116 {
		t.Fatalf("request frame has %d bytes", len(frame))
	}
	secret, err := instance.Decapsulate(frame[:1088])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	aead := testInferChutesAEAD(t, secret, frame[:1088], "e2e-req-v1")
	compressed, err := aead.Open(nil, frame[1088:1100], frame[1100:], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(compressed)
	wrongRole := testInferChutesAEAD(t, secret, frame[:1088], "e2e-resp-v1")
	if _, err := wrongRole.Open(nil, frame[1088:1100], frame[1100:], nil); err == nil {
		t.Fatal("request opened with the response label")
	}
	gzipReader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	defer gzipReader.Close()
	body, err := io.ReadAll(gzipReader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 4 || string(fields["seed"]) != "9007199254740993" || string(fields["stream"]) != "false" ||
		string(fields["messages"]) != `[{"role":"user","content":"hello"}]` {
		t.Fatal("provider request fields changed")
	}
	var encodedPublicKey string
	if err := json.Unmarshal(fields["e2e_response_pk"], &encodedPublicKey); err != nil {
		t.Fatal(err)
	}
	publicBytes, err := base64.StdEncoding.Strict().DecodeString(encodedPublicKey)
	if err != nil || len(publicBytes) != 1184 {
		t.Fatal("provider request does not contain a standard-base64 ML-KEM-768 response key")
	}
	publicKey, err := mlkem.NewEncapsulationKey768(publicBytes)
	if err != nil {
		t.Fatal(err)
	}

	want := []byte(`{"usage":{"prompt_tokens":4,"completion_tokens":1}}`)
	response := testInferChutesResponse(t, publicKey, testInferChutesGzip(t, want), "e2e-resp-v1")
	got, err := opener.openBuffered(bytes.NewReader(response), limits)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("open buffered reply: %v", err)
	}
	if repeated, err := opener.openBuffered(bytes.NewReader(response), limits); repeated != nil || err == nil {
		t.Fatal("response key opened a second reply")
	}
	_, otherOpener, err := inferSealChutesRequest(instance.EncapsulationKey().Bytes(), []byte(" { \n } "), limits)
	if err != nil {
		t.Fatal(err)
	}
	defer otherOpener.discard()
	if repeated, err := otherOpener.openBuffered(bytes.NewReader(response), limits); repeated != nil || err == nil {
		t.Fatal("response opened under a different request's key")
	}
}

func TestInferChutesRejectsAmbiguousRequests(t *testing.T) {
	limits := inferChutesEnvelopeLimits{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: 4096, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth}
	instance := testInferChutesKey(t, 0x21).EncapsulationKey().Bytes()
	for _, body := range []string{
		"", `null`, `[]`, `{"stream":false} {}`, `{"stream":false,"stream":true}`,
		`{"messages":[{"content":"a","content":"b"}]}`, `{"e2e_response\u005fpk":"caller-key"}`, "{\"x\":\"\xff\"}",
	} {
		frame, opener, err := inferSealChutesRequest(instance, []byte(body), limits)
		if frame != nil || opener != nil || err == nil {
			t.Fatalf("sealed invalid request %q", body)
		}
	}
	if _, _, err := inferSealChutesRequest(instance[:1183], []byte(`{}`), limits); err == nil {
		t.Fatal("sealed request to a short ML-KEM key")
	}
	if _, _, err := inferSealChutesRequest(bytes.Repeat([]byte{0xff}, 1184), []byte(`{}`), limits); err == nil {
		t.Fatal("sealed request to a noncanonical ML-KEM key")
	}
	for _, small := range []inferChutesEnvelopeLimits{
		{PlaintextMaxByteCount: 1, CompressedMaxByteCount: 4096, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth},
		{PlaintextMaxByteCount: 64, CompressedMaxByteCount: 4096, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth},
		{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: 19, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth},
		{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: 4096, WireMaxByteCount: 1116 + 19, JsonDepthMaxCount: testInferChutesJsonDepth},
	} {
		if _, _, err := inferSealChutesRequest(instance, []byte(`{}`), small); !errors.Is(err, errInferChutesEnvelopeSize) {
			t.Fatalf("request limit %+v yielded %v", small, err)
		}
	}
}

func TestInferChutesBufferedRequestMode(t *testing.T) {
	limits := inferChutesEnvelopeLimits{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: 4096, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth}
	instance := testInferChutesKey(t, 0x21).EncapsulationKey().Bytes()
	for _, body := range []string{`{}`, `{"stream":false}`, `{"metadata":{"stream":true}}`} {
		frame, opener, err := inferSealChutesRequest(instance, []byte(body), limits)
		if len(frame) == 0 || opener == nil || err != nil {
			t.Fatalf("buffered request %s: %v", body, err)
		}
		opener.discard()
	}
	for _, body := range []string{
		`{"stream":true}`, `{"str\u0065am":true}`, `{"stream":"false"}`, `{"stream":0}`,
		`{"stream":null}`, `{"stream":[]}`, `{"stream":{}}`, `{"stream":fal}`,
	} {
		frame, opener, err := inferSealChutesRequest(instance, []byte(body), limits)
		if frame != nil || opener != nil || err == nil {
			t.Fatalf("sealed a non-buffered request %s", body)
		}
	}
}

func TestInferChutesJSONWireLimits(t *testing.T) {
	nested := func(containers int) string {
		return `{"metadata":` + strings.Repeat("[", containers-1) + "0" + strings.Repeat("]", containers-1) + "}"
	}
	for _, body := range []string{
		`{"value":"\uD83D\ude00"}`, `{"\ud83d\ude00":"\ufffd"}`, `{"value":"\\ud800"}`, nested(1024),
	} {
		if err := inferChutesCheckJSONObject([]byte(body), true, testInferChutesJsonDepth); err != nil {
			t.Fatalf("valid Chutes JSON rejected: %v", err)
		}
	}
	for _, body := range []string{
		`{"value":"\ud800"}`, `{"value":"\udc00"}`, `{"value":"\ud800\ud800"}`, `{"\ud800":"value"}`, nested(1025),
	} {
		if err := inferChutesCheckJSONObject([]byte(body), true, testInferChutesJsonDepth); err == nil {
			t.Fatal("accepted JSON outside the Chutes reader's input limits")
		}
	}
}

func TestInferChutesBufferedResponseChecks(t *testing.T) {
	limits := inferChutesEnvelopeLimits{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: 4096, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth}
	key := testInferChutesKey(t, 0x51)
	publicKey := key.EncapsulationKey()
	plain := []byte(`{"usage":{"prompt_tokens":4,"completion_tokens":1}}`)
	compressed := testInferChutesGzip(t, plain)
	sealed := testInferChutesResponse(t, publicKey, compressed, "e2e-resp-v1")
	altered := func(index int) []byte {
		frame := bytes.Clone(sealed)
		frame[index] ^= 1
		return frame
	}
	badChecksum := bytes.Clone(compressed)
	badChecksum[len(badChecksum)-8] ^= 1
	withTrailingBytes := append(bytes.Clone(compressed), 0)
	withSecondMember := append(bytes.Clone(compressed), testInferChutesGzip(t, []byte(`{}`))...)

	for _, test := range []struct {
		name  string
		frame []byte
	}{
		{name: "truncated", frame: sealed[:1115]},
		{name: "KEM ciphertext changed", frame: altered(0)},
		{name: "AEAD nonce changed", frame: altered(1088)},
		{name: "AEAD ciphertext changed", frame: altered(1100)},
		{name: "AEAD tag changed", frame: altered(len(sealed) - 1)},
		{name: "request role", frame: testInferChutesResponse(t, publicKey, compressed, "e2e-req-v1")},
		{name: "bad gzip checksum", frame: testInferChutesResponse(t, publicKey, badChecksum, "e2e-resp-v1")},
		{name: "trailing byte", frame: testInferChutesResponse(t, publicKey, withTrailingBytes, "e2e-resp-v1")},
		{name: "concatenated gzip", frame: testInferChutesResponse(t, publicKey, withSecondMember, "e2e-resp-v1")},
		{name: "duplicate usage", frame: testInferChutesResponse(t, publicKey, testInferChutesGzip(t, []byte(`{"usage":{},"usage":{}}`)), "e2e-resp-v1")},
	} {
		opener := newInferChutesResponseKey(key)
		if got, err := opener.openBuffered(bytes.NewReader(test.frame), limits); got != nil || err == nil {
			t.Fatalf("%s: accepted an invalid response", test.name)
		}
		if got, err := opener.openBuffered(bytes.NewReader(sealed), limits); got != nil || err == nil {
			t.Fatalf("%s: failed open left a reusable key", test.name)
		}
	}
	for _, small := range []inferChutesEnvelopeLimits{
		{PlaintextMaxByteCount: len(plain) - 1, CompressedMaxByteCount: 4096, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth},
		{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: len(compressed) - 1, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth},
		{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: 4096, WireMaxByteCount: len(sealed) - 1, JsonDepthMaxCount: testInferChutesJsonDepth},
	} {
		opener := newInferChutesResponseKey(key)
		if got, err := opener.openBuffered(bytes.NewReader(sealed), small); got != nil || !errors.Is(err, errInferChutesEnvelopeSize) {
			t.Fatalf("response limit %+v yielded %v", small, err)
		}
	}

	// Equality at each configured bound still permits a complete frame.
	exact := inferChutesEnvelopeLimits{PlaintextMaxByteCount: len(plain), CompressedMaxByteCount: len(compressed), WireMaxByteCount: len(sealed), JsonDepthMaxCount: testInferChutesJsonDepth}
	opener := newInferChutesResponseKey(key)
	got, err := opener.openBuffered(bytes.NewReader(sealed), exact)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("response at its byte limits: %v", err)
	}
}

func TestInferChutesResponseReaderError(t *testing.T) {
	limits := inferChutesEnvelopeLimits{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: 4096, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth}
	key := testInferChutesKey(t, 0x51)
	response := testInferChutesResponse(t, key.EncapsulationKey(), testInferChutesGzip(t, []byte(`{}`)), "e2e-resp-v1")
	reader := io.MultiReader(bytes.NewReader(response[:1115]), iotest.ErrReader(errors.New("synthetic response reader diagnostic canary")))
	opener := newInferChutesResponseKey(key)
	if got, err := opener.openBuffered(reader, limits); got != nil || err != errInferChutesResponseRead {
		t.Fatal("response read failure did not return the fixed diagnostic")
	}
	if got, err := opener.openBuffered(bytes.NewReader(response), limits); got != nil || err == nil {
		t.Fatal("response read failure left a reusable key")
	}
}

func TestInferChutesResponseKeyOneUse(t *testing.T) {
	limits := inferChutesEnvelopeLimits{PlaintextMaxByteCount: 4096, CompressedMaxByteCount: 4096, WireMaxByteCount: 8192, JsonDepthMaxCount: testInferChutesJsonDepth}
	key := testInferChutesKey(t, 0x51)
	response := testInferChutesResponse(t, key.EncapsulationKey(), testInferChutesGzip(t, []byte(`{}`)), "e2e-resp-v1")
	opener := newInferChutesResponseKey(key)
	copied := *opener
	results := make(chan error, 2)
	for _, handle := range []*inferChutesResponseKey{opener, &copied} {
		go func() {
			_, err := handle.openBuffered(bytes.NewReader(response), limits)
			results <- err
		}()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("concurrent opens through copied handles yielded %v and %v, want one success", first, second)
	}
	unused := newInferChutesResponseKey(key)
	unusedCopy := *unused
	unusedCopy.discard()
	if got, err := unused.openBuffered(bytes.NewReader(response), limits); got != nil || err == nil {
		t.Fatal("original handle opened a reply after its copy discarded the key")
	}
}
