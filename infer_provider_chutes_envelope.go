//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"compress/gzip"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"sync/atomic"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
)

// Chutes' binary request, buffered response and streamed response are defined in
// chutes-e2ee-transport at 874061f0089b0024b0bd8e3baaeeebec215c1415,
// src/chutes_e2ee/crypto.py.
// The invocation nonce goes in the broker's HTTP header. This frame carries a
// separate random AEAD nonce. The TEE path owns routing and root admission.
// The streamed response is infer_provider_chutes_stream.go's. These are
// identifiers and cryptographic sizes of the format; its limits are
// InferChutesSettings' (QD-702).
const (
	inferChutesRequestInfo      = "e2e-req-v1"
	inferChutesResponseInfo     = "e2e-resp-v1"
	inferChutesStreamInfo       = "e2e-stream-v1"
	inferChutesResponseKeyField = "e2e_response_pk"
	inferChutesFramePrefixSize  = mlkem.CiphertextSize768 + chacha20poly1305.NonceSize
	inferChutesFrameOverhead    = inferChutesFramePrefixSize + chacha20poly1305.Overhead
)

var (
	errInferChutesEnvelopeSize = errors.New("chutes E2E envelope exceeds its size limit")
	errInferChutesResponseRead = errors.New("could not read chutes E2E response")
)

// The path supplies independent limits for the JSON, its compressed form, and
// the complete frame. The plaintext limit includes the inserted response key.
// JsonDepthMaxCount bounds the JSON's containers, the root included.
type inferChutesEnvelopeLimits struct {
	PlaintextMaxByteCount  int
	CompressedMaxByteCount int
	WireMaxByteCount       int
	JsonDepthMaxCount      int
}

// Whether every limit is positive and the wire limit leaves room past the frame's overhead.
func (self inferChutesEnvelopeLimits) valid() bool {
	return 0 < self.PlaintextMaxByteCount && int64(self.PlaintextMaxByteCount) < math.MaxInt64 &&
		0 < self.CompressedMaxByteCount && inferChutesFrameOverhead < self.WireMaxByteCount &&
		int64(self.WireMaxByteCount) < math.MaxInt64 && 0 < self.JsonDepthMaxCount
}

// The device holds one response key per request. Only the peer that opens the
// request receives its public key. The response opener consumes the private key
// on its first attempt. The owner can also discard it if the request ends early.
// Copies of the handle share that ownership through one key slot.
// The opaque ML-KEM key has the standard library's memory lifecycle.
type inferChutesResponseKey struct {
	slot *atomic.Pointer[mlkem.DecapsulationKey768]
}

// A handle that owns key until its first open or its discard.
func newInferChutesResponseKey(key *mlkem.DecapsulationKey768) *inferChutesResponseKey {
	slot := new(atomic.Pointer[mlkem.DecapsulationKey768])
	slot.Store(key)
	return &inferChutesResponseKey{slot: slot}
}

// Drops the private key unopened, for every copy of the handle.
func (self *inferChutesResponseKey) discard() {
	if self != nil && self.slot != nil {
		self.slot.Store(nil)
	}
}

// Takes the private key out of the slot, once for every copy of the handle.
func (self *inferChutesResponseKey) take() (*mlkem.DecapsulationKey768, error) {
	if self == nil || self.slot == nil {
		return nil, errors.New("missing chutes E2E response key")
	}
	key := self.slot.Swap(nil)
	if key == nil {
		return nil, errors.New("chutes E2E response key is spent")
	}
	return key, nil
}

// What a JSON document is to Chutes, whose reader takes the stream mode from the sealed body.
type inferChutesDocument int

const (
	// An answer: any object.
	inferChutesAnswerDocument inferChutesDocument = iota
	// A request for an answer in one frame: stream absent or false, and no response key of the caller's.
	inferChutesBufferedRequest
	// A request for a stream: stream true, and no response key of the caller's.
	inferChutesStreamedRequest
)

// Seals one JSON request, buffered or streamed, to a caller-supplied, already verified instance key.
// Chutes reads its stream mode in the sealed JSON, which must be the document's.
// The provider receives the original fields and the new response public key.
func inferSealChutesRequest(instanceKey []byte, body []byte, limits inferChutesEnvelopeLimits) ([]byte, *inferChutesResponseKey, error) {
	return inferSealChutesRequestAs(instanceKey, body, inferChutesBufferedRequest, limits)
}

// inferSealChutesRequest for a request of either kind.
func inferSealChutesRequestAs(instanceKey []byte, body []byte, document inferChutesDocument, limits inferChutesEnvelopeLimits) ([]byte, *inferChutesResponseKey, error) {
	if !limits.valid() || limits.PlaintextMaxByteCount < len(body) {
		return nil, nil, errInferChutesEnvelopeSize
	}
	if err := inferChutesCheckJSON(body, document, limits.JsonDepthMaxCount); err != nil {
		return nil, nil, fmt.Errorf("chutes E2E request: %w", err)
	}
	instance, err := mlkem.NewEncapsulationKey768(instanceKey)
	if err != nil {
		return nil, nil, fmt.Errorf("chutes E2E instance key: %w", err)
	}
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, fmt.Errorf("chutes E2E response key: %w", err)
	}
	publicKey := responseKey.EncapsulationKey().Bytes()
	defer clear(publicKey)

	body = bytes.Trim(body, " \t\r\n")
	prefix := `,"` + inferChutesResponseKeyField + `":"`
	if len(bytes.Trim(body[1:len(body)-1], " \t\r\n")) == 0 {
		prefix = prefix[1:]
	}
	suffix := base64.StdEncoding.AppendEncode([]byte(prefix), publicKey)
	suffix = append(suffix, '"', '}')
	defer clear(suffix)
	body = body[:len(body)-1]
	if limits.PlaintextMaxByteCount-len(body) < len(suffix) {
		return nil, nil, errInferChutesEnvelopeSize
	}

	compressed := &inferChutesCompressedBuffer{
		maxByteCount: min(limits.CompressedMaxByteCount, limits.WireMaxByteCount-inferChutesFrameOverhead),
	}
	defer func() { clear(compressed.Bytes()) }()
	writer := gzip.NewWriter(compressed)
	if _, err := writer.Write(body); err != nil {
		return nil, nil, fmt.Errorf("compress chutes E2E request: %w", err)
	}
	if _, err := writer.Write(suffix); err != nil {
		return nil, nil, fmt.Errorf("compress chutes E2E response key: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, nil, fmt.Errorf("finish chutes E2E compression: %w", err)
	}

	secret, kemCiphertext := instance.Encapsulate()
	defer clear(secret)
	aead, err := inferChutesFrameAEAD(secret, kemCiphertext, inferChutesRequestInfo)
	if err != nil {
		return nil, nil, fmt.Errorf("derive chutes E2E request key: %w", err)
	}
	frame := make([]byte, inferChutesFramePrefixSize, inferChutesFrameOverhead+compressed.Len())
	copy(frame, kemCiphertext)
	nonce := frame[mlkem.CiphertextSize768:]
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("draw chutes E2E request nonce: %w", err)
	}
	frame = aead.Seal(frame, nonce, compressed.Bytes(), nil)

	return frame, newInferChutesResponseKey(responseKey), nil
}

// Opens one complete buffered response and returns its JSON only after the frame
// authenticates and the bounded, single-member gzip stream passes validation.
func (self *inferChutesResponseKey) openBuffered(relayed io.Reader, limits inferChutesEnvelopeLimits) ([]byte, error) {
	key, err := self.take()
	if err != nil {
		return nil, err
	}
	if relayed == nil {
		return nil, errors.New("missing chutes E2E response body")
	}
	if !limits.valid() {
		return nil, errInferChutesEnvelopeSize
	}
	wireLimit := inferChutesFrameOverhead + min(limits.CompressedMaxByteCount, limits.WireMaxByteCount-inferChutesFrameOverhead)
	frame, err := io.ReadAll(io.LimitReader(relayed, int64(wireLimit)+1))
	if err != nil {
		return nil, errInferChutesResponseRead
	}
	if wireLimit < len(frame) {
		return nil, errInferChutesEnvelopeSize
	}
	if len(frame) <= inferChutesFrameOverhead {
		return nil, errors.New("short chutes E2E response frame")
	}

	kemCiphertext := frame[:mlkem.CiphertextSize768]
	secret, err := key.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("decapsulate chutes E2E response: %w", err)
	}
	defer clear(secret)
	aead, err := inferChutesFrameAEAD(secret, kemCiphertext, inferChutesResponseInfo)
	if err != nil {
		return nil, fmt.Errorf("derive chutes E2E response key: %w", err)
	}
	compressed, err := aead.Open(nil, frame[mlkem.CiphertextSize768:inferChutesFramePrefixSize], frame[inferChutesFramePrefixSize:], nil)
	if err != nil {
		return nil, errors.New("chutes E2E response authentication failed")
	}
	defer clear(compressed)

	source := bytes.NewReader(compressed)
	reader, err := gzip.NewReader(source)
	if err != nil {
		return nil, fmt.Errorf("read chutes E2E gzip header: %w", err)
	}
	defer reader.Close()
	reader.Multistream(false)
	body, err := io.ReadAll(io.LimitReader(reader, int64(limits.PlaintextMaxByteCount)+1))
	if err != nil {
		clear(body)
		return nil, fmt.Errorf("read chutes E2E gzip body: %w", err)
	}
	if limits.PlaintextMaxByteCount < len(body) {
		clear(body)
		return nil, errInferChutesEnvelopeSize
	}
	if source.Len() != 0 {
		clear(body)
		return nil, errors.New("trailing bytes after chutes E2E gzip member")
	}
	if err := inferChutesCheckJSONObject(body, false, limits.JsonDepthMaxCount); err != nil {
		clear(body)
		return nil, fmt.Errorf("chutes E2E response: %w", err)
	}
	return body, nil
}

// The frame's ChaCha20-Poly1305 for one direction: HKDF-SHA256 of the KEM's shared secret, salted by the
// ciphertext's first 16 bytes, under the direction's info label.
func inferChutesFrameAEAD(secret []byte, kemCiphertext []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, kemCiphertext[:16], info, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return chacha20poly1305.New(key)
}

// The compressor stops at the tighter of the gzip and wire payload limits.
type inferChutesCompressedBuffer struct {
	bytes.Buffer
	maxByteCount int
}

// See io.Writer: refused once data would pass the buffer's limit.
func (self *inferChutesCompressedBuffer) Write(data []byte) (int, error) {
	if self.maxByteCount-self.Len() < len(data) {
		return 0, errInferChutesEnvelopeSize
	}
	return self.Buffer.Write(data)
}

// inferChutesCheckJSON for an answer or a buffered request.
func inferChutesCheckJSONObject(document []byte, bufferedRequest bool, depthMaxCount int) error {
	if bufferedRequest {
		return inferChutesCheckJSON(document, inferChutesBufferedRequest, depthMaxCount)
	}
	return inferChutesCheckJSON(document, inferChutesAnswerDocument, depthMaxCount)
}

// Holds document to one JSON object Chutes' reader takes the same way: valid UTF-8, paired surrogates, no
// duplicate field, at most depthMaxCount containers deep, and what kind asks of a request.
func inferChutesCheckJSON(document []byte, kind inferChutesDocument, depthMaxCount int) error {
	if !utf8.Valid(document) || !json.Valid(document) {
		return errors.New("invalid JSON")
	}
	if !inferChutesPairedJSONSurrogates(document) {
		return errors.New("unpaired JSON surrogate")
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return errors.New("expected a JSON object")
	}
	return inferChutesCheckJSONFields(decoder, '{', 1, depthMaxCount, kind)
}

// JSON validity has already established that each backslash starts an escape
// unless a preceding escape consumed it. Chutes' JSON reader rejects escaped
// unpaired surrogates, where the Go tokenizer would produce a replacement rune.
func inferChutesPairedJSONSurrogates(document []byte) bool {
	for {
		slash := bytes.IndexByte(document, '\\')
		if slash < 0 {
			return true
		}
		document = document[slash:]
		if document[1] != 'u' {
			document = document[2:]
			continue
		}
		first := inferChutesJSONEscapeUnit(document)
		document = document[6:]
		if utf16.IsSurrogate(first) {
			if utf16.DecodeRune(first, inferChutesJSONEscapeUnit(document)) == utf8.RuneError {
				return false
			}
			document = document[6:]
		}
	}
}

// The UTF-16 unit of the backslash-u escape at position, 0 where none starts there.
func inferChutesJSONEscapeUnit(position []byte) rune {
	if len(position) < 6 || position[0] != '\\' || position[1] != 'u' {
		return 0
	}
	unit, err := strconv.ParseUint(string(position[2:6]), 16, 16)
	if err != nil {
		return 0
	}
	return rune(unit)
}

// json.Valid has already checked the complete document and its nesting limit.
// Check field names before passing the original bytes to either JSON consumer.
func inferChutesCheckJSONFields(decoder *json.Decoder, opening json.Delim, depth int, depthMaxCount int, kind inferChutesDocument) error {
	if depthMaxCount < depth {
		return errors.New("JSON exceeds chutes E2E nesting limit")
	}
	var names map[string]struct{}
	if opening == '{' {
		names = map[string]struct{}{}
	}
	streams := false
	for decoder.More() {
		var name string
		if names != nil {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			var ok bool
			name, ok = token.(string)
			if !ok {
				return errors.New("expected a JSON field name")
			}
			if kind != inferChutesAnswerDocument && name == inferChutesResponseKeyField {
				return errors.New("JSON request contains the reserved response key field")
			}
			if _, found := names[name]; found {
				return errors.New("duplicate JSON field")
			}
			names[name] = struct{}{}
		}
		value, err := decoder.Token()
		if err != nil {
			return err
		}
		if kind == inferChutesBufferedRequest && name == "stream" && value != false {
			return errors.New("buffered mode requires stream to be false")
		}
		streams = streams || name == "stream" && value == true
		if nested, ok := value.(json.Delim); ok {
			if err := inferChutesCheckJSONFields(decoder, nested, depth+1, depthMaxCount, inferChutesAnswerDocument); err != nil {
				return err
			}
		}
	}
	if kind == inferChutesStreamedRequest && !streams {
		return errors.New("streamed mode requires stream to be true")
	}
	_, err := decoder.Token()
	return err
}
