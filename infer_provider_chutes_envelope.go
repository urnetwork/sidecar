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
	"sync/atomic"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
)

// Chutes' binary request and buffered response are defined in chutes-e2ee-transport
// at 874061f0089b0024b0bd8e3baaeeebec215c1415, src/chutes_e2ee/crypto.py.
// The invocation nonce goes in the broker's HTTP header. This frame carries a
// separate random AEAD nonce. The TEE path owns routing and root admission.
// Streaming needs its own checks for authenticated completion and ordering
// before it can serve a call.
const (
	inferChutesRequestInfo      = "e2e-req-v1"
	inferChutesResponseInfo     = "e2e-resp-v1"
	inferChutesResponseKeyField = "e2e_response_pk"
	inferChutesFramePrefixSize  = mlkem.CiphertextSize768 + chacha20poly1305.NonceSize
	inferChutesFrameOverhead    = inferChutesFramePrefixSize + chacha20poly1305.Overhead
)

var errInferChutesEnvelopeSize = errors.New("chutes E2E envelope exceeds its size limit")

// The path supplies independent limits for the JSON, its compressed form, and
// the complete frame. The plaintext limit includes the inserted response key.
type inferChutesEnvelopeLimits struct {
	PlaintextMaxByteCount  int
	CompressedMaxByteCount int
	WireMaxByteCount       int
}

func (self inferChutesEnvelopeLimits) valid() bool {
	return 0 < self.PlaintextMaxByteCount && int64(self.PlaintextMaxByteCount) < math.MaxInt64 &&
		0 < self.CompressedMaxByteCount && inferChutesFrameOverhead < self.WireMaxByteCount &&
		int64(self.WireMaxByteCount) < math.MaxInt64
}

// The device holds one response key per request. Only the peer that opens the
// request receives its public key. The response opener consumes the private key
// on its first attempt. The owner can also discard it if the request ends early.
// The opaque ML-KEM key has the standard library's memory lifecycle.
type inferChutesResponseKey struct {
	key atomic.Pointer[mlkem.DecapsulationKey768]
}

func (self *inferChutesResponseKey) discard() {
	self.key.Store(nil)
}

// Seals one JSON object to a caller-supplied, already verified instance key.
// The provider receives the original fields and the new response public key.
func inferSealChutesRequest(instanceKey []byte, body []byte, limits inferChutesEnvelopeLimits) ([]byte, *inferChutesResponseKey, error) {
	if !limits.valid() || limits.PlaintextMaxByteCount < len(body) {
		return nil, nil, errInferChutesEnvelopeSize
	}
	if err := inferChutesCheckJSONObject(body, true); err != nil {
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

	opener := &inferChutesResponseKey{}
	opener.key.Store(responseKey)
	return frame, opener, nil
}

// Opens one complete buffered response and returns its JSON only after the frame
// authenticates and the bounded, single-member gzip stream passes validation.
func (self *inferChutesResponseKey) openBuffered(relayed io.Reader, limits inferChutesEnvelopeLimits) ([]byte, error) {
	if self == nil {
		return nil, errors.New("missing chutes E2E response key")
	}
	key := self.key.Swap(nil)
	if key == nil {
		return nil, errors.New("chutes E2E response key is spent")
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
		return nil, fmt.Errorf("read chutes E2E response: %w", err)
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
	if err := inferChutesCheckJSONObject(body, false); err != nil {
		clear(body)
		return nil, fmt.Errorf("chutes E2E response: %w", err)
	}
	return body, nil
}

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

func (self *inferChutesCompressedBuffer) Write(data []byte) (int, error) {
	if self.maxByteCount-self.Len() < len(data) {
		return 0, errInferChutesEnvelopeSize
	}
	return self.Buffer.Write(data)
}

func inferChutesCheckJSONObject(document []byte, reserveResponseKey bool) error {
	if !utf8.Valid(document) || !json.Valid(document) {
		return errors.New("invalid JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return errors.New("expected a JSON object")
	}
	return inferChutesCheckJSONNames(decoder, '{', reserveResponseKey)
}

// json.Valid has already checked the complete document and its nesting limit.
// Check field names before passing the original bytes to either JSON consumer.
func inferChutesCheckJSONNames(decoder *json.Decoder, opening json.Delim, reserveResponseKey bool) error {
	var names map[string]struct{}
	if opening == '{' {
		names = map[string]struct{}{}
	}
	for decoder.More() {
		if names != nil {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := token.(string)
			if !ok {
				return errors.New("expected a JSON field name")
			}
			if reserveResponseKey && name == inferChutesResponseKeyField {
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
		if nested, ok := value.(json.Delim); ok {
			if err := inferChutesCheckJSONNames(decoder, nested, false); err != nil {
				return err
			}
		}
	}
	_, err := decoder.Token()
	return err
}
