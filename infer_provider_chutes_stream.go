//go:build !ios_extension && !sidecar_http

// Chutes' streamed answer, chutes-e2e-stream-v1 (owner decision 1268): chutes-e2ee-transport 874061f0's crypto.py and
// transport.py, and e2ee-proxy's e2ee_stream.lua, whose reader refuses what this one does. The relayed SSE lines:
//
//	data: {"e2e_init": "<base64 of an ML-KEM-768 ciphertext>"}   once and first: the stream's key, HKDF-SHA256 of the
//	                                                            shared secret under e2e-stream-v1
//	data: {"e2e": "<base64 of nonce, ciphertext and tag>"}       a chunk, ChaCha20-Poly1305 under that key: a piece of
//	                                                            the instance's own SSE text, whole lines or parts
//	data: {"e2e_error": ...}                                    the relay's word that the call failed, unsealed, so it
//	                                                            ends the call and its text is never shown
//	anything else                                               the relay's usage lines, [DONE] and comments, unsealed,
//	                                                            so never read
//
// What is refused as it arrives: a chunk before the start, a second start, a chunk that doesn't open, and one that
// came before (its nonce again).
//
// What Chutes' format doesn't seal is how many chunks there are and in which order: a chunk carries no number, the
// nonces are random, and no hash of the whole closes the stream. Chutes' own clients say the same of it. A relay
// can't read or write a chunk, but it can leave some out or swap them. The body therefore asks the instance to write
// its running token count into every chunk (continuous_usage_stats), inside the seal, and this half holds the text to
// that count:
//
//	finds     chunks that changed places, since the count never falls; a gap, or an end cut off, of clearly more tokens
//	          than the next piece's text can hold, a token being at least about a byte of it
//	          (StreamUnsentTokenMaxCount); any text after the end; an answer that ends without the instance's own
//	          finish_reason and its last count, which is never taken for whole
//	cannot    find one missing chunk, or a few beside each other, whose tokens fit in the bytes that follow and that
//	          allowance: a word can be missing from a text, or from the middle of a tool call's argument, with nothing
//	          to show it. Where an instance writes no running count, only the end's total is compared, which finds an
//	          answer that is missing most of itself
//
// So no page and no text of ours says that nobody can change such an answer. Text is shown as it arrives. Tool calls are
// held until the whole answer has passed every check, since a tool acts: then each call's arguments must read as one
// JSON object, as they came, and nothing is filled in or repaired. The Harness holds them to the tool's schema before the
// tool runs, and shows them where a person has to agree, as it does for every model; for a program outside, which runs
// its own tools and gets the words as they came, the schema is checked here, by what the Harness itself would take
// (harness_tool_reading.go).
//
// Safe for concurrent use as the half is: an opener and a reader belong to one call.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// Chutes' streamed E2E envelope, as the TEE path seals with it.
type inferChutesStreamEnvelope struct {
	settings *InferChutesSettings
}

var _ InferProviderEnvelope = (*inferChutesStreamEnvelope)(nil)

// See InferProviderEnvelope: chutes-e2e-stream-v1.
func (self *inferChutesStreamEnvelope) Id() string {
	return InferChutesStreamEnvelopeId
}

// See InferProviderEnvelope: the buffered envelope's request frame around a body that asks for a stream.
func (self *inferChutesStreamEnvelope) Seal(instanceKey []byte, nonce string, body []byte) ([]byte, InferProviderEnvelopeOpener, error) {
	if nonce == "" {
		return nil, nil, errors.New("chutes E2E: no one-use nonce for the call")
	}
	frame, key, err := inferSealChutesRequestAs(instanceKey, body, inferChutesStreamedRequest, self.settings.requestLimits())
	if err != nil {
		return nil, nil, err
	}
	return frame, &inferChutesStreamOpener{key: key, settings: self.settings}, nil
}

// Opens one call's streamed answer under the response key its request carried.
type inferChutesStreamOpener struct {
	key      *inferChutesResponseKey
	settings *InferChutesSettings
}

// See InferProviderEnvelopeOpener: reads to the stream's start, which spends the response key, and answers the text of
// the chunks after it as they arrive. The format seals no end, so the text ends where relayed does.
func (self *inferChutesStreamOpener) Open(relayed io.Reader) (io.Reader, error) {
	if relayed == nil {
		return nil, errors.New("missing chutes E2E response body")
	}
	opened := &inferChutesStreamText{
		input:     bufio.NewReader(relayed),
		key:       self.key,
		lineMax:   self.settings.StreamLineMaxByteCount,
		remaining: self.settings.ResponsePlaintextMaxByteCount,
		nonces:    map[[chacha20poly1305.NonceSize]byte]struct{}{},
	}
	for opened.aead == nil {
		if err := opened.next(); err != nil {
			if errors.Is(err, io.EOF) {
				err = errors.New("no start")
			}
			return nil, fmt.Errorf("chutes E2E stream: %w", err)
		}
	}
	return opened, nil
}

// One line of the relayed stream that carries something of the envelope.
type inferChutesStreamLine struct {
	Init  *string         `json:"e2e_init"`
	Chunk *string         `json:"e2e"`
	Error json.RawMessage `json:"e2e_error"`
}

// The text of a stream's chunks, for one reader.
type inferChutesStreamText struct {
	input     *bufio.Reader
	key       *inferChutesResponseKey
	aead      cipher.AEAD
	lineMax   int
	remaining int
	nonces    map[[chacha20poly1305.NonceSize]byte]struct{}
	// the opened text not yet read, and the error every later read answers
	pending []byte
	err     error
}

// See io.Reader.
func (self *inferChutesStreamText) Read(out []byte) (int, error) {
	for len(self.pending) == 0 {
		if self.err != nil {
			return 0, self.err
		}
		self.err = self.next()
	}
	count := copy(out, self.pending)
	self.pending = self.pending[count:]
	return count, nil
}

// Reads one line of the relayed stream: a start, a chunk, whose text it leaves pending, or a line that is not read.
// io.EOF where the stream ends.
func (self *inferChutesStreamText) next() error {
	line, err := self.line()
	if err != nil {
		return err
	}
	data, found := bytes.CutPrefix(line, []byte("data:"))
	if !found {
		return nil
	}
	read := &inferChutesStreamLine{}
	if json.Unmarshal(bytes.TrimSpace(data), read) != nil {
		return nil
	}
	switch {
	case 0 < len(read.Error) && string(read.Error) != "null":
		// unsealed, so all it can do is end the call
		return newInferError(InferErrorEngineFailed, "Chutes ended the call with an error")
	case read.Init != nil && read.Chunk != nil:
		return errors.New("a start and a chunk in one line")
	case read.Init != nil:
		return self.start(*read.Init)
	case read.Chunk != nil:
		return self.open(*read.Chunk)
	}
	return nil
}

// One line without its ending, within the line's bound. A last line may end with the stream.
func (self *inferChutesStreamText) line() ([]byte, error) {
	line := []byte{}
	for {
		part, err := self.input.ReadSlice('\n')
		if self.lineMax < len(line)+len(part) {
			return nil, fmt.Errorf("a line past %d bytes", self.lineMax)
		}
		line = append(line, part...)
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err == nil, errors.Is(err, io.EOF) && 0 < len(line):
			return bytes.TrimRight(line, "\r\n"), nil
		}
		return nil, err
	}
}

// The stream's key from the ciphertext that starts it.
func (self *inferChutesStreamText) start(text string) error {
	if self.aead != nil {
		return errors.New("a second start")
	}
	kemCiphertext, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil {
		return errors.New("a start that is not base64")
	}
	key, err := self.key.take()
	if err != nil {
		return err
	}
	secret, err := key.Decapsulate(kemCiphertext)
	if err != nil {
		return fmt.Errorf("a start that does not decapsulate: %w", err)
	}
	defer clear(secret)
	self.aead, err = inferChutesFrameAEAD(secret, kemCiphertext, inferChutesStreamInfo)
	return err
}

// Opens one chunk and leaves its text pending.
func (self *inferChutesStreamText) open(text string) error {
	if self.aead == nil {
		return errors.New("a chunk before the start")
	}
	sealed, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(sealed) < chacha20poly1305.NonceSize+chacha20poly1305.Overhead {
		return errors.New("a chunk that is not one")
	}
	nonce := [chacha20poly1305.NonceSize]byte(sealed)
	if _, came := self.nonces[nonce]; came {
		return errors.New("a chunk that came before")
	}
	opened, err := self.aead.Open(nil, nonce[:], sealed[chacha20poly1305.NonceSize:], nil)
	if err != nil {
		return errors.New("a chunk that does not open")
	}
	if self.remaining < len(opened) {
		return errInferChutesEnvelopeSize
	}
	self.nonces[nonce] = struct{}{}
	self.remaining -= len(opened)
	self.pending = opened
	return nil
}

// Reads the opened stream as the file header says: its text and reasoning emitted as they come, its tool calls once the
// whole answer has passed. Complete only where the instance finished it and counted it after that.
func (self *inferProviderChutes) readStream(ctx context.Context, answer *InferProviderAnswer, emit InferEmit) (*InferProviderStreamEnd, error) {
	calls := []*InferEvent{}
	read := &inferOpenAiStreamRead{
		settings: self.openAi,
		emit: func(event *InferEvent) {
			switch event.Kind {
			case InferEventToolCallStart, InferEventToolCallArgs, InferEventToolCallEnd:
				calls = append(calls, event)
			default:
				emit(event)
			}
		},
		end:   &InferProviderStreamEnd{},
		calls: map[int]*inferOpenAiStreamedCall{},
	}
	count := &inferChutesStreamCount{unsentMax: uint64(self.chutes.StreamUnsentTokenMaxCount)}
	scanner := bufio.NewScanner(answer.Body)
	scanner.Buffer(nil, self.chutes.StreamLineMaxByteCount)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return read.end, inferErrorOf(err)
		}
		// each data line is one event: the instance writes no event of more
		data, found := bytes.CutPrefix(scanner.Bytes(), []byte("data:"))
		if data = bytes.TrimSpace(data); !found || len(data) == 0 {
			continue
		}
		if string(data) != inferOpenAiDone {
			chunk := &inferOpenAiChunk{}
			if err := json.Unmarshal(data, chunk); err != nil {
				return read.end, inferOpenAiStreamFailed("a chunk that is not the API's JSON")
			}
			failed := 0 < len(chunk.Error) && string(chunk.Error) != "null"
			if !failed && (chunk.Model != "" || read.end.ServedModelId == "") && !inferChutesServes(answer, chunk.Model) {
				return nil, newInferError(InferErrorTeeUnverified, "Chutes' answer names another model than the one the signed policy pins")
			}
			if err := count.take(chunk); err != nil {
				return read.end, err
			}
		}
		if err := read.event(data); err != nil {
			return read.end, err
		}
	}
	if err := ctx.Err(); err != nil {
		return read.end, inferErrorOf(err)
	}
	if errors.Is(scanner.Err(), bufio.ErrTooLong) {
		return read.end, inferOpenAiStreamFailed("a line past %d bytes", self.chutes.StreamLineMaxByteCount)
	}
	// a read that failed is the envelope's, which the path reads from its own reader
	read.end.Complete = scanner.Err() == nil && count.finished && count.closed
	if !read.end.Complete {
		return read.end, nil
	}
	if err := inferChutesCheckCalls(answer.Request, calls); err != nil {
		return read.end, err
	}
	for _, event := range calls {
		emit(event)
	}
	return read.end, nil
}

// The instance's running token count beside the text that arrived.
type inferChutesStreamCount struct {
	unsentMax uint64
	// the tokens counted so far, and the bytes of text that arrived since
	tokens uint64
	bytes  uint64
	// whether the first choice finished, and whether a count came with that or after it
	finished bool
	closed   bool
}

// Takes one chunk, in the order it arrived: the call's failure where the count shows that a piece is missing or came out
// of its order.
func (self *inferChutesStreamCount) take(chunk *inferOpenAiChunk) error {
	for _, choice := range chunk.Choices {
		if choice == nil || choice.Index != 0 {
			continue
		}
		size := uint64(0)
		if delta := choice.Delta; delta != nil {
			size = uint64(len(delta.Content) + max(len(delta.ReasoningContent), len(delta.Reasoning)))
			for _, call := range delta.ToolCalls {
				if call != nil && call.Function != nil {
					size += uint64(len(call.Function.Name) + len(call.Function.Arguments))
				}
			}
		}
		if self.finished && 0 < size {
			return inferOpenAiStreamFailed("the answer went on after its end, so its pieces are out of order")
		}
		self.bytes += size
		self.finished = self.finished || choice.FinishReason != nil && *choice.FinishReason != ""
	}
	if chunk.Usage == nil {
		return nil
	}
	tokens := chunk.Usage.CompletionTokens
	switch {
	case tokens < self.tokens:
		return inferOpenAiStreamFailed("the answer's pieces came out of order")
	case self.unsentMax < tokens-self.tokens && self.bytes < tokens-self.tokens-self.unsentMax:
		return inferOpenAiStreamFailed("a part of the answer is missing: %d tokens counted for %d bytes", tokens-self.tokens, self.bytes)
	}
	self.tokens, self.bytes = tokens, 0
	self.closed = self.finished
	return nil
}

// Holds the answer's tool calls to the file header's rule: arguments that read as one JSON object as they came, or none
// for a tool that takes none; and for a program outside, which runs its own tools, the declared schema, where it is one
// this device can check.
func inferChutesCheckCalls(request *InferRequest, calls []*InferEvent) error {
	outside := request != nil && request.Binding != nil
	var offered *harnessToolAdmission
	if outside {
		offered = newHarnessToolAdmission(request, "")
	}
	for _, event := range calls {
		if event.Kind != InferEventToolCallEnd {
			continue
		}
		call := event.ToolCall
		if call.Arguments == "" {
			if !inferChutesTakesNone(request, call.Name) {
				return inferOpenAiStreamFailed("a tool call arrived without its arguments")
			}
		} else if value, whole := readHarnessToolSchemaJSON([]byte(call.Arguments)); !whole {
			return inferOpenAiStreamFailed("a tool call's arguments did not arrive whole")
		} else if _, object := value.(map[string]any); !object {
			return inferOpenAiStreamFailed("a tool call's arguments are not an object")
		}
		if !outside {
			continue
		}
		schema := offered.schemas[call.Name]
		if schema == nil {
			continue
		}
		// a call that the Harness would take, written another way, is no broken stream (harness_tool_reading.go)
		reader := &ToolArguments{schema: schema, reads: func() bool { return false }}
		if reader.Read([]byte(call.Arguments)).Refusal() != "" {
			return inferOpenAiStreamFailed("a tool call's arguments do not fit the tool")
		}
	}
	return nil
}

// Whether the request offers a tool of that name whose schema declares no argument.
func inferChutesTakesNone(request *InferRequest, name string) bool {
	if request == nil {
		return false
	}
	for _, tool := range request.Tools {
		if tool == nil || tool.Name != name {
			continue
		}
		declared := struct {
			Properties map[string]json.RawMessage `json:"properties"`
			Required   []string                   `json:"required"`
		}{}
		return len(tool.Schema) == 0 || json.Unmarshal(tool.Schema, &declared) == nil && len(declared.Properties) == 0 && len(declared.Required) == 0
	}
	return false
}
