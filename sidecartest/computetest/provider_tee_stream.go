//go:build !js

// FakeTeeService's streamed answer (CTEST-M15-01; owner decision 1268), the form a service built with
// FakeTeeServeArgs.Streams serves in place of the buffered one. It is written from Chutes' published construction and
// shares no code with INFER's reader. The lines of the answer, each a frame of its own:
//
//	data: {"e2e_init": "<ML-KEM-768 ciphertext>"}   first: the key, HKDF-SHA256 of the shared secret under
//	                                               e2e-stream-v1, salted as the buffered envelope's
//	data: {"usage": {...}}                          before each chunk, in the clear where the caller asked for it: what the
//	                                               call used so far, as the provider records it
//	data: {"e2e": "<nonce, ciphertext and tag>"}    a chunk: one event of the instance's own SSE text, its running usage
//	                                               inside
//
// The chunks are the reasoning's and the text's words, one each, then each tool call's arguments in parts, the finish,
// the whole usage and [DONE]. A chunk counts the output tokens of the share of the answer sent so far. The usage record is
// the whole call's and stands before the first chunk, since the broker reads every answer to its end. A stall holds the
// answer after ScriptedStall.AfterDeltas chunks. What a relay does to chunks is FakeBrokerFaults', so no turn tampers.

package computetest

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	fakeTeeEnvelopeStreamed    = "chutes-e2e-stream-v1"
	fakeTeeEnvelopeBuffered    = "chutes-e2e-buffered-v1"
	fakeEnvelopeStreamLabel    = "e2e-stream-v1"
	fakeTeeStreamUsageHeader   = "X-E2EE-Usage-Passthrough"
	fakeTeeStreamArgumentRunes = 8
)

// One chunk's delta, and how much of the answer's text it ends at.
type fakeTeeDelta struct {
	delta map[string]any
	size  int
}

// turn's answer a word or a part of an argument at a time, and its text's whole size.
func fakeTeeDeltas(turn *FakeTeeTurn) ([]*fakeTeeDelta, int) {
	deltas := []*fakeTeeDelta{}
	size := 0
	add := func(text string, delta map[string]any) {
		size += len(text)
		deltas = append(deltas, &fakeTeeDelta{delta: delta, size: size})
	}
	words := func(member string, text string) {
		for _, word := range strings.SplitAfter(text, " ") {
			if word != "" {
				add(word, map[string]any{member: word})
			}
		}
	}
	words("reasoning_content", turn.Reasoning)
	words("content", turn.Text)
	for index, toolCall := range turn.ToolCalls {
		parts := []string{}
		for part := range slices.Chunk([]rune(toolCall.Arguments), fakeTeeStreamArgumentRunes) {
			parts = append(parts, string(part))
		}
		if len(parts) == 0 {
			parts = []string{""}
		}
		for order, part := range parts {
			call := map[string]any{"index": index, "function": map[string]string{"arguments": part}}
			if order == 0 {
				call["id"], call["type"] = toolCall.Id, "function"
				call["function"] = map[string]string{"name": toolCall.Name, "arguments": part}
			}
			add(part, map[string]any{"tool_calls": []map[string]any{call}})
		}
	}
	return deltas, size
}

// The part of usage that an answer of whole bytes has used once size of them are out; nil for none.
func fakeTeeUsageSoFar(usage *FakeInferenceUsage, size int, whole int) *FakeInferenceUsage {
	if usage == nil || whole <= size {
		return usage
	}
	sofar := *usage
	sofar.OutputTokens = usage.OutputTokens * uint64(size) / uint64(whole)
	sofar.ReasoningTokens = min(usage.ReasoningTokens, sofar.OutputTokens)
	return &sofar
}

// Seals turn's answer chunk by chunk and sends it, with the clear counts of recorded, and records its usage.
func (self *FakeTeeService) answerStreamed(writer http.ResponseWriter, request *http.Request, call *FakeTeeCall, turn *FakeTeeTurn, responseKey []byte, fail func(status int, err error)) {
	usage, err := self.turnUsage(call, turn)
	if err != nil {
		fail(http.StatusInternalServerError, err)
		return
	}
	recorded := turn.RecordedUsage
	if recorded == nil {
		recorded = usage
	}
	key, err := mlkem.NewEncapsulationKey768(responseKey)
	if err != nil {
		fail(http.StatusBadRequest, fmt.Errorf("%w: its response key: %w", ErrFakeTeeEnvelope, err))
		return
	}
	secret, ciphertext := key.Encapsulate()
	aead, err := chacha20poly1305.New(fakeEnvelopeKey(secret, ciphertext[:16], fakeEnvelopeStreamLabel))
	if err != nil {
		fail(http.StatusInternalServerError, err)
		return
	}
	served, finish := turn.names(call)
	clear := request.Header.Get(fakeTeeStreamUsageHeader) == "true"
	plain := &bytes.Buffer{}
	frames := [][]byte{fakeProviderEventFrame("", map[string]string{"e2e_init": base64.StdEncoding.EncodeToString(ciphertext)})}
	seal := func(event []byte, counts *FakeInferenceUsage) error {
		plain.Write(event)
		nonce := make([]byte, fakeEnvelopeNonceSize)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		frame := []byte{}
		if clear && counts != nil {
			frame = fakeProviderEventFrame("", map[string]any{"usage": fakeProviderUsageOf(counts)})
		}
		sealed := base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, event, nil))
		frames = append(frames, append(frame, fakeProviderEventFrame("", map[string]string{"e2e": sealed})...))
		return nil
	}
	created := self.clock.Now().Unix()
	event := func(choices []map[string]any, counts *FakeInferenceUsage) []byte {
		value := map[string]any{"id": call.InvocationId, "object": "chat.completion.chunk", "created": created, "model": served, "choices": choices}
		if counts != nil {
			value["usage"] = fakeProviderUsageOf(counts)
		}
		return fakeProviderEventFrame("", value)
	}
	deltas, size := fakeTeeDeltas(turn)
	for _, delta := range deltas {
		choices := []map[string]any{{"index": 0, "delta": delta.delta, "finish_reason": nil}}
		if err := seal(event(choices, fakeTeeUsageSoFar(usage, delta.size, size)), fakeTeeUsageSoFar(recorded, delta.size, size)); err != nil {
			fail(http.StatusInternalServerError, err)
			return
		}
	}
	for _, last := range [][]byte{
		event([]map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": finish}}, usage),
		event([]map[string]any{}, usage),
		[]byte("data: [DONE]\n\n"),
	} {
		if err := seal(last, recorded); err != nil {
			fail(http.StatusInternalServerError, err)
			return
		}
	}
	self.keepAnswer(call, turn, plain.Bytes(), bytes.Join(frames, nil), usage, recorded)
	writer.Header().Set("Content-Type", "text/event-stream")
	if !turn.InvocationIdNone {
		writer.Header().Set(self.settings.InvocationIdHeader, call.InvocationId)
	}
	writer.WriteHeader(http.StatusOK)
	gone := func(err error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		call.Err = fmt.Errorf("the caller went: %w", err)
	}
	flush := http.NewResponseController(writer)
	for index, frame := range frames {
		// the first frame is the start, so index chunks are out
		if turn.Stall != nil && (index == turn.Stall.AfterDeltas+1 || index == len(frames)-1 && index <= turn.Stall.AfterDeltas) {
			if err := turn.Stall.hold(request.Context()); err != nil {
				gone(err)
				return
			}
		}
		if _, err := writer.Write(frame); err != nil {
			gone(err)
			return
		}
		if err := flush.Flush(); err != nil {
			gone(err)
			return
		}
	}
}
