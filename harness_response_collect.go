//go:build !ios_extension && !sidecar_http

// Owns the local stream evidence of one checked Harness open before relaying the original events.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"sync"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The digest's big-endian length prefix for one normalized event.
const harnessResponseFrameLengthByteCount = 8

// Keeps the private argument depth well below encoding/json's 10,000-container limit, including Pi wrappers.
const harnessResponseToolArgumentDepthCeiling = 5000

// A missing or used occurrence, or an open without the inputs to collect it.
var errHarnessResponseOccurrenceUnavailable = errors.New("the Harness response occurrence cannot open")

// A capability to open once and take its evidence once. Copies share the same state.
type harnessResponseOccurrence struct {
	state *harnessResponseOccurrenceState
}

// Serializes opening and consumption. Inference and observation run outside the lock.
type harnessResponseOccurrenceState struct {
	stateLock  sync.Mutex
	opened     bool
	completion *harnessResponseCompletion
	evidence   *harnessResponseEvidence
}

// An opaque nonzero-sized object whose exact pointer identifies a completion of its owner.
type harnessResponseCompletion struct {
	owner *harnessResponseOccurrenceState
}

// Owned logical stream evidence. The digest is local to the relay, and a terminal describes the stream outcome.
type harnessResponseEvidence struct {
	digest      [sha256.Size]byte
	usage       *InferUsage
	attestation *protocol.AttestationResult
	terminal    *InferEvent
	assistant   *harnessCollectedAssistant
}

// The Pi message and local observation times of the accepted stream. A terminal can arrive without Start.
type harnessCollectedAssistant struct {
	message    *HarnessPiMessage
	startedAt  *time.Time
	finishedAt time.Time
}

// Private bounds for producing an owned assistant, independently of the model's output allowance.
// Each bound is positive. An invalid configuration refuses before opening.
type harnessResponseAssemblyLimits struct {
	// Bytes in one normalized payload and in the whole length-framed response, respectively.
	maxEventByteCount    int
	maxResponseByteCount int
	// Containers in one valid tool argument and byte-equivalent work across its copies and compaction.
	maxToolArgumentDepth int
	maxToolArgumentWork  int
}

// Allocates the shared state of one private checked open.
func newHarnessResponseOccurrence() *harnessResponseOccurrence {
	return &harnessResponseOccurrence{state: &harnessResponseOccurrenceState{}}
}

// Uses the checked Work relay once. Accepted with a nil completion means the stream ran, but evidence was unavailable.
func (self *harnessResponseOccurrence) open(ctx context.Context, agent *harnessAgent, prepared *harnessTurnCall,
	activity string, maxEventByteCount int, receive func(*InferEvent)) (accepted bool, completion *harnessResponseCompletion, err error) {
	return self.openWithAssembly(ctx, agent, prepared, activity, maxEventByteCount, nil, receive)
}

// Uses the same checked occurrence to collect its actual Pi assistant without publishing Harness events.
func (self *harnessResponseOccurrence) openAssistant(ctx context.Context, agent *harnessAgent, prepared *harnessTurnCall,
	activity string, limits harnessResponseAssemblyLimits, receive func(*InferEvent)) (accepted bool, completion *harnessResponseCompletion, err error) {
	return self.openWithAssembly(ctx, agent, prepared, activity, limits.maxEventByteCount, &limits, receive)
}

// Claims the occurrence once and collects the relayed stream, optionally assembling its assistant.
func (self *harnessResponseOccurrence) openWithAssembly(ctx context.Context, agent *harnessAgent, prepared *harnessTurnCall,
	activity string, maxEventByteCount int, assemblyLimits *harnessResponseAssemblyLimits,
	receive func(*InferEvent)) (accepted bool, completion *harnessResponseCompletion, err error) {
	if self == nil || self.state == nil {
		return false, nil, errHarnessResponseOccurrenceUnavailable
	}
	state := self.state
	state.stateLock.Lock()
	opened := state.opened
	state.opened = true
	state.stateLock.Unlock()
	if opened || agent == nil || prepared == nil || maxEventByteCount <= 0 {
		return false, nil, errHarnessResponseOccurrenceUnavailable
	}
	capture := newHarnessResponseCapture(maxEventByteCount)
	request, selection := prepared.request, prepared.selection
	if assemblyLimits != nil {
		if assemblyLimits.maxResponseByteCount <= 0 || assemblyLimits.maxToolArgumentWork <= 0 ||
			assemblyLimits.maxToolArgumentDepth <= 0 || harnessResponseToolArgumentDepthCeiling < assemblyLimits.maxToolArgumentDepth {
			return false, nil, errHarnessResponseOccurrenceUnavailable
		}
		if request != nil && selection != nil && selection.Entry != nil {
			selected := *selection
			selected.Entry = selection.Entry.clone()
			selection = &selected
			maxOutput := int64(request.MaxOutput)
			if maxOutput == 0 {
				maxOutput = selected.Entry.MaxOutput
			}
			capture.assembly = &harnessResponseAssembly{
				ctx:                  ctx,
				responseBytesLeft:    assemblyLimits.maxResponseByteCount,
				toolWorkLeft:         assemblyLimits.maxToolArgumentWork,
				maxToolArgumentDepth: assemblyLimits.maxToolArgumentDepth,
				stream: &harnessStream{agent: agent, model: request.Model, provider: selected.Entry.Provider,
					label: selected.Entry.Label, maxOutput: maxOutput, toolIndexes: map[string]int{}, silent: true},
			}
		}
	}
	err = agent.inferSelectedWithWork(ctx, request, selection, activity, func(event *InferEvent) {
		capture.record(event)
		if receive != nil {
			receive(event)
		}
	})
	if err != nil {
		return false, nil, err
	}
	evidence := capture.finish()
	if evidence == nil {
		return true, nil, nil
	}
	completion = &harnessResponseCompletion{owner: state}
	state.stateLock.Lock()
	state.completion, state.evidence = completion, evidence
	state.stateLock.Unlock()
	return true, completion, nil
}

// Hands out the held result once, only for this occurrence's original completion object.
func (self *harnessResponseOccurrence) take(completion *harnessResponseCompletion) *harnessResponseEvidence {
	if self == nil || self.state == nil || completion == nil || completion.owner != self.state {
		return nil
	}
	state := self.state
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	if state.completion != completion {
		return nil
	}
	evidence := state.evidence
	state.completion, state.evidence = nil, nil
	return evidence
}

// Accumulates the delivered events on the relay's goroutine. A nil hash marks unavailable evidence.
type harnessResponseCapture struct {
	maxEventByteCount int
	streamHash        hash.Hash
	evidence          harnessResponseEvidence
	assembly          *harnessResponseAssembly
}

// Starts a fresh digest with a byte limit for each normalized event payload.
func newHarnessResponseCapture(maxEventByteCount int) *harnessResponseCapture {
	return &harnessResponseCapture{maxEventByteCount: maxEventByteCount, streamHash: sha256.New()}
}

// Discards the entire capture on invalid evidence while letting the caller continue relaying events.
func (self *harnessResponseCapture) record(event *InferEvent) {
	if self.streamHash == nil {
		return
	}
	if self.evidence.terminal != nil || !self.appendEvent(event) {
		self.streamHash = nil
		self.evidence = harnessResponseEvidence{}
		self.assembly = nil
	}
}

// Copies and frames one bounded logical event while the observer has yet to see it.
func (self *harnessResponseCapture) appendEvent(event *InferEvent) bool {
	normalized := harnessResponseNormalizedEvent(event, self.maxEventByteCount)
	if normalized == nil {
		return false
	}
	frame, err := json.Marshal(normalized)
	if err != nil || self.maxEventByteCount < len(frame) {
		return false
	}
	if self.assembly != nil && !self.assembly.accountFrame(len(frame)) {
		return false
	}
	owned := normalized
	if self.assembly != nil || normalized.Kind == InferEventAttestation || normalized.Kind == InferEventError {
		// The checked frame contains all retained logical fields. Decode fresh values so even a short original
		// argument, error or attestation string sliced out of a large allocation cannot keep that allocation live.
		owned = &InferEvent{}
		if err := json.Unmarshal(frame, owned); err != nil {
			return false
		}
	}
	if self.assembly != nil {
		assistant, ok := self.assembly.accept(owned)
		if !ok {
			return false
		}
		if assistant != nil {
			self.evidence.assistant = assistant
			self.assembly = nil
		}
	}
	switch owned.Kind {
	case InferEventAttestation:
		self.evidence.attestation = owned.Attest
	case InferEventEnd, InferEventError:
		self.evidence.terminal = owned
	case InferEventUsage:
		self.evidence.usage = owned.Usage
	}
	var length [harnessResponseFrameLengthByteCount]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(frame)))
	self.streamHash.Write(length[:])
	self.streamHash.Write(frame)
	return true
}

// Finishes only an intact capture with an explicit terminal.
func (self *harnessResponseCapture) finish() *harnessResponseEvidence {
	evidence := self.evidence
	streamHash := self.streamHash
	self.evidence = harnessResponseEvidence{}
	self.streamHash = nil
	self.assembly = nil
	if streamHash == nil || evidence.terminal == nil {
		return nil
	}
	copy(evidence.digest[:], streamHash.Sum(nil))
	return &evidence
}

// Assembles the already checked and detached events on the relay's goroutine.
type harnessResponseAssembly struct {
	ctx                  context.Context
	stream               *harnessStream
	startedAt            *time.Time
	responseBytesLeft    int
	toolWorkLeft         int
	maxToolArgumentDepth int
}

// Accounts for the whole framed sequence before retaining any part of the next event.
func (self *harnessResponseAssembly) accountFrame(payloadBytes int) bool {
	if self.responseBytesLeft < harnessResponseFrameLengthByteCount ||
		self.responseBytesLeft-harnessResponseFrameLengthByteCount < payloadBytes {
		return false
	}
	self.responseBytesLeft -= harnessResponseFrameLengthByteCount + payloadBytes
	return true
}

// Feeds the ordinary assembler, or produces its owned message at the terminal before notifying the observer.
func (self *harnessResponseAssembly) accept(event *InferEvent) (*harnessCollectedAssistant, bool) {
	switch event.Kind {
	case InferEventStart:
		if self.startedAt == nil {
			startedAt := self.stream.agent.harness.clock.Now()
			self.startedAt = &startedAt
		}
	case InferEventToolCallEnd:
		if index, ok := self.stream.toolIndexes[event.ToolCall.Id]; ok && event.ToolCall.Arguments == "" &&
			!self.spendToolWork(self.stream.blocks[index].text.Len()) {
			return nil, false
		}
	case InferEventEnd, InferEventError:
		return self.finish(event.Error)
	}
	self.stream.take(event)
	return nil, true
}

// Captures the local terminal time and cancellation before the observer can change either.
func (self *harnessResponseAssembly) finish(failure *InferError) (*harnessCollectedAssistant, bool) {
	finishedAt := self.stream.agent.harness.clock.Now()
	aborted := failure != nil && failure.Code == InferErrorCanceled && self.ctx.Err() != nil
	for _, block := range self.stream.blocks {
		if block.kind == HarnessPiBlockToolCall && !self.toolArgumentFits(block.toolCall.Arguments) {
			return nil, false
		}
	}
	self.stream.closeOpen()
	stop := self.stream.finalStopReason(failure, aborted, len(self.stream.toolIndexes) != 0)
	message := ""
	if failure != nil {
		message = failure.Error()
	}
	return &harnessCollectedAssistant{message: self.stream.messageAt(stop, message, &finishedAt),
		startedAt: self.startedAt, finishedAt: finishedAt}, true
}

// Accounts for repeated fallback copies and for the final Pi normalization without a multiplying overflow.
func (self *harnessResponseAssembly) spendToolWork(byteCount int) bool {
	if self.toolWorkLeft < byteCount {
		return false
	}
	self.toolWorkLeft -= byteCount
	return true
}

// Bounds recursion and member lookup cost before Pi compacts the chosen argument. Invalid JSON keeps its raw-string form.
func (self *harnessResponseAssembly) toolArgumentFits(arguments []byte) bool {
	if !self.spendToolWork(len(arguments)) {
		return false
	}
	if !json.Valid(arguments) {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(arguments))
	decoder.UseNumber()
	depth := 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return true
		}
		// Each token can incur a copy or comparison involving as many bytes as the whole argument.
		if err != nil || !self.spendToolWork(len(arguments)) {
			return false
		}
		if delimiter, ok := token.(json.Delim); ok {
			switch delimiter {
			case '{', '[':
				depth++
				if self.maxToolArgumentDepth < depth {
					return false
				}
			case '}', ']':
				depth--
			}
		}
	}
}

// Bounds the fields of this event's kind before cloning. The encoded frame has its own length check.
func harnessResponseNormalizedEvent(event *InferEvent, maxEventByteCount int) *InferEvent {
	if event == nil {
		return nil
	}
	remaining := maxEventByteCount
	switch event.Kind {
	case InferEventText, InferEventReasoning:
		remaining = harnessResponseStringBytesLeft(remaining, event.Text)
	case InferEventToolCallStart, InferEventToolCallArgs, InferEventToolCallEnd:
		call := event.ToolCall
		if call == nil {
			return nil
		}
		remaining = harnessResponseStringBytesLeft(remaining, call.Id)
		switch event.Kind {
		case InferEventToolCallStart:
			remaining = harnessResponseStringBytesLeft(remaining, call.Name)
		case InferEventToolCallArgs:
			remaining = harnessResponseStringBytesLeft(remaining, call.Arguments)
		case InferEventToolCallEnd:
			remaining = harnessResponseStringBytesLeft(remaining, call.Name, call.Arguments)
		}
	case InferEventAttestation:
		if !harnessResponseAttestationFits(event.Attest, remaining) {
			return nil
		}
	case InferEventEnd, InferEventError:
		if event.Text != "" || event.ToolCall != nil || event.Usage != nil || event.Attest != nil {
			return nil
		}
		if event.Kind == InferEventEnd {
			if event.Error != nil {
				return nil
			}
			return &InferEvent{Kind: InferEventEnd}
		}
		failure := event.Error
		if failure == nil || failure.Code == "" || harnessResponseStringBytesLeft(remaining, string(failure.Code),
			failure.Message, failure.Model, failure.Reason, failure.Budget, failure.Period, failure.DisclosureId) < 0 {
			return nil
		}
		return &InferEvent{Kind: InferEventError, Error: failure.clone()}
	}
	if remaining < 0 {
		return nil
	}
	return inferEventEmitted(event)
}

// Refuses an over-limit or invalid string before accounting for the next field.
func harnessResponseStringBytesLeft(remaining int, values ...string) int {
	for _, value := range values {
		if remaining < len(value) || !utf8.ValidString(value) {
			return -1
		}
		remaining -= len(value)
	}
	return remaining
}

// Preflights the pinned attestation's bytes, list, and strings. Ordinary JSON cannot keep unknown protobuf fields.
func harnessResponseAttestationFits(attestation *protocol.AttestationResult, maxEventByteCount int) bool {
	if attestation == nil || len(attestation.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	remaining := maxEventByteCount
	for _, byteCount := range []int{len(attestation.Gpus), len(attestation.EvidenceSha256), len(attestation.KeySha256)} {
		if remaining < byteCount {
			return false
		}
		remaining -= byteCount
	}
	remaining = harnessResponseStringBytesLeft(remaining, attestation.Provider, attestation.Label, attestation.Scheme,
		attestation.Cpu, attestation.ProfileId, attestation.ProfileReview, attestation.Tcb,
		attestation.InstanceId, attestation.Verifier, attestation.ProviderModelId, attestation.GpuTopology)
	remaining = harnessResponseStringBytesLeft(remaining, attestation.Gpus...)
	return 0 <= remaining && proto.Size(attestation) <= maxEventByteCount
}
