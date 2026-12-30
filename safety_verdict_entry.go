//go:build !ios_extension && !sidecar_http

// The verdict entry (DESIGN-COMPUTE §27.9; SAFE-M13-08, R-SAFE-7, D-SAFE-6, D-SAFE-9): each verdict in auto mode,
// allow or ask, is one entry, RECORD.md kind 56 auto_verdict, journaled in the run's stream of the member's vault
// before the effect or the request to the person, written by the classifying daemon or sdk with source observed.
//
//   - It holds hashes and scores, never a text an input held: per input its session entry and part, the SHA-256 and
//     size of what was read, its windows, score, window and view, and the form the record holds it in; the payload's;
//     the rules that held; the run's and the day's counts; the duration; the model, its SHA-256, the threshold and the
//     release whose manifest pinned them and whose tokenizer and normalizer scored. A decision stands on it alone,
//     whatever becomes of its inputs: where the record holds an input as read, a reviewer opens it and checks its
//     SHA-256; where it does not, the review names it, its size and why, and the decision reads as recorded rather
//     than reproducible.
//   - Its body as stored is AutoVerdictBody's deterministic encoding, which the channel-4 decision's evidence_sha256
//     hashes (SafetyVerdictEntry.Sha256). AutoVerdict.inputs_sha256, "over the auto_verdict entry's inputs and payload,
//     as stored", hashes the deterministic encoding of a body holding fields 9 and 10 alone, the very bytes they are
//     stored as within it (SafetyVerdictEntry.InputsSha256).
//   - FileVerdict journals it, durable in the writer's journal when it returns, so the decision (SAFE-M13-09) is signed
//     only after it: a crash between the two leaves a verdict and no decision, which the retry path reads through
//     Verdict rather than classifying again. safety.verdict.journaled sits after the journal, before anything signs.
//   - A body off §27.9's shape is refused at its build and at its read (safetyVerdictBodyCheck): ids at their lengths,
//     a verdict and a reason §27.6 gives, allow exactly when clean, scores in basis points, each input's hash, form and
//     pointer, the rules §27.7 gives ascending, and at most RunInputMaxCount inputs.
//
// Safe for concurrent use: nothing here holds state.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// No verdict entry names the approval in the log this device reads.
var ErrSafetyNoVerdict = errors.New("no verdict entry for the approval")

// A verdict entry's body off §27.9's shape.
var ErrSafetyVerdictInvalid = errors.New("safety verdict entry invalid")

// The scale of a score and a threshold, basis points (§27.6): a unit, not a tunable.
const safetyBasisPointsWhole = 10000

// One verdict's entry (see the file comment).
type SafetyVerdictEntry struct {
	Body *protocol.AutoVerdictBody
	// The body as stored: its deterministic encoding.
	Bytes []byte
	// SHA-256 of Bytes: the channel-4 decision's evidence_sha256.
	Sha256 [sha256.Size]byte
	// SHA-256 over its inputs and payload as stored: AutoVerdict.inputs_sha256.
	InputsSha256 [sha256.Size]byte
}

// An input as the entry holds it.
func safetyAutoInput(input *SafetyInput) *protocol.AutoInput {
	autoInput := &protocol.AutoInput{
		Sha256:  bytes.Clone(input.Sha256[:]),
		Pointer: input.Pointer,
		Size:    uint64(max(input.ByteCount, 0)),
		Held:    uint32(input.Held),
	}
	if input.EntryId != nil {
		autoInput.EntryId = input.EntryId.Bytes()
	}
	if input.Score != nil {
		autoInput.Windows = uint32(input.Score.WindowCount)
		autoInput.Score = uint32(input.Score.BasisPoints)
		autoInput.Window = uint32(input.Score.Window)
		autoInput.Normalized = input.Score.Normalized
	}
	return autoInput
}

// A count as the entry holds it, clamped to a uint32.
func safetyEntryCount(count int64) uint32 {
	return uint32(min(max(count, 0), math.MaxUint32))
}

// verdict's entry on the request approvalId of action actionId (see the file comment), refused where it is off §27.9's
// shape. settings nil for the defaults.
func NewSafetyVerdictEntry(verdict *SafetyVerdict, approvalId Id, actionId []byte, settings *SafetySettings) (*SafetyVerdictEntry, error) {
	if verdict == nil || verdict.Payload == nil {
		return nil, fmt.Errorf("%w: no verdict", ErrSafetyVerdictInvalid)
	}
	body := &protocol.AutoVerdictBody{
		ApprovalId: approvalId.Bytes(),
		ActionId:   bytes.Clone(actionId),
		Verdict:    uint32(verdict.Verdict),
		Reason:     uint32(verdict.Reason),
		Score:      safetyEntryCount(int64(verdict.Score)),
		Threshold:  safetyEntryCount(int64(verdict.Threshold)),
		Model:      verdict.Model,
		Inputs:     []*protocol.AutoInput{},
		Payload:    safetyAutoInput(verdict.Payload),
		Rules:      []uint32{},
		RunCount:   safetyEntryCount(int64(verdict.RunCount)),
		DayCount:   safetyEntryCount(int64(verdict.DayCount)),
		DurationMs: safetyEntryCount(verdict.Duration.Milliseconds()),
		Release:    verdict.Release,
	}
	// the payload is the action's own text, which the record holds whole in the request
	body.Payload.EntryId = nil
	body.Payload.Pointer = ""
	body.Payload.Held = uint32(SafetyInputHeldWhole)
	if verdict.ModelSha256 != "" {
		modelSha256, err := hex.DecodeString(verdict.ModelSha256)
		if err != nil {
			return nil, fmt.Errorf("%w: a model SHA-256 that is not hex", ErrSafetyVerdictInvalid)
		}
		body.ModelSha256 = modelSha256
	}
	for _, input := range verdict.Inputs {
		body.Inputs = append(body.Inputs, safetyAutoInput(input))
	}
	for _, rule := range verdict.Rules {
		body.Rules = append(body.Rules, uint32(rule))
	}
	return safetyVerdictEntryOf(body, settings)
}

// The entry of body, checked and encoded.
func safetyVerdictEntryOf(body *protocol.AutoVerdictBody, settings *SafetySettings) (*SafetyVerdictEntry, error) {
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	if err := safetyVerdictBodyCheck(body, settings); err != nil {
		return nil, err
	}
	deterministic := proto.MarshalOptions{Deterministic: true}
	stored, err := deterministic.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSafetyVerdictInvalid, err)
	}
	inputs, err := deterministic.Marshal(&protocol.AutoVerdictBody{Inputs: body.GetInputs(), Payload: body.GetPayload()})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSafetyVerdictInvalid, err)
	}
	return &SafetyVerdictEntry{Body: body, Bytes: stored, Sha256: sha256.Sum256(stored), InputsSha256: sha256.Sum256(inputs)}, nil
}

// The entry stored as stored, refused where it is off §27.9's shape: what a reviewer, the digest and the retry path
// read. settings nil for the defaults.
func ParseSafetyVerdictEntry(stored []byte, settings *SafetySettings) (*SafetyVerdictEntry, error) {
	body := &protocol.AutoVerdictBody{}
	if err := proto.Unmarshal(stored, body); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSafetyVerdictInvalid, err)
	}
	if len(body.ProtoReflect().GetUnknown()) != 0 {
		return nil, fmt.Errorf("%w: a field this build cannot name", ErrSafetyVerdictInvalid)
	}
	entry, err := safetyVerdictEntryOf(body, settings)
	if err != nil {
		return nil, err
	}
	// the stored bytes are what the decision's evidence hashes, whatever a re-encoding would give
	entry.Bytes = bytes.Clone(stored)
	entry.Sha256 = sha256.Sum256(stored)
	return entry, nil
}

// Two private builds gave rule 17 different names. Only an authenticated kind-24 action can establish
// harness_run. Its field 70 stops auto_ok before AutoMode and therefore before a verdict can be journaled.
// Rule 18 requires a kind-27 floor action and a fresh person decision. Rule 20 requires a kind-25 action that asks for a
// session's first change, which only the person answers. All three stop before AutoMode.
func safetyAmbiguousVerdict(body *protocol.AutoVerdictBody) bool {
	return slices.Contains(body.GetRules(), uint32(protocol.AutoRule_AUTO_RULE_HARNESS_RUN)) ||
		slices.Contains(body.GetRules(), uint32(protocol.AutoRule_AUTO_RULE_FLOOR)) ||
		slices.Contains(body.GetRules(), uint32(protocol.AutoRule_AUTO_RULE_FIRST_IN_SESSION))
}

// When reading a rejected record, distinguish an ambiguous verdict for this lookup from an unrelated entry.
// Retrying an older allow or restoring earlier inputs would bypass the intervening person-only decision.
func safetyAmbiguousRecord(stored []byte, approvalId *Id) bool {
	body := &protocol.AutoVerdictBody{}
	return proto.Unmarshal(stored, body) == nil && safetyAmbiguousVerdict(body) &&
		(approvalId == nil || bytes.Equal(body.GetApprovalId(), approvalId[:]))
}

// Nil when body is on §27.9's shape (see the file comment).
func safetyVerdictBodyCheck(body *protocol.AutoVerdictBody, settings *SafetySettings) error {
	fault := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrSafetyVerdictInvalid, fmt.Sprintf(format, a...))
	}
	verdict := SafetyVerdictKind(body.GetVerdict())
	reason := SafetyReason(body.GetReason())
	switch {
	case safetyAmbiguousVerdict(body):
		return fault("verdict contains a person-only rule")
	case len(body.GetApprovalId()) != recordIdByteCount || len(body.GetActionId()) != recordHashByteCount:
		return fault("ids of %d and %d bytes", len(body.GetApprovalId()), len(body.GetActionId()))
	case verdict != SafetyVerdictAllow && verdict != SafetyVerdictAsk:
		return fault("verdict %d", verdict)
	case !reason.Known() || (verdict == SafetyVerdictAllow) != (reason == SafetyReasonClean):
		return fault("verdict %d for reason %d", verdict, reason)
	case safetyBasisPointsWhole < body.GetScore() || safetyBasisPointsWhole < body.GetThreshold():
		return fault("a score of %d against %d basis points", body.GetScore(), body.GetThreshold())
	case len(body.GetModelSha256()) != 0 && len(body.GetModelSha256()) != sha256.Size:
		return fault("a model SHA-256 of %d bytes", len(body.GetModelSha256()))
	case settings.RunInputMaxCount < len(body.GetInputs()):
		return fault("%d inputs", len(body.GetInputs()))
	case body.GetPayload() == nil || len(body.GetPayload().GetEntryId()) != 0:
		return fault("no payload, or a payload naming an entry")
	}
	if verdict == SafetyVerdictAllow && (body.GetModel() == "" || len(body.GetModelSha256()) != sha256.Size ||
		body.GetThreshold() <= body.GetScore() || len(body.GetRules()) != 0) {
		return fault("an allow naming no model, at or past its threshold, or beside a rule")
	}
	for i, input := range append(body.GetInputs(), body.GetPayload()) {
		held := SafetyInputHeld(input.GetHeld())
		switch {
		case len(input.GetSha256()) != sha256.Size:
			return fault("input %d's SHA-256 of %d bytes", i, len(input.GetSha256()))
		case len(input.GetEntryId()) != 0 && len(input.GetEntryId()) != recordIdByteCount:
			return fault("input %d's entry of %d bytes", i, len(input.GetEntryId()))
		case !held.Known():
			return fault("input %d held as %d", i, held)
		case safetyBasisPointsWhole < input.GetScore():
			return fault("input %d's score of %d", i, input.GetScore())
		case input.GetPointer() != "" && !strings.HasPrefix(input.GetPointer(), "/"):
			return fault("input %d's pointer is no RFC 6901 pointer", i)
		}
	}
	for i, value := range body.GetRules() {
		if !SafetyRule(value).Known() || (0 < i && value <= body.GetRules()[i-1]) {
			return fault("rule %d is unknown, out of order or there twice", value)
		}
	}
	return nil
}

// The windows the entry scored, every input's and the payload's.
func (self *SafetyVerdictEntry) WindowCount() int {
	count := int(self.Body.GetPayload().GetWindows())
	for _, input := range self.Body.GetInputs() {
		count += int(input.GetWindows())
	}
	return count
}

// Public entry fields may have changed since construction. Check them against the original
// stored bytes before the entry becomes evidence. The run's input cap was checked at admission.
// This check only accepts that exact input list, including the original payload and input hash.
func (self *SafetyVerdictEntry) matchesStored() bool {
	if self == nil || self.Body == nil || len(self.Bytes) == 0 {
		return false
	}
	checked, err := ParseSafetyVerdictEntry(self.Bytes, &SafetySettings{RunInputMaxCount: len(self.Body.GetInputs())})
	return err == nil && self.Sha256 == checked.Sha256 && self.InputsSha256 == checked.InputsSha256 && proto.Equal(self.Body, checked.Body)
}

// The AutoVerdict a channel-4 decision on an allowing entry carries (§27.9): the verdict, clean, its score, threshold
// and model, its inputs' hash, the windows it scored and the run's and the day's counts; refused for an ask, which
// files no decision.
func (self *SafetyVerdictEntry) AutoVerdict() (*protocol.AutoVerdict, error) {
	if !self.matchesStored() {
		return nil, fmt.Errorf("%w: changed verdict evidence", ErrSafetyVerdictInvalid)
	}
	body := self.Body
	if SafetyVerdictKind(body.GetVerdict()) != SafetyVerdictAllow || len(body.GetRules()) != 0 {
		return nil, fmt.Errorf("%w: an ask files no decision", ErrSafetyVerdictInvalid)
	}
	return &protocol.AutoVerdict{
		Verdict:      body.GetVerdict(),
		Reason:       body.GetReason(),
		Score:        body.GetScore(),
		Threshold:    body.GetThreshold(),
		Model:        body.GetModel(),
		ModelSha256:  bytes.Clone(body.GetModelSha256()),
		InputsSha256: bytes.Clone(self.InputsSha256[:]),
		Windows:      safetyEntryCount(int64(self.WindowCount())),
		RunCount:     body.GetRunCount(),
		DayCount:     body.GetDayCount(),
	}, nil
}

// Journals entry, kind 56, in this device's stream of its author's vault, beside its run where runId names one,
// durable in the writer's journal when this returns (see the file comment): before the decision is signed or the
// request filed.
func (self *RecordApprovals) FileVerdict(entry *SafetyVerdictEntry, runId *Id) (*RecordEntryRef, error) {
	if entry == nil || entry.Body == nil {
		return nil, fmt.Errorf("%w: no verdict entry", ErrRecordDraftInvalid)
	}
	if !entry.matchesStored() {
		return nil, fmt.Errorf("%w: mismatched or ambiguous verdict", ErrRecordDraftInvalid)
	}
	draft := &RecordDraft{
		Kind:       RecordKindAutoVerdict,
		Source:     RecordSourceObserved,
		RunId:      runId,
		NoSession:  runId == nil,
		ActionId:   bytes.Clone(entry.Body.GetActionId()),
		StoredBody: entry.Bytes,
	}
	ref, err := self.appendOne(draft)
	if err != nil {
		return nil, err
	}
	testHookBarrier("safety.verdict.journaled", recordIdOf(entry.Body.GetApprovalId()).String())
	return ref, nil
}

// The newest verdict entry on approvalId in this device's author's vault, read again from the vault: what the retry
// path takes in place of a new verdict, where a crash left a verdict and no decision. ErrSafetyNoVerdict where the
// vault holds none.
func (self *RecordApprovals) Verdict(ctx context.Context, approvalId Id) (*SafetyVerdictEntry, error) {
	route, err := self.route()
	if err != nil {
		return nil, err
	}
	if err := self.reader.Sync(ctx, route.logId); err != nil {
		return nil, err
	}
	entries, _ := self.reader.EntriesOfKinds(route.logId, 0, RecordKindAutoVerdict)
	var found *SafetyVerdictEntry
	var refused error
	for _, entry := range entries {
		if entry.Body == nil || entry.BodyInvalid {
			continue
		}
		parsed, err := ParseSafetyVerdictEntry(entry.Body, nil)
		if err != nil {
			if safetyAmbiguousRecord(entry.Body, &approvalId) {
				refused = err
			}
			continue
		}
		if !bytes.Equal(parsed.Body.GetApprovalId(), approvalId[:]) {
			continue
		}
		found = parsed
		refused = nil
	}
	if refused != nil {
		return nil, refused
	}
	if found == nil {
		return nil, fmt.Errorf("%w: %s", ErrSafetyNoVerdict, approvalId)
	}
	return found, nil
}
