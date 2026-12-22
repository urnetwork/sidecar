//go:build !ios_extension && !sidecar_http

// A typed reader can send its parent only independently validated, canonical
// values. No error contains child text. Keep target provenance separately from
// the run's own taint, so unrelated actions need no extra approval.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	errHarnessReaderSchema = errors.New("answer_schema must contain only bounded numbers, dates, booleans or enumerated strings within the value limit")
	errHarnessReaderAnswer = errors.New("the reader did not give a complete answer matching answer_schema")
)

// One closed scalar or a flat object with only closed scalar properties.
type harnessReaderSchema struct {
	shape *harnessToolSchema
	dates map[string]bool
}

// Check names before decoding into maps, including escaped names in
// nested schema objects. Keep the number tokens for exact bounds.
func readHarnessReaderJson(raw []byte) (any, bool) {
	if !jsontext.Value(raw).IsValid() {
		return nil, false
	}
	return readHarnessToolSchemaJSON(raw)
}

// Admit a reader before creating its run. The existing schema checker compares
// decimal numbers exactly. Dates need the extra calendar check below.
func harnessCompileReader(raw json.RawMessage, limit int) (*harnessReaderSchema, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	input, ok := readHarnessReaderJson(raw)
	root, object := input.(map[string]any)
	if !ok || !object || limit <= 0 {
		return nil, errHarnessReaderSchema
	}
	fields := map[string]any{"": root}
	if root["type"] == "object" {
		props, ok := root["properties"].(map[string]any)
		if !ok || len(props) == 0 || len(props) > limit {
			return nil, errHarnessReaderSchema
		}
		if extra, present := root["additionalProperties"]; present && extra != false {
			return nil, errHarnessReaderSchema
		}
		root["additionalProperties"] = false
		if _, present := root["required"]; !present {
			required := []any{}
			for _, key := range slices.Sorted(maps.Keys(props)) {
				required = append(required, key)
			}
			root["required"] = required
		}
		fields = props
	}
	schema := &harnessReaderSchema{dates: map[string]bool{}}
	for name, item := range fields {
		field, ok := item.(map[string]any)
		if !ok || name == "" && root["type"] == "object" {
			return nil, errHarnessReaderSchema
		}
		count := 1
		switch field["type"] {
		case "boolean":
		case "integer", "number":
			lower, ok1 := field["minimum"].(json.Number)
			upper, ok2 := field["maximum"].(json.Number)
			if !ok1 || !ok2 {
				return nil, errHarnessReaderSchema
			}
			low, a := readHarnessToolSchemaNumber(lower)
			high, b := readHarnessToolSchemaNumber(upper)
			if !a || !b || low.compare(high) > 0 {
				return nil, errHarnessReaderSchema
			}
		case "string":
			if field["format"] == "date" {
				schema.dates[name] = true
				delete(field, "format")
			} else {
				choices, ok := harnessToolSchemaStrings(field["enum"])
				if !ok || len(choices) == 0 {
					return nil, errHarnessReaderSchema
				}
				count = len(choices)
			}
		default:
			return nil, errHarnessReaderSchema
		}
		if limit < count {
			return nil, errHarnessReaderSchema
		}
		limit -= count
	}
	schema.shape = compileHarnessToolSchema(root)
	if schema.shape == nil {
		return nil, errHarnessReaderSchema
	}
	return schema, nil
}

// Re-encode only checked values. A duplicate field, whitespace or another
// token cannot be carried to the parent in a free-form response envelope.
func (self *harnessReaderSchema) answer(raw string) (string, []string, error) {
	value, ok := readHarnessReaderJson([]byte(raw))
	if !ok || self.shape.check(value, "answer", 0) != "" {
		return "", nil, errHarnessReaderAnswer
	}
	fields, object := value.(map[string]any)
	if !object {
		fields = map[string]any{"": value}
	}
	values := make([]string, 0, len(fields))
	for name, field := range fields {
		text := fmt.Sprint(field)
		if self.dates[name] {
			date, err := time.Parse(time.DateOnly, text)
			if err != nil || date.Format(time.DateOnly) != text {
				return "", nil, errHarnessReaderAnswer
			}
		}
		values = append(values, text)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", nil, errHarnessReaderAnswer
	}
	return string(encoded), values, nil
}

// Shared by sibling tool calls; a successful answer installs its values
// before either agent_wait or an unsolicited message can return to the model.
type harnessReaderTargets struct {
	stateLock sync.Mutex
	values    safetyTargetIndex
}

// Receive an answer only from the caller's own reader.
func (self *harnessAgent) readerAnswer(ctx context.Context, caller *harnessAgent, raw string) (string, error) {
	if self.parent != caller || self.reader == nil {
		return "", errHarnessReaderAnswer
	}
	answer, values, err := self.reader.answer(raw)
	if err != nil {
		return "", err
	}
	if self.run.Tainted() {
		if err := caller.rememberReaderTargets(ctx, values); err != nil {
			return "", err
		}
	}
	return answer, nil
}

// Local and attached readers install the same durable target safeguards
// before a tainted answer reaches the person's agent.
func (self *harnessAgent) rememberReaderTargets(ctx context.Context, values []string) error {
	hashes := make([][sha256.Size]byte, 0, len(values))
	for _, text := range values {
		hashes = append(hashes, safetyTargetHash(text))
	}
	raw, err := json.Marshal(hashes)
	if err != nil {
		return err
	}
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), self.turnPoint().leaf, self.harness.clock.Now(), harnessReaderMarker, raw)
	if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
		return err
	}
	self.run.readerTargets.record(hashes, self.harness.settings.ReaderTargetCount)
	return nil
}

// Check the target, not arbitrary data from the reader used as content.
func (self *HarnessRun) readerTarget(action *protocol.CanonicalAction) bool {
	return self.readerValues(safetyActionTargets(action)...)
}

// Check already resolved destinations before a tool takes its fast path.
func (self *HarnessRun) readerValues(targets ...string) bool {
	self.readerTargets.stateLock.Lock()
	defer self.readerTargets.stateLock.Unlock()
	for _, text := range targets {
		if text != "" && (self.readerTargets.values.full || self.readerTargets.values.has(text)) {
			return true
		}
	}
	return false
}

// A service call's destinations before its ordinary untainted fast path.
func (self *HarnessRun) readerService(call *ServiceCall) bool {
	return self.readerTarget(&protocol.CanonicalAction{Kind: uint32(SidecarActionServiceWrite), Host: call.Host,
		ServiceCall: &protocol.ServiceCallFields{Account: call.Account, Path: call.Path, Query: call.Query, Body: call.Body}})
}

// A detached record is durable before the answer becomes visible. It carries
// only fingerprints, never another copy of the child's response.
const harnessReaderMarker = "ur-harness-reader-targets"

// Merge hashes while retaining the conservative overflow behavior.
func (self *harnessReaderTargets) record(hashes [][sha256.Size]byte, limit int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.values.hashes == nil {
		self.values.hashes = map[[sha256.Size]byte]bool{}
	}
	for _, hash := range hashes {
		if self.values.hashes[hash] {
			continue
		}
		if len(self.values.hashes) >= limit {
			self.values.full = true
			return
		}
		self.values.hashes[hash] = true
	}
}

// Reopen before any tool can execute. Damaged evidence can only require more approvals.
func (self *harnessReaderTargets) restore(nodes []*HarnessJournalNode, limit int) {
	for _, node := range nodes {
		if node == nil || node.Entry == nil || node.Entry.Type() != HarnessPiEntryCustom || node.Entry.object.str("customType") != harnessReaderMarker {
			continue
		}
		var hashes [][sha256.Size]byte
		if json.Unmarshal(node.Entry.Field("data"), &hashes) != nil {
			self.values.full = true
			continue
		}
		self.record(hashes, limit)
	}
}

// Avoid resolving ordinary send destinations twice in runs without readers.
func (self *harnessReaderTargets) any() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.values.full || len(self.values.hashes) > 0
}
