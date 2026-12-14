//go:build !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The recorder-only envelope is deliberately not a valid Pi entry until
// decoded. An older entry reader rejects its missing type instead of treating
// a packed argument string as a tool's original structured input.
const (
	sessionWorkArgumentEnvelopeMember = "sidecarWorkArguments"
	sessionWorkArgumentEncodingMember = "sidecarArgumentsEncoding"
	sessionWorkArgumentPartsVersion   = "json-parts-1"
)

// One tool-call argument object of a session item, with its JSON pointer.
type sessionWorkArgumentBlock struct {
	pointer string
	block   map[string]any
}

// The argument objects of actual assistant tool-call blocks, not strings or
// lookalike objects elsewhere in a session item. Wire names are stable across
// builds that read records but do not host the native tools.
func sessionWorkArgumentBlocks(entry map[string]any) []sessionWorkArgumentBlock {
	message, ok := entry["message"].(map[string]any)
	if !ok || message["role"] != "assistant" {
		return nil
	}
	content, ok := message["content"].([]any)
	if !ok {
		return nil
	}
	var blocks []sessionWorkArgumentBlock
	for i, item := range content {
		block, ok := item.(map[string]any)
		if !ok || block["type"] != "toolCall" {
			continue
		}
		if block["name"] == "work_plan" || block["name"] == "work_items" {
			blocks = append(blocks, sessionWorkArgumentBlock{
				pointer: fmt.Sprintf("/message/content/%d/arguments", i),
				block:   block,
			})
		}
	}
	return blocks
}

// Whether item carries its work arguments packed into parts at the current version.
func sessionHasPackedWorkArguments(item []byte) bool {
	if !bytes.Contains(item, []byte(`"sidecarWorkArguments"`)) {
		return false
	}
	var envelope struct {
		Version string          `json:"sidecarWorkArguments"`
		PiType  json.RawMessage `json:"type"`
	}
	return json.Unmarshal(item, &envelope) == nil &&
		envelope.Version == sessionWorkArgumentPartsVersion && len(envelope.PiType) == 0
}

// Whether encoded is part's held bytes: not omitted, of its size and hash.
func sessionHeldWorkArgument(part *protocol.SessionPart, encoded []byte) bool {
	if part == nil || part.GetOmitted() || uint64(len(encoded)) != part.GetSize() {
		return false
	}
	digest := sha256.Sum256(encoded)
	return bytes.Equal(digest[:], part.GetSha256())
}

// A trusted send or reopen cannot borrow the recorder's hash or display
// placeholders. Require held bytes even for a rejected or unfinished call
// that would still be visible in the user's live model context.
func sessionRequirePackedWorkArguments(item []byte, parts []*protocol.SessionPart, partBytes map[string][]byte) error {
	if !sessionHasPackedWorkArguments(item) {
		return nil
	}
	value, err := sessionItemDecode(item)
	if err != nil {
		return err
	}
	entry, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: a packed work item is not an object", ErrSessionNodeInvalid)
	}
	pointerParts := map[string]*protocol.SessionPart{}
	for _, part := range parts {
		pointerParts[part.GetPointer()] = part
	}
	found := false
	for _, candidate := range sessionWorkArgumentBlocks(entry) {
		if candidate.block[sessionWorkArgumentEncodingMember] != sessionWorkArgumentPartsVersion {
			continue
		}
		found = true
		if encoded, ok := partBytes[candidate.pointer]; !ok || !sessionHeldWorkArgument(pointerParts[candidate.pointer], encoded) {
			return fmt.Errorf("%w: a packed work argument is not held", ErrSessionNodeInvalid)
		}
	}
	if !found {
		return fmt.Errorf("%w: a packed work entry has no packed argument", ErrSessionNodeInvalid)
	}
	return nil
}

// SessionItemRestore already replaces UTF-8 parts with strings. Convert only
// verified held bytes to an object. The exact hash reference and the ordinary
// display/prune marker stay strings, and an unfetched part stays a reference.
func sessionRestoreWorkArguments(value any, parts []*protocol.SessionPart, partBytes map[string][]byte) error {
	entry, ok := value.(map[string]any)
	if !ok || entry[sessionWorkArgumentEnvelopeMember] != sessionWorkArgumentPartsVersion {
		return nil
	}
	if _, hasType := entry["type"]; hasType {
		return nil
	}
	pointerParts := map[string]*protocol.SessionPart{}
	for _, part := range parts {
		pointerParts[part.GetPointer()] = part
	}
	found := false
	for _, candidate := range sessionWorkArgumentBlocks(entry) {
		if candidate.block[sessionWorkArgumentEncodingMember] != sessionWorkArgumentPartsVersion {
			continue
		}
		found = true
		part := pointerParts[candidate.pointer]
		if part == nil {
			return fmt.Errorf("%w: a packed work argument has no part", ErrSessionNodeInvalid)
		}
		delete(candidate.block, sessionWorkArgumentEncodingMember)
		encoded, held := partBytes[candidate.pointer]
		if !held {
			continue
		}
		if !sessionHeldWorkArgument(part, encoded) {
			reference, err := sessionPartRefText(part)
			if err != nil {
				return err
			}
			if bytes.Equal(encoded, reference) || bytes.Equal(encoded, []byte(SessionPartMarker(part))) {
				continue
			}
			return fmt.Errorf("%w: packed work argument bytes do not match their part", ErrSessionNodeInvalid)
		}
		arguments, err := sessionItemDecode(encoded)
		if err != nil {
			return fmt.Errorf("%w: a packed work argument is not a JSON object", ErrSessionNodeInvalid)
		}
		if _, ok := arguments.(map[string]any); !ok {
			return fmt.Errorf("%w: a packed work argument is not a JSON object", ErrSessionNodeInvalid)
		}
		candidate.block["arguments"] = arguments
	}
	if !found {
		return fmt.Errorf("%w: a packed work entry has no packed argument", ErrSessionNodeInvalid)
	}
	delete(entry, sessionWorkArgumentEnvelopeMember)
	entry["type"] = "message"
	return nil
}
