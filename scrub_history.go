// A read-only projection for an export while history still holds an earlier
// value. The original commitment cannot verify changed bytes. As for the PII
// export, a changed line carries masked fields without the opening or salt.
// This never claims the vault copy or a disconnected device has been purged.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A private export must not stream an uninspected opening.
var errScrubHistoryUnreadable = errors.New("redaction: this body cannot be checked for an export")

// A supplied redactor takes precedence. Follow jobs recover the current
// spool's redactor, never a saved key or a saved list of decisions.
func (self *SidecarRecord) exportRedactor(given *Redactor) *Redactor {
	if given != nil || self == nil || self.writer == nil {
		return given
	}
	if spool, ok := self.writer.spool.(interface{ Redactor() *Redactor }); ok {
		return spool.Redactor()
	}
	return nil
}

// A preview uses a temporary list with only the supplied value. An export
// also removes opaque reasoning and mandatory matches.
type scrubHistory struct {
	*RedactionList
	preview bool
}

// Applies the list to an earlier body without opening questions, adding
// model destinations, creating fills, or treating an export as a new sighting.
func (self scrubHistory) projectHistory(text []byte) ([]byte, int, error) {
	if len(text) == 0 || self.RedactionList == nil {
		return text, 0, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, 0, err
	}
	out, n := self.projectHistoryWithLock(text)
	return out, n, nil
}

// A caller holding the list lock can also update earlier question cards.
func (self scrubHistory) projectHistoryWithLock(text []byte) ([]byte, int) {
	spans := []scrubSpan{}
	for _, candidate := range scrubFindCandidates(text, false, self.settings, self.windowCandidatesWithLock) {
		entry := candidate.entry
		if entry == nil {
			entry = self.lookupWithLock(candidate.value)
		}
		if (self.preview || candidate.class != ScrubClassAlways) && (entry == nil || entry.State != RedactionStateRedact) {
			continue
		}
		rule := candidate.rule
		if entry != nil {
			rule = entry.Rule
		}
		spans = append(spans, scrubSpan{start: candidate.start, end: candidate.end, rule: rule, class: candidate.class, marker: self.markerWithLock(rule, candidate.value)})
	}
	if len(spans) == 0 {
		return text, 0
	}
	out, matches := scrubApply(text, spans)
	return out, len(matches)
}

// An earlier question's surrounding text may contain a later redaction.
// Replace that text under the same lock and in the same write as the answer.
func (self *RedactionList) redactSurroundingsWithLock() {
	projection := scrubHistory{RedactionList: self}
	for _, entry := range self.entries {
		if entry.Surroundings == "" {
			continue
		}
		if masked, n := projection.projectHistoryWithLock([]byte(entry.Surroundings)); n > 0 {
			entry.Surroundings = string(masked)
		}
	}
}

// A session's opaque provider reasoning cannot be inspected, so an export
// leaves it out. Each string is redacted independently before encoding.
func (self scrubHistory) projectHistoryJson(data []byte) ([]byte, int, error) {
	var root any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil || !json.Valid(data) {
		return nil, 0, errScrubHistoryUnreadable
	}
	count := 0
	var walk func(any) (any, error)
	walk = func(value any) (any, error) {
		switch typed := value.(type) {
		case string:
			text, n, err := self.projectHistory([]byte(typed))
			count += n
			return string(text), err
		case []any:
			for i, item := range typed {
				clean, err := walk(item)
				if err != nil {
					return nil, err
				}
				typed[i] = clean
			}
		case map[string]any:
			out := make(map[string]any, len(typed))
			for key, item := range typed {
				switch strings.ToLower(key) {
				case "encrypted_reasoning", "encrypted_content", "encryptedreasoning", "encryptedcontent":
					if !self.preview {
						count++
					}
					continue
				}
				redacted, n, err := self.projectHistory([]byte(key))
				if err != nil {
					return nil, err
				}
				count += n
				clean, err := walk(item)
				if err != nil {
					return nil, err
				}
				out[string(redacted)] = clean
			}
			return out, nil
		}
		return value, nil
	}
	clean, err := walk(root)
	if err != nil || count == 0 {
		return data, count, err
	}
	encoded, err := json.Marshal(clean)
	return encoded, count, err
}

// Rewrites a detached message. A caller owns the original signed opening and
// never reuses it for a changed result. Unknown payloads fail closed.
func (self scrubHistory) projectHistoryMessage(message protoreflect.Message) (int, error) {
	if len(message.GetUnknown()) != 0 {
		return 0, errScrubHistoryUnreadable
	}
	total := 0
	var failed error
	project := func(field protoreflect.FieldDescriptor, value protoreflect.Value) protoreflect.Value {
		switch field.Kind() {
		case protoreflect.MessageKind, protoreflect.GroupKind:
			n, err := self.projectHistoryMessage(value.Message())
			total += n
			failed = err
		case protoreflect.StringKind, protoreflect.BytesKind:
			var data []byte
			if field.Kind() == protoreflect.StringKind {
				data = []byte(value.String())
			} else {
				data = value.Bytes()
			}
			var out []byte
			var n int
			switch {
			case field.Kind() == protoreflect.BytesKind && (field.Name() == "item" || field.Name() == "params") && json.Valid(data):
				out, n, failed = self.projectHistoryJson(data)
			default:
				out, n, failed = self.projectHistory(data)
			}
			if failed != nil || n == 0 {
				return value
			}
			total += n
			if field.Kind() == protoreflect.StringKind {
				return protoreflect.ValueOfString(string(out))
			}
			return protoreflect.ValueOfBytes(out)
		}
		return value
	}
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		switch {
		case field.IsMap():
			values := value.Map()
			values.Range(func(key protoreflect.MapKey, item protoreflect.Value) bool {
				if field.MapKey().Kind() == protoreflect.StringKind {
					_, n, err := self.projectHistory([]byte(key.String()))
					if n > 0 || err != nil {
						failed = errScrubHistoryUnreadable
						return false
					}
				}
				values.Set(key, project(field.MapValue(), item))
				return failed == nil
			})
		case field.IsList():
			values := value.List()
			for i := 0; i < values.Len() && failed == nil; i++ {
				values.Set(i, project(field, values.Get(i)))
			}
		default:
			message.Set(field, project(field, value))
		}
		return failed == nil
	})
	return total, failed
}

// Decodes the record's own kind and re-takes a changed blob's hash and size.
// A detached projection is not a new signed record and cannot be published as one.
func (self scrubHistory) projectHistoryFields(kind RecordKind, body []byte) (map[string]any, int, error) {
	var message proto.Message
	if signedBody, _, ok := kind.NewSignedBody(); ok {
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(body, signed); err != nil {
			return nil, 0, errScrubHistoryUnreadable
		}
		message = signedBody
		body = signed.GetBody()
	} else {
		message, _ = kind.NewBody()
	}
	if message == nil || proto.Unmarshal(body, message) != nil {
		return nil, 0, errScrubHistoryUnreadable
	}
	count, err := self.projectHistoryMessage(message.ProtoReflect())
	if err != nil || count == 0 {
		return nil, count, err
	}
	switch typed := message.(type) {
	case *protocol.BlobBody:
		sum := sha256.Sum256(typed.Content)
		typed.Sha256 = sum[:]
		typed.Size = uint64(len(typed.Content))
		typed.Redacted = true
	case *protocol.SessionBlobBody:
		// A single piece cannot authenticate the other pieces.
		typed.PartSha256 = nil
	case *protocol.ModelCallBody:
		if typed.Context != nil {
			typed.Context.Exact = false
			typed.Context.RequestSha256 = nil
		}
	}
	return recordExportFields(message.ProtoReflect()), count, nil
}

// Returns a detached replacement for a cached display, or nil where
// nothing changed. An error requires the display to withhold its cache.
func (self *RedactionList) RedactedDisplay(data []byte) ([]byte, error) {
	text, count, err := (scrubHistory{RedactionList: self}).projectHistory(data)
	if err != nil || count == 0 {
		return nil, err
	}
	return text, nil
}
