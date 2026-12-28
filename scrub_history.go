// A read-only projection for an export while history still holds an earlier
// value. The original commitment cannot verify changed bytes. As for the PII
// export, a changed line carries masked fields without the opening or salt.
// This never claims the vault copy or a disconnected device has been purged:
// scrub_confirm.go says that, once every device did.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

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

// Whether this device's list leaves body as it is for a reader outside. An
// opening is exact, so one the list would mask cannot be sent, and neither
// can one that holds a value the person has not answered for: like a shared
// write, it takes what they kept alone (DESIGN-COMPUTE §37.21). A host without
// a list has none to apply, and one that cannot be read refuses.
func (self *SidecarRecord) redactionAllows(kind RecordKind, body []byte) bool {
	redactor := self.exportRedactor(nil)
	if redactor == nil {
		return true
	}
	list := redactor.activeList()
	if list == nil {
		return true
	}
	// a match in what the redactor sealed waits for an answer, on this device's list or on another's
	_, sealed := recordRedactedKind(kind)
	_, count, err := (scrubHistory{RedactionList: list, asked: true, keptOnly: sealed}).projectHistoryFields(kind, body)
	return err == nil && count == 0
}

// A preview uses a temporary list with only the supplied value. An export
// also removes opaque reasoning and mandatory matches.
type scrubHistory struct {
	*RedactionList
	preview bool
	// Memory can retain a candidate only after an explicit Keep.
	keptOnly bool
	// Masks a listed value nobody answered for beside those the person redacted.
	asked bool
	// Only a local owner preview collects affected repository identifiers.
	fileNames map[Id]bool
	// An authorized background pass inspects these same decoded fields
	// without materializing or exporting changed openings.
	inspect func(string, []byte) error
	field   string
	// Leaves opaque reasoning where it stands: a rewrite drops it only from what followed the value in its run (§37.9).
	keepReasoning bool
	// The parts of a session node whose pieces are rewritten beside it, by pointer, with their new hash and size; and the
	// new hash of the node another repeats.
	parts        map[string]*protocol.SessionPart
	sameAsSha256 []byte
	// Counts the matches of each entry of the list by its id, and under "" those a rule redacts with none.
	hits map[string]int
	// Counts the private reasoning a rewrite took out.
	dropped *int
}

// Applies the list to an earlier body without opening questions, adding
// model destinations, creating fills, or treating an export as a new sighting.
func (self scrubHistory) projectHistory(text []byte) ([]byte, int, error) {
	if self.inspect != nil {
		return text, 0, self.inspect(self.field, text)
	}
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
	spans := self.historySpansWithLock(text)
	if len(spans) == 0 {
		return text, 0
	}
	out, matches := scrubApply(text, spans)
	return out, len(matches)
}

// Where text holds what the list takes out of it.
func (self scrubHistory) historySpansWithLock(text []byte) []scrubSpan {
	spans := []scrubSpan{}
	for _, candidate := range scrubFindCandidates(text, false, self.decodeSettingsWithLock(), self.windowCandidatesWithLock) {
		// a window finds the entry of one epoch, and the value's deciding entry may stand under another
		entry := self.lookupWithLock(candidate.value)
		if entry == nil {
			entry = candidate.entry
		}
		if self.keptOnly {
			if candidate.class != ScrubClassAlways && entry != nil && entry.Class != ScrubClassAlways && entry.State == RedactionStateKept {
				continue
			}
		} else if (self.preview || candidate.class != ScrubClassAlways) && (entry == nil ||
			entry.State != RedactionStateRedact && !(self.asked && entry.State == RedactionStateAsked)) {
			continue
		}
		rule := candidate.rule
		id := ""
		if entry != nil {
			rule, id = entry.Rule, entry.Id
		}
		if self.hits != nil {
			self.hits[id] += 1
		}
		spans = append(spans, scrubSpan{start: candidate.start, end: candidate.end, rule: rule, class: candidate.class, marker: self.markerWithLock(rule, candidate.value)})
	}
	return spans
}

// text with each byte that the list takes out of it as a star, so that what follows stands where it stood.
func (self scrubHistory) starHistory(text []byte) ([]byte, error) {
	if len(text) == 0 || self.RedactionList == nil {
		return text, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	starred := text
	for i, span := range self.historySpansWithLock(text) {
		if i == 0 {
			starred = slices.Clone(text)
		}
		for at := span.start; at < span.end; at++ {
			starred[at] = '*'
		}
	}
	return starred, nil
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

// Plan journals wrap the original reasoning bytes, including their summary.
// Remove that entire field even on a host without a personal list.
func scrubReasoningField(name string) bool {
	switch strings.ToLower(name) {
	case "encrypted_reasoning", "encrypted_content", "encryptedreasoning", "encryptedcontent",
		// a chat's own form, then the gateway's (gateway_plan_reasoning.go)
		"sidecarplanreasoning", "sidecar_plan_carry":
		return true
	}
	return false
}

// A recorded item as its own person may see it: whole, but for a provider's
// private reasoning, which goes back to that provider alone (§30.7).
func sessionItemShown(item []byte) ([]byte, error) {
	shown, _, err := scrubHistory{}.projectHistoryJson(item)
	return shown, err
}

// A part at or beneath a removed field belongs to the same private item.
// RFC 6901 escapes only slash and tilde, neither present in these names.
func scrubReasoningPointer(pointer string) bool {
	for name := range strings.SplitSeq(pointer, "/") {
		if scrubReasoningField(name) {
			return true
		}
	}
	return false
}

// A session's opaque provider reasoning cannot be inspected, so an export
// leaves it out. Read the keys before building a map. Otherwise a duplicate
// key could hide a match from the scan and release an unchanged opening.
func (self scrubHistory) projectHistoryJson(data []byte) ([]byte, int, error) {
	if !json.Valid(data) || !utf8.Valid(data) {
		return nil, 0, errScrubHistoryUnreadable
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	count := 0
	rewrite := func(text string) (string, error) {
		out, n, err := self.projectHistory([]byte(text))
		count += n
		return string(out), err
	}
	var walk func() (any, error)
	walk = func() (any, error) {
		token, err := decoder.Token()
		if err != nil {
			return nil, errScrubHistoryUnreadable
		}
		switch token {
		case json.Delim('{'):
			out := map[string]any{}
			seen := map[string]bool{}
			for decoder.More() {
				name, err := decoder.Token()
				key, ok := name.(string)
				if err != nil || !ok || seen[key] {
					return nil, errScrubHistoryUnreadable
				}
				seen[key] = true
				if scrubReasoningField(key) {
					var opaque json.RawMessage
					if decoder.Decode(&opaque) != nil {
						return nil, errScrubHistoryUnreadable
					}
					if self.keepReasoning {
						out[key] = opaque
						continue
					}
					if !self.preview {
						count++
					}
					if self.dropped != nil {
						*self.dropped++
					}
					continue
				}
				redacted, err := rewrite(key)
				if err != nil {
					return nil, err
				}
				if _, exists := out[redacted]; exists {
					return nil, errScrubHistoryUnreadable
				}
				out[redacted], err = walk()
				if err != nil {
					return nil, err
				}
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
				return nil, errScrubHistoryUnreadable
			}
			return out, nil
		case json.Delim('['):
			items := []any{}
			for decoder.More() {
				item, err := walk()
				if err != nil {
					return nil, err
				}
				items = append(items, item)
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
				return nil, errScrubHistoryUnreadable
			}
			return items, nil
		}
		if text, ok := token.(string); ok {
			return rewrite(text)
		}
		// A number can be a code. Preserve the JSON type unless it is
		// replaced with a marker, including for booleans and null.
		raw, err := json.Marshal(token)
		if err != nil {
			return nil, errScrubHistoryUnreadable
		}
		clean, n, err := self.projectHistory(raw)
		if err != nil || n == 0 {
			return token, err
		}
		count += n
		return string(clean), nil
	}
	clean, err := walk()
	if err != nil {
		return nil, 0, err
	}
	if count == 0 {
		return data, 0, nil
	}
	encoded, err := json.Marshal(clean)
	return encoded, count, err
}

// A link is an identity. Replacing its text while keeping its file id
// would still offer a path back to the original spelling.
func (self scrubHistory) dropLink(link *protocol.FileLink) (bool, error) {
	if link == nil || len(link.ProtoReflect().GetUnknown()) != 0 {
		return false, errScrubHistoryUnreadable
	}
	for _, text := range []string{link.Written, link.Path} {
		_, n, err := self.projectHistory([]byte(text))
		if err != nil {
			return false, err
		}
		if n != 0 {
			if self.fileNames != nil && link.Where == 1 {
				if repo, err := IdFromBytes(link.RepoId); err == nil && repo != (Id{}) {
					self.fileNames[repo] = true
				}
			}
			return true, nil
		}
	}
	return false, nil
}

// An entry another holds open, as a copy in the vault does (RECORD.md section 6.4): its body is read as its own kind's.
// Only its exact bytes open its header, so one that holds a match keeps the header alone, without the salt, which with
// the header's commitment would let a guess at the value be tested.
func (self scrubHistory) projectHistoryOpening(opening *protocol.Opening) (int, error) {
	if len(opening.GetBody()) == 0 {
		return 0, nil
	}
	opened, err := VerifyRecordOpening(opening)
	if err != nil {
		return 0, errScrubHistoryUnreadable
	}
	// whom an agent's signature names is no matter here
	body, _, err := opened.KindBody(nil, nil)
	if err != nil {
		return 0, errScrubHistoryUnreadable
	}
	_, count, err := self.projectHistoryFields(opened.Header.Kind(), body)
	if err != nil || count == 0 {
		return 0, err
	}
	opening.Salt, opening.Body = nil, nil
	return count, nil
}

// Decode each transcript line separately so that JSON escapes cannot keep
// a spelling searchable. A plain line follows the same rules as plain text.
func (self scrubHistory) projectHistoryLines(data []byte) ([]byte, int, error) {
	var out bytes.Buffer
	count := 0
	for line := range bytes.Lines(data) {
		var clean []byte
		var n int
		var err error
		if json.Valid(line) {
			clean, n, err = self.projectHistoryJson(line)
		} else {
			clean, n, err = self.projectHistory(line)
		}
		if err != nil {
			return nil, 0, err
		}
		out.Write(clean)
		if bytes.HasSuffix(line, []byte("\n")) && !bytes.HasSuffix(clean, []byte("\n")) {
			out.WriteByte('\n')
		}
		count += n
	}
	return out.Bytes(), count, nil
}

// Rewrites a detached message. A caller owns the original signed opening and
// never reuses it for a changed result. Unknown payloads fail closed.
func (self scrubHistory) projectHistoryMessage(message protoreflect.Message) (int, error) {
	if len(message.GetUnknown()) != 0 {
		return 0, errScrubHistoryUnreadable
	}
	if opening, ok := message.Interface().(*protocol.Opening); ok {
		return self.projectHistoryOpening(opening)
	}
	total := 0
	if node, ok := message.Interface().(*protocol.SessionEntryBody); ok && !self.preview && self.inspect == nil && !self.keepReasoning {
		parts := node.Parts[:0]
		for _, part := range node.Parts {
			if scrubReasoningPointer(part.GetPointer()) {
				total++
				continue
			}
			parts = append(parts, part)
		}
		node.Parts = parts
	}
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
			case field.Kind() == protoreflect.BytesKind && field.Name() == "lines":
				out, n, failed = self.projectHistoryLines(data)
			case field.Kind() == protoreflect.BytesKind && (field.Name() == "item" || field.Name() == "params" ||
				field.Name() == "input" || field.Name() == "output" || field.Name() == "payload") && json.Valid(data):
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
		self.field = string(field.FullName())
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
		case self.inspect == nil && field.IsList() && field.Message() != nil && field.Message().FullName() == (&protocol.FileLink{}).ProtoReflect().Descriptor().FullName():
			values := value.List()
			keep := 0
			for i := 0; i < values.Len(); i++ {
				link, _ := values.Get(i).Message().Interface().(*protocol.FileLink)
				drop, err := self.dropLink(link)
				if err != nil {
					failed = err
					return false
				}
				if drop {
					total++
					continue
				}
				values.Set(keep, values.Get(i))
				keep++
			}
			values.Truncate(keep)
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
	case *protocol.SessionEntryBody:
		// A changed export is detached from its signed ancestry.
		typed.ItemSha256 = nil
		typed.ChainSha256 = nil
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

// Read memory against the current personal list, without new questions,
// sightings, destinations or fills. Withhold the detached copy on logout.
func (self *Redactor) projectDetached(text []byte) ([]byte, int, error) {
	if self == nil {
		return nil, 0, ErrRedactionListUnavailable
	}
	list := self.activeList()
	if list == nil {
		return nil, 0, ErrRedactionListUnavailable
	}
	clean, n, err := (scrubHistory{RedactionList: list, keptOnly: true}).projectHistory(text)
	if err != nil {
		return nil, 0, err
	}
	if self.activeList() != list {
		return nil, 0, ErrRedactionListUnavailable
	}
	return clean, n, nil
}

// A choice recovered from an old question must still identify the original
// choice. projectDetached leaves earlier masks intact, so check for them in
// the written and decoded spellings before trusting an unchanged projection.
func (self *Redactor) unsafeDetachedMarker(raw []byte) bool {
	if self == nil {
		return true
	}
	list := self.activeList()
	return list == nil || list.unsafeDetachedMarker(raw) || self.activeList() != list
}

// A stale choice or archive cannot carry an old keyed mask, even when
// truncated or hidden inside another encoding. The caller separately
// checks that this list still belongs to the authenticated reader.
func (self *RedactionList) unsafeDetachedMarker(raw []byte) bool {
	prefix := []byte("[REDACTED")
	if bytes.Contains(raw, prefix) {
		return true
	}
	self.stateLock.Lock()
	if err := self.loadWithLock(); err != nil {
		self.stateLock.Unlock()
		return true
	}
	settings := self.decodeSettingsWithLock()
	self.stateLock.Unlock()

	settings.includeLength(len(prefix))
	decoded, complete := scrubDecodeChecked(raw, settings)
	if !complete {
		return true
	}
	for _, candidate := range decoded {
		if bytes.Contains(candidate.data, prefix) {
			return true
		}
	}
	return false
}
