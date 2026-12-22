//go:build !ios_extension

// DESIGN-COMPUTE §24.9's hashing where history leaves the member's devices (CTXH-M11-05; Q-CTXH-15, D-CTXH-11): kinds 54
// and 55 keep email addresses and phone numbers as written in the author's vault, so a resumed or continued run has the
// addresses the person typed, and every export of their bodies hashes them under the harness config's
// record.redact.pii: each match becomes §16.7's marker under the network redactor's key, [REDACTED:<rule>:<8 hex>], so
// equal addresses read as one marker in an export and no reader of it learns them. Where record.redact.pii is off the
// person chose to keep them, and nothing is hashed.
//
// A node's item is JSON, so each string in it is hashed apart, never the encoded text, whose escapes a match could
// break; a blob's content is a part's text, hashed where it is UTF-8 and left as it is where it is bytes, an image's.
// A disclosure packet, which proves each body by its commitment, carries them as sealed instead, its confirmation
// counting them (RECORD.md section 11).
//
// A kind 55 piece has a hash and an index, never the pointer that says
// whether it is private reasoning. Look only at the reader's current local
// snapshot. An earlier follow batch can never authorize a later one.
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The rules that find PII, by id: the ones record.redact.pii governs.
var sessionPiiRuleIds = sync.OnceValue(readSessionPiiRuleIds)

// Collects the ids of the compiled redaction rules marked as PII.
func readSessionPiiRuleIds() map[string]bool {
	ids := map[string]bool{}
	for _, compiled := range redactCompiledRules() {
		if compiled.rule.pii {
			ids[compiled.rule.id] = true
		}
	}
	return ids
}

// text with each email address and phone number replaced by its marker under redactor's key while its
// record.redact.pii hashes, and how many; text as it is where hashing is off. Secrets are left to the seal's own
// redaction, which ran before.
func SessionHashPii(redactor *Redactor, text []byte) ([]byte, int) {
	key, pii := redactor.state()
	defer clear(key)
	if !pii {
		return text, 0
	}
	matches, _ := findRedactMatches(text, true)
	piiMatches := []RedactMatch{}
	ruleIds := sessionPiiRuleIds()
	for _, match := range matches {
		if ruleIds[match.Rule] {
			piiMatches = append(piiMatches, match)
		}
	}
	if len(piiMatches) == 0 {
		return text, 0
	}
	return applyRedactMatches(text, piiMatches, func(match RedactMatch) string {
		mac := hmac.New(sha256.New, key)
		mac.Write(text[match.Start:match.End])
		sum := mac.Sum(nil)
		return fmt.Sprintf("[REDACTED:%s:%s]", match.Rule, hex.EncodeToString(sum[:redactMarkerHashByteCount]))
	}), len(piiMatches)
}

// A JSON value with each string's PII hashed, walking objects and arrays; and how many.
func sessionHashPiiValue(redactor *Redactor, value any) (any, int) {
	switch typed := value.(type) {
	case string:
		hashed, count := SessionHashPii(redactor, []byte(typed))
		return string(hashed), count
	case map[string]any:
		total := 0
		for key, member := range typed {
			hashed, count := sessionHashPiiValue(redactor, member)
			typed[key] = hashed
			total += count
		}
		return typed, total
	case []any:
		total := 0
		for i, member := range typed {
			hashed, count := sessionHashPiiValue(redactor, member)
			typed[i] = hashed
			total += count
		}
		return typed, total
	}
	return value, 0
}

// A JSON item, a node's recorded item or a Pi entry, with every string's PII hashed, as RFC 8785; and how many. An
// item with none comes back as it was.
func SessionHashPiiJson(redactor *Redactor, item []byte) ([]byte, int, error) {
	value, err := sessionItemDecode(item)
	if err != nil {
		return nil, 0, err
	}
	hashed, count := sessionHashPiiValue(redactor, value)
	if count == 0 {
		return item, 0, nil
	}
	encoded, err := json.Marshal(hashed)
	if err != nil {
		return nil, 0, err
	}
	canonical, err := CanonicalJson(encoded)
	if err != nil {
		return nil, 0, err
	}
	return canonical, count, nil
}

// Hashes PII in a session entry's item or a session blob's text and returns the number of replacements.
// Other bodies and bodies without matches come back unchanged.
func sessionExportPii(redactor *Redactor, entry *RecordReadEntry) ([]byte, int, error) {
	body := entry.Body
	switch entry.Kind() {
	case RecordKindSessionEntry:
		node := &protocol.SessionEntryBody{}
		if err := proto.Unmarshal(body, node); err != nil {
			return nil, 0, fmt.Errorf("%w: a session entry's body: %v", ErrRecordExportArgs, err)
		}
		if len(node.GetItem()) == 0 {
			return body, 0, nil
		}
		item, count, err := SessionHashPiiJson(redactor, node.GetItem())
		if err != nil || count == 0 {
			return body, 0, err
		}
		node.Item = item
		hashed, err := proto.MarshalOptions{Deterministic: true}.Marshal(node)
		return hashed, count, err
	case RecordKindSessionBlob:
		blob := &protocol.SessionBlobBody{}
		if err := proto.Unmarshal(body, blob); err != nil {
			return nil, 0, fmt.Errorf("%w: a session blob's body: %v", ErrRecordExportArgs, err)
		}
		if !utf8.Valid(blob.GetContent()) {
			// a part's bytes, an image's: no text to hash
			return body, 0, nil
		}
		content, count := SessionHashPii(redactor, blob.GetContent())
		if count == 0 {
			return body, 0, nil
		}
		blob.Content = content
		hashed, err := proto.MarshalOptions{Deterministic: true}.Marshal(blob)
		return hashed, count, err
	}
	return body, 0, nil
}

// Bind the field source to the signed opening and the exact log and
// entry id. Unknown or shadowed fields cannot authorize a raw opening.
func sessionExportProof(auth RecordAuthView, logId Id, entry *RecordReadEntry, message proto.Message) bool {
	if auth == nil || entry == nil || entry.State != RecordEntryLive || entry.LogId != logId ||
		entry.BodyInvalid || entry.BodyGeneric || entry.Body == nil || entry.CommittedBlob != nil || entry.BodyBlob != nil {
		return false
	}
	opened, err := VerifyRecordOpening(&protocol.Opening{
		Header: entry.SignedBytes, Salt: entry.Salt, Body: entry.CommittedBody(), Version: recordOpeningVersion(entry.Version),
	})
	if err != nil || len(opened.Salt) == 0 || !proto.Equal(opened.Header.Header, entry.Header.Header) ||
		!bytes.Equal(opened.Header.Bytes, entry.Header.Bytes) {
		return false
	}
	header := opened.Header.Header
	if !bytes.Equal(logId.Bytes(), header.GetLogId()) || !bytes.Equal(entry.EntryId.Bytes(), header.GetEntryId()) ||
		len(header.GetRunId()) != recordIdByteCount || recordEntryVersionAgentSigned(opened.Version) && !recordFileEnvelope(opened.Body, true) {
		return false
	}
	key := auth.IdentityKey(recordIdOf(header.GetWriterSidecarId()))
	if !opened.headerSignedBy(key) {
		return false
	}
	body, provenance, err := opened.KindBody(key, nil)
	if err != nil || provenance == RecordAgentProvenanceInvalid || !bytes.Equal(body, entry.Body) {
		return false
	}
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, message); err != nil {
		return false
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	return err == nil && bytes.Equal(encoded, body)
}

// Check the entire part in order. A missing piece withholds every piece
// because the part hash alone cannot authenticate a prefix or suffix.
func sessionExportPart(auth RecordAuthView, logId Id, parent *RecordReadEntry, part *protocol.SessionPart, blobs map[Id]*RecordReadEntry) bool {
	if part.Omitted || scrubReasoningPointer(part.Pointer) {
		return false
	}
	header := parent.Header.Header
	pieces := make([]*protocol.SessionBlobBody, 0, len(part.BlobEntryIds))
	for _, id := range part.BlobEntryIds {
		entry := blobs[recordIdOf(id)]
		piece := &protocol.SessionBlobBody{}
		if !sessionExportProof(auth, logId, entry, piece) ||
			!bytes.Equal(header.GetWriterSidecarId(), entry.Header.Header.GetWriterSidecarId()) ||
			!bytes.Equal(header.GetRunId(), entry.Header.Header.GetRunId()) {
			return false
		}
		pieces = append(pieces, piece)
	}
	if _, err := sessionPartCheck(part, pieces, false, nil); err != nil {
		return false
	}
	// Structured arguments can also contain a private member. These
	// bounded objects are always recorded as a single piece.
	if part.MediaType == sessionWorkPartMediaType {
		if len(pieces) != 1 {
			return false
		}
		_, n, err := (scrubHistory{}).projectHistoryJson(pieces[0].Content)
		return err == nil && n == 0
	}
	return true
}

// Match selected pieces independently of order or filters. Multiple
// claims, duplicate entries and absent evidence all leave metadata alone.
func sessionExportPieces(auth RecordAuthView, logId Id, entries []*RecordReadEntry, local []*RecordReadEntry) map[*RecordReadEntry]bool {
	wanted := map[Id]bool{}
	for _, entry := range entries {
		if entry.Kind() == RecordKindSessionBlob {
			wanted[entry.EntryId] = true
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	blobs := map[Id]*RecordReadEntry{}
	for _, entry := range local {
		if entry.Kind() == RecordKindSessionBlob {
			if _, exists := blobs[entry.EntryId]; exists {
				blobs[entry.EntryId] = nil
			} else {
				blobs[entry.EntryId] = entry
			}
		}
	}
	allowed := map[*RecordReadEntry]bool{}
	seen := map[Id]bool{}
	for _, parent := range local {
		if parent.Kind() != RecordKindSessionEntry || parent.Body == nil {
			continue
		}
		node := &protocol.SessionEntryBody{}
		if !sessionExportProof(auth, logId, parent, node) || len(node.Parts) == 0 {
			continue
		}
		verified := len(node.Links) == 0 && SessionNodeCheck(node, &SessionNodeCheckArgs{ParentUnread: true}) == nil
		for _, part := range node.Parts {
			check := false
			for _, id := range part.BlobEntryIds {
				key := recordIdOf(id)
				if !wanted[key] {
					continue
				}
				if seen[key] {
					delete(allowed, blobs[key])
					wanted[key] = false
					continue
				}
				seen[key] = true
				check = true
			}
			if check && verified && sessionExportPart(auth, logId, parent, part, blobs) {
				for _, id := range part.BlobEntryIds {
					if key := recordIdOf(id); wanted[key] {
						allowed[blobs[key]] = true
					}
				}
			}
		}
	}
	return allowed
}
