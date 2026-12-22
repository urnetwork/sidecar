// DESIGN-COMPUTE §39.9 and QD-2050 keep file links in their author's
// vault. A proof opens the exact committed bytes. Inspect every body it
// would carry before preview, export or disclosure, including a copy's
// openings. Never edit a signed body or report a private field in an error.
package sidecar

import (
	"bytes"
	"encoding/json"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Only these kinds can carry a FileLink directly or inside an opening.
func recordFileBodyKind(kind RecordKind) bool {
	switch kind {
	case RecordKindTranscript, RecordKindToolCall, RecordKindSessionEntry, RecordKindCopy, RecordKindDisclosure:
		return true
	}
	return false
}

// A local reader holds the kind's message separately from an agent's
// signed wrapper. Check the committed original and the exact field source.
// A body unavailable for inspection cannot be streamed as a raw opening.
func recordFileBodyAllowed(auth RecordAuthView, entry *RecordReadEntry, record *SidecarRecord) bool {
	if !recordFileBodyKind(entry.Kind()) || entry.State == RecordEntryErased {
		return true
	}
	if entry.BodyInvalid || entry.BodyGeneric || entry.BodyBlob != nil || entry.CommittedBlob != nil {
		return false
	}
	if entry.Body == nil {
		return entry.Sealed == nil && len(entry.Salt) == 0
	}
	opened, err := VerifyRecordOpening(&protocol.Opening{
		Header: entry.SignedBytes, Salt: entry.Salt, Body: entry.CommittedBody(), Version: recordOpeningVersion(entry.Version),
	})
	return err == nil && len(opened.Salt) != 0 && opened.Header.Kind() == entry.Kind() &&
		bytes.Equal(opened.Header.Bytes, entry.Header.Bytes) && recordFileOpeningAllowed(auth, opened, entry.Body, record)
}

// The fields of an agent envelope or an opening occur once. A decoder
// takes the last body when a field repeats, but the proof publishes both.
// Accept any field order without re-encoding the original.
func recordFileEnvelope(body []byte, agent bool) bool {
	var seen [6]bool
	for len(body) != 0 {
		number, wire, count := protowire.ConsumeField(body)
		if count < 0 || number < 1 || int(number) >= len(seen) || seen[number] {
			return false
		}
		want := protowire.BytesType
		if !agent {
			if number > 4 {
				return false
			}
			if number == 4 {
				want = protowire.VarintType
			}
		}
		if wire != want {
			return false
		}
		seen[number] = true
		body = body[count:]
	}
	return true
}

// Recheck the signed writer and read by the version the opening states.
// An optional local field source must be the exact message that opens.
func recordFileOpeningAllowed(auth RecordAuthView, opened *RecordOpened, fields []byte, record *SidecarRecord) bool {
	kind := opened.Header.Kind()
	// Neither a packet nor a copy proves a piece's parent. Require the
	// exact authenticated original and an independent local parent.
	if kind == RecordKindSessionBlob && len(opened.Salt) != 0 && fields == nil {
		if auth == nil || record == nil || record.reader == nil || record.writer == nil {
			return false
		}
		logId := recordIdOf(opened.Header.Header.GetLogId())
		if !auth.Reads(logId, record.writer.sidecarId) {
			return false
		}
		id := recordIdOf(opened.Header.Header.GetEntryId())
		local, _ := record.reader.EntriesOfKinds(logId, 0, RecordKindSessionEntry, RecordKindSessionBlob)
		entry := recordDisclosurePieces(auth, logId, []Id{id}, local)[id]
		return entry != nil && recordOpeningVersion(entry.Version) == recordOpeningVersion(opened.Version) &&
			bytes.Equal(entry.SignedBytes, opened.SignedBytes) && bytes.Equal(entry.Salt, opened.Salt) &&
			bytes.Equal(entry.CommittedBody(), opened.Body)
	}
	if !recordFileBodyKind(kind) || len(opened.Salt) == 0 {
		return true
	}
	if auth == nil || recordEntryVersionAgentSigned(opened.Version) && !recordFileEnvelope(opened.Body, true) {
		return false
	}
	key := auth.IdentityKey(recordIdOf(opened.Header.Header.GetWriterSidecarId()))
	if !opened.headerSignedBy(key) {
		return false
	}
	body, provenance, err := opened.KindBody(key, nil)
	if err != nil || provenance == RecordAgentProvenanceInvalid || fields != nil && !bytes.Equal(body, fields) {
		return false
	}
	if kind == RecordKindCopy {
		// Section 6.4 copies a team entry or a directory decision. Neither can
		// itself be a vault copy. Inspect the raw openings before their immutable
		// container leaves, including fields shadowed in the decoded message.
		for len(body) != 0 {
			number, wire, size := protowire.ConsumeTag(body)
			if size < 0 || number != 1 || wire != protowire.BytesType {
				return false
			}
			value, count := protowire.ConsumeBytes(body[size:])
			if count < 0 || !recordFileEnvelope(value, false) {
				return false
			}
			opening := &protocol.Opening{}
			if proto.Unmarshal(value, opening) != nil {
				return false
			}
			inner, err := VerifyRecordOpening(opening)
			if err != nil || inner.Header.Kind() == RecordKindCopy || !recordFileOpeningAllowed(auth, inner, nil, record) {
				return false
			}
			body = body[size+count:]
		}
		return true
	}
	message, ok := kind.NewBody()
	if !ok || proto.Unmarshal(body, message) != nil || len(message.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	switch typed := message.(type) {
	case *protocol.TranscriptBody:
		return len(typed.Links) == 0
	case *protocol.ToolCallBody:
		return len(typed.Links) == 0
	case *protocol.SessionEntryBody:
		// A shadowed item or unknown part can survive in the exact wire
		// bytes even though it is absent from the decoded projection.
		node := &protocol.SessionEntryBody{}
		if (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, node) != nil {
			return false
		}
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(node)
		return err == nil && bytes.Equal(encoded, body) && len(typed.Links) == 0 &&
			(len(node.Item) == 0 || json.Valid(node.Item)) && (fields != nil || recordSessionOriginalAllowed(body))
	case *protocol.DisclosureBody:
		// A file transfer approves its own plaintext handoff. It does
		// not also approve sharing the linked proof of that handoff.
		return typed.Act != RecordDisclosureActFile && typed.File == nil && recordDisclosureValidate(typed) == nil
	}
	return false
}

// An opening must contain the exact committed bytes. A detached redaction
// can supply a query or export, but never an original in a disclosure.
func recordSessionOriginalAllowed(body []byte) bool {
	_, count, err := (scrubHistory{}).projectHistoryFields(RecordKindSessionEntry, body)
	return err == nil && count == 0
}
