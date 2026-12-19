//go:build !ios_extension

// A kind 55 piece has a hash and an index, never the pointer that says
// whether it is private reasoning. Look only at the reader's current local
// snapshot. An earlier follow batch can never authorize a later one.
package sidecar

import (
	"bytes"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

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
