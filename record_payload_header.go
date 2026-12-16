//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"errors"
	"io"

	"github.com/urnetwork/sidecar/protocol"
)

var errRecordNotePageLimit = errors.New("record: selected note headers exceed page allowance")

// After verification, ordering, chain and body processing, the sealed
// envelope owns the exact bytes. Share one set of common facts per log.
// Other groups and all deferred or merged entries keep their full headers.
func (self *recordNoteFacts) compact(reader *RecordReader, entry *RecordReadEntry) {
	if entry.Kind() != RecordKindNote || entry.BodyApart {
		return
	}
	h := entry.Header.Header
	if !bytes.Equal(h.GetLogId(), entry.LogId[:]) || len(entry.Copies) != 1 ||
		!bytes.Equal(h.GetWriterSidecarId(), entry.Copies[0].StreamSidecarId[:]) {
		return
	}
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	if self.header == nil {
		self.header = &StoredRecordHeader{Header: &protocol.RecordHeader{
			Kind: h.GetKind(), LogId: bytes.Clone(h.GetLogId()), WriterSidecarId: bytes.Clone(h.GetWriterSidecarId()),
			RunId: bytes.Clone(h.GetRunId()), AgentId: bytes.Clone(h.GetAgentId()),
		}}
	} else {
		common := self.header.Header
		if !bytes.Equal(h.GetWriterSidecarId(), common.GetWriterSidecarId()) ||
			!bytes.Equal(h.GetRunId(), common.GetRunId()) || !bytes.Equal(h.GetAgentId(), common.GetAgentId()) {
			return
		}
	}
	self.seqs = append(self.seqs, h.GetSeq())
	entry.Header = self.header
}

// The lease pins the exact envelope verified on arrival. Its original
// Signed.body must still open the retained leaf. Never re-encode a header.
func (self *recordPayloadRef) noteHeader() (*StoredRecordHeader, error) {
	if self.headers == nil || self.size <= 0 || self.offset < 0 || self.offset > self.headers.Size()-int64(self.size) {
		return nil, io.ErrUnexpectedEOF
	}
	raw := make([]byte, self.size)
	defer clear(raw)
	n, err := self.headers.ReadAt(raw, self.offset)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if n != len(raw) {
		return nil, io.ErrUnexpectedEOF
	}
	header, _, err := recordSignedHeader(raw)
	if err != nil || header.LeafHash() != self.entry.Leaf || header.Kind() != RecordKindNote ||
		!bytes.Equal(header.Header.GetEntryId(), self.entry.EntryId[:]) ||
		!bytes.Equal(header.Header.GetLogId(), self.entry.LogId[:]) {
		return nil, ErrSidecarStoreFailed
	}
	return header, nil
}
