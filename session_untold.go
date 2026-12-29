//go:build !ios_extension && !sidecar_http

// A run of this device read back from this device alone (DESIGN-COMPUTE 7.10, owner decision 1696), which goes only while the store was
// told nothing of it (record_untold.go): then all of the run still waits here to be sent.
//
//	journal  its sealed entries, which have their numbers: each opened with its own key, under this device's own signature
//	spool    what this device could not seal yet, as after a start without a network. It has no number and no id: its place after the
//	         journal's newest entry keeps the order, and nothing is told by it
//
// Reading changes no file, so a process that ends in the middle of it leaves everything where it was, and what waits is sent once all the
// same. The view is checked as one of the vault's is.

package sidecar

import (
	"bytes"
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The whole run from what this device has still to send, and false where the store may know something of it.
func (self *SessionReader) untoldView(ctx context.Context, runId Id) (view *SessionRunView, isUntold bool, err error) {
	writer := self.record.writer
	isUntold, err = writer.untold.read(runId, func() error {
		vaultId, err := self.VaultId()
		if err != nil {
			return err
		}
		entries, err := self.untoldEntries(ctx, vaultId, runId)
		if err != nil {
			return err
		}
		view, err = self.viewEntries(ctx, vaultId, runId, entries, writer.auth(), sessionViewOptions{})
		return err
	})
	return view, isUntold, err
}

// The run's entries that wait on this device, in the order they were written.
func (self *SessionReader) untoldEntries(ctx context.Context, vaultId Id, runId Id) ([]*RecordReadEntry, error) {
	writer := self.record.writer
	// a drain moves entries from the spool to the journal
	writer.drainLock.Lock()
	defer writer.drainLock.Unlock()
	// which also installs a capture committed before
	if err := writer.load(); err != nil {
		return nil, err
	}
	pending, err := writer.chain.Pending(vaultId)
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	if err != nil {
		return nil, err
	}
	entries := []*RecordReadEntry{}
	for _, sealed := range pending {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header, signed, err := recordSignedHeader(sealed.Signed)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(header.Header.GetRunId(), runId[:]) || !sessionKindRead(header.Kind()) {
			continue
		}
		if !bytes.Equal(signed.GetSignerId(), writer.sidecarId[:]) ||
			bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, bridge.SignedKeyAlgSigning, writer.identityPublicKey) != nil {
			return nil, ErrRecordEntryRefused
		}
		body, err := self.record.pendingBody(header, sealed)
		if err != nil {
			return nil, err
		}
		entries = append(entries, &RecordReadEntry{LogId: vaultId, EntryId: sealed.EntryId, Header: header, State: RecordEntryLive,
			Flagged: header.Header.GetTainted(), Body: body, Right: RecordEntryRightJudged})
	}
	if !writer.backlogged() || writer.spool == nil {
		return entries, nil
	}
	spool, ok := writer.spool.(recordReadSpool)
	if !ok {
		return nil, errors.New("session: this record's spool can't be read without a drain")
	}
	head, err := writer.chain.Head(vaultId)
	if err != nil {
		return nil, err
	}
	mark := writer.sealedMark()
	seq := head.Seq
	err = spool.Read(func(id SpoolRecordId, record *SpoolRecord) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if record.RunId != runId || mark != nil && id.Compare(*mark) <= 0 {
			// another's, or in the journal since
			return nil
		}
		draft, ok := decodeRecordSpoolDraft(record.Bytes)
		if !ok {
			// another producer's capture, which the drain hands on as well and no entry of a session is
			return nil
		}
		// a spooled blob has no id that a node could name, so none does (session_journal.go)
		if kind := RecordKind(draft.Kind); draft.TeamOnly || draft.LogId != nil && *draft.LogId != vaultId || kind == RecordKindSessionBlob || !sessionKindRead(kind) {
			return nil
		}
		seq += 1
		header := &protocol.RecordHeader{LogId: vaultId[:], WriterSidecarId: writer.sidecarId[:], Seq: seq, RunId: runId[:], Kind: draft.Kind,
			TimeMillis: draft.TimeMillis, Source: draft.Source, Tainted: draft.Tainted || writer.runs.RunTainted(runId)}
		if draft.AgentId != nil {
			header.AgentId = draft.AgentId[:]
		}
		entries = append(entries, &RecordReadEntry{LogId: vaultId, Header: &StoredRecordHeader{Header: header}, State: RecordEntryLive,
			Flagged: header.Tainted, Body: draft.Body, Right: RecordEntryRightJudged, unnumbered: true})
		return nil
	})
	return entries, err
}

// The kinds that a run's view is made of (SessionReader.viewEntries).
func sessionKindRead(kind RecordKind) bool {
	return kind == RecordKindSessionEntry || kind == RecordKindSessionBlob || kind == RecordKindModelCall
}

// The newest spooled capture that is sealed, nil for none.
func (self *recordWriter) sealedMark() *SpoolRecordId {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.captureMark
}

// The kind's body of an entry of this writer's that waits in the journal, opened with its own key.
func (self *SidecarRecord) pendingBody(header *StoredRecordHeader, entry *RecordSealedEntry) ([]byte, error) {
	var body []byte
	var err error
	if entry.bodyFile == nil {
		body, err = RecordOpen(header, entry.SealedBody, entry.Key, entry.Salt)
	} else {
		body, err = self.pendingFileBody(header, entry)
	}
	if err != nil || !recordEntryVersionAgentSigned(entry.Version) || recordAgentBodyOpener == nil {
		return body, err
	}
	defer clear(body)
	opened, _, err := recordAgentBodyOpener(&recordAgentBodyOpenArgs{
		header: header, sealed: body, version: entry.Version, settings: self.reader.agentSubkeys,
	})
	return bytes.Clone(opened), err
}

// pendingBody's opened bytes of an entry whose sealed body has a file of its own.
func (self *SidecarRecord) pendingFileBody(header *StoredRecordHeader, entry *RecordSealedEntry) ([]byte, error) {
	budget := NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount)
	sealed, err := recordReadFileBlob(self.writer.store, budget, entry.bodyFile)
	if err != nil {
		return nil, err
	}
	defer sealed.Close()
	opened, err := RecordOpenStream(header, sealed, entry.Key, entry.Salt, self.writer.store, budget)
	if err != nil {
		return nil, err
	}
	defer opened.Close()
	return RecordStreamBytes(opened)
}
