// A person's "Show them again" as a log's readers take it (record_hidden.go; RECORD.md section 8; DESIGN-UI.md
// D-UI-102): the second answer to an erasure nobody here can vouch for, beside the ordinary erasure that keeps the texts
// erased. The entry is shown_again, and record_show_again.go writes it.
//
//	names    one eraser and entries of the log. That eraser's unchecked erasures, by an ERASE or by an erasure entry,
//	         hide those entries no more, whichever is read first and at whatever pin a later one is signed. Another
//	         eraser's hide them until a person answers for it as well
//	never    an erasure that counts: what one names is erased, answered or not, and a text whose key is gone stays gone
//	who      a person's device alone: the writer's right judged, its own stream, source approver, no agent and no action,
//	         and at the push's pin one that approves, in a vault its owner's, elsewhere a log admin's. One in the history
//	         a vault merge brought, or of a device removed as lost or stolen, has no effect. None of these alarms
//	back     an entry whose body is kept apart is deferred again and fetched on demand. One with its body inline is read
//	         again in the same sync, since hiding it dropped the body; until then it stays hidden
//
// A log read into reserved storage (record_payload_generation.go) shows the texts from the next generation on.
// Every leg.

package sidecar

import (
	"context"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One eraser's hiding of one entry, as a person answered it.
type recordShownText struct {
	eraserId Id
	entryId  Id
}

// What a RecordAuthView may also answer: whether the sidecar is a device whose person's word counts in the log: one that
// approves, in a vault its owner's, elsewhere a log admin's. Whether it was revoked since is not asked. A view that
// doesn't tell has none.
type recordPersonAnswerAuth interface {
	PersonAnswers(repoId Id, sidecarId Id) bool
}

// Whether auth says that the sidecar answers for a person in the log.
func recordPersonAnswers(auth RecordAuthView, logId Id, sidecarId Id) bool {
	view, ok := auth.(recordPersonAnswerAuth)
	return ok && view.PersonAnswers(logId, sidecarId)
}

// Whether the sidecar may show a log's hidden texts again now: a device whose person's word counts there, which files
// into its own stream of the log, since no reader takes the word of a deposit.
func recordShowsAgain(auth RecordAuthView, logId Id, sidecarId Id) bool {
	if !recordPersonAnswers(auth, logId, sidecarId) {
		return false
	}
	if recordIsTeamLog(auth, logId) {
		return recordKeepsStream(auth, sidecarId, logId)
	}
	return auth.Consented(logId, sidecarId) && auth.Writes(logId, sidecarId)
}

// Whether answer is a person's in this log (the file header's who row).
func (self *RecordReader) shownAgainStands(logId Id, answer *RecordReadEntry) bool {
	if answer.Body == nil || answer.BodyInvalid || answer.BodyGeneric || answer.Right != RecordEntryRightJudged || answer.State == RecordEntryForked {
		return false
	}
	if _, merged := answer.SourceLogId(); merged {
		return false
	}
	header := answer.Header.Header
	if RecordSource(header.GetSource()) != RecordSourceApprover || len(header.GetAgentId()) != 0 || header.GetAgentSource() != 0 || len(header.GetActionId()) != 0 {
		return false
	}
	writerId := recordIdOf(header.GetWriterSidecarId())
	auth := self.authNow()
	if _, compromised := auth.CompromisedSince(writerId); compromised {
		return false
	}
	for _, copied := range answer.Copies {
		if copied.StreamSidecarId != writerId || copied.AuthPin == nil {
			continue
		}
		pushed, err := auth.At(copied.AuthPin)
		if errors.Is(err, ErrRecordAuthNotRetained) {
			pushed, err = auth, nil
		}
		if err == nil && recordPersonAnswers(pushed, logId, writerId) {
			return true
		}
	}
	return false
}

// Takes a person's answer: each entry it names that its eraser alone hides reads as it did before.
func (self *RecordReader) applyShownAgainEntry(log *recordReadLog, answer *RecordReadEntry) {
	if !self.shownAgainStands(log.logId, answer) {
		return
	}
	body := &protocol.ShownAgainBody{}
	if err := proto.Unmarshal(answer.Body, body); err != nil {
		return
	}
	eraserId := recordIdOf(body.GetEraserSidecarId())
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	hidden := log.hiddenWithLock()
	named := map[Id]bool{}
	for _, entryId := range body.GetEntryIds() {
		hidden.shown[recordShownText{eraserId: eraserId, entryId: recordIdOf(entryId)}] = true
		named[recordIdOf(entryId)] = true
	}
	for _, entry := range log.shownWithLock() {
		if !named[entry.EntryId] || entry.State != RecordEntryHidden || entry.HiddenBy != eraserId {
			continue
		}
		log.searchChangedWithLock()
		if otherId, hides := hidden.eraserOf(entry); hides {
			entry.HiddenBy = otherId
			continue
		}
		switch {
		case entry.BodyApart && entry.hiddenState != RecordEntryForked:
			entry.State = log.bodyAwayWithLock(entry)
		case entry.BodyApart || self.forVaultMerge:
			// a vault merge's reader holds no body, and the merge reads what it carries itself
			entry.State = entry.hiddenState
		default:
			hidden.again = append(hidden.again, entry)
			continue
		}
		entry.HiddenBy, entry.hiddenState = Id{}, ""
	}
}

// What a body-apart entry reads as whose body is not held here: deferred where a copy has its body file, dropped where
// its writer says that the body never comes, else withheld.
func (self *recordReadLog) bodyAwayWithLock(entry *RecordReadEntry) RecordEntryState {
	if slices.ContainsFunc(entry.Copies, func(entryCopy *RecordEntryCopy) bool { return entryCopy.BodyVersion != 0 }) {
		return RecordEntryDeferred
	}
	header := entry.Header.Header
	if entry.hiddenState == RecordEntryDropped || recordSeqInRanges(self.writerDroppedRanges[recordIdOf(header.GetWriterSidecarId())], header.GetSeq()) {
		return RecordEntryDropped
	}
	return RecordEntryWithheld
}

// The blobs of the parts of those of entryIds that are hidden session entries: a message is hidden, shown and erased with
// its parts. Their bodies are read for this alone and given to nobody.
func (self *RecordReader) hiddenSessionBlobs(ctx context.Context, logId Id, entryIds []Id) ([]Id, error) {
	asked := map[Id]bool{}
	for _, entryId := range entryIds {
		if entry, ok := self.shownEntry(logId, entryId); ok && entry.State == RecordEntryHidden && entry.Kind() == RecordKindSessionEntry {
			asked[entryId] = true
		}
	}
	if len(asked) == 0 {
		return nil, nil
	}
	blobIds := []Id{}
	_, err := self.fetchBodies(ctx, logId, recordBodySelection{
		hidden:  true,
		selects: func(entry *RecordReadEntry) bool { return entry.State == RecordEntryHidden && asked[entry.EntryId] },
		visit: func(entry *RecordReadEntry) error {
			body := &protocol.SessionEntryBody{}
			if entry.Body == nil || proto.Unmarshal(entry.Body, body) != nil {
				return nil
			}
			for _, part := range body.GetParts() {
				for _, blobId := range part.GetBlobEntryIds() {
					blobIds = append(blobIds, recordIdOf(blobId))
				}
			}
			return nil
		},
	})
	return blobIds, err
}

// Reads the bodies of the entries that a person's answer shows again, each from the first of its copies that still
// stands, and shows them. An entry of which no copy is left reads erased. A failed read leaves the rest to the next sync.
func (self *RecordReader) readShownAgain(ctx context.Context, streams RecordStreams, log *recordReadLog) error {
	for index := 0; ; index++ {
		streamIdEntries := map[Id][]*RecordReadEntry{}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for _, entry := range log.shownAgainWithLock() {
				if len(entry.Copies) <= index {
					recordEraseEntryWithLock(entry)
					log.searchChangedWithLock()
					continue
				}
				streamId := entry.Copies[index].StreamSidecarId
				streamIdEntries[streamId] = append(streamIdEntries[streamId], entry)
			}
		}()
		if len(streamIdEntries) == 0 {
			return nil
		}
		for streamId, entries := range streamIdEntries {
			if err := self.readCopiesAgain(ctx, streams, log, streamId, index, entries); err != nil {
				return err
			}
		}
	}
}

// The entries whose bodies are still to be read again, those left out that something erased or hid since.
func (self *recordReadLog) shownAgainWithLock() []*RecordReadEntry {
	hidden := self.hidden
	if hidden == nil || len(hidden.again) == 0 {
		return nil
	}
	hidden.again = slices.DeleteFunc(hidden.again, func(entry *RecordReadEntry) bool {
		if entry.State != RecordEntryHidden {
			return true
		}
		_, hides := hidden.eraserOf(entry)
		return hides
	})
	return hidden.again
}

// Reads the copy at index of each of entries, all in one stream of the log, and shows those that open.
func (self *RecordReader) readCopiesAgain(ctx context.Context, streams RecordStreams, log *recordReadLog, streamId Id, index int, entries []*RecordReadEntry) error {
	type place struct {
		version uint64
		path    string
	}
	placeEntries := map[place]*RecordReadEntry{}
	first := uint64(0)
	for _, entry := range entries {
		entryCopy := entry.Copies[index]
		placeEntries[place{version: entryCopy.Version, path: entryCopy.Path}] = entry
		if first == 0 || entryCopy.Version < first {
			first = entryCopy.Version
		}
	}
	take := func(versions []*RecordStreamVersion) error {
		defer CloseRecordStreamVersions(versions)
		for _, version := range versions {
			slotRows := map[uint32][]byte(nil)
			for _, streamEntry := range version.Entries {
				entry := placeEntries[place{version: version.Version, path: streamEntry.Path}]
				if entry == nil {
					continue
				}
				delete(placeEntries, place{version: version.Version, path: streamEntry.Path})
				if slotRows == nil {
					rows, err := recordSlotRowsOf(ctx, streams, log.logId, version.SlotId)
					if err != nil {
						return err
					}
					slotRows = rows
				}
				if err := self.readEntryAgain(ctx, log, entry, entry.Copies[index], streamEntry, slotRows, version.SlotId); err != nil {
					return err
				}
			}
			if len(placeEntries) == 0 {
				return nil
			}
		}
		return nil
	}
	merged := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		_, merged := log.mergeVouched[streamId]
		return merged
	}()
	if merge, ok := streams.(RecordMergeStreams); ok && merged {
		heads, err := merge.MergedStreams(ctx, log.logId)
		if err != nil {
			return err
		}
		for _, head := range heads {
			if RecordMergeStreamId(head.SidecarId, head.MigrationId) == streamId {
				versions, err := merge.ReadMerged(ctx, log.logId, head.SidecarId, head.MigrationId, first-1)
				if err != nil {
					return err
				}
				return take(versions)
			}
		}
	}
	if inParts, ok := streams.(recordStreamsInParts); ok {
		return inParts.readStreamParts(ctx, log.logId, streamId, first-1, func(versions []*RecordStreamVersion) (bool, error) {
			// what was asked for is found: the rest of the stream is not read
			err := take(versions)
			return len(placeEntries) == 0, err
		})
	}
	versions, err := streams.ReadStream(ctx, log.logId, streamId, first-1)
	if err != nil {
		return err
	}
	return take(versions)
}

// A slot's live rows by key index, none for a slot that is gone.
func recordSlotRowsOf(ctx context.Context, streams RecordStreams, logId Id, slotId Id) (map[uint32][]byte, error) {
	rows := map[uint32][]byte{}
	slot, err := streams.ReadSlot(ctx, logId, slotId)
	if code, ok := RecordStreamRefusalCode(err); err != nil && ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
		return rows, nil
	}
	if err != nil {
		return nil, err
	}
	for _, row := range slot.Rows {
		rows[row.KeyIndex] = row.Row
	}
	return rows, nil
}

// Opens one entry's body from its copy as stored and shows the entry by it. A copy whose bytes are not the entry's, or
// whose key is gone, shows nothing.
func (self *RecordReader) readEntryAgain(ctx context.Context, log *recordReadLog, entry *RecordReadEntry, entryCopy *RecordEntryCopy,
	streamEntry *RecordStreamEntry, slotRows map[uint32][]byte, slotId Id) error {
	stored, err := RecordStreamBytes(streamEntry.Entry)
	if err != nil {
		return err
	}
	fields := &recordEntryFields{}
	if err := fields.parseFields(stored, false); err != nil {
		return nil
	}
	header, _, err := recordSignedHeader(fields.signed)
	if err != nil || header.LeafHash() != entry.Leaf || fields.keyIndex != entryCopy.KeyIndex {
		return nil
	}
	opened := &RecordReadEntry{LogId: entry.LogId, EntryId: entry.EntryId, Header: entry.Header, Leaf: entry.Leaf, State: RecordEntryLive}
	if err := self.openBody(log.logId, recordIdOf(header.Header.GetWriterSidecarId()), opened, fields, BlobOf(fields.sealedBody), slotRows, entryCopy.SlotId == slotId); err != nil {
		return err
	}
	kept := false
	defer func() {
		if !kept {
			recordClearOpenedBytes(opened)
			if opened.CommittedBlob != nil {
				opened.CommittedBlob.Close()
			}
		}
	}()
	return self.publishFetch(ctx, func() {
		if opened.State == RecordEntryErased || !slices.Contains(log.shownAgainWithLock(), entry) {
			return
		}
		entry.State, entry.HiddenBy, entry.hiddenState = entry.hiddenState, Id{}, ""
		entry.Body, entry.BodyBlob, entry.CommittedBlob = opened.Body, opened.BodyBlob, opened.CommittedBlob
		entry.Salt, entry.Sealed, entry.Version = opened.Salt, opened.Sealed, opened.Version
		entry.BodyInvalid, entry.BodyGeneric, entry.AgentProvenance = opened.BodyInvalid, opened.BodyGeneric, opened.AgentProvenance
		log.searchChangedWithLock()
		kept = true
	})
}
