// What a reader shows in the place of an entry a redaction rewrote (DESIGN-COMPUTE §37.9; RECORD.md section 6.4, kind
// 63; QD-1937, QD-2021). The entry itself keeps its place, its signed header and its writer's chain; its body is gone.
//
//	shown     the entry reads RecordEntryRedacted, its Body the replacement's, with its markers, and Redacted says which
//	          entry holds it, who redacted and when. It carries no salt and no signed bytes of the writer's: nothing
//	          about it opens the header's commitment, so no opening, packet or proof is ever made of it
//	withheld  from the moment a replacement is read, whether or not the ERASE of the old body's key was read too
//	which     a replacement stands for the first entry of its kind and commitment. One a later replacement names gives
//	          way to it; of two devices' that both name the same entry, the newest stands, a tie to the higher id
//	parts     the pieces of a session's part are replaced together or not at all: until a replacement of each was read, the
//	          part reads as before and none of its pieces' keys is owed an ERASE, so a device that went away between two
//	          of them leaves the part whole for the next. A piece whose own key is gone reads its replacement anyway,
//	          where no device replaced the whole part
//	gone      once its replacements' own keys are gone, by a person's erasure or by expiry, the entry reads erased
//	ended     an erasure of the entry for any other reason than a redaction wins over every replacement of it, whichever of
//	          the two a device reads first: a person erased it on one device while another, which had not read that,
//	          replaced it. The entry reads erased, and each replacement that still stands is owed an erasure of its own
//	who       the owner's own devices and their agents' enclave, which alone open kind 63 (opensRedactions). Any other
//	          reader sees the entry erased. A private payload generation and a vault merge keep to the erasure too
//	by        only a replacement whose writer could erase in the log at its push counts (recordPushedByAdmin): it hides
//	          what it stands for, and another admin's device finishes its erasure, so any other device's word would
//	          let it end an entry it may not erase
//
// A replacement grants nothing. The kinds a decision is read from stay out of Body (recordRedactedKind), so nothing
// takes a rewritten approval or verdict for its writer's word, and the kinds that hold signed or log state are never
// replaced.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The replacement a redacted entry is shown by.
type RecordRedactedView struct {
	// The kind-63 entry that holds it.
	EntryId Id
	// The device that rewrote it, and when by its clock.
	WriterSidecarId Id
	TimeMillis      int64
	// Approver for the person's decision, observed for a rule's.
	Source RecordSource
	// A provider's encrypted reasoning, in which no value can be found, went from the entry as well.
	ReasoningDropped bool
	// the kind-63 entry's own commitment, which a further replacement names it by
	commitment []byte
	// The replacement of an entry whose kind a decision is read from, which RecordReadEntry.Body does not hold: for a
	// view of the entry alone. Nil for every other kind.
	Body []byte
}

// Whether an entry of kind may be shown by a replacement, and whether in its Body's place: what a run or a person
// wrote is, and what a decision is read from is shown beside it alone.
func recordRedactedKind(kind RecordKind) (shown bool, inPlace bool) {
	switch kind {
	case RecordKindClaim, RecordKindHandoff, RecordKindAsk, RecordKindAnswer, RecordKindCheck, RecordKindNote,
		RecordKindContext, RecordKindTranscript, RecordKindToolCall, RecordKindHookEvent, RecordKindFileEvent,
		RecordKindBlob, RecordKindModelCall, RecordKindSessionEntry, RecordKindSessionBlob, RecordKindThread,
		RecordKindProgram, RecordKindCopy:
		return true, true
	case RecordKindApproval, RecordKindPermission, RecordKindChange, RecordKindAutoVerdict, RecordKindPublish, RecordKindRoute:
		return true, false
	}
	return false, false
}

// One replacement as its log's reader keeps it.
type recordRedactedRow struct {
	// The kind-63 entry, whose state says whether the replacement still stands.
	entry *RecordReadEntry
	// The first entry it stands for: its log as its header names it, its id and its commitment.
	rootLogId      Id
	rootId         Id
	rootCommitment []byte
	kind           RecordKind
	// What it replaces: the first entry, or an earlier replacement of it.
	originalId Id
	// The erasure of what it replaces.
	erasureId Id
	// Whether a provider's encrypted reasoning went from the entry's body, by this replacement or an earlier one.
	reasoningDropped bool
	// The replacement as its kind stores it: held, or a view of the entry's own blob where that is large.
	body     []byte
	bodyBlob BlobSource
	// For a piece of a session's part: the part it is of now, its place in it, and, once its log's reader took it, all that
	// were written with it; and whether one of each piece was read, which stays so once it was.
	partKey   *recordRedactedPartKey
	partIndex int
	part      *recordRedactedPart
	whole     bool
}

// The replacements of one part's pieces, written together: one erasure takes what they stand for.
type recordRedactedPartKey struct {
	erasureId  Id
	partSha256 [sha256.Size]byte
	count      int
}

// The replacements read so far of one part's pieces, which stand for the part only once every piece has one.
type recordRedactedPart struct {
	rows []*recordRedactedRow
}

// Whether a standing replacement of every one of count pieces was read.
func (self *recordRedactedPart) whole(count int) bool {
	indexes := map[int]bool{}
	for _, row := range self.rows {
		if row.standing() {
			indexes[row.partIndex] = true
		}
	}
	return len(indexes) == count
}

// The first entry a replacement stands for: the one it names as first, else the one it replaces.
func recordRedactedFirst(body *protocol.RedactedBody) *protocol.ContentRef {
	if body.GetFirst() != nil {
		return body.GetFirst()
	}
	return body.GetOriginal()
}

// entry's replacement, nil for an entry that is none, or whose body this reader does not hold.
func recordRedactedRowOf(entry *RecordReadEntry) *recordRedactedRow {
	if entry.Kind() != RecordKindRedacted || entry.State != RecordEntryLive || entry.BodyInvalid || entry.Version != recordEntryVersion {
		return nil
	}
	stored := entry.Sealed
	if stored == nil && entry.CommittedBlob != nil {
		whole, err := RecordStreamBytes(entry.CommittedBlob)
		if err != nil {
			return nil
		}
		defer clear(whole)
		stored = whole
	}
	body := &protocol.RedactedBody{}
	if stored == nil || proto.Unmarshal(stored, body) != nil || recordRedactedValidate(body) != nil {
		return nil
	}
	first := recordRedactedFirst(body)
	row := &recordRedactedRow{
		entry: entry, rootLogId: recordIdOf(first.GetRepoId()), rootId: recordIdOf(first.GetObjectId()),
		rootCommitment: bytes.Clone(first.GetCommitment()), kind: RecordKind(body.GetOriginalKind()),
		originalId: recordIdOf(body.GetOriginal().GetObjectId()), erasureId: recordIdOf(body.GetErasureId()),
		reasoningDropped: body.GetReasoningDropped(),
	}
	if row.kind == RecordKindSessionBlob {
		piece := &protocol.SessionBlobBody{}
		if proto.Unmarshal(body.GetBody(), piece) != nil || len(piece.GetPartSha256()) != sha256.Size {
			return nil
		}
		clear(piece.GetContent())
		row.partKey = &recordRedactedPartKey{erasureId: row.erasureId, partSha256: [sha256.Size]byte(piece.GetPartSha256()), count: int(piece.GetCount())}
		row.partIndex = int(piece.GetIndex())
	}
	// a replacement a vault merge brought along stands for an entry of its own source alone; one written in this log
	// may stand for any entry the log holds, a merged one too
	if logId, merged := entry.SourceLogId(); merged && logId != row.rootLogId {
		return nil
	}
	if entry.Sealed != nil {
		row.body = body.GetBody()
		return row
	}
	clear(body.GetBody())
	offset, size, ok := recordRedactedBodySpan(stored)
	if !ok {
		return nil
	}
	row.bodyBlob = BlobSection(entry.CommittedBlob, offset, size)
	return row
}

// Where RedactedBody.body sits in stored, a message as marshaled; false where it does not stand there once.
func recordRedactedBodySpan(stored []byte) (int64, int64, bool) {
	number := (&protocol.RedactedBody{}).ProtoReflect().Descriptor().Fields().ByName("body").Number()
	offset, size, found := int64(0), int64(0), false
	for at := 0; at < len(stored); {
		field, wire, count := protowire.ConsumeTag(stored[at:])
		if count < 0 {
			return 0, 0, false
		}
		at += count
		length := protowire.ConsumeFieldValue(field, wire, stored[at:])
		if length < 0 {
			return 0, 0, false
		}
		if field == number {
			value, valueCount := protowire.ConsumeBytes(stored[at:])
			if found || wire != protowire.BytesType || valueCount < 0 {
				return 0, 0, false
			}
			offset, size, found = int64(at+valueCount-len(value)), int64(len(value)), true
		}
		at += length
	}
	return offset, size, found
}

// Whether the replacement's own body still stands.
func (self *recordRedactedRow) standing() bool {
	return (self.entry.State == RecordEntryLive || self.entry.State == RecordEntryArchived) &&
		(self.entry.Sealed != nil || self.entry.CommittedBlob != nil)
}

// Whether the replacement is of root: the same log, kind and commitment as root's signed header.
func (self *recordRedactedRow) of(root *RecordReadEntry) bool {
	if root == nil || root.Header == nil || root.Header.Header == nil || root.Kind() != self.kind {
		return false
	}
	logId, _ := root.SourceLogId()
	return logId == self.rootLogId && root.EntryId == self.rootId &&
		bytes.Equal(root.Header.Header.GetBodyCommitment(), self.rootCommitment)
}

// Takes a replacement the reader just read, and shows the entry it stands for by it.
func (self *RecordReader) applyRedactedEntry(log *recordReadLog, entry *RecordReadEntry) {
	if log.payloadReserved || self.forVaultMerge {
		return
	}
	row := recordRedactedRowOf(entry)
	if row == nil || !recordPushedByAdmin(self.authNow(), log.logId, entry) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if log.redactedRows == nil {
		log.redactedRows = map[Id][]*recordRedactedRow{}
		log.redactedParts = map[recordRedactedPartKey]*recordRedactedPart{}
		log.entryIds = map[Id]*RecordReadEntry{}
		for _, held := range log.ordered {
			log.noteEntryIdWithLock(held)
		}
	}
	entry.redacts = row
	log.redactedRows[row.rootId] = append(log.redactedRows[row.rootId], row)
	if row.partKey == nil {
		log.showRedactedWithLock(row.rootId)
		return
	}
	row.part = log.redactedParts[*row.partKey]
	if row.part == nil {
		row.part = &recordRedactedPart{}
		log.redactedParts[*row.partKey] = row.part
	}
	row.part.rows = append(row.part.rows, row)
	// the last of a part's shows them all
	for _, piece := range row.part.rows {
		log.showRedactedWithLock(piece.rootId)
	}
}

// Whether row may stand for its entry: at once, but for a piece of a session's part, which waits for the others written
// with it.
func (self *recordRedactedRow) complete() bool {
	self.whole = self.whole || self.part == nil || self.part.whole(self.partKey.count)
	return self.whole
}

// Which of rows, root's replacements, may stand for it: those complete. Where none is, a piece whose own original is gone
// stands without the others, since nothing else is left of it; beside a complete one it never does, or a device that
// stopped between two pieces would take one of them back from the device that wrote them all.
func (self *recordReadLog) redactedStandsWithLock(root *RecordReadEntry, rows []*recordRedactedRow) func(row *recordRedactedRow) bool {
	if slices.ContainsFunc(rows, func(row *recordRedactedRow) bool { return row.standing() && row.complete() && row.of(root) }) {
		return func(row *recordRedactedRow) bool { return row.standing() && row.complete() }
	}
	return func(row *recordRedactedRow) bool {
		original := self.entryIds[row.originalId]
		return row.standing() && original != nil && self.keyGoneWithLock(original)
	}
}

// Which of two replacements of one entry is the newer, by its writer's time and then its id: of two pieces of a session's
// part, that of the part's newest, so every piece of the part is shown by the same device's.
func recordRedactedCompare(a *recordRedactedRow, b *recordRedactedRow) int {
	newest := func(row *recordRedactedRow) (int64, Id) {
		timeMillis, entryId := row.entry.Header.Header.GetTimeMillis(), row.entry.EntryId
		if row.part != nil {
			for _, piece := range row.part.rows {
				if at := piece.entry.Header.Header.GetTimeMillis(); timeMillis < at || timeMillis == at && entryId.Cmp(piece.entry.EntryId) < 0 {
					timeMillis, entryId = at, piece.entry.EntryId
				}
			}
		}
		return timeMillis, entryId
	}
	aMillis, aId := newest(a)
	bMillis, bId := newest(b)
	return cmp.Or(cmp.Compare(aMillis, bMillis), aId.Cmp(bId), a.entry.EntryId.Cmp(b.entry.EntryId))
}

// Whether entry's writer could erase in logId when it was pushed, as an admin of the log on a consented device: at the
// push's pin, and at auth's own state for a pin from before what it retains. One a vault merge brought was judged with
// the merge, whose signer is an admin of the log.
func recordPushedByAdmin(auth RecordAuthView, logId Id, entry *RecordReadEntry) bool {
	if _, merged := entry.SourceLogId(); merged {
		return true
	}
	if len(entry.Copies) == 0 || entry.Copies[0].AuthPin == nil {
		return false
	}
	judged, err := auth.At(entry.Copies[0].AuthPin)
	if errors.Is(err, ErrRecordAuthNotRetained) {
		judged, err = auth, nil
	}
	writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
	return err == nil && judged.Admins(logId, writerId) && judged.Consented(logId, writerId)
}

// Files entry under its id once the log holds a replacement, whose entry it may be; a fork's later branch is not it.
func (self *recordReadLog) noteEntryIdWithLock(entry *RecordReadEntry) {
	if self.entryIds == nil || entry.State == RecordEntryForked || entry.State == RecordEntryLost || self.entryIds[entry.EntryId] != nil {
		return
	}
	self.entryIds[entry.EntryId] = entry
}

// Takes the entries that body, an erasure of logId, names as ended, unless a redaction made it. An expiry's are among
// those that read expired already (erasedEntryWithLock).
func (self *recordReadLog) endWithLock(logId Id, body *protocol.ErasureBody) {
	if body.GetReason() == recordErasureReasonRedaction || body.GetReason() == recordErasureReasonExpiry {
		return
	}
	for _, entryId := range recordErasureEntryIds(body) {
		if self.endedEntryIds == nil {
			self.endedEntryIds = map[recordMergedErased]bool{}
		}
		self.endedEntryIds[recordMergedErased{logId: logId, entryId: entryId}] = true
	}
}

// Whether an erasure of any other reason than a redaction's named root: nothing stands for it any more.
func (self *recordReadLog) endedWithLock(root *RecordReadEntry) bool {
	if _, expired := self.erasedEntryWithLock(root); expired || self.endedEntryIds[recordMergedErased{logId: self.logId, entryId: root.EntryId}] {
		return true
	}
	sourceLogId, merged := root.SourceLogId()
	return merged && self.endedEntryIds[recordMergedErased{logId: sourceLogId, entryId: root.EntryId}]
}

// The replacement that stands for root now, nil for none.
func (self *recordReadLog) redactedTipWithLock(root *RecordReadEntry) *recordRedactedRow {
	if self.endedWithLock(root) {
		return nil
	}
	rows := self.redactedRows[root.EntryId]
	stands := self.redactedStandsWithLock(root, rows)
	replaced := map[Id]bool{}
	for _, row := range rows {
		if stands(row) {
			replaced[row.originalId] = true
		}
	}
	var tip *recordRedactedRow
	for _, row := range rows {
		if replaced[row.entry.EntryId] || !row.of(root) || !stands(row) {
			continue
		}
		if tip == nil || recordRedactedCompare(tip, row) < 0 {
			tip = row
		}
	}
	return tip
}

// Shows the entry of rootId by the replacement that stands for it now, or erased once none does.
func (self *recordReadLog) showRedactedWithLock(rootId Id) {
	root := self.entryIds[rootId]
	if root == nil {
		return
	}
	tip := self.redactedTipWithLock(root)
	switch {
	case tip == nil && root.State != RecordEntryRedacted:
		return
	case tip == nil:
		// its replacements are gone as well: the header is all that is left
		root.Redacted = nil
		root.State = RecordEntryErased
		recordEraseEntryWithLock(root)
	case root.Redacted != nil && root.Redacted.EntryId == tip.entry.EntryId:
		return
	default:
		root.Redacted = nil
		root.State = RecordEntryErased
		recordEraseEntryWithLock(root)
		header := tip.entry.Header.Header
		root.State = RecordEntryRedacted
		root.Redacted = &RecordRedactedView{
			EntryId: tip.entry.EntryId, WriterSidecarId: recordIdOf(header.GetWriterSidecarId()),
			TimeMillis: header.GetTimeMillis(), Source: RecordSource(header.GetSource()),
			ReasoningDropped: tip.reasoningDropped,
			commitment:       bytes.Clone(header.GetBodyCommitment()),
		}
		if _, inPlace := recordRedactedKind(tip.kind); inPlace {
			root.Body, root.BodyBlob = bytes.Clone(tip.body), tip.bodyBlob
		} else {
			root.Redacted.Body = bytes.Clone(tip.body)
		}
	}
	self.searchChangedWithLock()
}

// Shows every redacted entry again, after an erasure may have taken a replacement.
func (self *recordReadLog) refreshRedactedWithLock() {
	for rootId := range self.redactedRows {
		self.showRedactedWithLock(rootId)
	}
}

// The kind and push time a retention policy holds entry to: its own, and for a replacement those of the first entry it
// stands for, so a redaction neither lengthens nor shortens what its body may be kept (RECORD.md section 8).
func (self *recordReadLog) retainedAsWithLock(entry *RecordReadEntry) (RecordKind, int64) {
	row := entry.redacts
	if row == nil {
		return entry.Kind(), entry.PushTimeMillis
	}
	if root := self.entryIds[row.rootId]; row.of(root) {
		return row.kind, root.PushTimeMillis
	}
	return row.kind, entry.PushTimeMillis
}

// The standing replacements of entryIds in logId, which an erasure of those entries takes with them.
func (self *RecordReader) replacementsOf(logId Id, entryIds []Id) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil
	}
	ids := []Id{}
	for _, entryId := range entryIds {
		for _, row := range log.redactedRows[entryId] {
			if row.standing() {
				ids = append(ids, row.entry.EntryId)
			}
		}
	}
	return ids
}

// entryIds and their standing replacements, each once, in id order: an entry a redaction rewrote goes with every
// replacement of it, which holds the rest of its words.
func (self *RecordReader) withReplacements(logId Id, entryIds []Id) []Id {
	entryIds = slices.Concat(entryIds, self.replacementsOf(logId, entryIds))
	slices.SortFunc(entryIds, Id.Cmp)
	return slices.Compact(entryIds)
}

// What a redaction still has to erase in one log: the entries its replacements stand for, under the erasure they name.
type recordRedactedOwed struct {
	// for a superseded one what it is told apart by, since it is made under an id of its own
	erasureId Id
	entryIds  []Id
	source    RecordSource
	// the replacements' writer and the newest of their times: who erases them first
	writerId Id
	// since when it is owed
	sinceMillis int64
	// an earlier or a second replacement that another took the place of, one of an entry that ended, or an entry whose first
	// replacement is gone: no replacement that stands names its erasure
	superseded bool
}

// Every erasure logId's replacements name, or their places leave behind, whose entries' keys still stand, as this
// reader reads the log: what a crash between a replacement and its erasure left, in the order of the erasure ids.
func (self *RecordReader) redactionsOwed(logId Id) []*recordRedactedOwed {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil
	}
	owed := map[Id]*recordRedactedOwed{}
	owe := func(erasureId Id, row *recordRedactedRow, entryId Id, superseded bool) {
		header := row.entry.Header.Header
		erasure := owed[erasureId]
		if erasure == nil {
			erasure = &recordRedactedOwed{erasureId: erasureId, writerId: recordIdOf(header.GetWriterSidecarId()), source: RecordSourceObserved, superseded: superseded}
			owed[erasureId] = erasure
		}
		if RecordSource(header.GetSource()) == RecordSourceApprover {
			erasure.source = RecordSourceApprover
		}
		erasure.sinceMillis = max(erasure.sinceMillis, row.entry.sinceMillis())
		if !slices.Contains(erasure.entryIds, entryId) {
			erasure.entryIds = append(erasure.entryIds, entryId)
		}
	}
	for rootId, rows := range log.redactedRows {
		root := log.entryIds[rootId]
		if root == nil {
			continue
		}
		if log.endedWithLock(root) {
			// whoever erased it had not read these, which hold the rest of its words: they go together, those of one writer
			// under an erasure of their own
			for _, row := range rows {
				if row.standing() && row.of(root) {
					owe(recordIdOf(row.entry.Header.Header.GetWriterSidecarId()), row, row.entry.EntryId, true)
				}
			}
			continue
		}
		tip := log.redactedTipWithLock(root)
		named := false
		for _, row := range rows {
			if !row.standing() || !row.of(root) {
				continue
			}
			if original := log.entryIds[row.originalId]; original != nil && row.complete() && !log.keyGoneWithLock(original) {
				owe(row.erasureId, row, row.originalId, false)
				named = named || row.originalId == rootId
			}
			if tip != nil && row != tip && !slices.ContainsFunc(rows, func(other *recordRedactedRow) bool {
				return other.standing() && other.originalId == row.entry.EntryId && other.complete()
			}) {
				// two devices replaced one entry, or one left a part's replacements unfinished: the one not shown goes, under an
				// erasure of its own
				owe(row.entry.EntryId, row, row.entry.EntryId, true)
			}
		}
		if tip != nil && !named && !log.keyGoneWithLock(root) {
			// the replacement that named the entry went before the entry did: its writer stopped there, and another device
			// replaced it in turn
			owe(tip.entry.EntryId, tip, rootId, true)
		}
	}
	list := slices.SortedFunc(maps.Values(owed), func(a *recordRedactedOwed, b *recordRedactedOwed) int { return a.erasureId.Cmp(b.erasureId) })
	for _, erasure := range list {
		slices.SortFunc(erasure.entryIds, Id.Cmp)
	}
	return list
}

// One erasure whose newest ERASE says that more of it is to come, as its ERASEs tell it.
type recordOpenErasure struct {
	erasureId Id
	// whose its newest ERASE is: who goes on with it
	eraserId Id
	// the entries its note names, none where it took no entry of the record, and whether a redaction made it
	entryIds  []Id
	redaction bool
	// the keys it took since it was last complete, each with the newest erasure to name it
	keyErasureIds map[RecordSlotKey]Id
}

// Takes one ERASE of the log into what it says of the erasures still open; body is its note, nil for one that names no
// entries of the record.
func (self *recordReadLog) takeErasureWithLock(erasure *RecordStreamErasure, body *protocol.ErasureBody) {
	id, complete, applies := erasure.completionState()
	if !applies {
		return
	}
	if body.GetReason() == recordErasureReasonRedaction {
		self.redactionErasureIds[id] = true
	} else if _, held := self.otherErasureMillis[id]; !held && len(body.GetEntryIds()) != 0 {
		self.otherErasureMillis[id] = erasure.TimeMillis
	}
	for _, key := range erasure.destroyedKeys() {
		for _, open := range self.openErasures {
			if _, took := open.keyErasureIds[*key]; took {
				open.keyErasureIds[*key] = id
			}
		}
	}
	if complete {
		delete(self.openErasures, id)
		return
	}
	open := self.openErasures[id]
	if open == nil {
		open = &recordOpenErasure{erasureId: id, keyErasureIds: map[RecordSlotKey]Id{}}
		self.openErasures[id] = open
	}
	open.eraserId, open.redaction = erasure.EraserSidecarId, self.redactionErasureIds[id]
	if len(open.entryIds) == 0 {
		open.entryIds = recordErasureEntryIds(body)
	}
	for _, key := range erasure.destroyedKeys() {
		open.keyErasureIds[*key] = id
	}
}

// The entries an erasure's body names.
func recordErasureEntryIds(body *protocol.ErasureBody) []Id {
	entryIds := []Id{}
	for _, entryId := range body.GetEntryIds() {
		if len(entryId) == len(Id{}) {
			entryIds = append(entryIds, Id(entryId))
		}
	}
	return entryIds
}

// The erasures of entries of logId, whoever began them and why, that are not complete as this reader last read their
// ERASEs: the keys they name are gone, and the search index may still list what they took. One each of whose keys a complete
// erasure named after it is none: that erasure listed the same entries, and left this one no key to say complete with, as an
// older build's did.
func (self *RecordReader) erasuresOpen(logId Id) []recordOpenErasure {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil
	}
	return log.erasuresOpenWithLock()
}

// erasuresOpen's list.
func (self *recordReadLog) erasuresOpenWithLock() []recordOpenErasure {
	list := []recordOpenErasure{}
	for _, open := range self.openErasures {
		ended := len(open.keyErasureIds) != 0
		for _, newestId := range open.keyErasureIds {
			ended = ended && self.openErasures[newestId] == nil
		}
		if (len(open.entryIds) != 0 || open.redaction) && !ended {
			list = append(list, recordOpenErasure{erasureId: open.erasureId, eraserId: open.eraserId, entryIds: open.entryIds, redaction: open.redaction})
		}
	}
	return list
}

// Whether an erased entry of logId still opens by a copy: one that landed late, until an admin of the log erases it under
// the erasure that named the entry (RecordEraser.eraseLateCopies), or each of an entry that this device's own erasure could
// not take yet. No scan reads such an entry, which is erased here.
func (self *RecordReader) erasedStanding(logId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil || log.payloadReserved {
		return false
	}
	return slices.ContainsFunc(log.ordered, func(entry *RecordReadEntry) bool {
		return log.erasedEntryIds[entry.EntryId] && entry.Header != nil && entry.Kind().Class() != RecordClassLog && log.copyStandsWithLock(entry)
	})
}

// Whether a copy of entry has a key no ERASE read took.
func (self *recordReadLog) copyStandsWithLock(entry *RecordReadEntry) bool {
	return slices.ContainsFunc(entry.Copies, func(entryCopy *RecordEntryCopy) bool {
		return entryCopy.SlotId != (Id{}) && !self.erasedKeys[RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}]
	})
}

// Every redaction's erasure this reader read an ERASE of in logId, by id: the bodies it names went as it was read.
func (self *RecordReader) redactionsTaken(logId Id) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil
	}
	return slices.SortedFunc(maps.Keys(log.redactionErasureIds), Id.Cmp)
}

// The erasures of any reason but a redaction's that began in logId after sinceMillis, by id: a device that last read the
// log before that may hold what they took.
func (self *RecordReader) othersErasedSince(logId Id, sinceMillis int64) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return nil
	}
	ids := []Id{}
	for id, timeMillis := range log.otherErasureMillis {
		if sinceMillis < timeMillis {
			ids = append(ids, id)
		}
	}
	slices.SortFunc(ids, Id.Cmp)
	return ids
}

// Whether this reader read an ERASE in logId of erasureId, one of any reason but a redaction's: the bodies it names went
// as it was read.
func (self *RecordReader) otherErased(logId Id, erasureId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return false
	}
	_, read := log.otherErasureMillis[erasureId]
	return read
}

// keys without those an ERASE of logId took already, as this reader read them.
func (self *RecordReader) keysStanding(logId Id, keys []*RecordSlotKey) []*RecordSlotKey {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return keys
	}
	return slices.DeleteFunc(keys, func(key *RecordSlotKey) bool { return log.erasedKeys[*key] })
}

// When the entry stood for every reader: its writer's time, and no later than evs's for its push, so that a device whose
// clock runs ahead holds up nobody who waits from then on.
func (self *RecordReadEntry) sinceMillis() int64 {
	timeMillis := self.Header.Header.GetTimeMillis()
	if self.PushTimeMillis != 0 {
		return min(timeMillis, self.PushTimeMillis)
	}
	return timeMillis
}

// Whether an ERASE took a key of entry, or an erasure named it.
func (self *recordReadLog) keyGoneWithLock(entry *RecordReadEntry) bool {
	if erased, _ := self.erasedEntryWithLock(entry); erased {
		return true
	}
	return self.erasedCopyWithLock(entry)
}

// One entry of a log as a history rewrite looks for it, told without its body.
type recordRewriteRow struct {
	// the entry, and what holds its body now: itself, or its replacement
	rootId Id
	tipId  Id
	kind   RecordKind
	state  RecordEntryState
	// the entry's own place in its writer's chain
	seq uint64
	// the entry's writer, its run and its writer's time
	writerId   Id
	runId      Id
	timeMillis int64
	// what holds its body now, itself or its replacement: who wrote that, its place in that writer's chain, its writer's
	// time, and evs's time for the earliest push that held it, 0 for none read
	tipWriterId       Id
	tipSeq            uint64
	tipTimeMillis     int64
	tipPushTimeMillis int64
	// what a replacement of it names: what holds its body, and the entry itself where that is a replacement already
	original *protocol.ContentRef
	first    *protocol.ContentRef
	// when the replacement was written, 0 for none, and whether encrypted reasoning went from the entry
	redactedMillis   int64
	reasoningDropped bool
}

// Every entry of logId whose body a redaction may have to rewrite, in read order: one that stands, or that a replacement
// stands for. The redaction's own kinds, a fork's later branch and what is erased for good are left out.
func (self *RecordReader) rewriteRows(logId Id) []*recordRewriteRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil || log.payloadReserved {
		return nil
	}
	rows := []*recordRewriteRow{}
	for _, entry := range log.ordered {
		if entry.Header == nil || entry.Header.Header == nil || entry.Kind().privateRedaction() ||
			entry.State.KeyGone() && entry.State != RecordEntryRedacted || entry.State == RecordEntryForked ||
			entry.State == RecordEntryLost || entry.State == RecordEntryDropped {
			continue
		}
		header := entry.Header.Header
		sourceLogId, merged := entry.SourceLogId()
		whole := &protocol.ContentRef{RepoId: sourceLogId.Bytes(), ObjectId: entry.EntryId.Bytes(), Commitment: bytes.Clone(header.GetBodyCommitment())}
		row := &recordRewriteRow{
			rootId: entry.EntryId, tipId: entry.EntryId, kind: entry.Kind(), state: entry.State, seq: header.GetSeq(),
			writerId: recordIdOf(header.GetWriterSidecarId()), timeMillis: header.GetTimeMillis(), original: whole,
			tipWriterId: recordIdOf(header.GetWriterSidecarId()), tipSeq: header.GetSeq(), tipTimeMillis: header.GetTimeMillis(),
			tipPushTimeMillis: entry.PushTimeMillis,
		}
		if merged {
			// another log's chain
			row.tipSeq = 0
		}
		if runId, err := IdFromBytes(header.GetRunId()); err == nil {
			row.runId = runId
		}
		if redacted := entry.Redacted; redacted != nil {
			row.tipId, row.redactedMillis, row.first = redacted.EntryId, redacted.TimeMillis, whole
			row.reasoningDropped = redacted.ReasoningDropped
			row.original = &protocol.ContentRef{RepoId: logId.Bytes(), ObjectId: redacted.EntryId.Bytes(), Commitment: bytes.Clone(redacted.commitment)}
			row.tipWriterId, row.tipSeq, row.tipTimeMillis, row.tipPushTimeMillis = redacted.WriterSidecarId, 0, redacted.TimeMillis, 0
			if tip := log.entryIds[redacted.EntryId]; tip != nil {
				if _, merged := tip.SourceLogId(); !merged {
					row.tipSeq = tip.Header.Header.GetSeq()
				}
				row.tipPushTimeMillis = tip.PushTimeMillis
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// Whether logId may still take a further piece of a session's part, the last of which it holds is the entry pieceId: a
// piece follows the one before it, and the part's node follows them all. So none comes once the writer's chain holds a
// later node of the run, once the writer is gone or its chain was another log's, or where the writer wrote on and the piece
// is older than untilMillis: a device that stopped between two pieces writes the part again from the first.
func (self *RecordReader) partMayGrow(auth RecordAuthView, logId Id, pieceId Id, untilMillis int64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil {
		return false
	}
	at := slices.IndexFunc(log.ordered, func(entry *RecordReadEntry) bool { return entry.EntryId == pieceId })
	if at < 0 {
		return false
	}
	piece := log.ordered[at].Header.Header
	if _, merged := log.ordered[at].SourceLogId(); merged || recordWriterGone(auth, recordIdOf(piece.GetWriterSidecarId())) {
		return false
	}
	wroteOn := false
	for _, entry := range log.ordered {
		if entry.Header == nil || entry.Header.Header == nil || entry.State == RecordEntryForked {
			continue
		}
		header := entry.Header.Header
		if _, merged := entry.SourceLogId(); merged || !bytes.Equal(header.GetWriterSidecarId(), piece.GetWriterSidecarId()) || header.GetSeq() <= piece.GetSeq() {
			continue
		}
		if entry.Kind() == RecordKindSessionEntry && bytes.Equal(header.GetRunId(), piece.GetRunId()) {
			return false
		}
		wroteOn = true
	}
	return !wroteOn || untilMillis <= piece.GetTimeMillis()
}

// Shows visit the body, as it is shown now, of each entry of logId that wants names: those this reader holds, in read
// order and at most pageCount copied at once, then those filed apart, fetched and not kept. visit gets nil for a body
// that cannot be read. It must neither sync nor fetch this log.
func (self *RecordReader) visitBodies(ctx context.Context, logId Id, pageCount int, wants map[Id]bool, visit func(entryId Id, body []byte) error) error {
	if len(wants) == 0 {
		return nil
	}
	if err := self.visitHeldBodies(ctx, logId, pageCount, wants, visit); err != nil {
		return err
	}
	_, err := self.fetchBodies(ctx, logId, recordBodySelection{
		selects: func(entry *RecordReadEntry) bool { return wants[entry.EntryId] },
		visit: func(entry *RecordReadEntry) error {
			if entry.BodyInvalid || entry.BodyGeneric {
				return visit(entry.EntryId, nil)
			}
			return visit(entry.EntryId, entry.BodyBytes())
		},
	})
	return err
}

// visitBodies over the bodies this reader holds alone. visit gets nil for one filed apart as well.
func (self *RecordReader) visitHeldBodies(ctx context.Context, logId Id, pageCount int, wants map[Id]bool, visit func(entryId Id, body []byte) error) error {
	for from := 0; ; {
		held, next, ok := func() ([]*RecordReadEntry, int, bool) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			log := self.logs[logId]
			if log == nil {
				return nil, 0, false
			}
			held := []*RecordReadEntry{}
			at := from
			for ; at < len(log.ordered) && len(held) < pageCount; at += 1 {
				entry := log.ordered[at]
				if wants[entry.EntryId] && (entry.State == RecordEntryLive || entry.State == RecordEntryArchived || entry.State == RecordEntryRedacted) {
					held = append(held, entry.clone())
				}
			}
			return held, at, at < len(log.ordered)
		}()
		for _, entry := range held {
			if err := ctx.Err(); err != nil {
				return err
			}
			body := []byte(nil)
			if !entry.BodyInvalid && !entry.BodyGeneric {
				body = entry.BodyBytes()
				if body == nil && entry.Redacted != nil {
					body = entry.Redacted.Body
				}
			}
			if err := visit(entry.EntryId, body); err != nil {
				return err
			}
		}
		if !ok {
			return nil
		}
		from = next
	}
}

// The first entries of logId that a replacement stands for and whose shown body holds marker, by marker, and whether
// each redacted node and piece of a session still says what the nodes that name it say.
type recordRedactedMarks struct {
	marked map[string]map[Id]bool
	// each rewritten node's item hash, by node id
	nodes map[Id][]byte
	// each rewritten piece of a session's part, by its entry id
	pieces map[Id]*recordRedactedPiece
}

// One rewritten piece: the hash of the part it is of now, and its own size.
type recordRedactedPiece struct {
	partSha256 []byte
	size       uint64
}

// What logId's shown replacements hold of markers, and of its sessions' shape (recordRedactedMarks), at most pageCount
// of them copied at once.
func (self *RecordReader) redactedMarks(logId Id, pageCount int, markers []string) *recordRedactedMarks {
	marks := &recordRedactedMarks{marked: map[string]map[Id]bool{}, nodes: map[Id][]byte{}, pieces: map[Id]*recordRedactedPiece{}}
	for _, marker := range markers {
		marks.marked[marker] = map[Id]bool{}
	}
	wants := map[Id]bool{}
	kinds := map[Id]RecordKind{}
	for _, row := range self.rewriteRows(logId) {
		if row.state == RecordEntryRedacted {
			wants[row.rootId], kinds[row.rootId] = true, row.kind
		}
	}
	from := 0
	for from >= 0 && len(wants) != 0 {
		var held []*RecordReadEntry
		held, from = func() ([]*RecordReadEntry, int) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			log := self.logs[logId]
			if log == nil {
				return nil, -1
			}
			held := []*RecordReadEntry{}
			for at := from; at < len(log.ordered); at += 1 {
				if entry := log.ordered[at]; wants[entry.EntryId] && entry.State == RecordEntryRedacted {
					held = append(held, entry.clone())
					if len(held) == pageCount {
						return held, at + 1
					}
				}
			}
			return held, -1
		}()
		for _, entry := range held {
			body := entry.BodyBytes()
			if body == nil {
				body = entry.Redacted.Body
			}
			for _, marker := range markers {
				if bytes.Contains(body, []byte(marker)) {
					marks.marked[marker][entry.EntryId] = true
				}
			}
			switch kinds[entry.EntryId] {
			case RecordKindSessionEntry:
				node := &protocol.SessionEntryBody{}
				if proto.Unmarshal(body, node) == nil {
					marks.nodes[recordIdOf(node.GetNodeId())] = node.GetItemSha256()
				}
			case RecordKindSessionBlob:
				piece := &protocol.SessionBlobBody{}
				if proto.Unmarshal(body, piece) == nil {
					marks.pieces[entry.EntryId] = &recordRedactedPiece{partSha256: piece.GetPartSha256(), size: uint64(len(piece.GetContent()))}
				}
			}
		}
	}
	return marks
}
