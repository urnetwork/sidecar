// What an ERASE this device can't judge does to a log here (evs_erase_judged.go; RECORD.md section 5.5's hidden row). It
// may be the person's own, signed on a device since removed, or that device's key in other hands, and nothing tells the
// two apart. So it hides, and no device goes on from there: the entries it names keep their keys and files, a copy of
// one that is still a deposit is taken in, and no late pass, take-over, base, merge or index build counts it erased.
//
//	hidden   an entry that holds text, whose key it names or whose id its note names, reads hidden: its header stands
//	         and its body is held back from every reader, search and agent
//	kept     an entry something acts on (an approval, a schedule, a policy, an accounting row) reads as it did: to hide
//	         one could start what it stopped, and nobody deletes one to stop it
//	erased   an entry whose key is gone reads erased, whatever named it; and an ERASE that counts, or the person's own
//	         erasure of a hidden entry, erases it as any other
//	listed   HiddenCounts names each such eraser once, with what it hides
//	answered a person's "Show them again" (record_hidden_answer.go) has a named eraser's hide a named entry no more
//
// An erasure entry of a writer removed as compromised hides in the same way: its pin is the writer's to pick.
// A log read into reserved storage (record_payload_generation.go) drops the text of a hidden entry as of an erased one.
// Every leg.

package sidecar

import (
	"context"
	"maps"
	"slices"
)

// What a sync does with a person's answers (record_hidden_answer.go): applies one, and then reads again the bodies that
// the answers show. Nil on the ios_extension legs, where none counts.
var (
	recordApplyShownAgain func(reader *RecordReader, log *recordReadLog, answer *RecordReadEntry)
	recordReadShownAgain  func(reader *RecordReader, ctx context.Context, streams RecordStreams, log *recordReadLog) error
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

// Whether an ERASE that nobody can vouch for hides an entry of the kind: one that holds text. A kind this build does
// not know is shown generically, so it is text here.
func (self RecordKind) hides() bool {
	switch self {
	case RecordKindContext, RecordKindChange, RecordKindSupportMessage:
		return true
	}
	if _, ok := recordKindRows[self]; !ok {
		return true
	}
	switch self.Class() {
	case RecordClassCapture, RecordClassBulk, RecordClassCoordination:
		return true
	}
	return false
}

// Whether the entry's text is not to be shown: its key is gone, or an ERASE nobody can vouch for hides it.
func (self RecordEntryState) TextGone() bool {
	return self.KeyGone() || self == RecordEntryHidden
}

// What the ERASEs a device can't vouch for name in one log, each with its erasers in the order read, and what a person
// answered to them.
type recordHidden struct {
	keyErasers     map[RecordSlotKey][]Id
	entryIdErasers map[Id][]Id
	// a person's answers (record_hidden_answer.go), which outlast what was read of the log: they hold whichever of the
	// two is read first
	shown map[recordShownText]bool
	// the entries an answer shows whose bodies were dropped as they were hidden, for this sync to read again
	again []*RecordReadEntry
}

// The log's, made at its first use.
func (self *recordReadLog) hiddenWithLock() *recordHidden {
	if self.hidden == nil {
		self.hidden = &recordHidden{keyErasers: map[RecordSlotKey][]Id{}, entryIdErasers: map[Id][]Id{}, shown: map[recordShownText]bool{}}
	}
	return self.hidden
}

// Takes what an ERASE by eraserId names.
func (self *recordReadLog) hideNamedWithLock(eraserId Id, keys []*RecordSlotKey, entryIds [][]byte) {
	hidden := self.hiddenWithLock()
	for _, key := range keys {
		if !slices.Contains(hidden.keyErasers[*key], eraserId) {
			hidden.keyErasers[*key] = append(hidden.keyErasers[*key], eraserId)
		}
	}
	for _, entryId := range entryIds {
		if len(entryId) == len(Id{}) && !slices.Contains(hidden.entryIdErasers[Id(entryId)], eraserId) {
			hidden.entryIdErasers[Id(entryId)] = append(hidden.entryIdErasers[Id(entryId)], eraserId)
		}
	}
}

// The first eraser of an ERASE that names entry, by its id or by a copy's key, whom no person answered for it.
func (self *recordHidden) eraserOf(entry *RecordReadEntry) (Id, bool) {
	unanswered := func(eraserIds []Id) (Id, bool) {
		for _, eraserId := range eraserIds {
			if !self.shown[recordShownText{eraserId: eraserId, entryId: entry.EntryId}] {
				return eraserId, true
			}
		}
		return Id{}, false
	}
	if eraserId, ok := unanswered(self.entryIdErasers[entry.EntryId]); ok {
		return eraserId, true
	}
	for _, entryCopy := range entry.Copies {
		if eraserId, ok := unanswered(self.keyErasers[RecordSlotKey{SlotId: entryCopy.SlotId, KeyIndex: entryCopy.KeyIndex}]); ok {
			return eraserId, true
		}
	}
	return Id{}, false
}

// Whether such an ERASE hides a deposit's entry once an ingester takes it in: by its id, since its key there is another.
func (self *recordHidden) hidesDeposited(header *StoredRecordHeader) bool {
	if self == nil || !header.Kind().hides() {
		return false
	}
	_, hides := self.eraserOf(&RecordReadEntry{EntryId: recordIdOf(header.Header.GetEntryId())})
	return hides
}

// Hides entry where such an ERASE names it, and says whether it changed. An entry whose key is gone, or whose place a
// checkpoint alone holds, stays as it is.
func (self *recordReadLog) hideWithLock(entry *RecordReadEntry) bool {
	if self.hidden == nil || entry.State.TextGone() || entry.State == RecordEntryLost || !entry.Kind().hides() {
		return false
	}
	eraserId, named := self.hidden.eraserOf(entry)
	if !named {
		return false
	}
	before := entry.State
	recordEraseEntryWithLock(entry)
	if self.withdrawWithLock == nil {
		entry.State = RecordEntryHidden
	}
	entry.HiddenBy, entry.hiddenState = eraserId, before
	return true
}

// What the ERASEs of one device, none of which this device can vouch for, hide in a log.
type RecordHiddenCount struct {
	EraserSidecarId Id
	// The entries hidden, whose keys stand.
	EntryIds []Id
	// The entries they name that are shown all the same, since something acts on them.
	ShownEntryIds []Id
}

// Who hides what in logId, by eraser in id order, empty where nobody does: the person may erase the entries, which is
// an erasure of this device's own, or be shown them.
func (self *RecordReader) HiddenCounts(logId Id) []*RecordHiddenCount {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	log := self.logs[logId]
	if log == nil || log.hidden == nil {
		return nil
	}
	eraserIdCounts := map[Id]*RecordHiddenCount{}
	for _, entry := range log.shownWithLock() {
		eraserId, hides := entry.HiddenBy, entry.HiddenBy != (Id{})
		if !hides {
			named := false
			if eraserId, named = log.hidden.eraserOf(entry); !named || entry.State.KeyGone() || entry.State == RecordEntryLost {
				continue
			}
		}
		count := eraserIdCounts[eraserId]
		if count == nil {
			count = &RecordHiddenCount{EraserSidecarId: eraserId}
			eraserIdCounts[eraserId] = count
		}
		if hides {
			count.EntryIds = append(count.EntryIds, entry.EntryId)
		} else {
			count.ShownEntryIds = append(count.ShownEntryIds, entry.EntryId)
		}
	}
	return slices.SortedFunc(maps.Values(eraserIdCounts), func(a *RecordHiddenCount, b *RecordHiddenCount) int {
		return a.EraserSidecarId.Cmp(b.EraserSidecarId)
	})
}

// Whether an erasure entry only hides what it names: its writer was removed as compromised. A merged one was judged in its
// source log.
func (self *RecordReader) erasureHides(erasure *RecordReadEntry) bool {
	auth := self.auth()
	if _, merged := erasure.SourceLogId(); merged || auth == nil {
		return false
	}
	_, compromised := auth.CompromisedSince(recordIdOf(erasure.Header.Header.GetWriterSidecarId()))
	return compromised
}

// The ERASEs among erasures that count in full: what a device may go on from with its own signature.
func recordErasuresJudged(erasures []*RecordStreamErasure) []*RecordStreamErasure {
	return slices.DeleteFunc(slices.Clone(erasures), func(erasure *RecordStreamErasure) bool { return erasure.Unchecked })
}
