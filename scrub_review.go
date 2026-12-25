//go:build !ios_extension

// QD-2051. The record writer tends one bounded page per pass. No device
// reads another holder's log or adopts a Team member's private decisions.
package sidecar

import (
	"bytes"
	"context"
	"errors"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A cursor belongs to one unchanged, complete, already verified reader.
// It contains no open bodies and is never used as a holder confirmation.
type scrubReviewPage struct {
	log      *recordReadLog
	revision uint64
	count    int
	from     int
}

// One entry of a page, a copy of its own, and where the cursor stands once it is done.
type scrubReviewRow struct {
	entry *RecordReadEntry
	next  int
}

// A Team notice waiting for an authenticated route. Keep it in memory
// with the verified reader only. No value, HMAC, path, label or free text.
type scrubTeamFlag struct {
	entry     Id
	field     string
	recipient Id
}

// Owned by the serial record loop. A revision or grant change restarts
// the pass, and first sightings are idempotent under the sealed list's key.
type scrubRuleReview struct {
	owner    *Sidecar
	record   *SidecarRecord
	list     *RedactionList
	pin      *bridge.AuthPin
	vault    scrubReviewPage
	team     scrubReviewPage
	decision uint64
	flags    map[scrubTeamFlag]bool
	// What the rescan has looked through, by the entry that holds each body now, so a view that changed has only what is
	// new in it read again.
	scanned map[Id]bool
	// Whether the rescan met an entry of the view whose body is not here yet, or cannot be read by this release.
	waits bool
}

// An ordinary enrolled reader wakes its writer after a pinned read. The
// hook never opens a view or starts another sync. An unchanged sync sends
// no wake, so a write pass cannot keep waking itself, unless a pass met
// that sync under way and stopped for it.
func (self *SidecarRecord) wakeHistory() func(context.Context, Id) {
	woken := map[Id]uint64{}
	return func(ctx context.Context, repo Id) {
		if ctx.Err() != nil {
			return
		}
		writer, reader := self.writer, self.reader
		auth := writer.auth()
		vault, own := recordProgramVault(auth, writer.sidecarId)
		team, _ := recordTeamLogs(auth)
		if !own || repo != vault && (team == nil || repo != *team) {
			return
		}
		reader.stateLock.Lock()
		defer reader.stateLock.Unlock()
		log := reader.logs[repo]
		if log == nil || !log.complete {
			return
		}
		if revision, seen := woken[repo]; seen && revision == log.searchRevision && !log.reviewStopped {
			return
		}
		log.reviewStopped = false
		woken[repo] = log.searchRevision
		writer.signal()
	}
}

// A locked list or superseded view waits for the next pass, and a rescan
// stays pending while a body is missing. Do not start a sync or hold the
// reader lock during inspection.
func (self *scrubRuleReview) step(ctx context.Context) {
	list := self.owner.historyList()
	writer := self.record.writer
	auth := writer.auth()
	member, admitted := auth.Member(writer.sidecarId)
	vault, ok := recordProgramVault(auth, writer.sidecarId)
	pin := auth.Pin()
	if ctx.Err() != nil || list == nil || pin == nil || !admitted || !ok || !auth.Reads(vault, writer.sidecarId) {
		self.flags = nil
		return
	}
	if self.list != list || !proto.Equal(self.pin, pin) {
		*self = scrubRuleReview{owner: self.owner, record: self.record, list: list, pin: proto.Clone(pin).(*bridge.AuthPin)}
	}
	current := func(repo Id) bool {
		if ctx.Err() != nil {
			return false
		}
		records := &self.owner.records
		records.stateLock.Lock()
		same := records.record == self.record && records.redactions == list
		records.stateLock.Unlock()
		if !same {
			return false
		}
		now := writer.auth()
		who, active := now.Member(writer.sidecarId)
		own, eligible := recordProgramVault(now, writer.sidecarId)
		return active && who == member && eligible && own == vault && proto.Equal(now.Pin(), self.pin) &&
			now.Reads(vault, writer.sidecarId) && now.Reads(repo, writer.sidecarId)
	}
	if !current(vault) {
		self.flags = nil
		return
	}
	list.stateLock.Lock()
	list.historyWake = writer.wake
	if list.loadWithLock() != nil {
		list.stateLock.Unlock()
		return
	}
	pending := list.file.RulesVersion < ScrubRulesVersion
	list.stateLock.Unlock()
	if pending && !self.rescan(ctx, vault, current) {
		return
	}
	list.stateLock.Lock()
	revision, redacted := list.historyRevision, list.historyRedacted
	list.stateLock.Unlock()
	team, _ := recordTeamLogs(auth)
	config, verified := auth.(*configRecordAuth)
	if team == nil || !redacted || !verified || !current(*team) {
		self.flags = nil
		list.stateLock.Lock()
		list.teamDeliveryPending = false
		list.stateLock.Unlock()
		return
	}
	if self.decision != revision || self.flags == nil {
		self.team = scrubReviewPage{}
		self.flags = map[scrubTeamFlag]bool{}
		self.decision = revision
	}
	self.teamPage(ctx, *team, member, config, current)
}

// Capture a stable page from resident bodies. A changed view resets the
// cursor and discards its private projection before returning any row.
// The page goes on past each entry passes answers true for, none where it
// is nil: it is not copied and takes no place, so a view that changed
// costs one look at what was read before.
func (self *scrubReviewPage) page(reader *RecordReader, repo Id, limit int, passes func(entry *RecordReadEntry) bool) ([]scrubReviewRow, bool, bool) {
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	log := reader.logs[repo]
	if log == nil {
		return nil, false, false
	}
	if !log.complete {
		log.reviewStopped = true
		return nil, false, false
	}
	changed := self.log != log || self.revision != log.searchRevision || self.count != len(log.ordered)
	if changed {
		*self = scrubReviewPage{log: log, revision: log.searchRevision, count: len(log.ordered)}
	}
	// Bound resident copies by the existing reader budget as well as the
	// page length. A lease-owned blob or oversized body remains pending.
	settings := reader.settings
	if settings == nil {
		settings = defaultSidecarRecordSettings()
	}
	left := int64(settings.ReadBodyByteCount)
	rows := []scrubReviewRow{}
	for i := self.from; i < self.count && len(rows) < limit; i += 1 {
		entry := log.ordered[i]
		if entry == nil {
			return nil, false, changed
		}
		if passes != nil && passes(entry) {
			if len(rows) == 0 {
				self.from = i + 1
			}
			continue
		}
		if int64(len(entry.wordedBody())) > left {
			if len(rows) == 0 {
				return nil, false, changed
			}
			break
		}
		left -= int64(len(entry.wordedBody()))
		row := &RecordReadEntry{
			LogId: entry.LogId, EntryId: entry.EntryId, Header: entry.Header, State: entry.State,
			Body: bytes.Clone(entry.Body), BodyBlob: entry.BodyBlob, BodyGeneric: entry.BodyGeneric, BodyInvalid: entry.BodyInvalid,
		}
		if entry.Redacted != nil {
			redacted := *entry.Redacted
			redacted.Body = bytes.Clone(redacted.Body)
			row.Redacted = &redacted
		}
		rows = append(rows, scrubReviewRow{entry: row, next: i + 1})
	}
	return rows, true, changed
}

// Do not advance a version over a changed reader.
func (self *scrubReviewPage) current(reader *RecordReader, repo Id) bool {
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	log := reader.logs[repo]
	if log == nil || log != self.log {
		return false
	}
	if !log.complete {
		log.reviewStopped = true
		return false
	}
	return log.searchRevision == self.revision && len(log.ordered) == self.count
}

// Whether no device will ever read words of entry: they are erased, their writer never sent them, no one shows them, or
// they did not open. An entry of a later release's form was sealed by that release, under its own rules.
func scrubNeverRead(entry *RecordReadEntry) bool {
	switch {
	case entry.State.KeyGone():
		return entry.Redacted == nil
	case entry.State == RecordEntryForked, entry.State == RecordEntryLost, entry.State == RecordEntryDropped:
		return true
	case entry.State.BodyAway():
		return false
	}
	return entry.BodyInvalid || entry.BodyGeneric
}

// Inspect only complete, readable openings in this authorized held log.
func scrubInspectEntry(repo Id, entry *RecordReadEntry, inspect func(string, []byte) error) error {
	if entry.LogId != repo || entry.EntryId == (Id{}) || entry.Header == nil || entry.Header.Header == nil {
		return errScrubHistoryUnreadable
	}
	if scrubNeverRead(entry) || entry.Kind().privateRedaction() {
		// a decision and a confirmation hold no captured text, and a replacement is read as the entry it stands for
		return nil
	}
	body := entry.wordedBody()
	if body == nil {
		// one too large to hold is read whole here, as a rewrite reads it
		body = entry.BodyBytes()
	}
	// an archived entry keeps its words, which a person may still open
	if !entry.State.worded() && entry.State != RecordEntryArchived || body == nil {
		return errScrubHistoryUnreadable
	}
	_, _, err := (scrubHistory{inspect: inspect, preview: true}).projectHistoryFields(entry.Kind(), body)
	return err
}

// The entry that holds entry's words now: itself, or the replacement a redaction wrote.
func scrubHolds(entry *RecordReadEntry) Id {
	if entry.Redacted != nil {
		return entry.Redacted.EntryId
	}
	return entry.EntryId
}

// Looks through one page of what this device holds with the new rules, and ends the rescan once nothing of the view is
// left to read. An entry whose words are not here, as a run's are until it is opened (QD-2051), keeps the rescan pending
// and holds up no other: what stands after it is looked through all the same. Answers whether everything here has been,
// while the rescan waits for the rest.
//
// The same stored HMAC identifies a match after an interrupted scan or a
// restart. Existing decisions and user-entered names are never overwritten.
func (self *scrubRuleReview) rescan(ctx context.Context, vault Id, current func(Id) bool) bool {
	list := self.list
	reader := self.record.reader
	// every entry that lands changes the view, and a rescan can wait for as long as a run stays unopened: what was read
	// before, what no one reads and what is not here are passed over where they stand, and so is a replacement, which is
	// read as the entry it stands for
	away := false
	rows, ready, changed := self.vault.page(reader, vault, list.settings.HistoryPageCount, func(entry *RecordReadEntry) bool {
		switch {
		case scrubNeverRead(entry), entry.Header != nil && entry.Kind().privateRedaction():
			return true
		case entry.State.BodyAway():
			away = true
			return true
		}
		return self.scanned[scrubHolds(entry)]
	})
	self.waits = self.waits && !changed || away
	if !ready {
		return false
	}
	for _, row := range rows {
		entry := row.entry
		if ctx.Err() != nil || !current(vault) || !self.vault.current(reader, vault) {
			return false
		}
		var matches []scrubCandidate
		err := scrubInspectEntry(vault, entry, func(_ string, text []byte) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			matches = append(matches, scrubFindCandidates(text, false, list.settings, nil)...)
			return nil
		})
		if ctx.Err() != nil || !current(vault) || !self.vault.current(reader, vault) {
			return false
		}
		if err != nil {
			self.waits = true
			self.vault.from = row.next
			continue
		}
		where := &RedactWhere{Place: entry.Kind().String()}
		if run, err := IdFromBytes(entry.Header.Header.GetRunId()); err == nil && run != (Id{}) {
			where.RunId = &run
		}
		if !list.reviewMatches(where, matches) {
			return false
		}
		if self.scanned == nil {
			self.scanned = map[Id]bool{}
		}
		self.scanned[scrubHolds(entry)] = true
		self.vault.from = row.next
	}
	if self.vault.from < self.vault.count {
		self.record.writer.signal()
		return false
	}
	if !current(vault) || !self.vault.current(reader, vault) {
		return false
	}
	if self.waits {
		return true
	}
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	previous := list.file.RulesVersion
	list.file.RulesVersion = ScrubRulesVersion
	list.dirty = true
	if err := list.flushWithLock(); err != nil {
		list.file.RulesVersion = previous
		return false
	}
	list.historyRevision++
	self.vault, self.scanned = scrubReviewPage{}, nil
	return false
}

// Retain only a new match's permitted metadata. No stale surrounding text
// from an earlier record, and no synthetic destination or model exposure.
func (self *RedactionList) reviewMatches(where *RedactWhere, matches []scrubCandidate) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.clock.Now()
	for _, candidate := range matches {
		if candidate.class == ScrubClassPii || len(candidate.value) == 0 {
			continue
		}
		candidate.surroundings = ""
		_, _, entry := self.considerWithLock(&candidate, where, false, now)
		if entry == nil {
			return false
		}
		if !entry.InHistory && (candidate.class == ScrubClassAlways || entry.State == RedactionStateRedact) {
			entry.InHistory = true
			self.historyRedacted = true
			self.dirty = true
		}
		if entry.State == RedactionStateRedact && entry.HistoryMs == 0 {
			entry.HistoryMs = now.UnixMilli()
			self.dirty = true
		}
		if candidate.class == ScrubClassAlways && entry.State != RedactionStateRedact && !self.file.MandatoryHistory {
			self.file.MandatoryHistory = true
			self.historyRedacted = true
			self.historyRevision++
			self.dirty = true
		}
	}
	return self.flushWithLock() == nil
}

// A field in the Team log can be flagged to the current admins and to
// another author. Never infer a recipient from words inside an entry.
func (self *RedactionList) prepareTeamFlags(repo, member, author Id, state *ConfigState, entry *RecordReadEntry) (map[scrubTeamFlag]bool, error) {
	if state.Member(member) == nil || state.Member(author) == nil {
		return nil, ErrRecordNotReader
	}
	recipients := []Id{}
	for _, id := range state.MemberIds() {
		if configAdminSignerRole(state.Member(id).GetRole()) || (id == author && author != member) {
			recipients = append(recipients, id)
		}
	}
	if len(recipients) == 0 {
		return nil, ErrRecordNotReader
	}
	flags := map[scrubTeamFlag]bool{}
	projection := scrubHistory{RedactionList: self}
	err := scrubInspectEntry(repo, entry, func(field string, text []byte) error {
		_, n, err := projection.projectHistory(text)
		if err != nil || n == 0 {
			return err
		}
		for _, recipient := range recipients {
			if len(flags) >= self.settings.ListEntryCount {
				return ErrRedactionListUnavailable
			}
			flags[scrubTeamFlag{entry: entry.EntryId, field: field, recipient: recipient}] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return flags, nil
}

// Work only over the current, held Team reader. On an erasure its
// revision changes, so any affected notices disappear on the next pass.
func (self *scrubRuleReview) teamPage(ctx context.Context, repo, member Id, auth *configRecordAuth, current func(Id) bool) {
	reader, list := self.record.reader, self.list
	rows, ready, changed := self.team.page(reader, repo, list.settings.HistoryPageCount, nil)
	if !ready {
		self.flags = nil
		return
	}
	if changed {
		self.flags = map[scrubTeamFlag]bool{}
	}
	for _, row := range rows {
		entry := row.entry
		if ctx.Err() != nil || !current(repo) || !self.team.current(reader, repo) {
			self.flags = nil
			return
		}
		if !entry.State.KeyGone() || entry.Redacted != nil {
			if entry.Header == nil || entry.Header.Header == nil {
				return
			}
			writer, err := IdFromBytes(entry.Header.Header.GetWriterSidecarId())
			if err != nil {
				return
			}
			author, ok := auth.Member(writer)
			if !ok || auth.state.Member(author) == nil {
				// its author left the Team, so only the admins are to be told
				author = member
			}
			flags, err := list.prepareTeamFlags(repo, member, author, auth.state, entry)
			if errors.Is(err, errScrubHistoryUnreadable) {
				// words that are not here say nothing yet, and hold up no other entry
				self.team.from = row.next
				continue
			}
			if err != nil || len(flags) > list.settings.ListEntryCount-len(self.flags) {
				return
			}
			for flag := range flags {
				self.flags[flag] = true
			}
		}
		self.team.from = row.next
	}
	if !current(repo) || !self.team.current(reader, repo) {
		self.flags = nil
		return
	}
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if self.decision != list.historyRevision {
		self.flags = nil
		return
	}
	if self.team.from < self.team.count {
		self.record.writer.signal()
	}
	if len(self.flags) != 0 || self.team.from == self.team.count {
		list.teamDeliveryPending = len(self.flags) != 0
	}
}
