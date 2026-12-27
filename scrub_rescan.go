//go:build !ios_extension && !sidecar_http

// The rest of a rescan (DESIGN-COMPUTE §37.5's versions row, §37.9; QD-2051; INTEGRATION.md SCRUB-13): after an update
// brought new rules, each device looks through the history it holds (scrub_review.go). Most devices hold little: a run's
// words are fetched as a person opens it. What the rules find is in the list all of a person's devices share, so one
// device has to look through the whole, and the others take its word.
//
//	most       a device that holds all of the history ends its rescan by itself and says so in the vault: with which
//	           rules, and up to when it had read the vault. So the holder with the most history elects itself
//	turns      where none has said so for RewriteTakeoverTimeout, the devices that may rewrite the vault take turns in the
//	           order of their ids, one more such wait apart, and any other device after them. The one whose turn it is
//	           fetches the words it does not hold, a batch at a time, looks through them and keeps none. A restart
//	           waits and fetches anew
//	word       taken from a device that could rewrite the vault when it wrote it, as a sweep is, with rules no older than
//	           this device's, for what was pushed RewriteScanOverlapTimeout before the time it names. What was pushed
//	           later is this device's own to read
//	shared     said once the vault holds every decision of this device's list, by a pass that began after the rescan ended,
//	           and taken while the list holds every one of the vault's: a word without the decisions that came of it would
//	           leave a value unasked

package sidecar

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Takes the other devices' words on the vault's history, says this device's own, and fetches what no device looked
// through once it is this one's turn. looked says that this device's rescan had ended before the pass published the list.
// With stepLock held.
func (self *scrubShare) rescan(ctx context.Context, list *RedactionList, vault Id, looked bool) error {
	writer := self.record.writer
	id := writer.sidecarId
	holders, ok := self.holders(writer.auth(), vault)
	at := slices.IndexFunc(holders, func(holder scrubHolder) bool { return holder.id == id })
	if !ok || at < 0 {
		return nil
	}
	readMillis := int64(0)
	for holderId, word := range self.confirms.rescans {
		if holderId != id && ScrubRulesVersion <= word.rulesVersion {
			readMillis = max(readMillis, word.readMillis)
		}
	}
	pending, ownMillis, err := list.coverRescan(vault, readMillis)
	if err != nil {
		return err
	}
	if pending {
		return self.rescanRest(ctx, list, vault, holders)
	}
	self.rescanSince, self.rescanUnread = time.Time{}, nil
	if !looked || !holders[at].admin || ownMillis <= readMillis || len(holders) < 2 || len(self.pending) != 0 ||
		ScrubRulesVersion <= max(self.rescanSaid, self.confirms.rescans[id].rulesVersion) {
		// nobody would take it, another said as much, or the vault has still to show what came of it
		return nil
	}
	return self.say(ctx, vault, &protocol.RedactionConfirmBody{RulesVersion: uint32(ScrubRulesVersion), RulesReadMs: ownMillis}, func() {
		self.rescanSaid = ScrubRulesVersion
	})
}

// rescan's turn: a batch of what is left to fetch, and another pass at once until nothing is.
func (self *scrubShare) rescanRest(ctx context.Context, list *RedactionList, vault Id, holders []scrubHolder) error {
	reader, settings := self.record.reader, list.Settings()
	rows, wants := map[Id]*recordRewriteRow{}, map[Id]bool{}
	for _, row := range list.rescanLeft(reader.rewriteRows(vault)) {
		if len(rows) == settings.RewriteBatchCount {
			break
		}
		if !self.rescanUnread[row.rootId] {
			rows[row.rootId], wants[row.rootId] = row, true
		}
	}
	if len(rows) == 0 {
		// what is here is the review's, and what no device sent yet is nobody's
		self.rescanSince = time.Time{}
		list.endRescanned()
		return nil
	}
	now := self.record.writer.clock.Now()
	if self.rescanSince.IsZero() || now.Before(self.rescanSince) {
		self.rescanSince = now
	}
	turn, admin := scrubRewriteTurn(holders, self.record.writer.sidecarId, Id{}, settings.RewriteTakeoverTimeout)
	if !admin {
		turn = 0
		for _, holder := range holders {
			if holder.admin {
				turn += settings.RewriteTakeoverTimeout
			}
		}
	}
	if now.Before(self.rescanSince.Add(turn + settings.RewriteTakeoverTimeout)) {
		return nil
	}
	read := []Id{}
	err := reader.visitBodies(ctx, vault, settings.RewriteBodyCount, wants, func(entryId Id, body []byte) error {
		row := rows[entryId]
		if body != nil {
			matches, err := scrubRescanMatches(ctx, row.kind, body, settings)
			if errors.Is(err, errScrubHistoryUnreadable) {
				// a later release reads it, and the rescan stays pending for it
				if self.rescanUnread == nil {
					self.rescanUnread = map[Id]bool{}
				}
				self.rescanUnread[entryId] = true
				return nil
			}
			if err != nil {
				return err
			}
			where := &RedactWhere{Place: row.kind.String()}
			if row.runId != (Id{}) {
				where.RunId = &row.runId
			}
			if !list.reviewBody(row.kind, where, body, matches) {
				return ErrRedactionListUnavailable
			}
		}
		// one that fails its commitment, or of a later release's form, is read by no device
		read = append(read, entryId)
		return nil
	})
	list.noteRescanned(read)
	if err == nil && 0 < len(read) {
		self.signal()
	}
	return err
}

// What the current rules find in one body of kind.
func scrubRescanMatches(ctx context.Context, kind RecordKind, body []byte, settings *ScrubSettings) ([]scrubCandidate, error) {
	matches := []scrubCandidate{}
	_, _, err := (scrubHistory{preview: true, inspect: func(_ string, text []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		matches = append(matches, scrubFindCandidates(text, false, settings, nil)...)
		return nil
	}}).projectHistoryFields(kind, body)
	return matches, err
}

// Takes it that another device looked through what of vault was pushed before readMillis. Answers whether a rescan is
// under way here, and else up to when the one of vault that ended last had read, 0 for none and while a value of the
// list is under a key no other device holds.
func (self *RedactionList) coverRescan(vault Id, readMillis int64) (bool, int64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return false, 0, err
	}
	if self.rescanVaultId != vault {
		self.rescanVaultId, self.rescanReadMillis, self.rescanned = vault, 0, nil
	}
	pending := self.file.RulesVersion < ScrubRulesVersion
	if self.rescanReadMillis < readMillis {
		self.rescanReadMillis = readMillis
		if pending {
			self.rescanChangedWithLock()
		}
	}
	if pending || self.file.RulesVaultId == nil || *self.file.RulesVaultId != vault {
		return pending, 0, nil
	}
	for _, entry := range self.entries {
		if !slices.ContainsFunc(self.file.Epochs, func(epoch *redactionEpoch) bool { return epoch.Epoch == entry.Epoch && epoch.Shared }) {
			return false, 0, nil
		}
	}
	return false, self.file.RulesReadMillis, nil
}

// Whether no rescan is under way here, false while the list does not open.
func (self *RedactionList) rescanEnded() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.loadWithLock() == nil && ScrubRulesVersion <= self.file.RulesVersion
}

// The rows among rows whose words are apart, which no device looked through.
func (self *RedactionList) rescanLeft(rows []*recordRewriteRow) []*recordRewriteRow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(rows, func(row *recordRewriteRow) bool {
		return row.state != RecordEntryDeferred || self.rescanned[row.rootId] || self.rescanCoveredWithLock(row.tipPushTimeMillis)
	})
}

// Keeps it that this device looked entryIds through.
func (self *RedactionList) noteRescanned(entryIds []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entryId := range entryIds {
		if self.rescanned == nil {
			self.rescanned = map[Id]bool{}
		}
		self.rescanned[entryId] = true
		self.rescannedNews = true
	}
}

// Nothing is left to fetch, so the review goes through the history once more for all that was.
func (self *RedactionList) endRescanned() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.rescannedNews {
		self.rescannedNews = false
		self.rescanChangedWithLock()
	}
}

// Has the review go through the history again.
func (self *RedactionList) rescanChangedWithLock() {
	self.rescanCover += 1
	select {
	case self.historyWake <- struct{}{}:
	default:
	}
}
