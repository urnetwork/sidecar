//go:build !ios_extension && !sidecar_http

// §37.7's redaction question in the ordinary review. Only a run id, a
// random thread id, the number still waiting and lifecycle times cross
// from the sealed local list. A thread edit is never a list decision.
package sidecar

import (
	"context"
	"fmt"
)

// The caller holds the records lock. Multiple writes can share one wake.
// The monitor always takes a fresh snapshot of the current network.
func (self *sidecarRecords) redactionWakeWithLock() chan struct{} {
	if self.redactionWake == nil {
		self.redactionWake = make(chan struct{}, 1)
	}
	return self.redactionWake
}

// Replay the durable questions when the monitor starts.
func (self *harnessSidecarThreads) redactionChanges() <-chan struct{} {
	records := &self.sidecar.records
	records.stateLock.Lock()
	defer records.stateLock.Unlock()
	wake := records.redactionWakeWithLock()
	select {
	case wake <- struct{}{}:
	default:
	}
	return wake
}

// The monitor and review use the same store. A failed or incomplete
// read is retried by the next review or local change, never by guessing.
func (self *harnessSidecarThreads) reconcileRedactions(ctx context.Context) error {
	if !self.sidecar.RedactionsPersonal() {
		// nothing is asked there
		return nil
	}
	list := self.sidecar.activeRedactions()
	if list == nil {
		return nil
	}
	store, err := self.opened()
	if err != nil {
		return err
	}
	log, ok := store.log.(*threadRecordLog)
	if !ok {
		return ErrThreadVaultUnavailable
	}
	current := func() bool {
		identity := self.sidecar.Identity()
		if !self.sidecar.RedactionsPersonal() || identity == nil || identity.SidecarId != log.record.writer.sidecarId {
			return false
		}
		records := &self.sidecar.records
		records.stateLock.Lock()
		defer records.stateLock.Unlock()
		return records.redactions == list && records.record == log.record && records.networkId != nil &&
			*records.networkId == identity.NetworkId
	}
	return store.reconcileRedactions(ctx, list, log.record.writer.sidecarId, current)
}

// Minimal information to reconcile a question, without any value-derived
// identifier or user-supplied text.
type scrubThreadQuestion struct {
	id       Id
	runId    Id
	openedMs int64
	closedMs int64
	dropped  bool
	waiting  uint32
}

// Copy the latest durable state. Older lists get random thread ids on
// first review. Loose observations have no run and remain in Settings.
func (self *RedactionList) threadQuestions() ([]scrubThreadQuestion, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	if self.dirty {
		return nil, ErrRedactionListUnavailable
	}
	questions := []scrubThreadQuestion{}
	seen := map[Id]bool{}
	for _, ask := range self.asks {
		if ask.RunId == nil || ask.Remote || !ask.Open() && ask.ThreadId == nil {
			continue
		}
		if ask.ThreadId == nil {
			id := NewId()
			ask.ThreadId = &id
			self.dirty = true
		}
		if seen[*ask.ThreadId] || *ask.ThreadId == (Id{}) || *ask.RunId == (Id{}) {
			return nil, ErrRedactionListUnavailable
		}
		seen[*ask.ThreadId] = true
		question := scrubThreadQuestion{id: *ask.ThreadId, runId: *ask.RunId, openedMs: ask.OpenedMs,
			closedMs: ask.ClosedMs, dropped: ask.Close == RedactionCloseDropped}
		for _, id := range ask.EntryIds {
			entry := self.entries[id]
			if entry == nil || entry.AskId != ask.Id {
				return nil, ErrRedactionListUnavailable
			}
			if entry.State == RedactionStateAsked {
				question.waiting++
			}
		}
		if ask.Open() != (question.waiting > 0) || !ask.Open() && !question.dropped && ask.Close != RedactionCloseAnswered {
			return nil, ErrRedactionListUnavailable
		}
		questions = append(questions, question)
	}
	if err := self.flushWithLock(); err != nil {
		return nil, err
	}
	return questions, nil
}

// A writing store serializes the read and the publication, including
// retries. Take no list lock through a vault read, write or notification.
func (self *ThreadStore) reconcileRedactions(ctx context.Context, list *RedactionList, deviceId Id, current func() bool) error {
	notifications := []func(){}
	defer func() {
		for _, notify := range notifications {
			notify()
		}
	}()
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	if !current() {
		return ErrThreadVaultUnavailable
	}
	questions, err := list.threadQuestions()
	if err != nil || len(questions) == 0 {
		return err
	}
	newest, syncErr, err := self.newest(ctx)
	if err != nil {
		return err
	}
	if syncErr != nil {
		return syncErr
	}
	for _, question := range questions {
		previous, reserved := newest[question.id]
		if reserved && previous == nil {
			return ErrThreadInvalid
		}
		if previous != nil {
			held := previous.Thread
			if previous.Forked || previous.WriterSidecarId != deviceId || held.What != ThreadWhatRedacted ||
				held.Kind != ThreadKindQuestion || held.Source.RunId == nil || *held.Source.RunId != question.runId ||
				held.Source.SidecarId == nil || *held.Source.SidecarId != deviceId || held.OpenedMillis != question.openedMs {
				return ErrThreadInvalid
			}
			if !held.State.Counted() || held.Where.Count == question.waiting {
				continue
			}
		} else if question.closedMs != 0 {
			// The choice preceded the first review.
			continue
		}
		thread := &Thread{
			Id: question.id, Kind: ThreadKindQuestion, What: ThreadWhatRedacted,
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &question.runId, SidecarId: &deviceId},
			Title:  "Review a new secret", Where: ThreadWhere{Count: question.waiting},
			State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson, OpenedMillis: question.openedMs,
			ActivityMillis: self.clock.Now().UnixMilli(), SeenMillis: self.clock.Now().UnixMilli(),
		}
		if question.waiting > 1 {
			thread.Title = fmt.Sprintf("Review %d new secrets", question.waiting)
		}
		source := RecordSourceObserved
		if question.closedMs != 0 {
			thread.Title = "Secret review closed"
			thread.State = ThreadStateFinished
			thread.Close = &ThreadClose{By: ThreadCloserPerson, AtMillis: question.closedMs, Evidence: ThreadEvidenceAnswer}
			if question.dropped {
				thread.State = ThreadStateDropped
				thread.Close.Evidence = ThreadEvidenceDropped
			}
			source = RecordSourceApprover
		}
		if !current() {
			return ErrThreadVaultUnavailable
		}
		var notify func()
		if _, err := self.appendWithLock(ctx, &notify, &ThreadPutArgs{Thread: thread, Replaces: previous, Source: source}); err != nil {
			return err
		}
		notifications = append(notifications, notify)
	}
	return nil
}
