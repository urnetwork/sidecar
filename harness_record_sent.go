//go:build !ios_extension && !sidecar_http

// Whether a run has anything left to send: what a session asks before it gives its claim up, since the device that takes
// the claim reads the run from the vault (DESIGN-COMPUTE §7.10, §24.7), and what this device asks before it reads a run of
// its own back from there, after its app was started again. A run that the store was told nothing of is read here instead
// (harness_untold.go).
//
//	recorded   the run's queue is written, so each of its entries is numbered in the vault's log or in the spool
//	sealed     nothing waits in the spool, which a locked network fills
//	committed  the vault took every entry of this device's up to the newest number, by push or by deposit
//
// A device's entries leave in one numbered chain, so those of its other runs up to that number are in with them. What is
// recorded after the question does not count, and neither does another log, which may take nothing for a long time.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
)

// A journal that can say whether a run is in the vault.
type harnessRunSender interface {
	runSent(ctx context.Context, runId Id) error
}

// Lets a run's lease ask that before it gives its claim up.
func (self *Harness) askSent(lease *harnessSessionLease) {
	if sender, ok := self.journal.(harnessRunSender); ok && lease != nil {
		lease.stateLock.Lock()
		defer lease.stateLock.Unlock()
		lease.sent = func(ctx context.Context) error { return sender.runSent(ctx, lease.claim.RunId) }
	}
}

// Answers nil once every entry the run recorded before this call is in the vault, sending what still waits, and at once,
// with nothing sent, where nothing does. An error says that something is still to be sent or that it is not known.
func (self *harnessSessionJournal) runSent(ctx context.Context, runId Id) error {
	if self.recorder != nil {
		if err := self.recorder.wait(ctx, runId); err != nil {
			return fmt.Errorf("%w: the run's entries are not recorded yet: %w", ErrRecordNotLanded, err)
		}
	}
	store, err := self.store()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrHarnessJournalUnwired, err)
	}
	sessions, ok := store.(*SessionJournal)
	if !ok {
		return fmt.Errorf("%w: a journal that sends nothing", ErrRecordNotLanded)
	}
	record, ok := sessions.record.(*SidecarRecord)
	if !ok {
		return fmt.Errorf("%w: a record that sends nothing", ErrRecordNotLanded)
	}
	return record.vaultSent(ctx)
}

// Whether something that this device wrote of the run is still on this device alone. What is spooled doesn't say yet which run it is of.
func (self *SidecarRecord) runUnsent(runId Id) (bool, error) {
	route, err := recordVaultRoute(self.writer.auth(), self.writer.sidecarId)
	if err != nil {
		return false, err
	}
	if self.writer.backlogged() {
		return true, nil
	}
	// which also installs a capture committed before
	if err := self.writer.load(); err != nil {
		return false, err
	}
	pending, err := self.writer.chain.Pending(route.logId)
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	if err != nil {
		return false, err
	}
	for _, entry := range pending {
		header, _, err := recordSignedHeader(entry.Signed)
		if err != nil {
			return false, err
		}
		if bytes.Equal(header.Header.GetRunId(), runId[:]) {
			return true, nil
		}
	}
	return false, nil
}

// A run reader that knows what this device has still to send of a run.
type harnessUnsentRunReader interface {
	runUnsent(runId Id) (bool, error)
}

// Sends what this device still has of a run before the run is read back from the vault, so that it goes on with all of it. An error where
// the store gives no answer: the run is read later then. Where the store refuses, what it has is all there is to read.
func (self *Harness) sendRun(ctx context.Context, runId Id) error {
	reader, isReader := self.runReader.(harnessUnsentRunReader)
	sender, isSender := self.journal.(harnessRunSender)
	if !isReader || !isSender {
		return nil
	}
	if isUnsent, err := reader.runUnsent(runId); err != nil || !isUnsent {
		return nil
	}
	isSilent, err := askStoreJudged(ctx, self.clock, self.settings.SessionClaimTimeout, func(ctx context.Context) error { return sender.runSent(ctx, runId) },
		storeMayBeSilent)
	if err == nil || !isSilent {
		return nil
	}
	if isUnsent, readErr := reader.runUnsent(runId); readErr == nil && !isUnsent {
		// what didn't go is another run's
		return nil
	}
	return fmt.Errorf("%w: a part of the run waits on this device: %w", errStoreLate, err)
}

// Answers nil once every entry this device recorded in its vault before this call is committed there, sending what waits.
func (self *SidecarRecord) vaultSent(ctx context.Context) error {
	route, err := recordVaultRoute(self.writer.auth(), self.writer.sidecarId)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRecordNotLanded, err)
	}
	// what is spooled has no number yet
	if self.writer.backlogged() {
		if err := recordUntil(ctx, func() error { return self.DrainSpool(ctx) }); err != nil {
			return fmt.Errorf("%w: entries wait in the spool: %w", ErrRecordNotLanded, err)
		}
		if self.writer.backlogged() {
			return fmt.Errorf("%w: entries wait in the spool", ErrRecordNotLanded)
		}
	}
	// which also installs a capture committed before
	if err := self.writer.load(); err != nil {
		return fmt.Errorf("%w: %w", ErrRecordNotLanded, err)
	}
	newest, err := self.writer.chain.Head(route.logId)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRecordNotLanded, err)
	}
	landed := func() bool { return self.writer.landedThrough(route.logId, newest.Seq) }
	if landed() {
		return nil
	}
	// another log's failure, or an entry recorded since, is not this question's
	sendErr := recordUntil(ctx, func() error {
		return self.writer.flushReplanned(ctx, []Id{route.logId}, landed, func() error { return self.writer.flushUntil(ctx, landed) })
	})
	if landed() {
		return nil
	}
	if sendErr == nil {
		return fmt.Errorf("%w: log %s", ErrRecordNotLanded, route.logId)
	}
	return fmt.Errorf("%w: %w", ErrRecordNotLanded, sendErr)
}

// Runs act, answering ctx's error where that ends first: act may stand behind a push of the writer's own loop, whose
// request has a longer bound, and goes no further once it is past it.
func recordUntil(ctx context.Context, act func() error) error {
	done := make(chan error, 1)
	go func() { done <- act() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// Whether every entry of this writer's in logId up to seq committed: none waits, and none is in a plan. The caller loaded
// the writer.
func (self *recordWriter) landedThrough(logId Id, seq uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	queue, ok := self.logQueues[logId]
	if !ok {
		// the completed load found none waiting
		return self.loaded
	}
	for waiting := range queue.waitingSeqEntries {
		if waiting <= seq {
			return false
		}
	}
	for planned := range queue.planSeqEntries {
		if planned <= seq {
			return false
		}
	}
	return self.loaded
}
