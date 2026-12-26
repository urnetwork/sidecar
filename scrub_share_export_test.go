//go:build !ios_extension && !sidecar_http

package sidecar

// The pass that shares a redaction list, for the tests outside the package.

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The pass that shares a list, over a record no Sidecar holds, for the vault world of sidecar_test.
type ScrubShareForTest struct {
	share *scrubShare
	list  *RedactionList
	// how often the pass looked at the shared key
	KeyLooks int
	// the record loop's rescan of the history this device holds, nil before BeginRescan
	review *scrubRuleReview
}

// The pass over record and list. keys stands for the shared key's record: it brings the list and that record together.
func NewScrubShareForTest(record *SidecarRecord, list *RedactionList, keys func() error) *ScrubShareForTest {
	self := &ScrubShareForTest{list: list}
	self.share = &scrubShare{
		record: record,
		list:   func() *RedactionList { return self.list },
		keys: func(ctx context.Context, list *RedactionList, confirmed bool) (bool, error) {
			self.KeyLooks += 1
			return true, keys()
		},
		holders: scrubHolders,
		wake:    make(chan struct{}, 1), hints: make(chan struct{}, 1), syncDue: true,
		taken: NewMonitorValue(scrubShareTaken{}),
	}
	return self
}

// Waits for the list to take the vault's decisions, as beside the pass of a client generation where running, and answers
// whether it did.
func (self *ScrubShareForTest) AwaitTaken(ctx context.Context, age time.Duration, running bool) bool {
	if running {
		self.share.running.Add(1)
		defer self.share.running.Add(-1)
	}
	return self.share.awaitTaken(ctx, self.list, age)
}

// One pass, as after a push to the vault.
func (self *ScrubShareForTest) Step(ctx context.Context) (time.Duration, error) {
	self.share.pushed()
	return self.StepLocal(ctx)
}

// One pass, as after a change of the list alone.
func (self *ScrubShareForTest) StepLocal(ctx context.Context) (time.Duration, error) {
	wait, err := self.share.step(ctx)
	if teamWait, teamErr := self.share.syncTeam(ctx); err == nil && teamErr != nil {
		return teamWait, teamErr
	}
	return wait, err
}

// One pass over the vault alone, as run makes them beside the reads of the Team's record.
func (self *ScrubShareForTest) StepVault(ctx context.Context) error {
	_, err := self.share.step(ctx)
	return err
}

// The passes of one client generation, until ctx ends.
func (self *ScrubShareForTest) Run(ctx context.Context) {
	self.share.run(ctx)
}

// Which scan of the vault's history this device made last, 0 for none: another number is another scan.
func (self *ScrubShareForTest) ScanForTest() uintptr {
	if self.share.rewrite == nil {
		return 0
	}
	return reflect.ValueOf(self.share.rewrite.placed).Pointer()
}

// The scan of the vault that follows a rule update (scrub_review.go), over the bodies this device holds, with encoded
// text opened depth times from now on: what a new release may read that the last one could not.
func (self *ScrubShareForTest) Rescan(ctx context.Context, vault Id, depth int) error {
	self.list.stateLock.Lock()
	settings := *self.list.settings
	settings.DecodeDepth = depth
	self.list.settings = &settings
	self.list.stateLock.Unlock()
	review := &scrubRuleReview{record: self.share.record, list: self.list}
	for {
		before := review.vault
		waits := review.rescan(ctx, vault, func(Id) bool { return true })
		if !waits && review.vault == (scrubReviewPage{}) {
			break
		}
		// what is passed over after the last words a pass read takes another pass, as the record loop makes
		if waits || review.vault == before {
			return ErrRedactionListUnavailable
		}
	}
	// a release starts with the device: what the last one read here is read again
	self.share.rewrite, self.share.check = nil, nil
	return nil
}

// Leaves the list as the last release left it, so this one's rules have the history to look through.
func (self *ScrubShareForTest) BeginRescan() error {
	self.list.stateLock.Lock()
	defer self.list.stateLock.Unlock()
	if err := self.list.loadWithLock(); err != nil {
		return err
	}
	self.review = &scrubRuleReview{record: self.share.record, list: self.list}
	self.list.file.RulesVersion, self.list.dirty = ScrubRulesVersion-1, true
	return self.list.flushWithLock()
}

// The record loop's passes over what this device holds of vault, until they have nothing more to read here. Answers
// whether the rescan waits for the rest.
func (self *ScrubShareForTest) Review(ctx context.Context, vault Id) (bool, error) {
	for ctx.Err() == nil {
		view, err := self.list.List()
		if err != nil || !view.RescanPending {
			return false, err
		}
		before := self.review.vault
		if self.review.rescan(ctx, vault, func(Id) bool { return true }) {
			return true, nil
		}
		if view, err := self.list.List(); err != nil || view.RescanPending && self.review.vault == before {
			return true, errors.Join(err, ErrRedactionListUnavailable)
		}
	}
	return true, ctx.Err()
}

// Has the list follow the person's devices, as on their agents' enclave.
func (self *RedactionList) FollowForTest() {
	self.follow(true)
}

// Has redacted called after each value turns to redact on this device.
func (self *RedactionList) OnRedactedForTest(redacted func()) {
	self.onRedacted(redacted)
}

// Marks list's epochs as ones the shared record holds and takes from's, as a sync of both with one record does.
func (self *RedactionList) JoinKeysForTest(from *RedactionList) error {
	keys, _, err := from.keys()
	if err != nil {
		return err
	}
	standing := []int64{}
	for _, key := range keys {
		standing = append(standing, key.epoch)
	}
	if err := from.joinKeys(nil, standing[len(standing)-1], standing); err != nil {
		return err
	}
	return self.joinKeys(keys, standing[len(standing)-1], standing)
}

// What the redactor makes of text at seal, as list decides it.
func (self *RedactionList) SealTextForTest(text string, where *RedactWhere) (string, error) {
	out, _, err := self.redactText([]byte(text), false, where, false, nil, nil)
	return string(out), err
}

// The number of open questions the ordinary review files a thread for.
func (self *RedactionList) ThreadQuestionCountForTest() (int, error) {
	questions, err := self.threadQuestions()
	open := 0
	for _, question := range questions {
		if question.closedMs == 0 {
			open += 1
		}
	}
	return open, err
}

// A view in which some of the vault's writers are enclaves of the person's agents, which consent to nothing and hold its
// history as its devices do.
type scrubEnclaveAuth struct {
	RecordAuthView
	member   Id
	vault    Id
	enclaves []Id
}

// view with enclaves of member's agents, which read and write member's vault.
func ScrubEnclaveAuthForTest(view RecordAuthView, member Id, vault Id, enclaves ...Id) RecordAuthView {
	return &scrubEnclaveAuth{RecordAuthView: view, member: member, vault: vault, enclaves: enclaves}
}

// See RecordAuthView.
func (self *scrubEnclaveAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	view, err := self.RecordAuthView.At(pin)
	if err != nil {
		return nil, err
	}
	return ScrubEnclaveAuthForTest(view, self.member, self.vault, self.enclaves...), nil
}

// See RecordAuthView.
func (self *scrubEnclaveAuth) AtPosition(version uint64) (RecordAuthView, error) {
	view, err := self.RecordAuthView.AtPosition(version)
	if err != nil {
		return nil, err
	}
	return ScrubEnclaveAuthForTest(view, self.member, self.vault, self.enclaves...), nil
}

// See RecordAuthView.
func (self *scrubEnclaveAuth) Consented(repoId Id, sidecarId Id) bool {
	return !self.Enclave(sidecarId) && self.RecordAuthView.Consented(repoId, sidecarId)
}

// Whether sidecarId is one of the enclaves.
func (self *scrubEnclaveAuth) Enclave(sidecarId Id) bool {
	return slices.Contains(self.enclaves, sidecarId)
}

// See RecordHistoryHolders.
func (self *scrubEnclaveAuth) HistoryHolders(repoId Id) []Id {
	return self.RecordAuthView.(RecordHistoryHolders).HistoryHolders(repoId)
}

// The member and vault an enclave's runs are recorded for.
func (self *scrubEnclaveAuth) programRunnerVault(runner Id) (Id, Id, bool) {
	return self.member, self.vault, self.Enclave(runner)
}

// A spool with the redactor of a person's device.
type testScrubDisclosureSpool struct {
	RecordSpool
	redactor *Redactor
}

// See SidecarRecord.exportRedactor.
func (self *testScrubDisclosureSpool) Redactor() *Redactor { return self.redactor }

// Has record read its entries by redactor, as a device's spool gives its own.
func (self *SidecarRecord) RedactForTest(redactor *Redactor) {
	self.writer.spool = &testScrubDisclosureSpool{RecordSpool: self.writer.spool, redactor: redactor}
}

// Gives the pass a person's memory that holds notes. The answer says whether any version of it that opens holds text.
func (self *ScrubShareForTest) HoldMemoryForTest(t *testing.T, notes ...string) func(text string) bool {
	t.Helper()
	world := newTestScrubMemoryWorld(t)
	world.list = self.list
	for _, note := range notes {
		world.note(note)
	}
	self.share.memory = world.memory
	return func(text string) bool {
		t.Helper()
		for _, held := range world.opens() {
			if strings.Contains(held, text) {
				return true
			}
		}
		return false
	}
}
