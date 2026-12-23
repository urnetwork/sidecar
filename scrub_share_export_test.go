//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"time"
)

// The pass that shares a list, over a record no Sidecar holds, for the vault world of sidecar_test.
type ScrubShareForTest struct {
	share *scrubShare
	list  *RedactionList
	// how often the pass looked at the shared key
	KeyLooks int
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
	}
	return self
}

// One pass, as after a push to the vault.
func (self *ScrubShareForTest) Step(ctx context.Context) (time.Duration, error) {
	self.share.pushed()
	return self.share.step(ctx)
}

// One pass, as after a change of the list alone.
func (self *ScrubShareForTest) StepLocal(ctx context.Context) (time.Duration, error) {
	return self.share.step(ctx)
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
