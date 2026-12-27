//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The person and the record behind a daemon's links in tests, on every system that has the daemon (§7.10).

package sidecar

import (
	"context"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// The person at the computer: what they were asked, and what they answer.
type testLinkPerson struct {
	stateLock sync.Mutex
	asked     []string
	reason    string
	// runs while the prompt stands, nil for nothing
	during func()
}

func (self *testLinkPerson) ask(ctx context.Context, device string, shortId string) string {
	reason, during := func() (string, func()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.asked = append(self.asked, device+"|"+shortId)
		return self.reason, self.during
	}()
	if during == nil {
		return reason
	}
	during()
	return reason
}

func (self *testLinkPerson) askedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.asked)
}

// The calling device's record.
type testLinkRecord struct {
	stateLock sync.Mutex
	refuse    bool
	receipts  []*protocol.ReachReceipt
	actions   []string
	// closed by the next receipt, nil while nobody waits for it
	changed chan struct{}
}

func (self *testLinkRecord) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refuse || draft.Kind != RecordKindReach {
		return nil, ErrRecordDraftInvalid
	}
	if err := RecordBodyValidate(draft.Kind, draft.Body); err != nil {
		return nil, err
	}
	self.receipts = append(self.receipts, draft.Body.(*protocol.ReachReceipt))
	self.actions = append(self.actions, string(draft.ActionId))
	if self.changed != nil {
		close(self.changed)
		self.changed = nil
	}
	return nil, nil
}

// Closed by the next receipt.
func (self *testLinkRecord) next() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.changed == nil {
		self.changed = make(chan struct{})
	}
	return self.changed
}

func (self *testLinkRecord) writer(*Sidecar) (RecordWriter, error) {
	return self, nil
}

// The links opened and those that ended.
func (self *testLinkRecord) counts() (opened int, closed int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, receipt := range self.receipts {
		if receipt.GetClosedMillis() == 0 {
			opened += 1
		} else {
			closed += 1
		}
	}
	return opened, closed
}

// A daemon's links with a person who unlocks and a record that takes every link.
func testHarnessDaemonLinks(remote *harnessDaemonRemote) {
	person := &testLinkPerson{}
	remote.askLink = func() harnessLinkAsk { return person.ask }
	remote.linkRecord = (&testLinkRecord{}).writer
}
