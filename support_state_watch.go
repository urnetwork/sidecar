//go:build !ios_extension && !sidecar_http

// The support client's state watch (AN-38, AN-50): State's view and the person's settings read again whenever what
// they read may have changed, so that an app's state listener hears each change and nothing else. A mark asks for a
// read: SetSources, a change of the service's reach (recordSupportReach) or of the credential's (hostAndTokenFrom),
// SetPersonKey and a read of the person's switches that came late and moved them (support_person_key.go), and the end of
// each pass of the loop, which so reads within LoopInterval what tells the client nothing:
// a newly verified network policy, the network's block, or a store that enrollment opened. The watch reads only at a
// mark and never marks itself, so it runs no oftener than what it reads changes, and marks that come while it reads
// make one read more. The change's revision moves only when the view or the settings differ from the last change's,
// never for reached_at_ms alone, which each events read moves: a change's reached_at_ms is the one its read saw. A read
// that raced a change of the sources answers nothing, as the change's own mark reads again, and so does one the close
// overtook, as the close's change follows. The watch starts with the client and ends at Close, publishing a last change
// marked closed so that nothing waits on it after. A manual client, as a test builds one, runs no watch of its own: its
// marks wait until the test reads with publishState. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
)

// State's view and the person's settings as of one revision.
type SupportStateChange struct {
	// Moves at each change; 0 before the first read.
	Revision uint64 `json:"revision"`
	// State's view, absent while State answers an error, as before the network's verified policy is first read.
	State *SupportStateView `json:"state,omitempty"`
	// The person's switches and the network's restrictions, absent while the person's key cannot be read.
	Settings *SupportSettingsView `json:"settings,omitempty"`
	// The client closed: no change follows.
	Closed bool `json:"-"`
}

// Asks the state watch to read again. A mark while one waits is the same read; a client built with no mark channel, as a
// test of the loop alone builds one, takes none.
func (self *SupportClient) markState() {
	select {
	case self.stateMarks <- struct{}{}:
	default:
	}
}

// The state watch's latest change, and a channel that closes at the next.
func (self *SupportClient) StateChange() (*SupportStateChange, chan struct{}) {
	return self.stateChange.Get()
}

// A long poll's answer: the change once its revision differs from revision, at once if it already does, or the latest
// change, unmoved, once ctx ends. ErrSupportUnavailable once the client has closed.
func (self *SupportClient) AwaitStateChange(ctx context.Context, revision uint64) (*SupportStateChange, error) {
	for {
		change, changed := self.StateChange()
		switch {
		case change.Closed:
			return nil, ErrSupportUnavailable
		case change.Revision != revision:
			return change, nil
		}
		select {
		case <-ctx.Done():
			return change, nil
		case <-changed:
		}
	}
}

// Reads at each mark until the client closes.
func (self *SupportClient) watchState() {
	defer close(self.stateWatchDone)
	self.markState()
	for {
		select {
		case <-self.ctx.Done():
			self.endStateWatch()
			return
		case <-self.stateMarks:
		}
		self.publishState()
	}
}

// Reads State and the settings, and publishes a change where either differs from the last change's, unless the client
// closed as it read.
func (self *SupportClient) publishState() {
	self.stateWatchLock.Lock()
	defer self.stateWatchLock.Unlock()
	if self.ctx.Err() != nil {
		return
	}
	state, err := self.State()
	if errors.Is(err, ErrSupportUnavailable) {
		// a read that raced a change, whose own mark reads again, or the client closed
		return
	}
	if err != nil {
		state = nil
	}
	settings, err := self.PersonSettings()
	if err != nil {
		settings = nil
	}
	if self.ctx.Err() != nil {
		// the close overtook the read: PersonSettings closes the network's permissions once the context ends, though no
		// source changed them, and the close's own change follows
		return
	}
	self.stateChange.Update(func(change *SupportStateChange) *SupportStateChange {
		if change.Closed || (change.Revision != 0 && supportStateSame(change.State, state) && supportSettingsSame(change.Settings, settings)) {
			return change
		}
		return &SupportStateChange{Revision: change.Revision + 1, State: state, Settings: settings}
	})
}

// Publishes the last change, marked closed, once: the watch's own at its end, and Close's for a manual client.
func (self *SupportClient) endStateWatch() {
	self.stateWatchLock.Lock()
	defer self.stateWatchLock.Unlock()
	self.stateChange.Update(func(change *SupportStateChange) *SupportStateChange {
		if change.Closed {
			return change
		}
		return &SupportStateChange{Revision: change.Revision + 1, Closed: true}
	})
}

// Whether two views differ in nothing but when the service was last reached.
func supportStateSame(a *SupportStateView, b *SupportStateView) bool {
	if a == nil || b == nil {
		return a == b
	}
	aSeen, bSeen := *a, *b
	aSeen.ReachedAtMillis, bSeen.ReachedAtMillis = 0, 0
	return aSeen == bSeen
}

// Whether two settings views are the same.
func supportSettingsSame(a *SupportSettingsView, b *SupportSettingsView) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
