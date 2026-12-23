//go:build !js && !ios && !android && !sdk_mobile_bind

// What of a hook event waits for its answer (DESIGN-COMPUTE §53.2; §53.10's Q-MANY-5, its recommended answer). The
// answer always waits for the event's taint and for the holds of the paths it names, both durable. Its entry in the
// record:
//
//	follows  the harness is answered first, and the capture runs after, in the order of the run's events
//	waits    the harness is answered once the entry is durable: where the answer or a decision needs the capture, and
//	         where the network's Team requires the record, or its settings are not known here
//
// An answer needs the capture at a session's first event and its start, at a prompt, which takes save notices and a
// task's context back, and at an event that asks the person, whose entry harness evidence cites. An event under a mode
// that voids harness evidence waits too, so no decision is taken on evidence it should have voided. A tool's end waits
// where the harness does not name its calls before they run: nothing would keep its next tool from the scan's files.
//
// The run's next PreToolUse, and every capture, waits for the captures before it. So a scan after a tool sees the files
// as that tool left them, as it did when the hook itself waited. A daemon that ends before a capture has
// run loses it, and the run's next start counts the downtime.
//
// Ingest.HookAnswersFirst false has every answer wait for its entry, the question's other answer.

package mcp

import (
	"context"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The captures that follow their hooks' answers, under its own lock.
type hookFollowers struct {
	stateLock sync.Mutex
	// each run's newest capture under way, closed when it is done
	runDones map[restorePointKey]chan struct{}
	count    int
}

// Runs capture once every earlier one of the run is done, and answers at once, or false where limit are under way.
func (self *hookFollowers) follow(key restorePointKey, limit int, capture func()) bool {
	done := make(chan struct{})
	previous, ok := func() (chan struct{}, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if limit <= self.count {
			return nil, false
		}
		if self.runDones == nil {
			self.runDones = map[restorePointKey]chan struct{}{}
		}
		previous := self.runDones[key]
		self.runDones[key] = done
		self.count += 1
		return previous, true
	}()
	if !ok {
		return false
	}
	go func() {
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.runDones[key] == done {
				delete(self.runDones, key)
			}
			self.count -= 1
			close(done)
		}()
		if previous != nil {
			<-previous
		}
		capture()
	}()
	return true
}

// Returns once the run's captures so far are done, or with ctx's error.
func (self *hookFollowers) wait(ctx context.Context, key restorePointKey) error {
	done := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.runDones[key]
	}()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Returns once every capture so far is done, or with ctx's error.
func (self *hookFollowers) waitAll(ctx context.Context) error {
	keys := func() []restorePointKey {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		keys := []restorePointKey{}
		for key := range self.runDones {
			keys = append(keys, key)
		}
		return keys
	}()
	for _, key := range keys {
		if err := self.wait(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

// A network whose Team settings this device honors: *sidecar.Sidecar.
type hookTeamNetwork interface {
	TeamSettings() (*sidecar.ConfigTeamSettings, error)
}

// Whether the network's Team requires the record, true where that is not known here.
func hookRecordRequired(network McpNetwork) bool {
	team, ok := network.(hookTeamNetwork)
	if !ok {
		return true
	}
	settings, err := team.TeamSettings()
	return err != nil || !settings.Known || settings.RecordRequired
}

// Whether the event's capture may follow the hook's answer (see the file header).
func (self *McpServer) captureFollows(network McpNetwork, event *HookEvent, isFirst bool) bool {
	if !self.settings.Ingest.HookAnswersFirst || isFirst || event.answerNeedsCapture || harnessAskingEvent(event) || HookAnswerFor(event) != nil {
		return false
	}
	switch event.Kind {
	case HookEventSessionStart, HookEventUserPrompt, HookEventPermissionRequest:
		return false
	case HookEventPostToolUse:
		if !mcpHarnesses[event.Harness].holdsPaths {
			return false
		}
	}
	if event.PermissionMode != "" && !slices.Contains(self.settings.Ingest.HarnessPromptingModes, event.PermissionMode) {
		return false
	}
	return !hookRecordRequired(network)
}
