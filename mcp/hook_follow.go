//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// What of a hook event waits for its answer (DESIGN-COMPUTE §53.2; §53.10's Q-MANY-5, decided (b)). The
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
// The run's next PreToolUse, its run_restore, and every capture, waits for the captures before it. So a scan after a
// tool sees the files as that tool left them, as it did when the hook itself waited. `ur hook` waits only so long:
// where it lets the tool begin first, the run counts a hook_failure gap, and the scans of the captures still to come
// read what they find as foreign (HookOvertaken).
//
// A capture that fails after its answer, on a full disk say, or whose network has locked meanwhile, is never only
// logged: its entry is spooled, or the run counts a gap, held in memory while the run's file cannot take it
// (Ingest.countGap).
//
// A daemon killed between an answer and its capture loses the entry, and never silently: the run's next start counts the
// time as downtime. It does so for a run whose state on the disk is open, one with no Coverage since its last event. So
// an answer comes first only in such a run, and no Coverage is written while a capture is still to come (noteOpen,
// noteCovered). A session's first event, and the first after a Coverage or a restart, waits for its entry.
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
	// how many of each run's are under way, and of all runs
	runCounts map[restorePointKey]int
	count     int
	// the bytes of the payloads they hold
	byteCount int64
	// the runs whose state on the disk is open
	openRuns map[restorePointKey]bool
}

// Says the run's state on the disk is open: a kill from here on is its next start's downtime.
func (self *hookFollowers) noteOpen(key restorePointKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.openRuns == nil {
		self.openRuns = map[restorePointKey]bool{}
	}
	self.openRuns[key] = true
}

// Says the run is about to be covered, by a capture under way where isFollowing: no hook of the run is answered first
// until noteOpen. False, and nothing changes, where another capture of the run is still to come.
func (self *hookFollowers) noteCovered(key restorePointKey, isFollowing bool) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	own := 0
	if isFollowing {
		own = 1
	}
	if own < self.runCounts[key] {
		return false
	}
	delete(self.openRuns, key)
	return true
}

// Whether a capture of the run is still to come after its hook's answer.
func (self *hookFollowers) isFollowing(key restorePointKey) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < self.runCounts[key]
}

// How much may follow at once, over every run.
type hookFollowLimit struct {
	count     int
	byteCount int64
}

// Runs capture, which holds a payload of byteCount bytes, once every earlier one of the run is done, and answers at
// once, or false where the run's state on the disk is not open or the captures under way leave no room under limit.
func (self *hookFollowers) follow(key restorePointKey, byteCount int64, limit hookFollowLimit, capture func()) bool {
	done := make(chan struct{})
	previous, ok := func() (chan struct{}, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if limit.count <= self.count || limit.byteCount < self.byteCount+byteCount || !self.openRuns[key] {
			return nil, false
		}
		if self.runDones == nil {
			self.runDones, self.runCounts = map[restorePointKey]chan struct{}{}, map[restorePointKey]int{}
		}
		previous := self.runDones[key]
		self.runDones[key] = done
		self.runCounts[key] += 1
		self.count += 1
		self.byteCount += byteCount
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
			if self.runCounts[key] -= 1; self.runCounts[key] == 0 {
				delete(self.runCounts, key)
			}
			self.count -= 1
			self.byteCount -= byteCount
			close(done)
		}()
		if previous != nil {
			<-previous
		}
		capture()
	}()
	return true
}

// Closed once the run's captures so far are done, nil where none is under way.
func (self *hookFollowers) newest(key restorePointKey) <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if done, ok := self.runDones[key]; ok {
		return done
	}
	return nil
}

// Returns once done is closed, or with ctx's error, which comes first where both have ended.
func waitFollower(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
	case <-ctx.Done():
	}
	return ctx.Err()
}

// Returns once the run's captures so far are done, or with ctx's error.
func (self *hookFollowers) wait(ctx context.Context, key restorePointKey) error {
	done := self.newest(key)
	if done == nil {
		return nil
	}
	return waitFollower(ctx, done)
}

// Returns once the captures so far of a run that follow their hooks' answers are done, or with ctx's error.
func (self *McpServer) awaitCaptures(ctx context.Context, networkId sidecar.Id, runId sidecar.Id) error {
	return self.hooks.followers.wait(ctx, restorePointKey{networkId: networkId, runId: runId})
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

var _ hookTeamNetwork = (*sidecar.Sidecar)(nil)

// Whether the network's Team requires the record, true where that is not known here.
func hookRecordRequired(network McpNetwork) bool {
	team, ok := network.(hookTeamNetwork)
	if !ok {
		return true
	}
	settings, err := team.TeamSettings()
	return err != nil || !settings.Known || settings.RecordRequired
}

// How much may follow its answer at once.
func (self *McpServer) hookFollowLimit() hookFollowLimit {
	return hookFollowLimit{count: self.settings.Ingest.HookFollowCount, byteCount: self.settings.Ingest.HookFollowByteCount}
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
