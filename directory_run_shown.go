//go:build !ios_extension

package sidecar

import (
	"errors"
	"slices"
)

// A run that its person shows to the team: the one kind of run announcement that a person makes and
// SidecarDirectorySettings.AnnounceUnasked has no say in. It says the agent, its name and its harness: no model, no
// project, no repository and no word of what it works on. It lapses unless it is shown again while the run is open.

// Shows start's run with its agent, or renews what stands. A name that changed goes out at a raised version. Another run
// of the same agent that was shown is withdrawn first. ErrDirectoryRunModerated where an admin took it out.
func (self *DirectoryRuns) Show(start *DirectoryRunStart) error {
	if start == nil || start.AgentId == nil || start.RunId == (Id{}) {
		return ErrDirectoryFormatInvalid
	}
	if err := self.load(); err != nil {
		return err
	}
	if err := self.hide(*start.AgentId, &start.RunId); err != nil {
		return err
	}
	if run, ok := self.runOf(start.RunId); ok && !run.open() && run.PendingTerminal == nil && !run.Moderated {
		// withdrawn, or never announced: a withdrawn item is over for good, and showing it again is a new one
		self.forget(start.RunId)
	}
	announcementId, err := self.newId()
	if err != nil {
		return err
	}
	func() {
		self.writeLock.Lock()
		defer self.writeLock.Unlock()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, ok := self.runIdRuns[start.RunId]; !ok {
			self.runIdRuns[start.RunId] = &directoryRun{RunId: start.RunId, AnnouncementId: announcementId, Claims: DirectoryRunClaimsOff,
				StartedMillis: self.clock.Now().UnixMilli(), State: uint32(DirectoryAnnouncementStateActive)}
		}
	}()
	return self.updateOnly(start.RunId, RecordSourceHook, func(run *directoryRun) (bool, error) {
		agentId := *start.AgentId
		if 0 < run.Version && (!run.Shown || run.Title != start.Title || run.Harness != start.Harness || !directoryRunIdEqual(run.AgentId, &agentId)) {
			run.Version += 1
		}
		run.Shown, run.AgentId, run.Title, run.Harness = true, &agentId, start.Title, start.Harness
		run.AgentLabel, run.Model, run.Project, run.Branch, run.RepoId, run.Private = "", "", "", "", nil, false
		// nor what an earlier announcement of it said of the work
		run.Claims, run.ClaimBodies, run.HandoffBody = DirectoryRunClaimsOff, nil, nil
		return true, nil
	})
}

// Takes the agent's runs out of what the team sees.
func (self *DirectoryRuns) Hide(agentId Id) error {
	if err := self.load(); err != nil {
		return err
	}
	return self.hide(agentId, nil)
}

// Hide, but for the run of but, nil for none.
func (self *DirectoryRuns) hide(agentId Id, but *Id) error {
	errs := []error{}
	for _, shown := range self.shown() {
		if shown.AgentId == agentId && (but == nil || *but != shown.RunId) {
			err := self.Withdraw(shown.RunId)
			if err == nil {
				self.forget(shown.RunId)
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// One run that its person shows.
type DirectoryShownRun struct {
	RunId   Id
	AgentId Id
	// When it was last shown.
	RenewedMillis int64
}

// The runs that this sidecar shows, by their agents.
func (self *DirectoryRuns) ShownRuns() ([]*DirectoryShownRun, error) {
	if err := self.load(); err != nil {
		return nil, err
	}
	return self.shown(), nil
}

// ShownRuns of what is in memory.
func (self *DirectoryRuns) shown() []*DirectoryShownRun {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	shown := []*DirectoryShownRun{}
	for _, run := range self.runIdRuns {
		if run.Shown && run.AgentId != nil && !run.Moderated && (run.open() || run.PendingTerminal != nil) {
			shown = append(shown, &DirectoryShownRun{RunId: run.RunId, AgentId: *run.AgentId, RenewedMillis: run.RenewedMillis})
		}
	}
	slices.SortFunc(shown, func(a, b *DirectoryShownRun) int { return a.AgentId.Cmp(b.AgentId) })
	return shown
}
