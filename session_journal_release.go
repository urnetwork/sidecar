//go:build !ios_extension && !sidecar_http

// Freeing a closed run's state from the session journal's memory (DESIGN-COMPUTE §53.3). What it frees is a copy of the
// run's state files, which the next use of the run reads again.

package sidecar

// Frees the run's cached state. A Journal call already begun keeps the state it holds (stateToJournal).
func (self *SessionJournal) release(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.runs, runId)
}

// The state a Journal call appends to, taken with journalLock held: the run's held state, or, where the run was
// released since the call read state, that same state held again, so no two calls append to different copies.
func (self *SessionJournal) stateToJournal(runId Id, state *sessionJournalRun) *sessionJournalRun {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.runs[runId]; held != nil {
		return held
	}
	self.runs[runId] = state
	return state
}
