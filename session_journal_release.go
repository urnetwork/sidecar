//go:build !ios_extension && !sidecar_http

// Freeing a closed run's state from the session journal's memory (DESIGN-COMPUTE §53.3). What it frees is a copy of the
// run's state files, which the next use of the run reads again.

package sidecar

// Frees the run's cached state once its newest append is durable: before that the files do not name its nodes, and a
// state read from them would take a node twice or miss a parent. A Journal call already begun keeps the state it holds
// (stateToJournal). The caller holds none of the journal's locks.
func (self *SessionJournal) release(runId Id) {
	var waited *sessionJournalAppend
	for {
		last := func() *sessionJournalAppend {
			self.journalLock.Lock()
			defer self.journalLock.Unlock()
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			run := self.runs[runId]
			if run == nil {
				return nil
			}
			if run.last == waited {
				delete(self.runs, runId)
				return nil
			}
			return run.last
		}()
		if last == nil {
			return
		}
		// where the sync fails, its caller hears of it, and the files are what is left
		_ = last.wait()
		waited = last
	}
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
