//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// What a broker keeps for one run, for the tests of the apps that hold one. Only the sidecar_testhooks build has it.

package sidecar

// Keeps value for the run as an answer with "Use for this run" does.
func (self *HumanInput) KeepForRunForTest(runId Id, value []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, err := self.runWithLock(runId)
	if err != nil {
		return err
	}
	return self.holdWithLock(run, humanInputKey{field: HumanInputField{Kind: "password", Label: "kept"}}, value, Id{})
}

// How many values the run still has.
func (self *HumanInput) KeptForRunForTest(runId Id) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if run := self.runs[runId]; run != nil {
		return len(run.held)
	}
	return 0
}
