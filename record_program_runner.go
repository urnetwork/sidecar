// The runner's separate proof of access to the sponsor's schedule.
// Ordinary program, share and schedule edits still use recordProgramVault.
package sidecar

// Only a verified role-aware record view can supply a runner vault.
// A sponsor or a deposit alone never identifies a writable stream.
func recordProgramRunnerVault(auth RecordAuthView, runner Id) (Id, Id, bool) {
	view, ok := auth.(interface {
		programRunnerVault(Id) (Id, Id, bool)
	})
	if !ok {
		return Id{}, Id{}, false
	}
	member, vault, ok := view.programRunnerVault(runner)
	if !ok || member == (Id{}) || vault == (Id{}) || !auth.Reads(vault, runner) || !auth.Writes(vault, runner) {
		return Id{}, Id{}, false
	}
	return member, vault, true
}

// Only a daemon-observed result in the runner's own stream may use
// this route. The program reader checks the committed terms against
// its predecessor before using a signed result as schedule history.
func recordProgramRunnerHeader(header *StoredRecordHeader) bool {
	body := header.Header
	return header.Kind() == RecordKindProgramSchedule && body.GetSource() == uint32(RecordSourceObserved) &&
		len(body.GetActionId()) == 0 && len(body.GetAgentId()) == 0 && len(body.GetRunId()) == 0 && len(body.GetGrantId()) == 0 && len(body.GetContent()) == 0 && !body.GetTainted()
}
