//go:build !ios_extension && !sidecar_http

// A scheduled run's own result, for a schedule that runs without a template's host.
package sidecar

import "github.com/urnetwork/sidecar/protocol"

// Leaves result as what the started run came to.
func SetProgramScheduledResultForTest(start *ProgramScheduledStart, result *ProgramTemplateRunResult) {
	start.result = result
}

// Reads a schedule version's result as every view does.
func ProgramTemplateRunResultForTest(body *protocol.ProgramScheduleBody) *ProgramTemplateRunResult {
	return programTemplateRunResult(body.GetLastResultJson(), nil)
}
