//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import "context"

// Hosts an agents' enclave's programs as HostEnclavePrograms does, and also gives report what its schedules came to and
// why one was refused. No view shows those words, so no release build passes them on.
func (self *Sidecar) HostReportedEnclaveProgramsForTest(ctx context.Context, enclaveId Id, report func(ProgramScheduleNotice)) (func(), error) {
	if report == nil {
		return nil, ErrProgramScheduleRefused
	}
	return self.hostEnclavePrograms(ctx, enclaveId, report)
}
