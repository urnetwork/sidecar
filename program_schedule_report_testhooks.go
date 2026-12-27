//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// Hosts a network's schedules as HostLocalProgramSchedules does, with its own model check, and also gives report how
// each run ended. No view shows those words, so no release build passes them on.
func (self *Daemon) HostReportedProgramSchedulesForTest(networkId Id, report func(ProgramScheduleNotice)) (func(), error) {
	local, ok := self.SidecarForNetwork(networkId)
	if !ok || local == nil || report == nil {
		return nil, ErrProgramScheduleRefused
	}
	host := local.localProgramScheduleHost()
	shown := host.Report
	host.Report = func(notice ProgramScheduleNotice) {
		shown(notice)
		report(notice)
	}
	return self.HostProgramSchedules(networkId, host)
}
