//go:build !ios_extension && !sidecar_http

package sidecar

// The component that starts this device's schedules (program_schedule_host.go).
const programScheduleComponentName = "program-schedules"

// Whether this device starts its own schedules now: a daemon that hosts the
// network registered them, `ur`'s or one inside an app. The mobile and page
// builds hold no such daemon, so there it is always false. A schedule that names
// a device where it is false never runs.
func (self *Sidecar) RunsProgramSchedules() bool {
	leg, ok := self.leg.(*sidecarConnectLeg)
	return ok && !self.isClosed() && leg.listed(programScheduleComponentName)
}
