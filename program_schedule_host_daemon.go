//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's own schedules: one monitor for each network it hosts
// (program_schedule_host.go).
package sidecar

// The registration shares the daemon lifetime. An absent policy
// or unhosted network arms nothing.
func (self *Daemon) HostProgramSchedules(networkId Id, host *ProgramScheduleHost) (func(), error) {
	if self == nil || self.ctx == nil || self.ctx.Err() != nil || networkId == (Id{}) ||
		host == nil || host.CheckModel == nil || host.Report == nil {
		return nil, ErrProgramScheduleRefused
	}
	local, ok := self.SidecarForNetwork(networkId)
	if !ok || local == nil || local.ConfigFollower() == nil {
		return nil, ErrProgramScheduleRefused
	}
	return local.hostProgramSchedules(self.ctx, networkId, host, func() bool {
		current, ok := self.SidecarForNetwork(networkId)
		return ok && current == local
	})
}

// Register after the network enters the daemon. A previously detached
// network cannot replace the provider during installation.
func (self *Daemon) HostLocalProgramSchedules(networkId Id) (func(), error) {
	local, ok := self.SidecarForNetwork(networkId)
	if !ok || local == nil {
		return nil, ErrProgramScheduleRefused
	}
	host := local.localProgramScheduleHost()
	remove, err := self.HostProgramSchedules(networkId, host)
	if err != nil {
		return nil, err
	}
	if current, ok := self.SidecarForNetwork(networkId); !ok || current != local {
		remove()
		return nil, ErrProgramScheduleRefused
	}
	return remove, nil
}
