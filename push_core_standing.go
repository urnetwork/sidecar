//go:build !ios_extension && !sidecar_http

// A device asks for core again once the log admits it, and once its member becomes an Owner or Admin or is one no more
// (DESIGN §6.8's core topic, §7.9's Authorization features). It first asks as it comes online, before anybody admitted
// it: api then lists it no device that lacks a feature, names it no device that waits (identity_waiting_devices.go), and
// drops the features it stated at the next read of an Owner's device, which holds them for a device the log knows
// nothing of. Until its hourly read such a device could turn no feature on, and every Owner's device read it as one to
// update first.

package sidecar

// Gives the core's runner this build's reading of its standing, and has it look again at each applied entry.
func init() {
	sidecarCoreStandingAt = func(sidecar *Sidecar, sidecarId Id) sidecarCoreStanding {
		state, err := sidecar.configState()
		if err != nil {
			return sidecarCoreStanding{}
		}
		_, admitted := state.standingSidecar(sidecarId, state.TimeMs())
		return sidecarCoreStanding{admitted: admitted, signer: state.ServiceSettingsSigner(sidecarId)}
	}
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if generation := sidecar.runningGeneration(); generation != nil {
			generation.noteCoreStanding()
		}
	})
}
