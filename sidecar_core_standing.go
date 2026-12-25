//go:build !ios_extension && !sidecar_http

// Reading core again as this device comes to stand higher in its network's log (DESIGN §6.8's sync routes;
// DESIGN-COMPUTE §16.6). A device reads core as it comes online, before a person lets it in, and api answers by the log:
// to a device it does not hold it names nobody, and what that device stated of its release is dropped at the next
// reading of an Owner's or Admin's. Kept for its hour, that answer would have a new computer count as one that lacks
// every feature, and would leave an Owner's new computer unable to turn one on: a role made there would not move its
// people's addresses (TeamAddressMoves). So the device asks again once the log admits it, and once its member becomes an
// Owner or Admin. What it loses asks for nothing: what it may do is judged by the log at each act.

package sidecar

func init() {
	registerSidecarEntryListener(func(self *Sidecar, entry *SidecarAuthorityEntry) {
		self.refreshCoreAsStandingRises()
	})
}

// How this device stands in its newest verified state, unadmitted before one.
func (self *Sidecar) coreStanding() sidecarCoreStanding {
	state, err := self.configState()
	if err != nil {
		return sidecarCoreUnadmitted
	}
	sidecarId := self.authFeatureSidecarId()
	if row := state.SidecarRow(sidecarId); row == nil || row.GetRevokedAt() != 0 {
		return sidecarCoreUnadmitted
	}
	if state.ServiceSettingsSigner(sidecarId) {
		return sidecarCoreManaging
	}
	return sidecarCoreAdmitted
}

// Has the running generation's reader ask again, once, where this device stands higher than when it last asked. With no
// reader there is nothing to ask again: one that starts later asks at the standing the device has then.
func (self *Sidecar) refreshCoreAsStandingRises() {
	generation := func() *sidecarGeneration {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.generation == nil || self.generation.core.done == nil {
			return nil
		}
		return self.generation
	}()
	if generation == nil {
		return
	}
	asked, standing := generation.core.asked.Load(), int32(self.coreStanding())
	// the standing is noted here, so the entries that follow before the reader asks bring no second request
	if asked < standing && generation.core.asked.CompareAndSwap(asked, standing) {
		generation.refreshCore()
	}
}
