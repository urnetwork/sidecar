//go:build !ios_extension

// Whether the network needs a newer version than this one (owner decision 1264; DESIGN-COMPUTE.md §16.6's hold): the one
// line that every app and ur show, with the way to update, until this version knows what the network turned on.

package sidecar

// Whether this device's log is held by something this version doesn't know. It is there again after a restart, once the
// kept log is read, and ends with a version that knows it, from that version's start. False while it isn't known: the
// line is never a guess. Safe for concurrent use.
func (self *Sidecar) UpdateRequired() bool {
	follower := self.ConfigFollower()
	return follower != nil && follower.UpgradeHold() != nil
}

// The hold of the follower's log, whether or not it stands: a new device's start may meet one. Nil for none, for a fork
// and for a re-derivation's wait, which an update doesn't end, and for the hold that the version before this one kept at
// a feature which this one has: the update is done, and this version's own reading ends that hold. One kept at a word of the
// policy asks for the update from the start, before the first read (DESIGN-COMPUTE.md §16.6, owner decision 1247): the kept
// log doesn't say which word it was, so a version that knows it asks too until it has read there. Safe for concurrent use.
func (self *SidecarConfigFollower) UpgradeHold() *ConfigForkError {
	client := self.followingClient()
	if client == nil {
		return nil
	}
	hold := client.Fork()
	if !hold.Held() || hold.Rederiving {
		return nil
	}
	if !hold.UnknownWord && hold.UpgradeRequired&^AuthFeaturesImplemented() == 0 {
		return nil
	}
	return hold
}

// Tells the host of a hold once it can be asked for, which is the end of the read that met it: the client's own event
// may come earlier, before it or this follower holds what stopped it. A hold ends only with another version, so one is
// all there is to tell. Until the client closes.
func (self *SidecarConfigFollower) tellUpgradeHold(client *ConfigClient) {
	for {
		_, changed := client.stopped.Get()
		if hold := self.UpgradeHold(); hold != nil {
			self.sidecar.emitEvent(authFeatureUpgradeEvent(hold))
			return
		}
		select {
		case <-changed:
		case <-client.ctx.Done():
			return
		}
	}
}
