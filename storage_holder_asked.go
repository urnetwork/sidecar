//go:build !sidecar_http && !ios_extension

package sidecar

// Gives the storage status its answer on the legs that dial stores; the others leave storageStatusHolderAsked nil.
func init() {
	storageStatusHolderAsked = func(sidecar *Sidecar, holderId Id) bool {
		tracker := sidecar.storeTracker()
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		dialed := false
		for _, remote := range tracker.remotes {
			if store, ok := remote.(*storageRemoteStore); ok && store.holder.SidecarId == holderId {
				if store.asked() {
					return true
				}
				dialed = true
			}
		}
		// a holder this device dials no store of is out of its reach, which no dial will tell
		return !dialed
	}
}

// Whether the holder answered, or a dial of it failed, since the store was first dialed.
func (self *storageRemoteStore) asked() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.answered || !self.offlineSince.IsZero()
}
