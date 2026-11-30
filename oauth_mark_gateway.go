//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Whether a harness process's model calls pass the gateway (DESIGN-COMPUTE §25.10's Over MCP, §8.9; CONN-M13-07): the
// one question MCP asks before a limited_use service's result, or anything carrying the mark, leaves the daemon for an
// external harness, whose own model has no router in its path unless its calls carry a run handle. Only the desktop
// legs run the gateway, so only they answer.

package sidecar

// Whether process holds a run handle at this network's gateway (§8.9): a live token of a standing grant whose handle is
// that process, by pid and start time, minted by its credential command or `ur gateway run`, so the router checks each
// of its model calls against the union of the marks of its runs and of those above it before the call leaves. An
// unknown process holds none. An error where the grants do not read, which a caller takes as none.
func (self *Sidecar) GatewayRunHandleHeld(process ProcessIdentity) (bool, error) {
	if !process.Known() {
		return false, nil
	}
	store, err := self.GatewayGrants()
	if err != nil {
		return false, err
	}
	return gatewayRunHandleHeld(store, process)
}

// Whether a live token of a standing grant of store's names process as its run handle.
func gatewayRunHandleHeld(store *GatewayGrantStore, process ProcessIdentity) (bool, error) {
	if !process.Known() {
		return false, nil
	}
	views, err := store.Views(Id{})
	if err != nil {
		return false, err
	}
	for _, view := range views {
		handles, err := store.Handles(view.Grant.GrantId)
		if err != nil {
			return false, err
		}
		for _, handle := range handles {
			if handle.Process == process {
				return true, nil
			}
		}
	}
	return false, nil
}
