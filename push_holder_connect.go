//go:build !sidecar_http && !ios_extension

// The push client and its dispatcher attach store-holder hint streams to the shared feed.

package sidecar

// A lane for holderId's evs/store hints stream (push_holder.go), on this client's versions: what a Community
// device's dialer feeds its holder's hints into (storage_hints.go).
func (self *PushClient) HolderLane(holderId Id) *PushHolderLane {
	return newPushHolderLane(self.feed, holderId)
}

// A lane for holderId's evs/store hints stream on the PushClient serving this Subprotocol (PushClient.HolderLane),
// so a component holding its generation's SidecarEnv feeds its holder's hints to the same subscribers.
// ErrSidecarPushUnattached while no client serves it.
func (self *Subprotocol) HolderLane(holderId Id) (*PushHolderLane, error) {
	client := self.pushClient.Load()
	if client == nil {
		return nil, ErrSidecarPushUnattached
	}
	return client.HolderLane(holderId), nil
}
