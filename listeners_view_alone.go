//go:build !ios_extension && !sidecar_http

// The network's lists for a device that has nothing to list: a browser's page (DESIGN-UI.md's BR1 to BR4 on ur.io; owner
// decision 1165). It holds no port, no bridge and no way into the overlay, so it binds no host: nothing of it is built,
// published or asked to be, and listeners:publish is never put before its person. What it shows of each entry is whether
// the network's rules let this viewer in, as on any device of theirs with URnetwork, and not whether the page reaches
// it, which it never does.

package sidecar

import (
	"errors"
	"fmt"
)

// The view with no host that showed the lists has ended: what an open view still holds of them is not current.
var ErrListenersViewOver = errors.New("listeners: this view of the network's lists is over")

// A view with no host.
type listenersViewAlone struct {
	// the hook's own evaluation, nil evaluates nothing
	reach ListenersReachFunction
}

// Has the component's viewer answer with no host bound, over reach, device's BridgeListenerReach, until the returned
// function ends it. Every overlay entry is judged as though this device could send into the overlay. ErrListenersBound
// while a host is bound or another view stands alone, and a host that comes meanwhile is refused the same way. At its
// end, the component's close too, every open view is told, and reads ErrListenersViewOver until a host or another view
// stands in its place.
func (self *ListenersComponent) ViewAlone(reach ListenersReachFunction) (func(), error) {
	if _, err := self.Viewer(); err != nil {
		return nil, err
	}
	alone := &listenersViewAlone{reach: reach}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.closed:
		return nil, fmt.Errorf("%w: %s: %w", ErrComputeComponentUnavailable, listenersComponentName, ErrSidecarClosed)
	case self.binding != nil, self.alone != nil:
		return nil, ErrListenersBound
	}
	self.alone, self.aloneOver = alone, false
	return func() { self.endAlone(alone) }, nil
}

// Ends alone where it still stands, and tells the open views.
func (self *ListenersComponent) endAlone(alone *listenersViewAlone) {
	ended := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.alone != alone {
			return false
		}
		self.alone, self.aloneOver = nil, true
		return true
	}()
	if ended {
		self.viewer.changed()
	}
}

// ErrListenersViewOver once a view with no host has ended, until something stands in its place.
func (self *ListenersComponent) checkAloneOver() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.aloneOver {
		return ErrListenersViewOver
	}
	return nil
}

// The view with no host, nil for none.
func (self *ListenersComponent) currentAlone() *listenersViewAlone {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.alone
}
