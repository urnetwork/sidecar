//go:build !sidecar_http && !ios_extension

// The names a device keeps to on §9's sockets, whatever the network's policy would allow it. ur.io's page runs a whole
// Sidecar, but a browser has the sockets for its mail and for its network's store alone (§3.6, D-SOCK-18; owner decisions
// 1150 and 1440): it listens on smtp/25/mx while the page is open, and dials ur/smtpedge for the mail it sends and
// evs/store for the store another device holds. The settings of its build name them (DefaultSidecarSocketSettings), and
// each listen and each dial of the component is held to them before anything is asked of a person or of the service.
// Whoever verifies a browser's claim refuses it any other name as well (AclState.MayListen).

package sidecar

import "slices"

// ErrSocketDenied where the device doesn't listen on name.
func (self *SidecarSocketNamesSettings) checkListen(name string) error {
	if self == nil || slices.Contains(self.Listen, name) {
		return nil
	}
	return &SocketCodeError{Err: ErrSocketDenied}
}

// ErrSocketDenied where the device doesn't dial address: a listed name under no other network's label.
func (self *SidecarSocketNamesSettings) checkDial(address *SocketAddress) error {
	if self == nil {
		return nil
	}
	name, _, err := ParseSocketName(address.Name)
	if err != nil {
		return err
	}
	if address.NetworkLabel != "" || !slices.Contains(self.Dial, name) {
		return &SocketCodeError{Err: ErrSocketDenied}
	}
	return nil
}
