//go:build !js && !ios && !android && !sdk_mobile_bind

// ur directory request sock:<name> (§16.11's Surfaces row): a person asks to reach one of the network's own sockets by
// its name. A request holds the socket's name token and never the name (§9.4), and the token is made here with the key
// that every device let in to the network holds.

package sidecar

import (
	"errors"
	"fmt"
	"strings"
)

// The names of sockets that a request can't ask for, and a device that can't name any.
var (
	ErrDirectorySocketName = errors.New("a request names one of the network's own sockets, as in sock:build/cache")
	ErrDirectorySocketKey  = errors.New("this device doesn't hold the network's key for socket names, so nothing was filed: ur status says how it stands")
)

// Puts the name token of a target sock:<name> in its place, made with ring's newest key. Params with another target are
// left as they are. A tls/ or smtp/ name stands for a public address, which no grant opens.
func (self *DaemonDirectoryRequestParams) TokenSocketTarget(ring *SocketKeyRing) error {
	text, isSocket := strings.CutPrefix(self.Target, "sock:")
	if !isSocket {
		return nil
	}
	name, namespace, err := ParseSocketName(text)
	if err != nil || !namespace.blinded() {
		return ErrDirectorySocketName
	}
	if ring == nil {
		return ErrDirectorySocketKey
	}
	token, err := ring.Current().TokenPath(name)
	if err != nil {
		return fmt.Errorf("%w: no token", ErrDirectorySocketName)
	}
	self.Target, self.SocketToken = "", token
	return nil
}
