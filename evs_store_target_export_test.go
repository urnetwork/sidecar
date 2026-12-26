//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// CheckHeldStoreDesignationForTest is the check a holder makes of its own store as a paired device asks to join it.
func (self *Sidecar) CheckHeldStoreDesignationForTest(pin *bridge.AuthPin) error {
	return self.checkHeldStoreDesignation(pin)
}
