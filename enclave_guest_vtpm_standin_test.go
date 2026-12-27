//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// Installs sidecartest's Shielded VM vTPM for the root's internal tests, which import no sidecartest.

import (
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/shieldedvtpm"
)

// Gives sidecar's own tests the vTPM stand-in of a package that imports sidecar, which they cannot.
func init() {
	sidecar.NewShieldedVtpmForTest = func(keys ...*sidecar.ShieldedVtpmKeyForTest) (sidecar.ShieldedVtpmForTest, error) {
		held := make([]*shieldedvtpm.AttestationKey, 0, len(keys))
		for _, key := range keys {
			held = append(held, (*shieldedvtpm.AttestationKey)(key))
		}
		vtpm, err := shieldedvtpm.New(held...)
		if err != nil {
			return nil, err
		}
		return &enclaveGuestVtpmStandIn{Vtpm: vtpm}, nil
	}
}

// A Shielded VM's vTPM for the root's internal tests.
type enclaveGuestVtpmStandIn struct {
	*shieldedvtpm.Vtpm
}

// See sidecar.ShieldedVtpmForTest.
func (self *enclaveGuestVtpmStandIn) GuestExtends() []sidecar.ShieldedVtpmExtendForTest {
	extends := []sidecar.ShieldedVtpmExtendForTest{}
	for _, extend := range self.Vtpm.Extends() {
		extends = append(extends, sidecar.ShieldedVtpmExtendForTest(extend))
	}
	return extends
}
