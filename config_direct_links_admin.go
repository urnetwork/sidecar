//go:build !ios_extension && !sidecar_http

package sidecar

import "context"

// Direct links as a person's settings show them.
type DirectLinksStatus struct {
	On bool
	// This person's role changes it, from this device.
	MayChange bool
}

// How the network's direct links stand, and whether this device may change that: ErrSidecarActNoAuthority before a
// verified state.
func (self *Sidecar) DirectLinks() (*DirectLinksStatus, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil, ErrSidecarActNoAuthority
	}
	state := authority.client.State()
	if state == nil {
		return nil, ErrSidecarActNoAuthority
	}
	identity := self.Identity()
	return &DirectLinksStatus{
		On:        state.TeamSettings().DirectLinks,
		MayChange: identity != nil && authority.client.ConfirmedWriter() != nil && configServiceSettingsSigner(state, identity.SidecarId) == nil,
	}, nil
}

// Turns the network's direct links on or off, a person's confirmed act (SaveServiceSettings, with its refusals). It opens
// nothing to anybody: a device reaches what it reached before, by another way.
func (self *Sidecar) SetDirectLinks(ctx context.Context, on bool, origin SidecarActOrigin) error {
	_, err := self.SaveServiceSettings(ctx, &ServiceSettingsChange{DirectLinks: &on}, origin)
	return err
}
