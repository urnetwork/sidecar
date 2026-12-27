//go:build !ios_extension && !sidecar_http

// Support on a network that keeps its own storage (number 1552 of the release's record; DESIGN-COMPUTE §28.10). Its log
// lies on its own devices, so api, which mints support's token there by its record of the client alone, can't see that
// a device is read-only, paired, parked or not let in. The device's own log says it, by the table that api reads
// elsewhere (AclFeedbackScopes), so such a device asks for no token, and any other for what the table gives it.

package sidecar

import "errors"

// The scopes to ask for of scopes: all of them where api holds the log, or while this device has no verified state.
func (self *Sidecar) supportScopesOfOwnLog(scopes []string) ([]string, error) {
	limits, _ := self.StorageLimits()
	if local, _ := storageLimitsStoreLocal(limits); !local {
		return scopes, nil
	}
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if identity == nil || err != nil {
		return scopes, nil
	}
	grant, err := AclFeedbackScopes(state, &AclExchangeRequest{
		SidecarId: identity.SidecarId,
		Audience:  AclTokenAudienceFeedback,
		Scopes:    scopes,
		Now:       self.clock.Now(),
	})
	switch {
	case errors.Is(err, ErrAclFeedbackRefused):
		return nil, err
	case err != nil:
		return scopes, nil
	}
	return grant.Scopes, nil
}
