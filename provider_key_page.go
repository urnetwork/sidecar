//go:build !ios_extension && !sidecar_http

// A person's own provider keys in ur.io's page Worker (DESIGN-THIRD-PASS §56.11; QD-2038), which every app needs since each
// works alone: a key typed there is sealed there, and one typed elsewhere is sealed to it when it asks, as to a computer.
//
// The Worker runs on the key origin, and it alone may: the build is its own (sidecarEnrolledPageLeg), the page's program
// has installed the keys there (InstallPageProviderKeys), and at every use of the seal, not only at the first, the device
// is the member's own by the network's signed rows: admitted, consented, in good standing, with no capability that makes
// it a reading page or another kind of sidecar. A burner, a share's page, a read-only page and any other JavaScript build
// hold no key and are sealed none. A revocation ends it at the next use.
//
// What it may open is a provider's key and nothing else (providerKeyPagePurpose): not a login, a plan or a client's
// secret, each of which has its own host and its own purpose. The page's scripts get no key in any reply, since no reply
// has a field for one.
//
// Functions here are safe for concurrent use.

package sidecar

import "strings"

// One installation, for the lifetime of the Worker's network.
type providerKeyPageRegistration struct {
	sidecar *Sidecar
}

// Lets this Worker hold its person's provider keys, until the answer is called. ErrDeviceSealRefused on every other build
// and where they are installed already.
func (self *Sidecar) InstallPageProviderKeys() (func(), error) {
	if self == nil || !sidecarEnrolledPageLeg {
		return nil, ErrDeviceSealRefused
	}
	store, err := self.ProviderKeyStore()
	if err != nil {
		return nil, err
	}
	registration := &providerKeyPageRegistration{sidecar: self}
	if !store.page.CompareAndSwap(nil, registration) {
		return nil, ErrDeviceSealRefused
	}
	store.poke()
	return func() {
		store.page.CompareAndSwap(registration, nil)
	}, nil
}

// Whether secret is a provider's key: the only value the keys' host opens or seals for a page.
func providerKeyPagePurpose(secret *DeviceSealedSecret) bool {
	if secret == nil || secret.Platform != DeviceSealPlatformAny {
		return false
	}
	provider, found := strings.CutPrefix(secret.Purpose, providerKeyPurposePrefix)
	return found && ProviderKeyDefinitionOf(provider) != nil
}

// Whether this Worker holds its person's keys now: see the file header.
func (self *Sidecar) providerKeyPageMember(me *deviceSealSelf) bool {
	if !sidecarEnrolledPageLeg || !self.Admitted() || self.ctx.Err() != nil {
		return false
	}
	store, err := self.ProviderKeyStore()
	if err != nil {
		return false
	}
	registered := store.page.Load()
	return registered != nil && registered.sidecar == self && self.pageMemberStands(me) && store.page.Load() == registered
}

// Whether me is this Worker's own device and stands now: see providerKeyPageStands.
func (self *Sidecar) pageMemberStands(me *deviceSealSelf) bool {
	state, err := self.verifiedConfigState()
	if err != nil {
		return false
	}
	nowMs := max(state.TimeMs(), clockOrReal(self.clock).Now().UnixMilli())
	return providerKeyPageStands(state, self.currentIdentity(), me, nowMs)
}

// Whether me is its member's own enrolled page device by state's signed rows at nowMs, with the rights of a device of
// theirs and no other capability.
func providerKeyPageStands(state *ConfigState, identity *SidecarIdentity, me *deviceSealSelf, nowMs int64) bool {
	if me == nil || me.MemberId == nil || me.ReadOnly || identity == nil || identity.SidecarId != me.SidecarId {
		return false
	}
	own := pageMemberAdmission(state, identity)
	if own == nil || own.MemberId != *me.MemberId {
		return false
	}
	_, standing := state.standingSidecar(me.SidecarId, nowMs)
	return standing
}
