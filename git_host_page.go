//go:build !ios_extension && !sidecar_http

// A person's SSH keys for git hosts in ur.io's page Worker (DESIGN-UI.md D-UI-60; owner decisions 1423 and 1449), as their
// provider keys are there (provider_key_page.go): a key made or brought in the key origin's own sheet is sealed in the
// Worker, one of another device is sealed to it when it asks, and both end with the browser's admission.
//
// The Worker may hold one while its program installed the keys there, and while it is the member's own device by the
// network's signed rows, which each use of the seal looks at again. A burner, a page that only reads, a share's page and
// every other JavaScript build hold none and are sealed none. What the host opens for a page is an SSH key for git hosts
// and nothing else (gitHostKeyPagePurpose). No reply has a field for a key.
//
// Functions here are safe for concurrent use.

package sidecar

// One installation, for the lifetime of the Worker's network.
type gitHostPageRegistration struct {
	sidecar *Sidecar
}

// Lets this Worker hold its person's SSH keys, until the answer is called. ErrDeviceSealRefused on every other build and
// where they are installed already.
func (self *Sidecar) InstallPageGitHostKeys() (func(), error) {
	if self == nil || !sidecarEnrolledPageLeg {
		return nil, ErrDeviceSealRefused
	}
	setup, err := self.GitHostSetup()
	if err != nil {
		return nil, err
	}
	registration := &gitHostPageRegistration{sidecar: self}
	if !setup.page.CompareAndSwap(nil, registration) {
		return nil, ErrDeviceSealRefused
	}
	setup.poke()
	return func() {
		setup.page.CompareAndSwap(registration, nil)
	}, nil
}

// Whether secret is an SSH key for git hosts: the only value this host opens or seals for a page.
func gitHostKeyPagePurpose(secret *DeviceSealedSecret) bool {
	return secret != nil && secret.Platform == DeviceSealPlatformAny && secret.Purpose == gitHostKeySealPurpose
}

// Whether this Worker holds its person's SSH keys now: see the file header.
func (self *Sidecar) gitHostPageMember(me *deviceSealSelf) bool {
	if !sidecarEnrolledPageLeg || !self.Admitted() || self.ctx.Err() != nil {
		return false
	}
	setup, err := self.GitHostSetup()
	if err != nil {
		return false
	}
	registered := setup.page.Load()
	return registered != nil && registered.sidecar == self && self.pageMemberStands(me) && setup.page.Load() == registered
}
