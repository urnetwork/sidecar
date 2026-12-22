//go:build sidecar_testhooks && !js

// The package's own reading of a FakeFeaturedRelease (featured.go), for a test whose devices run in its process.

package computetest

import (
	"github.com/urnetwork/sidecar"
)

// Has the package read this list, and reserve its names, in place of the ones it ships, until restore. It is one list
// for the process: call it before any device starts and restore it after the last has ended. An entry the package
// refuses is its error, and leaves the shipped list.
func (self *FakeFeaturedRelease) Install() (restore func(), err error) {
	identities := map[string]sidecar.ProgramFeaturedIdentityForTest{}
	for name, identity := range self.Identities {
		identities[name] = sidecar.ProgramFeaturedIdentityForTest{Repo: identity.Repo, Category: identity.Category}
	}
	return sidecar.SetProgramFeaturedReleaseForTest(self.Json, identities)
}
