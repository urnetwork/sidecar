//go:build sidecar_testhooks

// A format no release has yet, for a world that runs a later release beside this one (DESIGN-COMPUTE §16.6; SCOPE-12):
// the hold of the older release and the update that ends it have no other format to be shown on.

package sidecar

import (
	"fmt"
	"math/bits"
	"slices"
	"sync"
)

// Names and implements a format of a later release, with no implicit fragment, until the answered restore runs: this
// process is then that release, and a process built without the format is the older one, which holds at the base that
// turns it on. feature is one bit the format does not name yet, else this panics. The process's, as
// AddAuthFeaturesImplementedForTest is.
func AddLaterAuthFeatureForTest(name string, feature AuthFeature) (restore func()) {
	if _, err := ParseAuthFeature(name); err == nil || name == "" || bits.OnesCount32(uint32(feature)) != 1 || feature&authFeaturesKnown() != 0 {
		panic(fmt.Sprintf("%q, bit value %d, is not a later format", name, feature))
	}
	savedNames, savedRegistrations := authFeatureNames, authFeatureRegistrations
	authFeatureNames = append(slices.Clone(savedNames), struct {
		feature AuthFeature
		name    string
	}{feature: feature, name: name})
	authFeatureRegistrations = append(slices.Clone(savedRegistrations), &authFeatureRegistration{feature: feature})
	slices.SortFunc(authFeatureRegistrations, func(a *authFeatureRegistration, b *authFeatureRegistration) int {
		return int(a.feature) - int(b.feature)
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			authFeatureNames, authFeatureRegistrations = savedNames, savedRegistrations
		})
	}
}
