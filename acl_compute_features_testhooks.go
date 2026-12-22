//go:build sidecar_testhooks

// The authorization features' seam for the test worlds outside this package (DESIGN-COMPUTE §16.6; sidecartest's cloud
// world, server's sidecart3): a world that exercises a feature this build does not register yet, as FS-145 exercises
// `enclaves` (QD-1672 turns it on from a network's creation once a release implements it), adds it to the set every
// log of the process holds a base's bits to, as config_enclave_test.go's readers do inside this package
// (WithAuthFeaturesImplementedForTest). Only the sidecar_testhooks build has it, so no shipped build implements a
// feature no owner registered.

package sidecar

import (
	"fmt"
	"math/bits"
	"slices"
	"sync"
)

// Adds features to this build's implemented set, each with no implicit fragment, until the answered restore runs; a
// feature already registered keeps its own fragment, and a bit that names no feature is ignored. The set is the
// process's: a world that adds one runs beside no other world, and restores it before the next starts.
func AddAuthFeaturesImplementedForTest(features AuthFeature) (restore func()) {
	saved := authFeatureRegistrations
	registrations := slices.Clone(saved)
	for _, entry := range authFeatureNames {
		registered := slices.ContainsFunc(registrations, func(registration *authFeatureRegistration) bool {
			return registration.feature == entry.feature
		})
		if features&entry.feature == 0 || registered {
			continue
		}
		registrations = append(registrations, &authFeatureRegistration{feature: entry.feature})
	}
	slices.SortFunc(registrations, func(a *authFeatureRegistration, b *authFeatureRegistration) int {
		return int(a.feature) - int(b.feature)
	})
	authFeatureRegistrations = registrations
	var once sync.Once
	return func() {
		once.Do(func() {
			authFeatureRegistrations = saved
		})
	}
}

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
