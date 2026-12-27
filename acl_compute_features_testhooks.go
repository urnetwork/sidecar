//go:build sidecar_testhooks

// The authorization features' seam for the test worlds outside this package (DESIGN-COMPUTE §16.6; sidecartest's cloud
// world, server's sidecart3): a world that exercises a feature this build does not register yet, as FS-145 exercises
// `enclaves` (QD-1672 turns it on from a network's creation once a release implements it), adds it to the set every
// log of the process holds a base's bits to, as config_enclave_test.go's readers do inside this package
// (WithAuthFeaturesImplementedForTest). Only the sidecar_testhooks build has it, so no shipped build implements a
// feature no owner registered.

package sidecar

import (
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

// Takes features from this build's implemented set until the answered restore runs, as a release from before them has
// it: what this process starts meanwhile, a device or a service, holds the network's bases to the smaller set and keeps
// doing so after the restore, until it starts again. The set is the process's, as AddAuthFeaturesImplementedForTest's
// is, and the two never overlap.
func RemoveAuthFeaturesImplementedForTest(features AuthFeature) (restore func()) {
	saved := authFeatureRegistrations
	// the ones taken stay behind the end of the new set, so a reader that began on the old one reads no other memory
	registrations := make([]*authFeatureRegistration, 0, len(saved))
	taken := []*authFeatureRegistration{}
	for _, registration := range saved {
		if features&registration.feature != 0 {
			taken = append(taken, registration)
			continue
		}
		registrations = append(registrations, registration)
	}
	authFeatureRegistrations = append(registrations, taken...)[:len(registrations)]
	var once sync.Once
	return func() {
		once.Do(func() {
			authFeatureRegistrations = saved
		})
	}
}
