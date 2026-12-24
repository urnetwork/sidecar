// The authorization features' seam for the external tests (package sidecar_test), which cannot reach this package's
// registrations: a test sets the features this build implements, each with its implicit fragment, until it ends.

package sidecar

import (
	"context"
	"slices"
	"testing"
)

// This build's implemented features swapped for features, each with its fragment from fragments (nil for none), until
// the test ends: what every log the test builds holds a base's bits to. A test may run beside no other that does this.
func WithAuthFeaturesImplementedForTest(t testing.TB, features AuthFeature, fragments map[AuthFeature][]byte) {
	t.Helper()
	saved := authFeatureRegistrations
	t.Cleanup(func() {
		authFeatureRegistrations = saved
	})
	registrations := []*authFeatureRegistration{}
	for _, entry := range authFeatureNames {
		if features&entry.feature == 0 {
			continue
		}
		fragment := fragments[entry.feature]
		if fragment != nil {
			if err := checkAuthFeatureFragment(fragment); err != nil {
				t.Fatalf("%s's fragment: %v", entry.feature, err)
			}
		}
		registrations = append(registrations, &authFeatureRegistration{feature: entry.feature, fragment: slices.Clone(fragment)})
	}
	authFeatureRegistrations = registrations
}

// Runs run as a release without feature, which every log made meanwhile stays: a device that did not update.
func WithoutAuthFeatureForTest(feature AuthFeature, run func()) {
	saved := authFeatureRegistrations
	defer func() {
		authFeatureRegistrations = saved
	}()
	authFeatureRegistrations = slices.DeleteFunc(slices.Clone(saved), func(registration *authFeatureRegistration) bool {
		return registration.feature == feature
	})
	run()
}

// Runs run as a release from before every feature.
func WithoutAuthFeaturesForTest(run func()) {
	saved := authFeatureRegistrations
	defer func() {
		authFeatureRegistrations = saved
	}()
	authFeatureRegistrations = []*authFeatureRegistration{}
	run()
}

// Runs run as a later release, which implements a feature this build's format doesn't name.
func WithLaterAuthFeatureForTest(run func()) {
	saved := authFeatureRegistrations
	defer func() {
		authFeatureRegistrations = saved
	}()
	authFeatureRegistrations = append(slices.Clone(saved), &authFeatureRegistration{feature: 1 << 6})
	run()
}

// What Sidecar.TurnOnAuthFeature does on a person's yes, writer the device's own, at services that implement services.
func TurnOnAuthFeatureForTest(ctx context.Context, writer *ConfigWriter, feature AuthFeature, services AuthFeature) error {
	turnOn := &authFeatureTurnOn{
		state:       writer.args.Client.State(),
		core:        &SidecarSyncCore{AuthFeatures: services},
		sidecarId:   writer.args.SidecarId,
		implemented: AuthFeaturesImplemented(),
		save: func(ctx context.Context, change *ServiceSettingsChange) error {
			return FileAuthFeatureForTest(ctx, writer, change.AuthFeatures)
		},
	}
	return turnOn.run(ctx, &AuthFeatureTurnOnArgs{Feature: feature, Confirmed: true})
}

// Files feature with none of the device's own checks, as a changed app would.
func FileAuthFeatureForTest(ctx context.Context, writer *ConfigWriter, feature AuthFeature) error {
	_, err := configSaveServiceSettings(ctx, writer, writer.args.Sign, &ServiceSettingsChange{AuthFeatures: feature})
	return err
}
