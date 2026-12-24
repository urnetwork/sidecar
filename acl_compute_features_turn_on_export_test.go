//go:build !sidecar_http && !ios_extension

// The same seam for a feature that is turned on, which the builds without a config writer lack.

package sidecar

import "context"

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
