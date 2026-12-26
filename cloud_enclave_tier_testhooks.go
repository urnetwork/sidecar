//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// A device that follows a fixture's log has no config state of its own, so the privacy tiers its network and its person
// turned on can't be read there, and an enclave's create is refused. A test's wizard takes them as they stand in a
// network and for a person that changed none.

package sidecar

import (
	"context"
	"errors"
)

// Has wizard take the network's tiers and the person's from their defaults. The tier the signed policy gives the
// enclave, the gate that judges it and the tiers' page are the device's own.
func InstallCloudEnclaveTierDefaultsForTest(wizard *CloudWizard) error {
	if wizard == nil {
		return errors.New("a test wizard is required")
	}
	device := wizard.args.Sidecar
	wizard.enclaveTier = func(ctx context.Context, cloud string, machineType string) (ModelTier, error) {
		return device.enclaveTierAllowedBy(ctx, NewComputeModelGate(nil, nil, device.settings.Infer), cloud, cloudEnclaveLabel(cloud, machineType))
	}
	return nil
}
