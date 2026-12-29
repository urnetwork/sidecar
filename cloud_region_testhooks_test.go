//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"testing"

	"github.com/urnetwork/connect/releasesig"
)

// NewSidecar takes the settings with a test's release, its keys and its collateral client in place, whose own fields
// hold nils that are no setting left out.
func TestCloudSettingsPassWithATestsReleaseAndCollateral(t *testing.T) {
	collateral, err := NewAttestCollateralClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := validSidecarSettings()
	settings.Cloud.SetEnclaveReleaseForTest(nil, &releasesig.Keys{})
	settings.Cloud.SetEnclaveCollateralForTest(collateral)
	if err := settings.validate(); err != nil {
		t.Error(err)
	}
}
