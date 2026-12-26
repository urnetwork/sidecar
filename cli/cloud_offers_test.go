// What own cloud offers in ur daemon as it starts: its own adapters on this build's settings, with no list of a test's.

package cli

import (
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// The daemon lists a cloud's kind of computer exactly where a create of it isn't refused as not released yet, and a
// refused create is refused before anything is begun.
func TestUrDaemonOffersOnlyTheCloudComputersItCanMake(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	running, _, _ := bootstrapTestDaemonOwner(t, ctx, net, engines)
	wizard, err := urCloudWizards.wizard(running)
	if err != nil {
		t.Fatal(err)
	}
	offers := map[string][]string{}
	for _, offer := range wizard.Clouds() {
		offers[offer.Cloud] = offer.Kinds
	}
	settings := sidecar.DefaultCloudSettings()
	for cloud := range urCloudAdapters {
		for _, kind := range settings.Clouds[cloud].Kinds {
			ask := sidecar.CloudPlanArgs{Cloud: cloud, Kind: kind, Shape: "cpu-2", Region: settings.Clouds[cloud].KindRegions[kind][0]}
			_, err := wizard.Plan(ctx, &ask)
			refused := sidecar.CloudErrorCode(err) == sidecar.CloudCodeNotReleased
			if listed := slices.Contains(offers[cloud], kind); listed == refused {
				t.Errorf("%s in %s: listed %v, refused as not released %v (%v)", kind, cloud, listed, refused, err)
			}
			if !refused {
				continue
			}
			if _, err := wizard.Create(ctx, &sidecar.CloudCreateParams{Plan: ask}); sidecar.CloudErrorCode(err) != sidecar.CloudCodeNotReleased {
				t.Errorf("a create of %s in %s: %v", kind, cloud, err)
			}
		}
	}
}
