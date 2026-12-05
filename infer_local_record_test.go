//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"testing"
)

// Counts every read the router requests from its remote catalog.
type testInferRecordingCatalog struct{ reads int }

// See InferRemoteCatalog.
func (self *testInferRecordingCatalog) Entries(context.Context) ([]*InferCatalogEntry, error) {
	self.reads += 1
	return nil, nil
}

// Both recorders resolve an explicit local alias without reading the remote
// catalog, and keep the canonical model in the record.
func TestLocalInferenceRecordSkipsBrokerCatalog(t *testing.T) {
	const name = "local-gemma-4-e4b"
	const canonical = name + "-off"
	t.Run("terminal", func(t *testing.T) {
		world := newTestInferRouterWorld(t, nil)
		remote := &testInferRecordingCatalog{}
		world.router.remoteCatalog = remote
		host := newTestInferDaemonHost(world.router)
		reply, err := daemonInferRun(t.Context(), host.host, &DaemonInferRunParams{Model: name, Prompt: "hello"}, host.notify)
		if err != nil || reply.Error != nil || reply.Model != canonical || !reply.Recorded || testInferText(host.events) != "local" {
			t.Fatalf("the local terminal call and its record: %+v, %v", reply, err)
		}
		if remote.reads != 0 {
			t.Fatalf("recording the local terminal call read the remote catalog %d times", remote.reads)
		}
	})
	t.Run("gateway", func(t *testing.T) {
		world := newTestInferRouterWorld(t, nil)
		remote := &testInferRecordingCatalog{}
		world.router.remoteCatalog = remote
		network := &testGatewayRecordNetwork{testGatewayFrontNetwork: &testGatewayFrontNetwork{router: world.router}}
		call, err := gatewayRecordResolve(t.Context(), network, name, "")
		if err != nil || call.Name != canonical || call.Entry.Kind != InferCatalogKindLocal {
			t.Fatalf("the local gateway record's model: %+v, %v", call, err)
		}
		front := &GatewayFronts{}
		grant := &GatewayGrant{Models: []string{canonical}}
		if err := front.checkGrantModel(t.Context(), grant, world.router, &InferRequest{Model: name}); err != nil {
			t.Fatalf("the canonical local model did not match its grant: %v", err)
		}
		if remote.reads != 0 {
			t.Fatalf("admitting and recording the local gateway call read the remote catalog %d times", remote.reads)
		}
	})
}
