//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// Models while the store is silent (DESIGN-COMPUTE 7.10): one on this device runs by the settings that the device last read, and one
// anywhere else needs them read now.

package sidecar

import (
	"context"
	"testing"
)

// The key of a device that is offline: the vault doesn't answer, and for a model on the device the copy does.
type testInferHeldKey struct {
	held *HarnessModelsKeyRead
	err  error
}

func (self *testInferHeldKey) ModelsKey(ctx context.Context) (*HarnessModelsKeyRead, error) {
	return nil, ErrStorageHolderOffline
}

func (self *testInferHeldKey) ModelsKeyOnDevice(ctx context.Context) (*HarnessModelsKeyRead, error) {
	return self.held, self.err
}

func TestCheckOfflineLocalOnly(t *testing.T) {
	key := &testInferHeldKey{held: &HarnessModelsKeyRead{Key: &HarnessModelsKey{}, Config: &MemberHarnessConfigRead{OnDevice: true}}}
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.sources.ModelsKey = key
		for _, provider := range []string{"chutes", "tinfoil", "engy"} {
			world.acks.acknowledge("inference:"+provider, 1)
		}
	})
	if err := world.infer(t, testInferRequest("local-gemma-4-e4b-off", "")); err != nil {
		t.Fatal("a model on the device, with the copy:", err)
	}
	ran := world.dispatched()
	// TEE instances with one and with several sellers, and direct providers
	for _, model := range []string{"tinfoil-gpt-oss-120b-high", "chutes-qwen3.8-27b-tee-high", "engy-glm-5.2-off", "engy-deepseek-v4.1-flash-off"} {
		refused := testInferErrorOf(t, world.infer(t, testInferRequest(model, "")), InferErrorModelRefused)
		if refused.Reason != InferRefusedRuleConnection {
			t.Errorf("%s: %+v", model, refused)
		}
	}
	if world.dispatched() != ran || len(world.policy.operations) != 0 {
		t.Error("a remote call went on with the copy")
	}

	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range catalog.Entries() {
		if entry.Kind == InferCatalogKindSearch {
			continue
		}
		if want := entry.remote(); entry.NeedsConnection != want || (entry.Unavailable == inferNeedsConnectionMessage) != want {
			t.Errorf("%s-%s: needs a connection %t, %q", entry.Provider, entry.Model, entry.NeedsConnection, entry.Unavailable)
		}
	}

	key.held.Key.Allow = []string{"chutes-*"}
	testInferErrorOf(t, world.infer(t, testInferRequest("local-gemma-4-e4b-off", "")), InferErrorModelRefused)
	key.held, key.err = nil, ErrHarnessConfigNeverRead
	testInferErrorOf(t, world.infer(t, testInferRequest("local-gemma-4-e4b-off", "")), InferErrorModelRefused)
}
