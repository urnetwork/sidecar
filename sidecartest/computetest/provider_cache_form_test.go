// The actual provider form against an explicit prefix cache on each API.
package computetest

import (
	"fmt"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The salt and the developer head are reusable on twelve changing calls. An
// instructions field would bill the head uncached on every one.
func TestFakePrefixCacheProviderForms(t *testing.T) {
	for _, api := range []sidecar.InferApiForm{sidecar.InferApiResponses, sidecar.InferApiMessages} {
		clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
		settings := DefaultFakePrefixCacheSettings(FakePrefixCacheForm(api))
		settings.Explicit = true
		settings.InstructionsUncached = true
		cache, err := NewFakePrefixCache(settings, clock)
		if err != nil {
			t.Fatal(err)
		}
		form := &sidecar.InferCacheForm{Api: api, Settings: sidecar.DefaultInferCacheFormSettings()}
		entry := &sidecar.InferCatalogEntry{MaxOutput: 400, Remote: &sidecar.InferRemoteModel{Cache: &sidecar.InferRemoteCache{Mode: sidecar.InferCacheModeMarked}}}
		head := strings.Repeat("synthetic coding agent. ", 500)
		for turn := range 12 {
			request := &sidecar.InferRequest{Messages: []*sidecar.InferMessage{
				{Role: sidecar.InferRoleSystem, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: head}}},
				{Role: sidecar.InferRoleUser, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: fmt.Sprintf("question %d", turn)}}},
			}}
			built, err := form.BuildRequest(&sidecar.InferProviderRequestArgs{
				Call: &sidecar.InferCall{Request: request, Entry: entry}, ProviderModelId: "synthetic-6.2",
				CallerValue: []byte("synthetic-caller"), CacheSaltLine: "[ur:" + strings.Repeat("c", 64) + "]",
			})
			if err != nil {
				t.Fatal(err)
			}
			usage, err := cache.Observe(FakePrefixCacheKey{Account: "test"}, built.Body)
			if err != nil {
				t.Fatal(err)
			}
			if usage.UncachedInstructionTokenCount != 0 || (turn == 0 && usage.ReadTokenCount != 0) || (turn > 0 && usage.ReadTokenCount < settings.MinimumTokenCount) {
				t.Fatalf("turn %d on %s: %+v", turn, api, usage)
			}
		}
	}
}
