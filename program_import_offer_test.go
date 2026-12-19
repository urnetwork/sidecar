//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A rate change may occur while the person reviews the approval card.
type importOfferFixture struct {
	*importRunnerFixture
	reads  int
	moveAt int
}

func (self *importOfferFixture) ImportModelPrice(ctx context.Context, model string) (ProgramImportModelPrice, error) {
	self.reads++
	price, err := self.importRunnerFixture.ImportModelPrice(ctx, model)
	if self.moveAt > 0 && self.reads >= self.moveAt {
		price.OutputNanoUsdPerMillion++
	}
	return price, err
}

func TestProgramImportModelQuote(t *testing.T) {
	for _, moveAt := range []int{0, 2, 3} {
		host := &importOfferFixture{importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)}, moveAt: moveAt}
		settings := DefaultProgramSettings()
		settings.ImportHost = host
		review, err := settings.DetectPack(t.Context(), &ProgramPackRequest{Input: "fixtures/folding", Options: ProgramImportOptions{Harness: "codex", SetupHosts: []string{"registry.example"}}})
		if err != nil || review.Offer == nil || review.Offer.PricePerHour == 0 || review.Offer.ModelPrice.Model != review.Reference.Fields.Model ||
			review.Offer.ModelPrice.CachedInputNanoUsdPerMillion != 200_000 || review.Offer.ModelPrice.OutputNanoUsdPerMillion != 3_000_000 {
			t.Fatalf("missing rate %v", err)
		}
		state, err := settings.GetPack(t.Context(), review.Reference, review.Offer, true)
		if moveAt == 0 {
			if err != nil || state == nil || state.Phase != "ready" || len(host.saved) != 1 {
				t.Fatal("unchanged model price refused", err)
			}
		} else if !errors.Is(err, ErrProgramImportChanged) || len(host.saved) != 0 || len(host.steps) != 0 || (moveAt == 2 && len(host.broker) != 0) {
			t.Fatalf("rate move at %d allowed side effects: %v, %v", moveAt, host.steps, err)
		}
	}
}
