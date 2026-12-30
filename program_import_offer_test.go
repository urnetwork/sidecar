//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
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

// The runner of the import tests, with or without an enclave provider.
type testFeaturedCardsHost struct {
	*importRunnerFixture
	none   bool
	offers int
	// why no offer can be read, nil for one that can
	err error
}

func (self *testFeaturedCardsHost) noEnclaveProvider() bool {
	return self.none
}

func (self *testFeaturedCardsHost) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	self.offers++
	if self.err != nil {
		return nil, self.err
	}
	return self.importRunnerFixture.EnclaveOffer(ctx, size)
}

// Where the price list can't be read the release's skills still show, each saying that its price isn't known, and a Get's
// review says why (T54). An offer that isn't what was asked for, and a call that ended, still answer nothing.
func TestProgramFeaturedCardsWhileNoOfferCanBeRead(t *testing.T) {
	skills := []ProgramFeaturedSkill{{Name: "folding"}, {Name: "writing"}}
	fixture := &importRunnerFixture{importFixture: testImportFixture(t)}
	host := &testFeaturedCardsHost{importRunnerFixture: fixture}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	away := errors.New("the price list did not answer")
	for _, err := range []error{away, ErrEnclaveNoProvider, nil} {
		host.err = err
		cards, cardsErr := settings.featuredCards(t.Context(), skills)
		if cardsErr != nil || len(cards) != 2 || cards[0].Skill.Name != "folding" || cards[1].Skill.Name != "writing" {
			t.Fatalf("no offer for %v: %+v, %v", err, cards, cardsErr)
		}
		for _, card := range cards {
			if (card.PricePerHour == 0) != (err != nil) || card.PriceUnread != (err == away) {
				t.Fatalf("no offer for %v: %+v", err, card)
			}
		}
	}
	host.err = away
	if review, err := settings.DetectPack(t.Context(), &ProgramPackRequest{Input: "fixtures/folding", Options: ProgramImportOptions{Harness: "codex", SetupHosts: []string{"registry.example"}}}); !errors.Is(err, away) || review != nil {
		t.Fatalf("a review with no price list: %+v, %v", review, err)
	}
	host.err = ErrProgramImportChanged
	if cards, err := settings.featuredCards(t.Context(), skills); !errors.Is(err, ErrProgramImportChanged) || cards != nil {
		t.Fatalf("an offer of something else: %+v, %v", cards, err)
	}
	host.err = away
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if cards, err := settings.featuredCards(ctx, skills); !errors.Is(err, away) || cards != nil {
		t.Fatalf("a call that ended: %+v, %v", cards, err)
	}
}

// The skills of a release can be read while nobody provides an enclave: without a price, and without asking for one.
func TestProgramFeaturedCardsWithoutProvider(t *testing.T) {
	skills := []ProgramFeaturedSkill{{Name: "folding"}, {Name: "writing"}}
	host := &testFeaturedCardsHost{importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)}, none: true}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	for _, none := range []bool{true, false} {
		host.none = none
		cards, err := settings.featuredCards(t.Context(), skills)
		if err != nil || len(cards) != 2 || cards[0].Skill.Name != "folding" || cards[1].Skill.Name != "writing" {
			t.Fatal(none, cards, err)
		}
		if (cards[0].PricePerHour == 0) != none || cards[0].PricePerHour != cards[1].PricePerHour || (host.offers == 0) != none {
			t.Fatal("price", none, cards, host.offers)
		}
	}
	if cards, err := settings.featuredCards(t.Context(), nil); err != nil || cards == nil || len(cards) != 0 || host.offers != 1 {
		t.Fatal("an empty release", cards, err, host.offers)
	}
}
