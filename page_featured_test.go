//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The featured programs of ur.io's page (page_featured.go).

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// The page's panel shows the release's skills in the native list's order, with every category, no price and no Get, and
// refuses a category there is none of.
func TestProgramPageFeaturedMatchesTheNativeList(t *testing.T) {
	review := testFeaturedReview()
	restore := programFeaturedRelease
	t.Cleanup(func() { programFeaturedRelease = restore })
	var err error
	if programFeaturedRelease, err = programCanonicalJson([]featuredReview{review}); err != nil {
		t.Fatal(err)
	}
	settings := DefaultProgramSettings()
	list := &testImportNoProviderList{testImportNoProvider: &testImportNoProvider{importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)}},
		gate: testFeaturedGate(t)}
	settings.ImportHost = list
	failure := error(nil)
	host, err := NewProgramPageHost(&ProgramPageHostArgs{Featured: func(ctx context.Context, category string) ([]ProgramImportCard, error) {
		if failure != nil {
			return nil, failure
		}
		skills, err := featuredSkillsOf(list.gate, category)
		if err != nil {
			return nil, err
		}
		cards := []ProgramImportCard{}
		for _, skill := range skills {
			cards = append(cards, ProgramImportCard{Skill: skill})
		}
		return cards, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(category string) (*programPageReply, *ProgramPageFeatured) {
		view := &ProgramPageFeatured{}
		reply := &programPageReply{Programs: view}
		request := `{"id":"f1","op":"program_featured"}`
		if category != "" {
			request = `{"id":"f1","op":"program_featured","category":"` + category + `"}`
		}
		if err := json.Unmarshal(host.HandleJson(t.Context(), []byte(request)), reply); err != nil {
			t.Fatal(err)
		}
		return reply, view
	}
	native, err := settings.FeaturedCards(t.Context(), "")
	if err != nil || len(native) != 1 {
		t.Fatalf("the native list: %+v %v", native, err)
	}
	reply, page := call("")
	if !reply.Ok || page.CanGet || !slices.Equal(page.Categories, programFeaturedCategories) || len(page.Cards) != len(native) {
		t.Fatalf("the page's panel: %+v %+v", reply, page)
	}
	for i, card := range page.Cards {
		if card.Skill.Name != native[i].Skill.Name || card.Skill.Commit != native[i].Skill.Commit || card.PricePerHour != 0 {
			t.Errorf("card %d: %+v, natively %+v", i, card, native[i])
		}
	}
	if reply, page := call(review.Pin.Category); !reply.Ok || len(page.Cards) != 1 {
		t.Fatalf("its category: %+v %+v", reply, page)
	}
	if reply, page := call("Apps and media"); !reply.Ok || page.Cards == nil || len(page.Cards) != 0 {
		t.Fatalf("an empty category: %+v %+v", reply, page)
	}
	if reply, _ := call("Most used"); reply.Ok || reply.Code != programPageCodeInvalid {
		t.Fatalf("an unknown category: %+v", reply)
	}
	failure = ErrComputePolicyNotCurrent
	if reply, _ := call(""); reply.Ok || reply.Code != programPageCodeUnavailable {
		t.Fatalf("with no current policy: %+v", reply)
	}
	failure = errors.New("synthetic")
	if reply, _ := call(""); reply.Ok || reply.Code != programPageCodeFailed {
		t.Fatalf("a failed read: %+v", reply)
	}
}
