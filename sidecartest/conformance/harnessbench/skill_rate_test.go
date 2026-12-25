package harnessbench

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Each skill has a rate for each model and strength. A run without a record is in none, and a run that names no skill adds
// nothing.
func TestSkillRates(t *testing.T) {
	round := func(model string, strength Strength, openings ...sidecar.SkillOpening) Round {
		round := Round{Provenance: Provenance{Model: model}, Strength: strength}
		for _, opening := range openings {
			round.Tasks = append(round.Tasks, TaskRun{Skills: map[string]sidecar.SkillOpening{"sidecar-git": opening}})
		}
		return round
	}
	rates := SkillRates([]Round{
		round("b", StrengthStrong, sidecar.SkillOpened, sidecar.SkillNotOpened, sidecar.SkillOpeningNotKnown),
		round("b", StrengthStrong, sidecar.SkillNotOpened, ""),
		round("b", StrengthWeak, sidecar.SkillOpened),
		{Provenance: Provenance{Model: "c"}, Strength: StrengthWeak, Tasks: []TaskRun{{}}},
		round("a", StrengthStrong, sidecar.SkillOpeningNotKnown),
	})
	want := []SkillRate{
		{Skill: "sidecar-git", Model: "a", Strength: StrengthStrong, NotKnown: 1},
		{Skill: "sidecar-git", Model: "b", Strength: StrengthStrong, Opened: 1, Known: 3, NotKnown: 2},
		{Skill: "sidecar-git", Model: "b", Strength: StrengthWeak, Opened: 1, Known: 1},
	}
	if !slices.Equal(rates, want) {
		t.Fatalf("rates %+v", rates)
	}
	if rates[0].Rare(.5) || !rates[1].Rare(.5) || rates[2].Rare(.5) {
		t.Fatal("rarely opened is said of the wrong ones")
	}
}

// A drafting model is ranked by the share of its drafts that helped, and a dropped draft counts against it.
func TestDraftingRates(t *testing.T) {
	helps, flat := &sidecar.ProgramEvalDraftReport{ProposedRule: "text"}, &sidecar.ProgramEvalDraftReport{}
	rates := DraftingRates([]DraftingTrial{{"one", helps}, {"one", nil}, {"two", helps}, {"two", helps}, {"two", flat}, {"three", flat}, {"four", helps}, {"four", flat}, {"four", flat}, {"four", helps}})
	want := []DraftingRate{{Model: "two", Drafts: 3, Helped: 2}, {Model: "four", Drafts: 4, Helped: 2}, {Model: "one", Drafts: 2, Helped: 1, Dropped: 1}, {Model: "three", Drafts: 1}}
	if !slices.Equal(rates, want) {
		t.Fatalf("rates %+v", rates)
	}
}
