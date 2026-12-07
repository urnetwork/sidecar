//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"slices"
	"testing"
)

// The saved view keeps the selected definitions in id order and returns an empty collection for no favorites.
func TestProgramFavoriteRows(t *testing.T) {
	snapshot := &ProgramDefinitionSnapshot{Versions: []*ProgramVersion{
		{Program: &Program{Id: Id{1}, Name: "First", Kind: ProgramKindPrompt, Favorite: true}},
		{Program: &Program{Id: Id{2}, Name: "Unstarred", Kind: ProgramKindImported}},
		{Program: &Program{Id: Id{3}, Name: "Third", Kind: ProgramKindDerived, Favorite: true}},
	}}
	want := []ProgramFavoriteRow{
		{Id: Id{1}, Name: "First", Kind: ProgramKindPrompt},
		{Id: Id{3}, Name: "Third", Kind: ProgramKindDerived},
	}
	if got := programFavoriteRows(snapshot); !slices.Equal(got, want) {
		t.Fatalf("saved favorite rows = %+v, want %+v", got, want)
	}
	if got := programFavoriteRows(&ProgramDefinitionSnapshot{}); got == nil || 0 < len(got) {
		t.Fatalf("empty saved favorite rows = %#v, want an empty slice", got)
	}
}
