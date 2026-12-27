//go:build !sidecar_http

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// A device whose copy of the Team's directory was never read asks for it first: an empty copy would have an Owner's takeout
// leave out all that the others made for the Team.
func TestTakeoutReadsTheDirectoryFirst(t *testing.T) {
	world := newTestDirectoryWorld(t, nil)
	_, repoId := world.announcedRepo("Recipes")
	reader := world.reader(nil)
	if items, err := reader.client.List(&sidecar.DirectoryFilter{Kind: sidecar.DirectoryAnnouncementKindRepo}); err != nil || len(items) != 0 {
		t.Fatalf("a copy that was never read has %d repositories: %v", len(items), err)
	}
	shown, err := sidecar.TakeoutShownForTest(t.Context(), reader.client)
	if err != nil || len(shown) != 1 || shown[repoId] != "Recipes" {
		t.Errorf("it shows %v: %v", shown, err)
	}
}
