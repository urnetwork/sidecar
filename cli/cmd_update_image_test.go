package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A cloud machine's ur says the way its own kind is updated: the wizard moves an enclave to the newest image, and refuses
// to move a plain indexer, which its owner makes anew. The markers are those the two images' builds write.
func TestUpdateNamesEachCloudImagesOwnWay(t *testing.T) {
	const move, anew = "by a planned move to the newest release's image", "delete this one once the new one serves the network"
	for marker, want := range map[string]string{
		"ur-indexer 2026.12.9-1 gcp\n":    anew,
		"ur-indexer 2026.12.9-1 aws\n":    anew,
		"ur-indexer\n":                    anew,
		"ur-enclave 2026.12.9-1 debian\n": move,
		"":                                move,
	} {
		world := newTestUpdateWorld(t, testUpdateOld)
		world.promote(testUpdateNew, 1, testUpdateStart.Add(-time.Hour), false)
		if err := os.MkdirAll(filepath.Dir(world.settings.ImageMarkerPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(world.settings.ImageMarkerPath, []byte(marker), 0o644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := world.update(nil)
		if code != urExitOk || !strings.Contains(stdout, want) || strings.Contains(stdout, move) == strings.Contains(stdout, anew) {
			t.Errorf("%q: %d %q %q", marker, code, stdout, stderr)
		}
	}
}
