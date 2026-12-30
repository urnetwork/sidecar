package sidecartest

import (
	"net/http"
	"slices"
	"testing"
)

// A device writes a file in a directory of its own while another maps the paths into a new epoch, and the directory is
// removed again before the cut-over (§11.6's tail row): one push names the directory and what it holds, which the mapper's
// listing has none of. The tail gives each its new token path, and the epoch begins.
func TestEvsMapperMapsADirectoryMadeWithItsFileMeanwhileEndToEnd(t *testing.T) {
	for _, removed := range []bool{false, true} {
		world := newEpochWorld(t)
		w, v := world.device("w", nil), world.device("v", nil)
		if _, err := w.write("docs/old", epochContent("docs/old", 1)); err != nil {
			t.Fatal(err)
		}
		// d leaves, so the paths go into another epoch
		world.advance([]string{"w", "v", "m", "r"}, 2, nil)
		if _, err := w.write("docs/new", epochContent("docs/new", 1)); err != nil {
			t.Fatal(err)
		}
		landed := false
		world.setIntercept(func(device *epochDevice, request *http.Request) error {
			if device != w || landed || !epochIsPush(request) {
				return nil
			}
			landed = true
			_, err := v.write("late/deep/file", epochContent("late/deep/file", 1))
			if err == nil && removed {
				_, err = v.writePaths(map[string][]byte{"late": nil})
			}
			return err
		})
		refId := world.mainRefId(w)
		if err := w.repo.TickMapper(world.ctx, refId); err != nil {
			t.Errorf("removed %t: the mapper: %v", removed, err)
			continue
		}
		world.setIntercept(nil)
		if current := world.head(refId).GetPathEpoch().GetCurrent(); current != 2 || !landed {
			t.Fatalf("removed %t: path epoch %d, the push between landed: %t", removed, current, landed)
		}
		if copied := world.copyInto(refId, 2); !copied.SourcesDropped || 0 < copied.MissedCount {
			t.Fatalf("removed %t: the copy: %+v", removed, copied)
		}
		want := []string{"docs"}
		if !removed {
			want = append(want, "late")
			world.requireReads("in the new epoch", "late/deep/file", epochContent("late/deep/file", 1))
		}
		if names, err := world.device("r", nil).list(""); err != nil || !slices.Equal(names, want) {
			t.Errorf("removed %t: the root lists %v, %v", removed, names, err)
		}
	}
}
