//go:build sidecar_testhooks && !sidecar_http && !js && !ios_extension

// The search index's part of a file erasure on the real engine (§11.12's file row; evs_file_erase_journal.go's index
// row), in a group inbox whose devices index what they write.

package sidecartest

import (
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// w goes offline once its ERASE has committed, so the index files keep the erased words; before it tries again v makes a
// new file at the path, or a directory there. The try takes the erased version out of the index files, ends the erasure
// and leaves v's file as it is. Where the person erased the new file too meanwhile, both erasures end.
func TestEvsFileEraseFinishesItsIndexThoughThePathIsWrittenAgainEndToEnd(t *testing.T) {
	path := "team/secret.txt"
	for _, c := range []struct {
		again       string
		erasedAgain bool
	}{{again: path}, {again: path + "/notes.txt"}, {again: path, erasedAgain: true}} {
		again := c.again
		world := newFileEraseWorld(t)
		w, v := world.format2Device("w"), world.format2Device("v")
		for _, device := range []*epochDevice{w, v} {
			remove, err := sidecar.InstallSearchTestIndexWriter(device.client, &sidecar.SearchTestIndexWriterArgs{IsAdmin: func(sidecar.Id) bool { return true }})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(remove)
		}
		holding := func(path string) []sidecar.SearchTestHeld {
			t.Helper()
			held, err := sidecar.SearchTestEvsFilesHolding(world.ctx, v.repo, nil, path)
			if err != nil {
				t.Fatal(err)
			}
			return held
		}
		if _, err := w.write(path, []byte("the harbor opens at dawn\n")); err != nil {
			t.Fatal(err)
		}
		indexed := holding(path)
		if len(indexed) != 1 || !indexed[0].Live {
			t.Fatalf("%s: the index files holding the file: %+v", again, indexed)
		}
		offline := atomic.Bool{}
		world.setAnswered(func(device *epochDevice, request *http.Request, response *http.Response) {
			if device == w && fileEraseIsErase(request) && response.StatusCode == http.StatusOK {
				offline.Store(true)
			}
		})
		world.setIntercept(func(device *epochDevice, _ *http.Request) error {
			if device == w && offline.Load() {
				return errors.New("the device is offline")
			}
			return nil
		})
		if erased, err := w.eraseFile(path); err != nil || erased.State != sidecar.SidecarErasureRewriting || !offline.Load() {
			t.Fatalf("%s: an erasure cut off after its ERASE: %+v, %v", again, erased, err)
		}
		world.setAnswered(nil)
		world.setIntercept(nil)

		content := []byte("the tide turns at noon\n")
		if _, err := v.write(again, content); err != nil {
			t.Fatal(err)
		}
		if c.erasedAgain {
			if erased, err := w.eraseFile(again); err != nil || erased.State != sidecar.SidecarErasureDone {
				t.Fatalf("the new file's erasure: %+v, %v", erased, err)
			}
		}
		world.clock.Advance(sidecar.DefaultEvsSettings().FileEraseRetryInterval)
		if next, err := w.client.ResumeFileErasures(world.ctx); err != nil || !next.IsZero() {
			t.Fatalf("%s: once its wait is over: due %s, %v", again, next, err)
		}
		listed, err := w.repo.Erasures(world.ctx)
		if want := map[bool]int{false: 1, true: 2}[c.erasedAgain]; err != nil || len(listed) != want {
			t.Fatalf("%s: %d erasures listed, %v", again, len(listed), err)
		}
		for _, erasure := range listed {
			if erasure.State != sidecar.SidecarErasureDone || erasure.Path != path {
				t.Fatalf("%s: an erasure is listed %+v", again, erasure)
			}
		}
		for _, held := range holding(path) {
			if held.Version <= indexed[0].Version {
				t.Fatalf("%s: %s still holds the erased version %d", again, held.Path, held.Version)
			}
		}
		if c.erasedAgain {
			if held := holding(again); len(held) != 0 {
				t.Fatalf("%s erased again is held by %+v", again, held)
			}
			continue
		}
		live := 0
		for _, held := range holding(again) {
			if held.Live {
				live += 1
			}
		}
		if live != 1 {
			t.Fatalf("%s: %d index files hold the new file", again, live)
		}
		world.requireReads("after the erasure", again, content)
	}
}
