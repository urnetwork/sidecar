//go:build sidecar_testhooks && !sidecar_http && !ios_extension

// What needs the hooks linked of the runs a sidecar announces: a session that starts in the moment between the end of its
// run's last session and the forgetting of that run.

package sidecar_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A session of a run that starts as the end of the run's last one is written keeps the run: it is announced, afresh where
// the last item came to its end, and its own end is written and forgets the run.
func TestDirectoryRunStartedBeforeItsEndForgetsIt(t *testing.T) {
	for _, announced := range []bool{true, false} {
		env := newTestRunsEnv(t)
		start := env.start(sidecar.DirectoryRunClaimsAuto)
		want := 1
		if announced {
			env.clock.Advance(10 * time.Second)
			// its item, that item's end and the new session's item
			want = 3
		}
		startCount := 0
		_, remove := installTestRecordHooks(t, func(name string, key string) {
			if name != "directory.run.forget.before" {
				return
			}
			startCount += 1
			again := *start
			if err := env.runs.Started(&again); err != nil {
				t.Error(err)
			}
		})
		if err := env.runs.Ended(start.RunId); err != nil {
			t.Fatal(err)
		}
		remove()
		if startCount != 1 {
			t.Fatalf("announced %t: %d starts before the run was forgotten", announced, startCount)
		}
		env.clock.Advance(10 * time.Second)
		items := env.writer.items(t)
		if len(items) != want {
			t.Fatalf("announced %t: %d items, want %d", announced, len(items), want)
		}
		last := items[want-1]
		if last.GetState() != uint32(sidecar.DirectoryAnnouncementStateActive) || last.GetVersion() != 1 {
			t.Errorf("announced %t: the new session's item: %v", announced, last)
		}
		if announced && bytes.Equal(last.GetAnnouncementId(), items[0].GetAnnouncementId()) {
			t.Error("the new session is announced under the id of the item that ended")
		}

		if err := env.runs.Ended(start.RunId); err != nil {
			t.Fatal(err)
		}
		items = env.writer.items(t)
		if len(items) != want+1 || items[want].GetState() != uint32(sidecar.DirectoryAnnouncementStateEnded) ||
			!bytes.Equal(items[want].GetAnnouncementId(), last.GetAnnouncementId()) {
			t.Errorf("announced %t: the new session's end: %v", announced, items)
		}
		if paths := env.files.Paths(); len(paths) != 0 {
			t.Errorf("announced %t: kept after the end: %v", announced, paths)
		}
	}
}
