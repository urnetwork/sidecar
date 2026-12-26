//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import "testing"

// An import that runs into the island's repo meanwhile, as a person's own, says nothing of a left device's branch: its
// push stays on the way and is not written out as one the island refused, and the pass after that import's end brings it.
func TestEvsQueueOfALeftDeviceWaitsForAnImportThatRuns(t *testing.T) {
	own, _ := newEvsTestImporter(t)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	left.leave(t)
	ended, err := own.mount.repo.locks.LockImport(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	taken, stays, err := left.take(t)
	ended()
	if err == nil || taken || stays != 0 {
		t.Fatalf("beside an import that runs the queue is taken %t, %v, and %d pushes stay for good", taken, err, stays)
	}
	left.says(t, "an import that runs", "notes", StorageMovingAgain)
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 0 {
		t.Fatalf("once it ended the queue is taken %t, %v, and %d pushes stay for good", taken, err, stays)
	}
	left.says(t, "a branch that came", "", "")
	if _, exported := own.export("main"); len(exported.Refs) != 1 || exported.Refs[0].Tip != left.tip {
		t.Errorf("main stands on the island at %+v, want %v", exported.Refs, left.tip)
	}
}
