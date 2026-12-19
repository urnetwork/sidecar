//go:build !ios_extension && !sidecar_http

// A call parked by one draft cannot be released by a different editor,
// and a later edit cannot spend a signal from a prior interval.
package sidecar

import "testing"

// Hold the same path twice, checking identity, order and release.
func TestFileEditorHoldAndRelease(t *testing.T) {
	workspace := &harnessWorkspace{}
	key := fileHoldKey{workspace: workspace, path: "notes/file.md"}
	device := newFileIdentity()
	first := &fileOpenSession{device: device, holdKey: key}
	second := &fileOpenSession{device: device, holdKey: key}
	editors := &fileEditors{sessions: map[string]*fileOpenSession{"first": first, "second": second}}
	if editors.held(device, key) != nil {
		t.Fatal("a clean editor parked a write")
	}
	editors.hold(first, true)
	old := editors.held(device, key)
	if old == nil || editors.held(newFileIdentity(), key) != nil || editors.held(device, fileHoldKey{workspace: &harnessWorkspace{}, path: key.path}) != nil {
		t.Fatal("wrong identity held")
	}
	editors.hold(second, true)
	editors.hold(first, false)
	select {
	case <-old:
	default:
		t.Fatal("old interval was not released")
	}
	next := editors.held(device, key)
	if next == nil || next == old {
		t.Fatal("release spent another editor's hold")
	}
	select {
	case <-next:
		t.Fatal("second editor released too early")
	default:
	}
	editors.hold(second, false)
	editors.hold(first, true)
	if editors.held(device, key) == old {
		t.Fatal("a stale signal was reused")
	}
}

// A notice follows one interval. Reusing a path cannot revive it.
func TestFileEditorWaitingWriterIntervals(t *testing.T) {
	editors := &fileEditors{}
	a := &fileOpenSession{}
	b := &fileOpenSession{}
	editors.hold(a, true)
	editors.hold(b, true)
	defer editors.hold(b, false)
	done := editors.announce(a.released, "writer")
	defer done()
	if editors.waiter(a) != "writer" || editors.waiter(b) != "" {
		t.Fatal("waiters crossed sessions")
	}
	duplicate := editors.announce(a.released, "writer")
	duplicate()
	if editors.waiter(a) != "writer" {
		t.Fatal("canceling a second call removed the first")
	}
	editors.hold(a, false)
	editors.hold(a, true)
	defer editors.hold(a, false)
	if editors.waiter(a) != "" {
		t.Fatal("stale waiter followed a later edit")
	}
	done()
	if len(editors.waiters) != 0 {
		t.Fatal("watcher survived cancellation")
	}
}
