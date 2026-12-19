//go:build darwin && cgo && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

package fileevents

import (
	"path/filepath"
	"slices"
	"testing"
)

// A discarded stream cannot turn an absolute or escaped path into a
// narrower rescan than the root.
func TestFileEventScope(t *testing.T) {
	var changed []string
	root := t.TempDir()
	watch := &Watch{root: root, changed: func(name string) { changed = append(changed, name) }}
	watch.receive(filepath.Join(root, "a", "note"), 11, false)
	watch.receive(filepath.Join(root, "a"), 12, true)
	watch.receive(filepath.Join(root, "..", "private"), 13, false)
	watch.receive(root, 0, true)
	if !slices.Equal(changed, []string{"a/note", "", "", ""}) || watch.Cursor().Event != 13 {
		t.Fatal(changed, watch.Cursor())
	}
}
