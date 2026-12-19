//go:build !js && !ios && !android && !sdk_mobile_bind

// Only attributed scan changes reach the in-place editor.
package mcp

import (
	"crypto/sha256"
	"path/filepath"
	"testing"
)

// Capture only the version a terminal could receive.
type testIngestObserver struct {
	name   string
	sealed []byte
}

// Keep the difference between a history notice and an empty file.
func (self *testIngestObserver) FileObservedWrite(name string, digest, sealed []byte) {
	self.name, self.sealed = name, sealed
}

// A hook claim, foreign activity, symlink or escaped name cannot supply
// a version or a writer. An unsealed edit is a history notice alone.
func TestFileEditorObservedScan(t *testing.T) {
	point := &RestorePoint{root: t.TempDir()}
	digest := sha256.Sum256([]byte("other"))
	change := &RestoreChange{Path: "notes/one.md", After: &RestoreFileState{Kind: RestoreKindFile, Sha256: digest[:]}}
	for _, attribution := range []RestoreAttribution{RestoreAttributionUnknown, RestoreAttributionForeign, RestoreAttributionEdit, RestoreAttributionShell} {
		change.Attribution = attribution
		observer := &testIngestObserver{}
		ingestObserveFile(observer, point, change, []byte("other"))
		if attribution == RestoreAttributionEdit || attribution == RestoreAttributionShell {
			if observer.name != filepath.Join(point.root, change.Path) || string(observer.sealed) != "other" {
				t.Fatal("missing named edit")
			}
		} else if observer.name != "" {
			t.Fatal("guessed a writer")
		}
	}
	observer := &testIngestObserver{}
	ingestObserveFile(observer, point, change, nil)
	if observer.name == "" || observer.sealed != nil {
		t.Fatal("missing history notice")
	}
	for _, name := range []string{"../one.md", "notes/../one.md", filepath.Join(point.root, "one.md"), "."} {
		change.Path = name
		observer.name = ""
		ingestObserveFile(observer, point, change, []byte("other"))
		if observer.name != "" {
			t.Fatal("unverified path escaped")
		}
	}
}
