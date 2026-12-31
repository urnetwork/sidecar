//go:build unix && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// An old export goes, and an old clone only where nothing in it is only there. What was used lately stays. An export went
// without a look, with what a person had put into its folder.
func TestOldScriptCopiesGoOnceNothingIsOnlyThere(t *testing.T) {
	base, now := t.TempDir(), time.Unix(1800000000, 0)
	make := func(name string, age time.Duration, history bool) {
		t.Helper()
		directory := filepath.Join(base, name)
		for _, folder := range []string{".git/objects", ".git/refs"} {
			if err := os.MkdirAll(filepath.Join(directory, folder), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		files := []string{".git/HEAD", ".git/index"}
		if history {
			files = append(files, ".git/"+scriptHistoryName)
		}
		if !strings.HasSuffix(name, "alone") {
			files = append(files, "a.txt")
		}
		for _, file := range files {
			if err := os.WriteFile(filepath.Join(directory, file), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, file := range append(files, ".git/objects", ".git/refs", ".git", ".") {
			if err := os.Chtimes(filepath.Join(directory, file), now.Add(-age), now.Add(-age)); err != nil {
				t.Fatal(err)
			}
		}
	}
	const day = 24 * time.Hour
	make("run1/export-old-alone", 20*day, true)
	make("run1/export-old-and-more", 20*day, true)
	make("run1/export-new-alone", day, true)
	make("run1/export"+scriptCopyGoneSuffix, 20*day, false)
	make("run1/export"+scriptCopyPartSuffix, day, false)
	make("run2/clone-done", 20*day, false)
	make("run3/clone-unpushed", 20*day, false)
	make("person/clone-new", day, false)
	asked := []string{}
	pruneScriptCopies(t.Context(), base, now.Add(-14*day), func(directory string) bool {
		asked = append(asked, filepath.Base(directory))
		return strings.Contains(directory, "clone-done")
	})
	left, err := filepath.Glob(filepath.Join(base, "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range left {
		left[i], _ = filepath.Rel(base, left[i])
	}
	if !slices.Equal(left, []string{"person/clone-new", "run1/export-new-alone", "run1/export-old-and-more", "run1/export.part", "run3/clone-unpushed"}) || !slices.Equal(asked, []string{"export-old-and-more", "clone-done", "clone-done" + scriptCopyAwaySuffix, "clone-unpushed"}) {
		t.Errorf("left %v, asked about %v", left, asked)
	}
	if _, err := os.Stat(filepath.Join(base, "run2")); !os.IsNotExist(err) {
		t.Errorf("an empty folder stays: %v", err)
	}
}
