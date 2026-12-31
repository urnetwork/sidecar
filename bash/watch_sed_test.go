package bash

import (
	"slices"
	"strings"
	"testing"
)

// A deletion by a pattern that fitted nothing is heard as it was given, as a replacement is, so that its caller can say what it
// was to do. One with anything else beside it isn't.
func TestWatchHearsADeletionThatFitsNothing(t *testing.T) {
	for commands, want := range map[string]string{
		"/a  lamp/d":                 `by "/a  lamp/d" of ["a  lamp"]`,
		`\,elm/oak,Id; s/oak/ash/2g`: `by "/elm/oak/Id; s/oak/ash/g2" of ["elm/oak" "oak"]`,
		"/oak/,2d":                   `by "" of ["oak"]`,
		"9d; /oak/d":                 `by "" of ["oak"]`,
		"/oak/{d}":                   `by "" of ["oak"]`,
		"/oak/s/a/b/; /elm/d":        `by "" of ["oak" "a" "elm"]`,
	} {
		watch := &testWatch{}
		if _, stderr, status := testWatched(t, "sed -i '"+commands+"' a.md", watch); stderr != "" || status != 0 {
			t.Errorf("%s: exit %d, %q", commands, status, stderr)
		}
		if heard := slices.DeleteFunc(watch.heard, func(one string) bool { return !strings.HasPrefix(one, "unchanged ") }); !slices.Equal(heard, []string{"unchanged /shed/a.md " + want}) {
			t.Errorf("%s: heard %q", commands, heard)
		}
	}
}
