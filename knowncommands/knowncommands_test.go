package knowncommands

import (
	"slices"
	"testing"
)

func TestOnlyPublicNamesAreKnown(t *testing.T) {
	for _, name := range []string{"ffmpeg", "jq", "make", "python3", "node", "ls", "convert", "7z", "g++", "docker", "kubectl", "terraform", "magick", "xxd", "tree"} {
		if !IsKnown(name) {
			t.Errorf("%s isn't known", name)
		}
	}
	for _, name := range []string{"", "acme-payroll", "./ffmpeg", "ffmpeg -i a", "hunter2-Plum", "FFMPEG", "\n", "sk-0123456789abcdef"} {
		if IsKnown(name) {
			t.Errorf("%q is known", name)
		}
	}
	if names := sortedNames(); !slices.IsSorted(names) || len(names) < 10000 {
		t.Errorf("%d names, sorted %t", len(names), slices.IsSorted(names))
	}
}
