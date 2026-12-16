//go:build !ios_extension

// File-type fixtures exercise the bundled definitions and selection order.

package sidecar

import (
	"strings"
	"testing"
)

// Verifies that every pinned name and distinct glob is available, including the special selection.
func TestRgTypeFiltersDefaultTable(t *testing.T) {
	expressions, err := rgDefaultTypeExpressions()
	if err != nil {
		t.Fatal(err)
	}
	if len(expressions) != 225 || len(expressions["all"]) != 537 {
		t.Errorf("compiled %d names including all and %d distinct globs", len(expressions), len(expressions["all"]))
	}
}

// Verifies aliases, byte basenames, overlapping types and the unmatched decision.
func TestRgTypeFiltersOrder(t *testing.T) {
	include, exclude, unmatched := rgWalkIgnoreInclude, rgWalkIgnoreExclude, rgWalkIgnoreUnmatched
	for _, fixture := range []struct {
		name      string
		filters   []rgArgsTypeFilter
		decisions map[string]rgWalkIgnoreMatch
	}{
		{
			name: "overlapping exclusion wins",
			filters: []rgArgsTypeFilter{
				{Name: "c"}, {Name: "cpp", Exclude: true},
			},
			decisions: map[string]rgWalkIgnoreMatch{"src.c": include, "shared.H.in": exclude, "other.cc": exclude, "jvm": exclude},
		},
		{
			name: "overlapping inclusion wins",
			filters: []rgArgsTypeFilter{
				{Name: "cpp", Exclude: true}, {Name: "c"},
			},
			decisions: map[string]rgWalkIgnoreMatch{"src.c": include, "shared.H.in": include, "other.cc": exclude, "jvm": exclude},
		},
		{
			name: "alias and case",
			filters: []rgArgsTypeFilter{
				{Name: "batch", Exclude: true},
			},
			decisions: map[string]rgWalkIgnoreMatch{"build.bat": exclude, "build.BAT": unmatched, "other.txt": unmatched},
		},
		{
			name: "same glob selected through another name",
			filters: []rgArgsTypeFilter{
				{Name: "bat", Exclude: true}, {Name: "batch"},
			},
			decisions: map[string]rgWalkIgnoreMatch{"build.bat": include, "other.txt": exclude},
		},
		{
			name: "all can be narrowed",
			filters: []rgArgsTypeFilter{
				{Name: "all"}, {Name: "sh", Exclude: true},
			},
			decisions: map[string]rgWalkIgnoreMatch{".bashrc": exclude, "host.go": include, "fixture.unclassified": exclude},
		},
		{
			name: "all negated alone",
			filters: []rgArgsTypeFilter{
				{Name: "all", Exclude: true},
			},
			decisions: map[string]rgWalkIgnoreMatch{".bashrc": exclude, "bad\xff.go": exclude, "fixture.unclassified": unmatched},
		},
		{
			name: "a selection before a trailing all still excludes unmatched",
			filters: []rgArgsTypeFilter{
				{Name: "go"}, {Name: "all", Exclude: true},
			},
			decisions: map[string]rgWalkIgnoreMatch{".bashrc": exclude, "host.go": exclude, "fixture.unclassified": exclude},
		},
		{
			name: "all before a byte filename selection",
			filters: []rgArgsTypeFilter{
				{Name: "all", Exclude: true}, {Name: "go"},
			},
			decisions: map[string]rgWalkIgnoreMatch{".bashrc": exclude, "bad\xff.go": include, "fixture.unclassified": exclude},
		},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			match, err := rgCompileTypeFilters(fixture.filters)
			if err != nil || match == nil {
				t.Fatalf("compile check failed: %v", err)
			}
			for name, want := range fixture.decisions {
				if got := match(name); got != want {
					t.Errorf("%q: decision %v, want %v", name, got, want)
				}
			}
		})
	}
}

// A missing selection leaves the walk untouched. Unknown names fail in argv order.
func TestRgTypeFiltersAbsentAndUnknown(t *testing.T) {
	if match, err := rgCompileTypeFilters(nil); match != nil || err != nil {
		t.Fatalf("absent filters: match available %t, error %v", match != nil, err)
	}
	filters := []rgArgsTypeFilter{
		{Name: "not-a-type"}, {Name: "all"}, {Name: "another-missing-type", Exclude: true},
	}
	match, err := rgCompileTypeFilters(filters)
	if match != nil || err == nil || !strings.Contains(err.Error(), "unrecognized file type: not-a-type") {
		t.Fatalf("unknown filters: match available %t, error %v", match != nil, err)
	}
}

// LICENSE. matches the bundled license glob whenever the reference supplies a basename.
func TestRgTypeFiltersTrailingDotBasename(t *testing.T) {
	positive, negative := rgWalkIgnoreInclude, rgWalkIgnoreExclude
	if rgTypeBasenameUsesUnixRule {
		positive, negative = rgWalkIgnoreExclude, rgWalkIgnoreUnmatched
	}
	for _, fixture := range []struct {
		exclude bool
		want    rgWalkIgnoreMatch
		control rgWalkIgnoreMatch
	}{
		{exclude: false, want: positive, control: rgWalkIgnoreInclude},
		{exclude: true, want: negative, control: rgWalkIgnoreExclude},
	} {
		match, err := rgCompileTypeFilters([]rgArgsTypeFilter{{Name: "license", Exclude: fixture.exclude}})
		if err != nil || match == nil {
			t.Fatalf("compile check failed: %v", err)
		}
		if got := match("LICENSE."); got != fixture.want {
			t.Errorf("LICENSE. selection with exclude %t: decision %v, want %v", fixture.exclude, got, fixture.want)
		}
		if got := match("LICENSE.txt"); got != fixture.control {
			t.Errorf("LICENSE.txt selection with exclude %t: decision %v, want %v", fixture.exclude, got, fixture.control)
		}
	}
}
