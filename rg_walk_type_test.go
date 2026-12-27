//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// File-type selections exercise real rooted workspace traversal.

package sidecar

import (
	"slices"
	"testing"
)

// A selected type can reveal a regular hidden leaf while an ignore veto
// prevents classification and a negated type can veto an ignore whitelist.
func TestRgWalkWorkspaceTypeFilters(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".rgignore":           ".ignored.sh\n!.kept.sh\n!.shown\npruned.sh/\n",
		".bashrc":             "shell",
		".hidden.txt":         "hidden",
		".hidden-dir.sh/a.sh": "hidden directory",
		".ignored.sh":         "ignored",
		".kept.sh":            "whitelisted shell",
		".shown":              "whitelisted other",
		"folder.rs/deep.sh":   "visible nested shell",
		"pruned.sh/never.sh":  "pruned directory",
		"script.sh":           "shell",
		"src/nested.sh":       "another nested shell",
		"src/source.rs":       "rust",
	})
	for _, fixture := range []struct {
		name    string
		filters []rgArgsTypeFilter
		paths   []string
		files   []string
	}{
		{
			name: "positive leaves",
			filters: []rgArgsTypeFilter{
				{Name: "sh"},
			},
			files: []string{".bashrc", ".kept.sh", "folder.rs/deep.sh", "script.sh", "src/nested.sh"},
		},
		{
			name: "negative leaves",
			filters: []rgArgsTypeFilter{
				{Name: "sh", Exclude: true},
			},
			files: []string{".shown", "src/source.rs"},
		},
		{
			name:  "no selector",
			files: []string{".kept.sh", ".shown", "folder.rs/deep.sh", "script.sh", "src/nested.sh", "src/source.rs"},
		},
		{
			name: "explicit regular files bypass discovery policies",
			filters: []rgArgsTypeFilter{
				{Name: "sh"},
			},
			paths: []string{".ignored.sh", ".hidden.txt", "src/source.rs", "src"},
			files: []string{".ignored.sh", ".hidden.txt", "src/source.rs", "src/nested.sh"},
		},
	} {
		match, err := rgCompileTypeFilters(fixture.filters)
		if err != nil || (match == nil) != (len(fixture.filters) == 0) {
			t.Errorf("%s: compile check failed: match available %t, error %v", fixture.name, match != nil, err)
			continue
		}
		options := rgWalkOptions{}
		if match != nil {
			options.FileType = func(name string) rgWalkIgnoreMatch {
				switch name {
				case ".hidden-dir.sh", "folder.rs", "pruned.sh", "src", ".ignored.sh":
					t.Errorf("%s: non-admitted leaf %q reached the file-type classifier", fixture.name, name)
				}
				return match(name)
			}
		}
		var files []string
		result, err := rgWalkWorkspace(t.Context(), workspace, fixture.paths, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
			files = append(files, file.DisplayPath)
			return true
		}, func(issue rgWalkIssue) bool {
			t.Errorf("%s: unexpected issue: %+v", fixture.name, issue)
			return false
		})
		if err != nil || result.Stop != rgWalkComplete || result.FileCount != len(fixture.files) || !slices.Equal(files, fixture.files) {
			t.Errorf("%s: files %q, want %q, walk %+v, error %v", fixture.name, files, fixture.files, result, err)
		}
	}
}

// The existing selection-only predicate still vetoes an admitted leaf.
func TestRgWalkWorkspaceTypeFiltersPreserveFilter(t *testing.T) {
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".bashrc": "hidden shell", "script.sh": "visible shell", "src/other.sh": "nested shell",
	})
	match, err := rgCompileTypeFilters([]rgArgsTypeFilter{{Name: "sh"}})
	if err != nil || match == nil {
		t.Fatalf("compile check failed: %v", err)
	}
	var candidates, files []string
	options := rgWalkOptions{FileType: match, Filter: func(candidate rgWalkCandidate) bool {
		candidates = append(candidates, candidate.Path)
		return candidate.Path != ".bashrc" && candidate.Path != "src"
	}}
	result, err := rgWalkWorkspace(t.Context(), workspace, nil, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
		files = append(files, file.Path)
		return true
	}, nil)
	if err != nil || result.FileCount != 1 || !slices.Equal(files, []string{"script.sh"}) ||
		!slices.Equal(candidates, []string{".bashrc", "script.sh", "src"}) {
		t.Fatalf("files %q, candidates %q, walk %+v, error %v", files, candidates, result, err)
	}
}

// Followed links under a file type list what ripgrep 15.2.0 lists: a file that a link leads to has the type of the link's
// name, not of its target's, which also shows a hidden link of that type, and a directory that one leads to has none.
func TestRgWalkWorkspaceTypeFiltersPreserveLinks(t *testing.T) {
	if !rgWalkWorkspaceLinksSupported {
		t.Skip("rooted link traversal is unavailable")
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".rgignore":             "!.probed-broken./\n!.probed-dir./\n!.probed-file./\n",
		".target-dir/nested.sh": "nested shell", "target.txt": "link target", "script.sh": "shell",
	})
	// A directory-only whitelist permits the initial probe. Only a resolved
	// directory retains the whitelist during the final visibility check.
	for name, target := range map[string]string{
		"alias.txt": "target.txt", ".hidden-alias.sh": "target.txt", ".hidden-alias.": "target.txt",
		".broken-alias.": "missing", ".probed-broken.": "missing", ".probed-dir.": ".target-dir", ".probed-file.": "target.txt",
	} {
		if err := workspace.root.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	match, err := rgCompileTypeFilters([]rgArgsTypeFilter{{Name: "sh"}})
	if err != nil || match == nil {
		t.Fatalf("compile check failed: %v", err)
	}
	var classified, files []string
	options := rgWalkOptions{
		LinkMode: rgWalkLinksAll,
		FileType: func(name string) rgWalkIgnoreMatch {
			classified = append(classified, name)
			return match(name)
		},
	}
	result, err := rgWalkWorkspace(t.Context(), workspace, nil, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
		files = append(files, file.DisplayPath)
		return true
	}, func(issue rgWalkIssue) bool {
		t.Errorf("unexpected issue: %+v", issue)
		return false
	})
	if err != nil || result.Stop != rgWalkComplete || !slices.Equal(files, []string{".hidden-alias.sh", ".probed-dir./nested.sh", "script.sh"}) ||
		!slices.Equal(classified, []string{
			".broken-alias.", ".hidden-alias.", ".hidden-alias.sh", ".hidden-alias.sh", "nested.sh", ".probed-file.", ".rgignore", "alias.txt", "script.sh", "target.txt",
		}) {
		t.Fatalf("files %q, classified %q, walk %+v, error %v", files, classified, result, err)
	}
}

// On Unix a missing basename affects file types and hidden defaults during native discovery.
func TestRgWalkWorkspaceTypeFiltersTrailingDot(t *testing.T) {
	if !rgTypeBasenameUsesUnixRule {
		t.Skip("the Unix trailing-dot visibility rule is unavailable")
	}
	workspace := rgWalkWorkspaceFixture(t, map[string]string{
		".dir./nested.sh": "visible nested shell", ".ordinary": "hidden", ".private.": "visible when unmatched",
		"LICENSE.": "trailing-dot license", "LICENSE.txt": "matched license", "script.sh": "shell",
	})
	for _, fixture := range []struct {
		name    string
		filters []rgArgsTypeFilter
		paths   []string
		filter  func(rgWalkCandidate) bool
		files   []string
	}{
		{
			name:    "positive license excludes a missing basename",
			filters: []rgArgsTypeFilter{{Name: "license"}},
			files:   []string{"LICENSE.txt"},
		},
		{
			name:    "negative license permits missing basenames and trailing-dot directories",
			filters: []rgArgsTypeFilter{{Name: "license", Exclude: true}},
			files:   []string{".dir./nested.sh", ".private.", "LICENSE.", "script.sh"},
		},
		{
			name:    "positive shell visits a trailing-dot directory",
			filters: []rgArgsTypeFilter{{Name: "sh"}},
			files:   []string{".dir./nested.sh", "script.sh"},
		},
		{
			name:  "default preserves its hidden policy",
			files: []string{"LICENSE.", "LICENSE.txt", "script.sh"},
		},
		{
			name:   "selection-only filter preserves its hidden policy",
			filter: func(candidate rgWalkCandidate) bool { return candidate.Name != "LICENSE.txt" },
			files:  []string{"LICENSE.", "script.sh"},
		},
		{
			name:    "explicit operands keep their spelling and preflight",
			filters: []rgArgsTypeFilter{{Name: "sh"}},
			paths:   []string{".private.", "LICENSE.", ".dir."},
			files:   []string{".private.", "LICENSE.", ".dir./nested.sh"},
		},
	} {
		match, err := rgCompileTypeFilters(fixture.filters)
		if err != nil || (match == nil) != (len(fixture.filters) == 0) {
			t.Errorf("%s: compile check failed: match available %t, error %v", fixture.name, match != nil, err)
			continue
		}
		options := rgWalkOptions{FileType: match, Filter: fixture.filter}
		var files []string
		result, err := rgWalkWorkspace(t.Context(), workspace, fixture.paths, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
			files = append(files, file.DisplayPath)
			return true
		}, func(issue rgWalkIssue) bool {
			t.Errorf("%s: unexpected issue: %+v", fixture.name, issue)
			return false
		})
		if err != nil || result.Stop != rgWalkComplete || result.FileCount != len(fixture.files) || !slices.Equal(files, fixture.files) {
			t.Errorf("%s: files %q, want %q, walk %+v, error %v", fixture.name, files, fixture.files, result, err)
		}
	}
}
