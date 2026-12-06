//go:build !ios_extension

// Traversal fixtures exercise the walker independently of a host filesystem.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"testing"
)

// An in-memory directory with an operation log shared by its children.
type rgWalkTestDirectory struct {
	path     string
	log      *[]string
	ordered  []rgWalkEntry
	dirs     map[string]*rgWalkTestDirectory
	contents map[string]string
}

// Looks up one of the fake's listed names.
func (self *rgWalkTestDirectory) entry(_ context.Context, name string) (rgWalkEntry, error) {
	for _, entry := range self.ordered {
		if entry.name == name {
			return entry, nil
		}
	}
	return rgWalkEntry{}, fs.ErrNotExist
}

// Returns entries in fixture order and enforces the requested batch size.
func (self *rgWalkTestDirectory) entries(_ context.Context, limit int) ([]rgWalkEntry, error) {
	*self.log = append(*self.log, "list "+self.path)
	if len(self.ordered) > limit {
		return nil, errRgWalkDirectoryLimit
	}
	return slices.Clone(self.ordered), nil
}

// Looks up a child and records the open.
func (self *rgWalkTestDirectory) openDirectory(_ context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	*self.log = append(*self.log, "open "+rgWalkChildPath(self.path, entry.name))
	if child := self.dirs[entry.name]; child != nil {
		return child, nil
	}
	return nil, fs.ErrNotExist
}

// Fetches only the named fixture bytes.
func (self *rgWalkTestDirectory) readFile(_ context.Context, name string, limit int64) ([]byte, error) {
	*self.log = append(*self.log, "read "+rgWalkChildPath(self.path, name))
	content, ok := self.contents[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if int64(len(content)) > limit {
		return nil, errRgWalkReadLimit
	}
	return []byte(content), nil
}

// The fixture has no Git marker.
func (self *rgWalkTestDirectory) gitRoot() bool {
	return false
}

// Records release of a child.
func (self *rgWalkTestDirectory) close() {
	*self.log = append(*self.log, "close "+self.path)
}

// Gives fixtures enough budget to exercise their ordinary traversal.
func rgWalkTestSettings() rgWalkSettings {
	return rgWalkSettings{
		MaxDirectoryEntryCount: 32, MaxListedEntryCount: 64, MaxDirectoryDepth: 8,
		MaxIgnoreFileByteCount: 128, MaxIgnoreByteCount: 256,
	}
}

// Orders directory entries bytewise, prunes before opening directories, and leaves bodies unread.
func TestRgWalkOrdersAndPrunesBeforeOpening(t *testing.T) {
	var log []string
	root := &rgWalkTestDirectory{
		log: &log,
		ordered: []rgWalkEntry{
			{name: "z"}, {name: "a-0"}, {name: "blocked", mode: fs.ModeDir}, {name: "a", mode: fs.ModeDir},
			{name: "symlink", mode: fs.ModeSymlink},
		},
		contents: map[string]string{".rgignore": "blocked/\n!.shown\nbase\n"},
		dirs: map[string]*rgWalkTestDirectory{
			"a": {
				path: "a", log: &log,
				ordered:  []rgWalkEntry{{name: "t"}, {name: "base"}, {name: ".shown"}, {name: ".hidden"}},
				contents: map[string]string{".ignore": "!base\n"},
			},
		},
	}
	var files []string
	result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		files = append(files, file.DisplayPath)
		if file.Explicit || !file.PrefixPath || file.DisplayPath != file.Path {
			t.Errorf("invalid walked metadata for %s", file.Path)
		}
		return true
	}, func(issue rgWalkIssue) bool {
		t.Errorf("unexpected issue %v", issue)
		return false
	})
	if err != nil || result.Stop != rgWalkComplete || result.ListedCount != 9 || result.FileCount != 4 {
		t.Errorf("result %+v, %v", result, err)
	}
	if want := []string{"a/.shown", "a/t", "a-0", "z"}; !slices.Equal(files, want) {
		t.Errorf("files %q, want %q", files, want)
	}
	if want := []string{
		"read .rgignore", "read .ignore", "read .gitignore", "list ", "open a",
		"read a/.rgignore", "read a/.ignore", "read a/.gitignore", "list a", "close a",
	}; !slices.Equal(log, want) {
		t.Errorf("operations %q, want %q", log, want)
	}
}

// The diagnostic visitor stops before acquiring the next ignore file or listing.
func TestRgWalkStopsBeforeReadingNextIgnoreFile(t *testing.T) {
	var log []string
	root := &rgWalkTestDirectory{
		log: &log, contents: map[string]string{".rgignore": "{bad\n", ".ignore": "{next\n"},
	}
	result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		t.Errorf("unexpected file %s", file.Path)
		return false
	}, func(issue rgWalkIssue) bool {
		if issue.Ignore == nil || issue.Ignore.Glob != "{bad" {
			t.Errorf("unexpected issue: %v", issue)
		}
		return false
	})
	if err != nil || result.Stop != rgWalkVisitorStopped || result.IgnoreByteCount != 5 || !slices.Equal(log, []string{"read .rgignore"}) {
		t.Errorf("result %+v, %v, operations %q", result, err, log)
	}
}

// A traversal limit preserves the accepted depth-first prefix and reports the exhausted resource.
func TestRgWalkLimitsPreserveSortedPrefix(t *testing.T) {
	for _, c := range []struct {
		name     string
		change   func(*rgWalkSettings)
		wantStop rgWalkStop
		want     []string
	}{
		{"directory", func(s *rgWalkSettings) { s.MaxDirectoryEntryCount = 1 }, rgWalkDirectoryEntryLimit, nil},
		{"total", func(s *rgWalkSettings) { s.MaxListedEntryCount = 2 }, rgWalkListedEntryLimit, []string{"a"}},
		{"depth", func(s *rgWalkSettings) { s.MaxDirectoryDepth = 0 }, rgWalkDepthLimit, []string{"a"}},
	} {
		var log []string
		root := &rgWalkTestDirectory{
			log: &log, ordered: []rgWalkEntry{{name: "child", mode: fs.ModeDir}, {name: "a"}},
			dirs: map[string]*rgWalkTestDirectory{"child": {path: "child", log: &log, ordered: []rgWalkEntry{{name: "b"}}}},
		}
		settings := rgWalkTestSettings()
		c.change(&settings)
		var files []string
		result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{NoIgnore: true}, settings, func(file rgWalkFile) bool {
			files = append(files, file.Path)
			return true
		}, nil)
		if err != nil || result.Stop != c.wantStop || !slices.Equal(files, c.want) {
			t.Errorf("%s result %+v, %v, files %q, want stop %v and %q", c.name, result, err, files, c.wantStop, c.want)
		}
	}
}

// An ignore read at its total limit succeeds. The next nonempty control file stops the walk.
func TestRgWalkIgnoreByteBudget(t *testing.T) {
	var log []string
	root := &rgWalkTestDirectory{
		log: &log, contents: map[string]string{".rgignore": "omit\n", ".ignore": "more\n"},
	}
	settings := rgWalkTestSettings()
	settings.MaxIgnoreFileByteCount = 5
	settings.MaxIgnoreByteCount = 5
	result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{}, settings, func(file rgWalkFile) bool {
		t.Errorf("unexpected file %s", file.Path)
		return false
	}, nil)
	if err != nil || result.Stop != rgWalkIgnoreByteLimit || result.IgnoreByteCount != 5 ||
		!slices.Equal(log, []string{"read .rgignore", "read .ignore"}) {
		t.Errorf("result %+v, %v, operations %q", result, err, log)
	}
}

// Cancellation after a file visit releases its directory and prevents the next acquisition.
func TestRgWalkCancellationReleasesOpenedDirectory(t *testing.T) {
	var log []string
	root := &rgWalkTestDirectory{
		log: &log, ordered: []rgWalkEntry{{name: "a", mode: fs.ModeDir}, {name: "b", mode: fs.ModeDir}},
		dirs: map[string]*rgWalkTestDirectory{"a": {path: "a", log: &log, ordered: []rgWalkEntry{{name: "x"}, {name: "y"}}}},
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result, err := rgWalk(ctx, root, nil, rgWalkOptions{NoIgnore: true}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		cancel()
		if content, err := file.read(16); len(content) != 0 || !errors.Is(err, context.Canceled) {
			t.Errorf("read after cancellation returned %q, %v", content, err)
		}
		return true
	}, nil)
	if !errors.Is(err, context.Canceled) || result.FileCount != 1 || !slices.Equal(log, []string{"list ", "open a", "list a", "close a"}) {
		t.Errorf("result %+v, %v, operations %q", result, err, log)
	}
}
