//go:build !ios_extension

// Traversal fixtures exercise the walker independently of a host filesystem.

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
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

// Uses the search context as the fake's lifetime.
func (self *rgWalkTestDirectory) usable(ctx context.Context) error {
	return ctx.Err()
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

// Records an attempted open without reading the selected fixture body.
func (self *rgWalkTestDirectory) probeEntry(_ context.Context, entry rgWalkEntry) error {
	*self.log = append(*self.log, "probe "+rgWalkChildPath(self.path, entry.name))
	if _, ok := self.contents[entry.name]; !ok {
		return fs.ErrNotExist
	}
	return nil
}

// Records just the checked terminal directory open, including a literal dot if requested.
func (self *rgWalkTestDirectory) probeDirectoryEntry(_ context.Context, entry rgWalkEntry, requireDot bool) error {
	name := rgWalkChildPath(self.path, entry.name)
	if requireDot {
		name = rgWalkChildPath(name, ".")
	}
	*self.log = append(*self.log, "probe directory "+name)
	return nil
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

// Keeps a raw name that was admitted by a provider before planning.
type rgWalkTestLiteralDirectory struct {
	*rgWalkTestDirectory
	literalName string
}

// Grants the literal interpretation only to the retained fixture name.
func (self *rgWalkTestLiteralDirectory) admitsLiteralOperand(name string) bool {
	return name == self.literalName
}

// A native literal dot may be a file. The default dot operand walks its root.
func TestRgWalkLiteralDotAndRootRemainDistinct(t *testing.T) {
	for _, literal := range []bool{false, true} {
		var log []string
		directory := &rgWalkTestLiteralDirectory{
			rgWalkTestDirectory: &rgWalkTestDirectory{
				log: &log, ordered: []rgWalkEntry{{name: "."}, {name: "child%#?"}},
			},
			literalName: ".",
		}
		const display = "ur://fixture.example/id:12345678-1234-4000-8000-123456789012/."
		var candidates []rgWalkCandidate
		var files []rgWalkFile
		options := rgWalkOptions{NoIgnore: true, Filter: func(candidate rgWalkCandidate) bool {
			candidates = append(candidates, candidate)
			return true
		}}
		result, err := rgWalk(t.Context(), directory, []rgWalkOperand{{path: ".", display: display, literalComponent: literal}},
			options, rgWalkTestSettings(), func(file rgWalkFile) bool {
				files = append(files, file)
				return true
			}, nil)
		wantCandidates := []rgWalkCandidate{{Path: ".", DisplayPath: display, Name: ".", Explicit: true, IsDirectory: !literal}}
		filePath, fileDisplay := ".", display
		if !literal {
			filePath, fileDisplay = "child%#?", display+"/child%#?"
			wantCandidates = append(wantCandidates, rgWalkCandidate{Path: filePath, DisplayPath: fileDisplay, Name: filePath})
		}
		if err != nil || result.FileCount != 1 || len(files) != 1 || !slices.Equal(candidates, wantCandidates) {
			t.Fatalf("literal %t: walk %+v, error %v, candidates %+v, files %+v", literal, result, err, candidates, files)
		}
		if file := files[0]; file.Path != filePath || file.DisplayPath != fileDisplay || file.Explicit != literal || file.PrefixPath == literal {
			t.Errorf("literal %t: file %q shown as %q, explicit %t, prefix %t", literal, file.Path, file.DisplayPath, file.Explicit, file.PrefixPath)
		}
	}
}

// Refuses a literal path before unrelated operands when its proof or shape is invalid.
func TestRgWalkRejectsUnadmittedLiteralComponents(t *testing.T) {
	var log []string
	plain := &rgWalkTestDirectory{log: &log, ordered: []rgWalkEntry{{name: "child"}}}
	for _, fixture := range []struct {
		root rgWalkDirectory
		path string
	}{
		{root: plain, path: "."},
		{root: &rgWalkTestLiteralDirectory{rgWalkTestDirectory: plain, literalName: "."}, path: ".."},
		{root: &rgWalkTestLiteralDirectory{rgWalkTestDirectory: plain, literalName: "./child"}, path: "./child"},
		{root: &rgWalkTestLiteralDirectory{rgWalkTestDirectory: plain, literalName: "a\x00b"}, path: "a\x00b"},
	} {
		operands := []rgWalkOperand{{path: "child"}, {path: fixture.path, literalComponent: true}}
		result, err := rgWalk(t.Context(), fixture.root, operands, rgWalkOptions{}, rgWalkTestSettings(),
			func(file rgWalkFile) bool {
				t.Errorf("invalid literal component still visited %q", file.Path)
				return true
			}, nil)
		if result != (rgWalkResult{}) || !errors.Is(err, errRgWalkLiteralOperand) || len(log) != 0 {
			t.Errorf("path %q: walk %+v, error %v, operations %q", fixture.path, result, err, log)
		}
	}
}

type rgWalkTestScopedDirectory struct {
	*rgWalkTestDirectory
	authorityError error
	entryErrors    map[string]error
	readErrors     map[string]error
}

func (self *rgWalkTestScopedDirectory) usable(ctx context.Context) error {
	if self.authorityError != nil {
		return self.authorityError
	}
	return self.rgWalkTestDirectory.usable(ctx)
}

func (self *rgWalkTestScopedDirectory) entry(ctx context.Context, name string) (rgWalkEntry, error) {
	if err := self.entryErrors[name]; err != nil {
		return rgWalkEntry{}, err
	}
	return self.rgWalkTestDirectory.entry(ctx, name)
}

func (self *rgWalkTestScopedDirectory) readFile(ctx context.Context, name string, limit int64) ([]byte, error) {
	body, err := self.rgWalkTestDirectory.readFile(ctx, name, limit)
	if readError := self.readErrors[name]; readError != nil {
		return body, readError
	}
	return body, err
}

type rgWalkTestCountedDirectory struct {
	*rgWalkTestDirectory
	withheldBytes map[string]int64
	limits        []int64
}

func (self *rgWalkTestCountedDirectory) readFileCounted(ctx context.Context, name string, limit int64) (rgWalkRead, error) {
	self.limits = append(self.limits, limit)
	if size, ok := self.withheldBytes[name]; ok {
		*self.log = append(*self.log, "read "+rgWalkChildPath(self.path, name))
		if limit < size {
			return rgWalkRead{byteCount: limit}, errors.Join(errRgWalkWithheld, errRgWalkReadLimit)
		}
		return rgWalkRead{byteCount: size}, errRgWalkWithheld
	}
	content, err := self.rgWalkTestDirectory.readFile(ctx, name, limit)
	return rgWalkRead{content: content, byteCount: int64(len(content))}, err
}

func TestRgWalkChargesWithheldIgnoreBytesBeforeMoreReads(t *testing.T) {
	var log []string
	root := &rgWalkTestCountedDirectory{
		rgWalkTestDirectory: &rgWalkTestDirectory{path: "held", log: &log, ordered: []rgWalkEntry{{name: "body"}}},
		withheldBytes:       map[string]int64{".rgignore": 2, ".ignore": 5},
	}
	settings := rgWalkTestSettings()
	settings.MaxIgnoreByteCount = 3
	result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{}, settings, func(file rgWalkFile) bool {
		t.Errorf("unexpected file %q after the ignore limit", file.Path)
		return true
	}, func(issue rgWalkIssue) bool {
		t.Errorf("withheld issue reached the visitor: %+v", issue)
		return true
	})
	if err != nil || result.Stop != rgWalkIgnoreByteLimit || result.IgnoreByteCount != 3 ||
		!slices.Equal(root.limits, []int64{3, 1}) || !slices.Equal(log, []string{"read held/.rgignore", "read held/.ignore"}) {
		t.Fatalf("walk %+v, error %v, allowances %v, operations %q", result, err, root.limits, log)
	}
}

func TestRgWalkLeasedReadKeepsCountWhenBodyIsWithheld(t *testing.T) {
	var log []string
	root := &rgWalkTestScopedDirectory{
		rgWalkTestDirectory: &rgWalkTestDirectory{
			log: &log, ordered: []rgWalkEntry{{name: "body"}}, contents: map[string]string{"body": "private"},
		},
		readErrors: map[string]error{"body": errRgWalkWithheld},
	}
	var borrowed func(int64) (rgWalkRead, error)
	result, err := rgWalk(t.Context(), root, []rgWalkOperand{{path: "body"}}, rgWalkOptions{}, rgWalkTestSettings(),
		func(file rgWalkFile) bool {
			borrowed = file.readCounted
			read, err := borrowed(16)
			if len(read.content) != 0 || read.byteCount != 7 || !errors.Is(err, errRgWalkWithheld) {
				t.Errorf("withheld read returned %+v, %v", read, err)
			}
			return false
		}, nil)
	if err != nil || result.FileCount != 1 || borrowed == nil {
		t.Fatalf("walk %+v, error %v", result, err)
	}
	read, err := borrowed(16)
	if len(read.content) != 0 || read.byteCount != 0 || !errors.Is(err, errRgWalkFileReadClosed) ||
		!slices.Equal(log, []string{"read body"}) {
		t.Fatalf("expired read returned %+v, %v, operations %q", read, err, log)
	}
}

type rgWalkTestLinkDirectory struct {
	*rgWalkTestDirectory
	resolveError error
}

func (self *rgWalkTestLinkDirectory) resolveLink(_ context.Context, entry rgWalkEntry, _ *int) (rgWalkLinkTarget, error) {
	*self.log = append(*self.log, "resolve "+entry.name)
	if self.resolveError != nil {
		return rgWalkLinkTarget{}, self.resolveError
	}
	return rgWalkLinkTarget{
		directory: self, entry: rgWalkEntry{withheld: true},
		release: func() { *self.log = append(*self.log, "release "+entry.name) },
	}, nil
}

func (self *rgWalkTestLinkDirectory) openPathDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	return self.openDirectory(ctx, entry)
}

func (self *rgWalkTestLinkDirectory) sameDirectory(other rgWalkDirectory) bool {
	return self == other
}

func (self *rgWalkTestLinkDirectory) verifyEntry(_ context.Context, _ rgWalkEntry) error {
	return nil
}

func (self *rgWalkTestLinkDirectory) readEntry(ctx context.Context, entry rgWalkEntry, limit int64) ([]byte, error) {
	return self.readFile(ctx, entry.name, limit)
}

type rgWalkTestCountedPathLinkDirectory struct {
	*rgWalkTestLinkDirectory
	counts   *rgWalkTestCountedDirectory
	verified []rgWalkEntry
}

func (self *rgWalkTestCountedPathLinkDirectory) verifyEntry(_ context.Context, entry rgWalkEntry) error {
	self.verified = append(self.verified, entry)
	return nil
}

func (self *rgWalkTestCountedPathLinkDirectory) readFileCounted(ctx context.Context, name string, limit int64) (rgWalkRead, error) {
	return self.counts.readFileCounted(ctx, name, limit)
}

type rgWalkTestCountedLinkDirectory struct {
	*rgWalkTestCountedPathLinkDirectory
	readEntries []rgWalkEntry
}

func (self *rgWalkTestCountedLinkDirectory) readEntryCounted(ctx context.Context, entry rgWalkEntry, limit int64) (rgWalkRead, error) {
	self.readEntries = append(self.readEntries, entry)
	return self.counts.readFileCounted(ctx, entry.name, limit)
}

func TestRgWalkRejectsCountedLinkSourceWithoutHeldEntryAccounting(t *testing.T) {
	var log []string
	directory := &rgWalkTestDirectory{
		log: &log, ordered: []rgWalkEntry{{name: "body"}}, contents: map[string]string{"body": "opaque"},
	}
	root := &rgWalkTestCountedPathLinkDirectory{
		rgWalkTestLinkDirectory: &rgWalkTestLinkDirectory{rgWalkTestDirectory: directory},
		counts:                  &rgWalkTestCountedDirectory{rgWalkTestDirectory: directory},
	}
	result, err := rgWalk(t.Context(), root, []rgWalkOperand{{path: "body"}}, rgWalkOptions{}, rgWalkTestSettings(),
		func(file rgWalkFile) bool {
			read, err := file.readCounted(16)
			var sourceError *rgWalkSourceError
			if len(read.content) != 0 || read.byteCount != 0 || !errors.As(err, &sourceError) {
				t.Errorf("uncounted held read returned %+v, %v", read, err)
			}
			return true
		}, nil)
	var sourceError *rgWalkSourceError
	if !errors.As(err, &sourceError) || result.FileCount != 1 || len(log) != 0 ||
		!slices.Equal(root.verified, directory.ordered) || len(root.counts.limits) != 0 {
		t.Fatalf("walk %+v, error %v, verified %+v, operations %q", result, err, root.verified, log)
	}
}

func TestRgWalkLinkWithholdingAndTerminalFailuresPrecedeFilters(t *testing.T) {
	cause := errors.New("held source cannot verify alias")
	for _, explicit := range []bool{false, true} {
		for _, resolveError := range []error{nil, errRgWalkWithheld, &rgWalkSourceError{cause: cause}} {
			var log, candidates, files []string
			root := &rgWalkTestLinkDirectory{
				rgWalkTestDirectory: &rgWalkTestDirectory{
					log: &log, ordered: []rgWalkEntry{{name: "a-alias", mode: fs.ModeSymlink}, {name: "z"}},
				},
				resolveError: resolveError,
			}
			var operands []rgWalkOperand
			if explicit {
				operands = []rgWalkOperand{{path: "a-alias", display: "a-alias"}, {path: "z", display: "z"}}
			}
			options := rgWalkOptions{NoIgnore: true, LinkMode: rgWalkLinksAll, Filter: func(candidate rgWalkCandidate) bool {
				candidates = append(candidates, candidate.Name)
				return candidate.Name != "a-alias"
			}}
			result, err := rgWalk(t.Context(), root, operands, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
				files = append(files, file.DisplayPath)
				return true
			}, func(issue rgWalkIssue) bool {
				t.Errorf("link issue reached the visitor: %+v", issue)
				return true
			})
			var wantLog []string
			if !explicit {
				wantLog = append(wantLog, "list ")
			}
			wantLog = append(wantLog, "resolve a-alias")
			if resolveError == nil {
				wantLog = append(wantLog, "release a-alias")
			}
			wantFiles, wantError := []string{"z"}, error(nil)
			if errors.Is(resolveError, cause) {
				wantFiles, wantError = nil, cause
			}
			if !errors.Is(err, wantError) || result.FileCount != len(wantFiles) || !slices.Equal(files, wantFiles) ||
				!slices.Equal(candidates, wantFiles) || !slices.Equal(log, wantLog) {
				t.Errorf("explicit %t, resolve %v: walk %+v, error %v, files %q, candidates %q, operations %q",
					explicit, resolveError, result, err, files, candidates, log)
			}
		}
	}
}

func TestRgWalkPlanSharesListingAndIgnoreLimits(t *testing.T) {
	for _, fixture := range []struct {
		listedLimit, ignoreLimit int
		stop                     rgWalkStop
		listed, ignored          int
	}{
		{listedLimit: 3, ignoreLimit: 12, stop: rgWalkListedEntryLimit, listed: 2, ignored: 12},
		{listedLimit: 4, ignoreLimit: 6, stop: rgWalkIgnoreByteLimit, listed: 2, ignored: 6},
		{listedLimit: 4, ignoreLimit: 12, stop: rgWalkComplete, listed: 4, ignored: 12},
	} {
		var log []string
		first := &rgWalkTestDirectory{
			path: "first", log: &log, ordered: []rgWalkEntry{{name: "z"}, {name: "a"}},
			contents: map[string]string{".rgignore": "other\n"},
		}
		second := &rgWalkTestDirectory{
			path: "second", log: &log, ordered: []rgWalkEntry{{name: "b"}, {name: "c"}},
			contents: map[string]string{".rgignore": "other\n"},
		}
		plan := rgWalkPlan{
			roots: []rgWalkDirectory{first, second},
			operands: []rgWalkOperand{
				{source: 1, path: ".", display: "second"},
				{source: 0, path: ".", display: "./first"},
			},
		}
		settings := rgWalkTestSettings()
		settings.MaxListedEntryCount = fixture.listedLimit
		settings.MaxIgnoreByteCount = int64(fixture.ignoreLimit)
		var files []string
		result, err := plan.walk(t.Context(), rgWalkOptions{}, settings, func(file rgWalkFile) bool {
			if file.Explicit || !file.PrefixPath || file.source == 1 && !strings.HasPrefix(file.DisplayPath, "second/") ||
				file.source == 0 && !strings.HasPrefix(file.DisplayPath, "./first/") {
				t.Errorf("unexpected file metadata for %q from source %d", file.DisplayPath, file.source)
			}
			files = append(files, file.DisplayPath)
			return true
		}, nil)
		want := []string{"second/b", "second/c"}
		if fixture.stop == rgWalkComplete {
			want = append(want, "./first/a", "./first/z")
		}
		if err != nil || result.Stop != fixture.stop || result.FileCount != len(want) ||
			result.ListedCount != fixture.listed || result.IgnoreByteCount != int64(fixture.ignored) || !slices.Equal(files, want) {
			t.Errorf("listing limit %d, ignore limit %d: files %q, walk %+v, error %v", fixture.listedLimit, fixture.ignoreLimit, files, result, err)
		}
	}
}

func TestRgWalkPlanChecksOtherRootsBeforeVisitsAndAfterEarlyStop(t *testing.T) {
	for _, beforeVisit := range []bool{false, true} {
		var log []string
		first := &rgWalkTestDirectory{path: "first", log: &log, ordered: []rgWalkEntry{{name: "body"}}}
		second := &rgWalkTestScopedDirectory{rgWalkTestDirectory: &rgWalkTestDirectory{path: "second", log: &log}}
		revoked := errors.New("source was revoked")
		if beforeVisit {
			second.authorityError = revoked
		}
		plan := rgWalkPlan{
			roots: []rgWalkDirectory{first, second},
			operands: []rgWalkOperand{
				{path: ".", display: "first"},
				{source: 1, path: ".", display: "second"},
			},
		}
		result, err := plan.walk(t.Context(), rgWalkOptions{NoIgnore: true}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			if file.DisplayPath != "first/body" {
				t.Errorf("unexpected file %s", file.DisplayPath)
			}
			second.authorityError = revoked
			return false
		}, nil)
		wantFiles := 1
		var wantOperations []string
		if beforeVisit {
			wantFiles = 0
		} else {
			wantOperations = []string{"list first"}
		}
		if !errors.Is(err, revoked) || result.FileCount != wantFiles || !slices.Equal(log, wantOperations) {
			t.Errorf("before visit %t: walk %+v, error %v, operations %q", beforeVisit, result, err, log)
		}
	}
}

func TestRgWalkPlanWithheldEntriesAndIgnoreDoNotReachVisitors(t *testing.T) {
	var log, files, candidates []string
	root := &rgWalkTestScopedDirectory{
		rgWalkTestDirectory: &rgWalkTestDirectory{
			log: &log, ordered: []rgWalkEntry{{name: "visible"}, {name: "withheld", withheld: true}},
			contents: map[string]string{".rgignore": "visible\n"},
		},
		entryErrors: map[string]error{"named-withheld": errRgWalkWithheld},
		readErrors:  map[string]error{".rgignore": errRgWalkWithheld},
	}
	result, err := rgWalk(t.Context(), root, []rgWalkOperand{{path: "named-withheld", display: "named-withheld"}, {path: "."}},
		rgWalkOptions{Filter: func(candidate rgWalkCandidate) bool {
			candidates = append(candidates, candidate.Name)
			return true
		}}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			files = append(files, file.DisplayPath)
			return true
		}, func(issue rgWalkIssue) bool {
			t.Errorf("withheld issue reached the visitor: %+v", issue)
			return true
		})
	if err != nil || result.ListedCount != 2 || result.FileCount != 1 ||
		!slices.Equal(candidates, []string{".", "visible"}) || !slices.Equal(files, []string{"visible"}) {
		t.Errorf("walk %+v, error %v, files %q, candidates %q", result, err, files, candidates)
	}
}

func TestRgWalkPlanSourceOperationFailureRemainsTerminal(t *testing.T) {
	cause := errors.New("source admission could not be verified")
	failure := &rgWalkSourceError{cause: cause}
	for _, fixture := range []struct {
		entryErrors, readErrors map[string]error
		path                    string
		visited                 int
	}{
		{entryErrors: map[string]error{"body": failure}, readErrors: nil, path: "body", visited: 0},
		{entryErrors: nil, readErrors: map[string]error{".rgignore": failure}, path: ".", visited: 0},
		{entryErrors: nil, readErrors: map[string]error{"body": failure}, path: "body", visited: 1},
	} {
		var log []string
		root := &rgWalkTestScopedDirectory{
			rgWalkTestDirectory: &rgWalkTestDirectory{
				log: &log, ordered: []rgWalkEntry{{name: "body"}, {name: "later"}},
				contents: map[string]string{"body": "held", ".rgignore": "*\n"},
			},
			entryErrors: fixture.entryErrors, readErrors: fixture.readErrors,
		}
		result, err := rgWalk(t.Context(), root, []rgWalkOperand{{path: fixture.path}, {path: "later"}},
			rgWalkOptions{}, rgWalkTestSettings(), func(file rgWalkFile) bool {
				if file.Path != "body" {
					t.Errorf("unexpected visit %q", file.Path)
					return false
				}
				content, err := file.read(16)
				if len(content) != 0 || !errors.Is(err, cause) {
					t.Errorf("failed source returned %q, %v", content, err)
				}
				return true
			}, func(issue rgWalkIssue) bool {
				t.Errorf("terminal source failure reached the issue visitor: %+v", issue)
				return true
			})
		if !errors.Is(err, cause) || result.FileCount != fixture.visited || root.usable(t.Context()) != nil {
			t.Errorf("walk %+v, error %v, operations %q", result, err, log)
		}
	}
}

// Requiring links cannot silently fall back to a source with only the ordinary pathname interface.
func TestRgWalkRejectsLinksWithoutProvider(t *testing.T) {
	var log []string
	root := &rgWalkTestDirectory{log: &log, ordered: []rgWalkEntry{{name: "file"}}}
	result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{LinkMode: rgWalkLinksExplicit},
		rgWalkTestSettings(), func(file rgWalkFile) bool {
			t.Errorf("unexpected visit %s", file.Path)
			return false
		}, nil)
	if !errors.Is(err, errRgWalkLinksUnsupported) || result != (rgWalkResult{}) || len(log) != 0 {
		t.Errorf("result %+v, %v, operations %q", result, err, log)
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

// Applies metadata filters after discovery visibility and before either depth or file admission.
func TestRgWalkFiltersCandidatesBeforeDescent(t *testing.T) {
	var log []string
	root := &rgWalkTestDirectory{
		log: &log,
		ordered: []rgWalkEntry{
			{name: "top.txt"}, {name: "skip.txt"}, {name: "blocked", mode: fs.ModeDir},
			{name: "folder", mode: fs.ModeDir}, {name: ".hidden"}, {name: "ignored"}, {name: "alias", mode: fs.ModeSymlink},
		},
		contents: map[string]string{".rgignore": "ignored\n"},
		dirs: map[string]*rgWalkTestDirectory{
			"folder": {
				path: "folder", log: &log,
				ordered: []rgWalkEntry{{name: "keep.txt"}, {name: "blocked", mode: fs.ModeDir}},
			},
		},
	}
	var candidates []rgWalkCandidate
	options := rgWalkOptions{Filter: func(candidate rgWalkCandidate) bool {
		candidates = append(candidates, candidate)
		return candidate.Name != "blocked" && candidate.Name != "skip.txt"
	}}
	settings := rgWalkTestSettings()
	settings.MaxDirectoryDepth = 1
	var files []string
	result, err := rgWalk(t.Context(), root, nil, options, settings, func(file rgWalkFile) bool {
		files = append(files, file.Path)
		if file.Explicit || !file.PrefixPath {
			t.Errorf("walked file metadata %+v", file)
		}
		return true
	}, func(issue rgWalkIssue) bool {
		t.Errorf("unexpected issue %v", issue)
		return false
	})
	if want := []rgWalkCandidate{
		{Path: "blocked", DisplayPath: "blocked", Name: "blocked", IsDirectory: true},
		{Path: "folder", DisplayPath: "folder", Name: "folder", IsDirectory: true},
		{Path: "folder/blocked", DisplayPath: "folder/blocked", Name: "blocked", IsDirectory: true},
		{Path: "folder/keep.txt", DisplayPath: "folder/keep.txt", Name: "keep.txt"},
		{Path: "skip.txt", DisplayPath: "skip.txt", Name: "skip.txt"},
		{Path: "top.txt", DisplayPath: "top.txt", Name: "top.txt"},
	}; !slices.Equal(candidates, want) {
		t.Errorf("candidates %+v, want %+v", candidates, want)
	}
	if err != nil || result != (rgWalkResult{ListedCount: 9, FileCount: 2, IgnoreByteCount: 8}) ||
		!slices.Equal(files, []string{"folder/keep.txt", "top.txt"}) {
		t.Errorf("result %+v, %v, files %q", result, err, files)
	}
	if want := []string{
		"read .rgignore", "read .ignore", "read .gitignore", "list ", "open folder",
		"read folder/.rgignore", "read folder/.ignore", "read folder/.gitignore", "list folder", "close folder",
	}; !slices.Equal(log, want) {
		t.Errorf("operations %q, want %q", log, want)
	}
}

// A named operand is filtered after type validation and before any terminal directory open or file visit.
// GNU grep 3.12 host receipt e33f10f0644a94e5411564fc246871ca2eca2395ad4380fd49119047d93344df.
func TestRgWalkFilesOnlyFiltersOperandsBeforeIo(t *testing.T) {
	var log []string
	root := &rgWalkTestDirectory{
		log: &log,
		ordered: []rgWalkEntry{
			{name: "directory", mode: fs.ModeDir}, {name: "skip", mode: fs.ModeDir}, {name: "blocked.txt"},
		},
		dirs: map[string]*rgWalkTestDirectory{
			"directory": {
				path: "directory", log: &log, ordered: []rgWalkEntry{{name: "ok.txt"}},
				contents: map[string]string{"ok.txt": "body"},
			},
		},
	}
	operands := []rgWalkOperand{
		{path: "skip", display: "skip"},
		{path: "directory", display: "./directory/", directoryOnly: true},
		{path: ".", display: "."},
		{path: "directory/ok.txt", display: "./directory//ok.txt"},
		{path: "blocked.txt", display: "blocked.txt/", directoryOnly: true},
		{path: "blocked.txt", display: "blocked.txt"},
		{path: "missing", display: "missing"},
	}
	var candidates []rgWalkCandidate
	options := rgWalkOptions{FilesOnly: true, Filter: func(candidate rgWalkCandidate) bool {
		candidates = append(candidates, candidate)
		return candidate.Name != "skip" && candidate.Name != "blocked.txt"
	}}
	var issues []rgWalkIssue
	result, err := rgWalk(t.Context(), root, operands, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
		if file.Path != "directory/ok.txt" || file.DisplayPath != "./directory//ok.txt" || !file.Explicit || !file.PrefixPath {
			t.Errorf("file metadata %+v", file)
		}
		if content, err := file.read(16); string(content) != "body" || err != nil {
			t.Errorf("read %q, %v", content, err)
		}
		return true
	}, func(issue rgWalkIssue) bool {
		issues = append(issues, issue)
		return true
	})
	if want := []rgWalkCandidate{
		{Path: "skip", DisplayPath: "skip", Name: "skip", Explicit: true, IsDirectory: true},
		{Path: "directory", DisplayPath: "./directory/", Name: "directory", Explicit: true, IsDirectory: true},
		{Path: ".", DisplayPath: ".", Name: ".", Explicit: true, IsDirectory: true},
		{Path: "directory/ok.txt", DisplayPath: "./directory//ok.txt", Name: "ok.txt", Explicit: true},
		{Path: "blocked.txt", DisplayPath: "blocked.txt", Name: "blocked.txt", Explicit: true},
	}; !slices.Equal(candidates, want) {
		t.Errorf("candidates %+v, want %+v", candidates, want)
	}
	if want := []rgWalkIssue{
		{Path: "./directory/", Err: errRgWalkIsDirectory}, {Path: ".", Err: errRgWalkIsDirectory},
		{Path: "blocked.txt/", Err: errRgWalkIrregular}, {Path: "missing", Err: fs.ErrNotExist},
	}; !slices.Equal(issues, want) {
		t.Errorf("issues %v, want %v", issues, want)
	}
	if err != nil || result != (rgWalkResult{FileCount: 1}) {
		t.Errorf("result %+v, %v", result, err)
	}
	if want := []string{"open directory", "read directory/ok.txt", "close directory"}; !slices.Equal(log, want) {
		t.Errorf("operations %q, want %q", log, want)
	}
}

// GNU callers can classify known regular components before a filter or visitor can run.
func TestRgWalkClassifiesRegularOperandComponentsOnOptIn(t *testing.T) {
	for _, classify := range []bool{false, true} {
		var log []string
		root := &rgWalkTestDirectory{log: &log, ordered: []rgWalkEntry{{name: "file"}}}
		operands := []rgWalkOperand{
			{path: "file", display: "file/.", directoryOnly: true},
			{path: "file/child", display: "file/child"},
		}
		options := rgWalkOptions{ClassifyNotDirectory: classify, Filter: func(candidate rgWalkCandidate) bool {
			t.Errorf("unexpected candidate %+v", candidate)
			return false
		}}
		var issues []rgWalkIssue
		result, err := rgWalk(t.Context(), root, operands, options, rgWalkTestSettings(), func(file rgWalkFile) bool {
			t.Errorf("unexpected visit %s", file.DisplayPath)
			return false
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		wantError := errRgWalkIrregular
		if classify {
			wantError = errRgWalkNotDirectory
		}
		if want := []rgWalkIssue{{Path: "file/.", Err: wantError}, {Path: "file/child", Err: wantError}}; !slices.Equal(issues, want) {
			t.Errorf("classify %v: issues %+v, want %+v", classify, issues, want)
		}
		if err != nil || result != (rgWalkResult{}) || len(log) != 0 {
			t.Errorf("classify %v: result %+v, %v, operations %q", classify, result, err, log)
		}
	}
}

// Opt-in terminal directory probes follow the logical filter and do not consume traversal depth.
func TestRgWalkProbesAdmittedFileOnlyDirectories(t *testing.T) {
	for _, probe := range []bool{false, true} {
		var log []string
		root := &rgWalkTestDirectory{
			log: &log,
			ordered: []rgWalkEntry{
				{name: "skip", mode: fs.ModeDir}, {name: "folder", mode: fs.ModeDir},
			},
		}
		operands := []rgWalkOperand{
			{path: "skip", display: "skip"},
			{path: "folder", display: "folder/", directoryOnly: true},
			{path: "folder", display: "./folder/./", directoryOnly: true},
		}
		options := rgWalkOptions{
			FilesOnly: true, ProbeDirectoryOperands: probe,
			Filter: func(candidate rgWalkCandidate) bool { return candidate.Name != "skip" },
		}
		settings := rgWalkTestSettings()
		settings.MaxDirectoryDepth = 0
		var issues []rgWalkIssue
		result, err := rgWalk(t.Context(), root, operands, options, settings, func(file rgWalkFile) bool {
			t.Errorf("unexpected visit %s", file.DisplayPath)
			return false
		}, func(issue rgWalkIssue) bool {
			issues = append(issues, issue)
			return true
		})
		var operations []string
		if probe {
			operations = []string{"probe directory folder", "probe directory folder/."}
		}
		if want := []rgWalkIssue{{Path: "folder/", Err: errRgWalkIsDirectory}, {Path: "./folder/./", Err: errRgWalkIsDirectory}}; !slices.Equal(issues, want) {
			t.Errorf("probe %v: issues %+v, want %+v", probe, issues, want)
		}
		if err != nil || result != (rgWalkResult{}) || !slices.Equal(log, operations) {
			t.Errorf("probe %v: result %+v, %v, operations %q, want %q", probe, result, err, log, operations)
		}
	}
}

// Recursive exclusion probes are opt-in and never run after the filter stops the walk.
func TestRgWalkProbesExcludedDirectoryOperandsOnlyWhileActive(t *testing.T) {
	for _, c := range []struct {
		probe     bool
		filesOnly bool
		admit     bool
		cancel    bool
		ops       []string
		err       error
	}{
		{},
		{probe: true, ops: []string{"probe directory folder/."}},
		{probe: true, filesOnly: true},
		{probe: true, admit: true, ops: []string{"open folder", "list folder", "close folder"}},
		{probe: true, cancel: true, err: context.Canceled},
	} {
		var log []string
		root := &rgWalkTestDirectory{
			log: &log,
			ordered: []rgWalkEntry{
				{name: "folder", mode: fs.ModeDir}, {name: "regular"},
			},
			dirs: map[string]*rgWalkTestDirectory{"folder": {path: "folder", log: &log}},
		}
		ctx, cancel := context.WithCancel(t.Context())
		result, err := rgWalk(ctx, root, []rgWalkOperand{
			{path: "folder", display: "folder/.", directoryOnly: true},
			{path: "regular", display: "regular"},
		}, rgWalkOptions{
			NoIgnore: true, FilesOnly: c.filesOnly, ProbeExcludedDirectoryOperands: c.probe,
			Filter: func(candidate rgWalkCandidate) bool {
				if c.cancel {
					cancel()
				}
				return c.admit && candidate.IsDirectory
			},
		}, rgWalkTestSettings(), func(file rgWalkFile) bool {
			t.Errorf("unexpected visit %s", file.DisplayPath)
			return false
		}, func(issue rgWalkIssue) bool {
			t.Errorf("unexpected traversal issue %+v", issue)
			return false
		})
		cancel()
		if !errors.Is(err, c.err) || result != (rgWalkResult{}) || !slices.Equal(log, c.ops) {
			t.Errorf("case %+v: result %+v, %v, operations %q", c, result, err, log)
		}
	}
}

// Implicit recursion works without a directory probe provider, even with CLI exclusions enabled.
func TestRgWalkImplicitDiscoveryDoesNotRequireExclusionProbes(t *testing.T) {
	var log []string
	root := struct{ rgWalkDirectory }{rgWalkDirectory: &rgWalkTestDirectory{
		log:     &log,
		ordered: []rgWalkEntry{{name: "kept"}, {name: "excluded", mode: fs.ModeDir}},
	}}
	options := rgWalkOptions{
		NoIgnore: true, ProbeExcludedDirectoryOperands: true,
		Filter: func(candidate rgWalkCandidate) bool {
			if candidate.Explicit {
				t.Errorf("unexpected explicit candidate %+v", candidate)
			}
			return candidate.Name != "excluded"
		},
	}
	var files []string
	visit := func(file rgWalkFile) bool {
		files = append(files, file.Path)
		return true
	}
	result, err := rgWalk(t.Context(), root, nil, options, rgWalkTestSettings(), visit, nil)
	if err != nil || result != (rgWalkResult{ListedCount: 2, FileCount: 1}) ||
		!slices.Equal(files, []string{"kept"}) || !slices.Equal(log, []string{"list "}) {
		t.Errorf("implicit walk %+v, %v, files %q, operations %q", result, err, files, log)
	}

	options.FilesOnly, options.ProbeDirectoryOperands = true, true
	result, err = rgWalk(t.Context(), root, nil, options, rgWalkTestSettings(), visit, nil)
	if !errors.Is(err, errRgWalkDirectoryProbeUnsupported) || result != (rgWalkResult{}) ||
		!slices.Equal(files, []string{"kept"}) || !slices.Equal(log, []string{"list "}) {
		t.Errorf("file-only walk %+v, %v, files %q, operations %q", result, err, files, log)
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
		if issue.Ignore == nil || issue.Ignore.Glob != "{bad" || issue.IgnoreContinuation {
			t.Errorf("unexpected issue: %v", issue)
		}
		return false
	})
	if err != nil || result.Stop != rgWalkVisitorStopped || result.IgnoreByteCount != 5 || !slices.Equal(log, []string{"read .rgignore"}) {
		t.Errorf("result %+v, %v, operations %q", result, err, log)
	}
}

// Delivers a directory report line by line without reading more files after the visitor stops.
func TestRgWalkIgnoreReportStopsBeforeNextFile(t *testing.T) {
	var log []string
	const first = "{first\nsecond}\n"
	const next = "{next\n"
	root := &rgWalkTestDirectory{
		log: &log, contents: map[string]string{".rgignore": first, ".ignore": next, ".gitignore": "{later\n"},
	}
	var issues []rgWalkIssue
	result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		t.Errorf("unexpected file %s", file.Path)
		return false
	}, func(issue rgWalkIssue) bool {
		issues = append(issues, issue)
		return len(issues) < 3
	})
	if err != nil || result.Stop != rgWalkVisitorStopped || result.IgnoreByteCount != int64(len(first)+len(next)) ||
		!slices.Equal(log, []string{"read .rgignore", "read .ignore"}) {
		t.Fatalf("result %+v, %v, operations %q", result, err, log)
	}
	if len(issues) != 3 {
		t.Fatalf("walk delivered %d diagnostics, want 3", len(issues))
	}
	for index, want := range []string{"{first", "second}", "{next"} {
		issue := issues[index]
		if issue.Ignore == nil || issue.Ignore.Glob != want || issue.IgnoreContinuation != (index != 0) {
			t.Errorf("issue %d = %+v, want glob %q and continuation %t", index, issue, want, index != 0)
		}
	}
}

// One control read reports a change after spending its byte allowance.
type rgWalkTestIgnoreChange struct {
	path string
	read rgWalkRead
}

// Represents reopened handles to the same synthetic directories and shares a one-time read failure.
type rgWalkTestChangedIgnoreDirectory struct {
	*rgWalkTestDirectory
	change *rgWalkTestIgnoreChange
}

// Retains the synthetic directory identity across consecutive operand lookups.
func (self *rgWalkTestChangedIgnoreDirectory) openDirectory(ctx context.Context, entry rgWalkEntry) (rgWalkDirectory, error) {
	child, err := self.rgWalkTestDirectory.openDirectory(ctx, entry)
	if err != nil {
		return nil, err
	}
	return &rgWalkTestChangedIgnoreDirectory{rgWalkTestDirectory: child.(*rgWalkTestDirectory), change: self.change}, nil
}

// Compares the directory backing two separately admitted handles.
func (self *rgWalkTestChangedIgnoreDirectory) sameIgnoreParent(ctx context.Context, other rgWalkDirectory) bool {
	previous, ok := other.(*rgWalkTestChangedIgnoreDirectory)
	return ok && self.rgWalkTestDirectory == previous.rgWalkTestDirectory && ctx.Err() == nil
}

// Returns the failed read once. Later reads use the stable fixture data.
func (self *rgWalkTestChangedIgnoreDirectory) readFileCounted(ctx context.Context, name string, limit int64) (rgWalkRead, error) {
	if path := rgWalkChildPath(self.path, name); path == self.change.path {
		*self.log = append(*self.log, "read "+path)
		self.change.path = ""
		return self.change.read, errors.Join(errRgWalkChanged)
	}
	content, err := self.rgWalkTestDirectory.readFile(ctx, name, limit)
	return rgWalkRead{content: content, byteCount: int64(len(content))}, err
}

// Retries a changed parent and its dependent scopes on the next sibling, reusing the verified prefix.
func TestRgWalkWorkspaceParentIgnoreCacheRetriesChangedRules(t *testing.T) {
	const rootRule = "omit-root.txt\n"
	const parentRule = "omit.txt\n"
	const childRule = "omit-nested.txt\n"
	const discarded = "keep.txt\n"
	const changedBytes = len(discarded) + 3
	var log []string
	files := []rgWalkEntry{{name: "keep.txt"}, {name: "omit.txt"}, {name: "omit-nested.txt"}, {name: "omit-root.txt"}}
	shared := &rgWalkTestDirectory{
		path: "a/shared", log: &log, contents: map[string]string{".ignore": childRule},
		ordered: []rgWalkEntry{{name: "one", mode: fs.ModeDir}, {name: "two", mode: fs.ModeDir}},
		dirs: map[string]*rgWalkTestDirectory{
			"one": {path: "a/shared/one", log: &log, ordered: files},
			"two": {path: "a/shared/two", log: &log, ordered: files},
		},
	}
	branch := &rgWalkTestDirectory{
		path: "a", log: &log, contents: map[string]string{".rgignore": parentRule},
		ordered: []rgWalkEntry{{name: "shared", mode: fs.ModeDir}}, dirs: map[string]*rgWalkTestDirectory{"shared": shared},
	}
	root := &rgWalkTestChangedIgnoreDirectory{
		rgWalkTestDirectory: &rgWalkTestDirectory{
			log: &log, contents: map[string]string{".rgignore": rootRule},
			ordered: []rgWalkEntry{{name: "a", mode: fs.ModeDir}}, dirs: map[string]*rgWalkTestDirectory{"a": branch},
		},
		change: &rgWalkTestIgnoreChange{path: "a/.rgignore", read: rgWalkRead{content: []byte(discarded), byteCount: int64(changedBytes)}},
	}
	settings := rgWalkTestSettings()
	settings.MaxIgnoreByteCount = int64(len(rootRule) + changedBytes + len(parentRule) + 2*len(childRule))
	operands := []rgWalkOperand{{path: "a/shared/one", display: "a/shared/one"}, {path: "a/shared/two", display: "a/shared/two"}}
	var visited []string
	result, err := rgWalk(t.Context(), root, operands, rgWalkOptions{WorkspaceParentIgnores: true}, settings, func(file rgWalkFile) bool {
		visited = append(visited, file.Path)
		return true
	}, func(issue rgWalkIssue) bool {
		t.Errorf("unexpected ignore diagnostic %+v", issue)
		return false
	})
	if want := []string{"a/shared/one/keep.txt", "a/shared/one/omit.txt", "a/shared/two/keep.txt"}; err != nil || result.Stop != rgWalkComplete || result.IgnoreByteCount != settings.MaxIgnoreByteCount || !slices.Equal(visited, want) {
		t.Fatalf("walk returned %+v, %v, visited %q, want %q", result, err, visited, want)
	}
	var reads []string
	for _, operation := range log {
		switch operation {
		case "read .rgignore", "read a/.rgignore", "read a/shared/.ignore":
			reads = append(reads, operation)
		}
	}
	if want := []string{"read .rgignore", "read a/.rgignore", "read a/shared/.ignore", "read a/.rgignore", "read a/shared/.ignore"}; !slices.Equal(reads, want) {
		t.Errorf("control reads %q, want %q", reads, want)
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
		{name: "directory", change: func(s *rgWalkSettings) { s.MaxDirectoryEntryCount = 1 }, wantStop: rgWalkDirectoryEntryLimit, want: nil},
		{name: "total", change: func(s *rgWalkSettings) { s.MaxListedEntryCount = 2 }, wantStop: rgWalkListedEntryLimit, want: []string{"a"}},
		{name: "depth", change: func(s *rgWalkSettings) { s.MaxDirectoryDepth = 0 }, wantStop: rgWalkDepthLimit, want: []string{"a"}},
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

// An escaped root file reader expires before the next visitor and remains closed after an early stop.
func TestRgWalkReadExpiresAtEachFileVisit(t *testing.T) {
	var log []string
	root := &rgWalkTestDirectory{
		log:      &log,
		ordered:  []rgWalkEntry{{name: "a"}, {name: "b"}, {name: "c"}},
		contents: map[string]string{"a": "first", "b": "second", "c": "third"},
	}
	var first, stopped func(int64) ([]byte, error)
	result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{NoIgnore: true}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		if file.Path == "a" {
			first = file.read
			return true
		}
		if file.Path != "b" || first == nil {
			t.Fatalf("unexpected visit %q", file.Path)
		}
		if content, err := first(16); len(content) != 0 || !errors.Is(err, errRgWalkFileReadClosed) {
			t.Errorf("earlier reader returned %q, %v", content, err)
		}
		if content, err := file.read(16); string(content) != "second" || err != nil {
			t.Errorf("active reader returned %q, %v", content, err)
		}
		stopped = file.read
		return false
	}, nil)
	if err != nil || result.Stop != rgWalkVisitorStopped || result.FileCount != 2 || first == nil || stopped == nil {
		t.Fatalf("walk result %+v, %v", result, err)
	}
	for _, read := range []func(int64) ([]byte, error){first, stopped} {
		if content, err := read(16); len(content) != 0 || !errors.Is(err, errRgWalkFileReadClosed) {
			t.Errorf("escaped reader returned %q, %v", content, err)
		}
	}
	if want := []string{"list ", "read b"}; !slices.Equal(log, want) {
		t.Errorf("operations %q, want %q", log, want)
	}
}

// A provider holds its body result until the file visit's cancellation.
type rgWalkTestHeldReader struct {
	*rgWalkTestDirectory
	started  chan struct{}
	finished chan struct{}
}

// Returns synthetic late content so the caller must honor cancellation even when the provider finishes successfully.
func (self *rgWalkTestHeldReader) readFile(ctx context.Context, _ string, _ int64) ([]byte, error) {
	close(self.started)
	<-ctx.Done()
	close(self.finished)
	return []byte("late"), nil
}

// The next visitor waits for the previous visitor's admitted reads to cancel and drain.
func TestRgWalkDrainsReadsAtVisitorReturn(t *testing.T) {
	var log []string
	root := &rgWalkTestHeldReader{
		rgWalkTestDirectory: &rgWalkTestDirectory{log: &log, ordered: []rgWalkEntry{{name: "a"}, {name: "b"}}},
		started:             make(chan struct{}),
		finished:            make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type readResult struct {
		content []byte
		err     error
	}
	results := make(chan readResult, 1)
	result, err := rgWalk(ctx, root, nil, rgWalkOptions{NoIgnore: true}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		if file.Path == "a" {
			go func() {
				content, err := file.read(16)
				results <- readResult{content: content, err: err}
			}()
			<-root.started
			return true
		}
		select {
		case <-root.finished:
		default:
			t.Error("second visit began before the first read drained")
		}
		return false
	}, nil)
	if err != nil || result.Stop != rgWalkVisitorStopped || result.FileCount != 2 || ctx.Err() != nil {
		t.Errorf("walk result %+v, %v, context %v", result, err, ctx.Err())
	}
	cancel()
	if got := <-results; len(got.content) != 0 || !errors.Is(got.err, context.Canceled) {
		t.Errorf("late reader returned %q, %v", got.content, got.err)
	}
}

// Allows fixtures to inject an opening failure or an in-flight probe.
type rgWalkTestProbeDirectory struct {
	*rgWalkTestDirectory
	check func(context.Context, rgWalkEntry) error
}

// Observes the probe's lease separately from its read operation.
func (self *rgWalkTestProbeDirectory) probeEntry(ctx context.Context, entry rgWalkEntry) error {
	return self.check(ctx, entry)
}

// A probe preserves permission errors and expires with the visitor's other file operations.
func TestRgWalkProbePreservesPermissionAndExpires(t *testing.T) {
	var log []string
	fixture := &rgWalkTestDirectory{
		log: &log, ordered: []rgWalkEntry{{name: "allowed"}, {name: "denied"}},
		contents: map[string]string{"allowed": "nonempty", "denied": "withheld"},
	}
	root := &rgWalkTestProbeDirectory{rgWalkTestDirectory: fixture, check: func(ctx context.Context, entry rgWalkEntry) error {
		if err := fixture.probeEntry(ctx, entry); err != nil {
			return err
		}
		if entry.name == "denied" {
			return fs.ErrPermission
		}
		return nil
	}}
	var escaped func() error
	result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{NoIgnore: true}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		switch file.Path {
		case "allowed":
			if err := file.probe(); err != nil {
				t.Errorf("allowed probe returned %v", err)
			}
			escaped = file.probe
			return true
		case "denied":
			if err := escaped(); !errors.Is(err, errRgWalkFileReadClosed) {
				t.Errorf("earlier probe returned %v", err)
			}
			if err := file.probe(); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("denied probe returned %v", err)
			}
			escaped = file.probe
		}
		return false
	}, nil)
	if err != nil || result != (rgWalkResult{Stop: rgWalkVisitorStopped, ListedCount: 2, FileCount: 2}) ||
		!slices.Equal(log, []string{"list ", "probe allowed", "probe denied"}) || escaped == nil {
		t.Fatalf("walk %+v, %v, operations %q", result, err, log)
	}
	if err := escaped(); !errors.Is(err, errRgWalkFileReadClosed) {
		t.Errorf("escaped probe returned %v", err)
	}
}

// Outstanding probes cancel and finish before the visitor's directory can be released.
func TestRgWalkDrainsProbesAtVisitorReturn(t *testing.T) {
	var log []string
	started := make(chan struct{})
	finished := make(chan struct{})
	probed := make(chan error, 1)
	root := &rgWalkTestProbeDirectory{
		rgWalkTestDirectory: &rgWalkTestDirectory{log: &log, ordered: []rgWalkEntry{{name: "first"}, {name: "second"}}},
		check: func(ctx context.Context, _ rgWalkEntry) error {
			close(started)
			<-ctx.Done()
			close(finished)
			return nil
		},
	}
	result, err := rgWalk(t.Context(), root, nil, rgWalkOptions{NoIgnore: true}, rgWalkTestSettings(), func(file rgWalkFile) bool {
		if file.Path == "first" {
			go func() { probed <- file.probe() }()
			<-started
			return true
		}
		select {
		case <-finished:
		default:
			t.Error("second visit started before the probe finished")
		}
		return false
	}, nil)
	if err != nil || result != (rgWalkResult{Stop: rgWalkVisitorStopped, ListedCount: 2, FileCount: 2}) {
		t.Errorf("walk %+v, %v", result, err)
	}
	if err := <-probed; !errors.Is(err, context.Canceled) {
		t.Errorf("canceled probe returned %v", err)
	}
}
