//go:build !ios_extension && !sidecar_http

// Pi's grep and find in the local profile (DESIGN-COMPUTE §7.5, IC-7): Pi 1.5.0's names, arguments and output, in Go
// over the agent's workspace, never rg or fd, so nothing starts a process (CO-6); on the js legs that is the browser's
// memory (harness_workspace_memory.go). Both walk the workspace in name order, leave out every .git spelling, and stay
// inside the workspace: a link resolving outside is not followed.
//
//   - grep matches each line of each file against the pattern (Go's RE2, which reads ripgrep's common syntax; literal
//     quotes it; ignoreCase folds case), a glob narrowing the files, context lines around each match, at most limit
//     matches (HarnessSettings.GrepMatchCount where none is named), each line cut to GrepLineCharCount characters
//     once the live check has read it whole, the output to OutputByteCount bytes, with Pi's notices. A file larger than GrepFileByteCount, or one holding a
//     NUL in its first GrepBinaryProbeByteCount bytes, as ripgrep skips binary files, is not searched.
//   - find lists the paths beneath the search directory that match a glob, a pattern without a slash matching each
//     name and one with a slash the whole relative path, ** spanning directories, at most limit of them
//     (FindResultCount where none is named), a directory with a trailing slash.
//
// Unlike Pi's, neither reads .gitignore files yet: a worktree's ignored files are searched and listed.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Each tool's description, Pi 1.5.0's, its paths the workspace's.
const (
	harnessGrepDescription = "Search file contents in your workspace for a pattern. Returns matching lines with file " +
		"paths and line numbers. Output is truncated to 100 matches or 50KB (whichever is hit first). Long lines are " +
		"truncated to 500 chars."
	harnessFindDescription = "Find files by glob pattern or query words from names and session history. Returns matching file paths " +
		"from your workspace, or as /evs/<repo>/<path>. Output is truncated to 1000 results or 50KB (whichever is hit first)."
)

// Each tool's argument schema, Pi 1.5.0's names and types.
const (
	harnessGrepSchema = `{"type":"object","properties":{"pattern":{"type":"string","description":"Search pattern (regex or literal string)"},"path":{"type":"string","description":"Directory or file to search (default: your workspace)"},"glob":{"type":"string","description":"Filter files by glob pattern, e.g. '*.ts' or '**/*.spec.ts'"},"ignoreCase":{"type":"boolean","description":"Case-insensitive search (default: false)"},"literal":{"type":"boolean","description":"Treat pattern as literal string instead of regex (default: false)"},"context":{"type":"number","description":"Number of lines to show before and after each match (default: 0)"},"limit":{"type":"number","description":"Maximum number of matches to return (default: 100)"}},"required":["pattern"]}`
	harnessFindSchema = `{"type":"object","properties":{"query":{"type":"string"},"everywhere":{"type":"boolean"},"untrusted":{"type":"string","enum":["exclude","include"]},"sort":{"type":"string","enum":["rank","time"]},"pattern":{"type":"string","description":"Glob pattern to match files, e.g. '*.ts', '**/*.json', or 'src/**/*.spec.ts'"},"path":{"type":"string","description":"Directory to search in, here or under /evs (default: your workspace)"},"limit":{"type":"number","description":"Maximum number of results (default: 1000)"}}}`
)

// Registers grep and find for the local profile, built in.
func init() {
	for _, tool := range []struct {
		name string
		new  func(harness *Harness) HarnessTool
	}{
		{name: "grep", new: func(harness *Harness) HarnessTool {
			return &harnessGrepTool{settings: harness.settings, harness: harness}
		}},
		{name: "find", new: func(harness *Harness) HarnessTool {
			return &harnessFindTool{settings: harness.settings, harness: harness}
		}},
	} {
		construct := tool.new
		RegisterHarnessTool(&HarnessToolSpec{
			Name:     tool.name,
			Profiles: harnessFileProfiles(),
			BuiltIn:  true,
			New: func(harness *Harness) (HarnessTool, error) {
				if harness == nil || harness.settings == nil {
					return nil, errors.New("a file tool needs the Harness's settings")
				}
				return harnessProfileFileTool(harness, construct(harness)), nil
			},
		})
	}
}

// Whether name, a path relative to the search root with / separators, matches glob: a glob with no slash against the
// last component, one with a slash against the whole path, ** spanning any number of components.
func harnessGlobMatch(glob string, name string) bool {
	glob = strings.TrimPrefix(glob, "./")
	if !strings.Contains(glob, "/") {
		matched, _ := path.Match(glob, path.Base(name))
		return matched
	}
	glob = strings.TrimPrefix(glob, "/")
	return harnessGlobSegments(strings.Split(glob, "/"), strings.Split(name, "/"))
}

// Whether the components of name match those of glob, ** taking zero or more.
func harnessGlobSegments(glob []string, name []string) bool {
	for len(glob) != 0 {
		if glob[0] == "**" && len(glob) == 1 {
			// a trailing ** takes everything inside, not the directory itself
			return 0 < len(name)
		}
		if glob[0] == "**" {
			for skip := 0; skip <= len(name); skip += 1 {
				if harnessGlobSegments(glob[1:], name[skip:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 {
			return false
		}
		if matched, _ := path.Match(glob[0], name[0]); !matched {
			return false
		}
		glob, name = glob[1:], name[1:]
	}
	return len(name) == 0
}

// Walks the workspace beneath held in name order, calling visit with each path relative to the workspace, each
// relative to held, and its entry; .git spellings are left out with all they hold, and visit's fs.SkipAll ends the walk.
func harnessWorkspaceWalk(workspace *harnessWorkspace, held string, visit func(name string, relative string, entry fs.DirEntry) error) error {
	return fs.WalkDir(workspace.walkFS(), held, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			// a path gone, or a link out the root refused, is passed over
			if name == held {
				return err
			}
			return nil
		}
		if name != held && harnessGitPathComponent(entry.Name()) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		relative := name
		if held != "." {
			relative = strings.TrimPrefix(strings.TrimPrefix(name, held), "/")
		}
		return visit(name, relative, entry)
	})
}

// grep's arguments.
type harnessGrepArgs struct {
	Pattern    string   `json:"pattern"`
	Path       string   `json:"path"`
	Glob       string   `json:"glob"`
	IgnoreCase bool     `json:"ignoreCase"`
	Literal    bool     `json:"literal"`
	Context    *float64 `json:"context"`
	Limit      *float64 `json:"limit"`
}

// Pi's grep, in Go.
type harnessGrepTool struct {
	settings *HarnessSettings
	harness  *Harness
}

// grep.
func (self *harnessGrepTool) Name() string {
	return "grep"
}

// Pi's description, its paths the workspace's.
func (self *harnessGrepTool) Description() string {
	return harnessGrepDescription
}

// Pi's arguments.
func (self *harnessGrepTool) Schema() []byte {
	return []byte(harnessGrepSchema)
}

// Searches run beside each other.
func (self *harnessGrepTool) Mode() string {
	return HarnessToolParallel
}

// A read.
func (self *harnessGrepTool) Tier() string {
	return HarnessToolTierRead
}

// line cut to the settings' characters, as Pi's truncateLine does, after the live check has read it whole: of a value the
// person hid the check of the finished result could not tell the part before the cut.
func (self *harnessGrepTool) cut(ctx context.Context, line string) (string, bool) {
	if utf8.RuneCountInString(line) <= self.settings.GrepLineCharCount {
		return line, false
	}
	if run := harnessRunOf(ctx); run != nil {
		line = run.checkedText(line)
	} else if self.harness != nil {
		line = self.harness.checkedText(line)
	}
	if utf8.RuneCountInString(line) <= self.settings.GrepLineCharCount {
		return line, false
	}
	runes := []rune(line)
	return string(runes[:self.settings.GrepLineCharCount]) + "... [truncated]", true
}

// Searches as Pi's grep does, in Go.
func (self *harnessGrepTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	grep := &harnessGrepArgs{}
	if err := harnessToolArgs(args, grep); err != nil {
		return nil, err
	}
	if isEvsPlaceText(grep.Path) {
		return harnessGrepPlace(ctx, self, grep)
	}
	workspace, err := harnessCallWorkspace(ctx)
	if err != nil {
		return nil, err
	}
	pattern := grep.Pattern
	if grep.Literal {
		pattern = regexp.QuoteMeta(pattern)
	}
	if grep.IgnoreCase {
		pattern = "(?i)" + pattern
	}
	matcher, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("the pattern does not compile: %v", err)
	}
	searchName := grep.Path
	if searchName == "" {
		searchName = "."
	}
	info, held, err := workspace.Stat(searchName)
	if err != nil {
		return nil, harnessMissingFolder(ctx, workspace, searchName)
	}
	contextLines := 0
	if grep.Context != nil && 0 < *grep.Context {
		contextLines = int(*grep.Context)
	}
	limit := self.settings.GrepMatchCount
	if grep.Limit != nil {
		limit = max(1, int(*grep.Limit))
	}

	outputLines := []string{}
	matchCount := 0
	limitReached := false
	linesTruncated := false
	near := newHarnessNearSearch(&HarnessScriptSearch{Patterns: []string{grep.Pattern}, Fixed: grep.Literal}, DefaultHarnessNearSettings(), harnessRunOf(ctx).checkedText, nil)
	numbers := newHarnessNumberSearch([]string{grep.Pattern}, grep.Literal)
	searchFile := func(name string, display string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		fileInfo, _, err := workspace.Stat(name)
		if err != nil || !fileInfo.Mode().IsRegular() || self.settings.GrepFileByteCount < fileInfo.Size() {
			return nil
		}
		file, _, err := workspace.Open(name)
		if err != nil {
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(file, self.settings.GrepFileByteCount))
		file.Close()
		if err != nil || bytes.IndexByte(data[:min(len(data), self.settings.GrepBinaryProbeByteCount)], 0) >= 0 {
			return nil
		}
		lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
		near.File(display)
		for i, line := range lines {
			if !matcher.MatchString(line) {
				if matchCount == 0 {
					near.Line(i+1, []byte(line))
				}
				continue
			}
			if limit <= matchCount {
				limitReached = true
				return fs.SkipAll
			}
			matchCount += 1
			numbers.found(line)
			start, end := i, i
			if 0 < contextLines {
				start, end = max(0, i-contextLines), min(len(lines)-1, i+contextLines)
			}
			for current := start; current <= end; current += 1 {
				text, cut := self.cut(ctx, strings.ReplaceAll(lines[current], "\r", ""))
				linesTruncated = linesTruncated || cut
				if current == i {
					outputLines = append(outputLines, fmt.Sprintf("%s:%d: %s", display, current+1, text))
				} else {
					outputLines = append(outputLines, fmt.Sprintf("%s-%d- %s", display, current+1, text))
				}
			}
		}
		return nil
	}
	if info.IsDir() {
		err = harnessWorkspaceWalk(workspace, held, func(name string, relative string, entry fs.DirEntry) error {
			if entry.IsDir() || (grep.Glob != "" && !harnessGlobMatch(grep.Glob, relative)) {
				return nil
			}
			return searchFile(name, name)
		})
	} else {
		err = searchFile(held, held)
	}
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return nil, harnessWorkspaceError(err)
	}
	if matchCount == 0 {
		nothing := &harnessEmptySearch{harness: self.harness, workspace: workspace, folder: held}
		lines, own := append([]string{"No matches found"}, nothing.lines(ctx)...), ""
		if near.hasNear() {
			own = harnessOwnLines(near.text(DefaultHarnessNoteSettings(), nil))
			lines = append(lines, own)
		}
		return &HarnessToolResult{Text: strings.Join(lines, "\n"), own: []string{own}, Trust: HarnessToolTrusted}, nil
	}
	truncation := harnessTruncateHead(outputLines, len(outputLines), self.settings.OutputByteCount)
	text := strings.Join(truncation.lines, "\n")
	notices := []string{}
	if limitReached {
		notices = append(notices, fmt.Sprintf("%d matches limit reached. Use limit=%d for more, or refine pattern", limit, limit*2))
	}
	if truncation.truncated {
		notices = append(notices, fmt.Sprintf("%s limit reached", harnessFormatSize(self.settings.OutputByteCount)))
	}
	if linesTruncated {
		notices = append(notices, fmt.Sprintf("Some lines truncated to %d chars. Use read tool to see full lines", self.settings.GrepLineCharCount))
	}
	if 0 < len(notices) {
		text += "\n\n[" + strings.Join(notices, ". ") + "]"
	}
	own := ""
	if said := numbers.said(grep.wholeNumber()); said != "" {
		own = harnessOwnLines(said)
		text += "\n" + own
	}
	return &HarnessToolResult{Text: text, own: []string{own}, Trust: HarnessToolTrusted}, nil
}

// find's arguments.
type harnessFindArgs struct {
	Query      string `json:"query"`
	Everywhere bool   `json:"everywhere"`
	Untrusted  string `json:"untrusted"`
	Sort       string `json:"sort"`
	Pattern    string `json:"pattern"`
	Path       string `json:"path"`
	// taken and not declared (harnessToolTaken)
	Repo  string   `json:"repo"`
	Limit *float64 `json:"limit"`
}

// Pi's find, in Go.
type harnessFindTool struct {
	harness  *Harness
	settings *HarnessSettings
}

// find.
func (self *harnessFindTool) Name() string {
	return "find"
}

// Pi's description, its paths the workspace's.
func (self *harnessFindTool) Description() string {
	return harnessFindDescription
}

// Pi's arguments.
func (self *harnessFindTool) Schema() []byte {
	return []byte(harnessFindSchema)
}

// Finds run beside each other.
func (self *harnessFindTool) Mode() string {
	return HarnessToolParallel
}

// A read.
func (self *harnessFindTool) Tier() string {
	return HarnessToolTierRead
}

// What is near a search that found nothing, "" where that is nothing, or holds what the daemon doesn't show.
func (self *harnessFindTool) near(ctx context.Context, args FileFindArgs, settings *FileFindSettings, now time.Time, sets []*fileNameSet) string {
	near := harnessRunOf(ctx).checkedText(nearFileNames(ctx, args, settings, now, sets))
	if near == "" || self.harness == nil || self.harness.network == nil {
		return near
	}
	if matcher, err := self.harness.network.SecretMatcher(); err != nil || matcher([]byte(near)) {
		return ""
	}
	return near
}

// Lists matching paths as Pi's find does, in Go.
func (self *harnessFindTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	find := &harnessFindArgs{}
	if err := harnessToolArgs(args, find); err != nil {
		return nil, err
	}
	workspace, err := harnessCallWorkspace(ctx)
	if err != nil {
		return nil, err
	}
	settings := DefaultFileFindSettings()
	settings.MaxResultCount = self.settings.FindResultCount
	options := FileFindArgs{Query: find.Query, Pattern: find.Pattern, Path: find.Path, Repo: find.Repo, Sort: find.Sort, Untrusted: find.Untrusted, Everywhere: find.Everywhere}
	if find.Limit != nil {
		options.Limit = max(1, int(*find.Limit))
	}
	call, _ := HarnessCallFromContext(ctx)
	include := find.Untrusted == "include"
	if include {
		if call == nil || call.Run() == nil {
			return nil, errHarnessDesignNoRun
		}
		if err := call.Run().Taint(ctx, RunTaintUntrustedData); err != nil {
			return nil, err
		}
	}
	now := RealClock{}.Now()
	if self.harness != nil && self.harness.clock != nil {
		now = self.harness.clock.Now()
	}
	var sets []*fileNameSet
	var turns []*fileTurn
	// what is searched, for an answer that finds nothing in it
	searched, everywhere := "", false
	onNetwork := find.Repo != "" || isEvsPlaceText(find.Path)
	if onNetwork && (self.harness == nil || self.harness.network == nil) {
		return nil, errHarnessNetworkPath
	}
	if !onNetwork {
		held, err := harnessWorkspacePath(find.Path)
		if err != nil {
			return nil, err
		}
		if err := workspace.usable(); err != nil {
			return nil, err
		}
		set, ok := workspace.names.findSetUnder(held, settings)
		if !ok {
			return nil, harnessMissingFolder(ctx, workspace, find.Path)
		}
		if held != "." {
			// each path is the workspace's, as read takes it, and not the searched folder's
			set.prefix = held + "/"
		}
		set.own = true
		searched = held
		sets = append(sets, set)
		turns = workspace.names.heldTurns()
	}
	var coverage []string
	var withHistory func(context.Context, func([]*fileTurn) error) (string, error)
	var mail fileMailFound
	if onNetwork || find.Everywhere || find.Query != "" && find.Path == "" && self.harness != nil && self.harness.network != nil {
		shared := options
		if !onNetwork {
			// a folder of the workspace is none of a repo's
			shared.Path = ""
		}
		remote, missing, err := self.repoNames(ctx, shared)
		if err != nil {
			return nil, err
		}
		everywhere = true
		workspace.names.rememberRepos(remote)
		sets = append(sets, remote...)
		coverage = missing
		if network, ok := self.harness.network.(*harnessSidecarNetwork); ok && find.Query != "" {
			options.Mail = harnessFindMail(ctx, call, network.sidecar)
			var missing []string
			mail, missing = network.sidecar.matchFileMail(ctx, options, settings, now, sets)
			coverage = append(coverage, missing...)
			withHistory = network.sidecar.rankWithHistory
		}
	}
	var found *FileFindResult
	rank := func(said []*fileTurn) error {
		var err error
		found, err = findFileNames(ctx, options, settings, now, sets, &fileFindAccess{turns: slices.Concat(turns, said), untrusted: include, mail: mail})
		return err
	}
	if withHistory == nil {
		if err := rank(nil); err != nil {
			return nil, err
		}
	} else if missing, err := withHistory(ctx, rank); err != nil {
		return nil, err
	} else if missing != "" {
		coverage = append(coverage, missing)
	}
	if found.Private {
		if call == nil || call.Run() == nil {
			return nil, errHarnessDesignNoRun
		}
		if err := call.mark(ctx, HarnessMarkPrivate); err != nil {
			return nil, err
		}
	}
	if call != nil && call.Run() != nil {
		call.Run().countFind(ctx, found)
	}
	results, own := found.Lines(), ""
	if len(results) == 0 {
		nothing := &harnessEmptySearch{harness: self.harness, workspace: workspace, folder: searched, network: everywhere, names: true, query: find.Query}
		results = append([]string{"No files found matching pattern"}, nothing.lines(ctx)...)
		if near := self.near(ctx, options, settings, now, sets); near != "" {
			own = harnessOwnLines(near)
			results = append(results, own)
		}
	}
	if found.Remaining > 0 {
		results = append(results, fmt.Sprintf("%d more. Narrow the search.", found.Remaining))
	}
	if withheld := found.WithheldLine(); withheld != "" {
		results = append(results, withheld)
	}
	results = append(results, coverage...)
	truncation := harnessTruncateHead(results, len(results), self.settings.OutputByteCount)
	text := strings.Join(truncation.lines, "\n")
	notices := []string{}
	if truncation.truncated {
		notices = append(notices, fmt.Sprintf("%s limit reached", harnessFormatSize(self.settings.OutputByteCount)))
	}
	if 0 < len(notices) {
		text += "\n\n[" + strings.Join(notices, ". ") + "]"
	}
	if len(coverage) != 0 || onNetwork || find.Everywhere {
		matcher, err := self.harness.network.SecretMatcher()
		if err != nil {
			return nil, errHarnessDesignMatcher
		}
		if matcher([]byte(text)) {
			return nil, errHarnessDesignSecret
		}
	}
	if include {
		fenced := newHarnessDesignResult(call).Fence(text)
		if len(fenced) > self.settings.OutputByteCount {
			return nil, errHarnessDesignTooLarge
		}
		return &HarnessToolResult{Text: fenced, own: []string{own}, Trust: HarnessToolUntrusted}, nil
	}
	return &HarnessToolResult{Text: text, own: []string{own}, Trust: HarnessToolTrusted}, nil
}
