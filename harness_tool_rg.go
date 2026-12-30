//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// The opt-in Harness rg tool composes the shared matcher and renderer with the authorized workspace walker.
// The tool is immutable after registration. Limits and output are owned by each invocation.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Enable ref searches on every native device with an enrolled network.
func init() {
	harnessNetworkSearchSpecs = map[string]*HarnessToolSpec{
		HarnessToolRg: HarnessRgToolSpec(),
		"grep":        HarnessGnuGrepToolSpec(),
	}
}

const harnessRgDescription = "Search text or list files in this run's local workspace. Pass the words after rg as args. Use --help for the workspace options."

// Provides the local opt-in tool specification for HarnessArgs.Tools.
func HarnessRgToolSpec() *HarnessToolSpec {
	return &HarnessToolSpec{
		Name:     HarnessToolRg,
		Profiles: []HarnessProfile{HarnessProfileLocal},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil || harness.settings == nil {
				return nil, errors.New("rg needs the Harness's settings")
			}
			return &harnessRgTool{harness: harness, settings: harness.settings, search: defaultHarnessRgSettings(), near: true}, nil
		},
	}
}

// A bounded search within an opt-in local workspace.
type harnessRgTool struct {
	harness *Harness
	local   *harnessWorkspace
	// What asks for a sparse worktree's unfetched files, nil for the agent's own network (rg_sparse.go).
	host     rgSparseHost
	access   *RgAccess
	settings *HarnessSettings
	search   harnessRgSettings
	// A terminal's search, whose diagnostics are answered apart from its output (RgResult.Errors).
	apart bool
	// A search that finds nothing says what is near, for a model or at a terminal (harness_rg_near.go).
	near bool
	// Pi's call of grep that the search is for, nil for one of rg's own.
	piGrep *harnessGrepArgs
	// What the caller of a search over /evs may be shown, nil for the workspace's.
	nearAccess *RgAccess
}

// The workspace preview's local traversal and aggregate file-body limits.
type harnessRgSettings struct {
	walk rgWalkSettings
	// Bounds local file bytes across the visit, excluding the separate ignore-file budget. Positive for line search.
	readByteCount int64
	// How a sparse worktree's unfetched files are asked for; nil searches the files on disk alone.
	sparse *rgSparseSettings
	// The times one call searches where what it searches moves under it, the first among them.
	attemptCount int
}

// Limits for the opt-in workspace search. The Harness still owns its per-file and result byte settings.
func defaultHarnessRgSettings() harnessRgSettings {
	return harnessRgSettings{
		walk: rgWalkSettings{
			MaxDirectoryEntryCount: 16 * 1024,
			MaxListedEntryCount:    128 * 1024,
			MaxDirectoryDepth:      64,
			MaxIgnoreFileByteCount: 64 * 1024,
			MaxIgnoreByteCount:     256 * 1024,
		},
		readByteCount: 64 * 1024 * 1024,
		sparse:        defaultRgSparseSettings(),
		attemptCount:  3,
	}
}

// The registration's tool name.
func (self *harnessRgTool) Name() string { return HarnessToolRg }

// The workspace capability as offered to the model.
func (self *harnessRgTool) Description() string {
	if self.harness != nil && self.harness.network != nil {
		return "Search the network's files, at /evs/<repo>/<path>, or the workspace. Pass the words after rg as args. Ignore files apply by default. Use --no-ignore to include ignored files."
	}
	return harnessRgDescription
}

// Multiple rg calls may execute together.
func (self *harnessRgTool) Mode() string { return HarnessToolParallel }

// Only reads are authorized for this tool.
func (self *harnessRgTool) Tier() string { return HarnessToolTierRead }

// The CLI words without a program name.
func (self *harnessRgTool) Schema() []byte {
	return []byte(`{"type":"object","properties":{"args":{"type":"array","items":{"type":"string"}}},"required":["args"],"additionalProperties":false}`)
}

// Reads the tool envelope with one required args key and bounded string tokens.
func harnessRgArgs(input []byte, limits rgArgsSettings) ([]string, error) {
	invalid := errors.New(`rg expects an object with an "args" array of strings`)
	// An escaped JSON byte can use six bytes. Leave room for array syntax and whitespace.
	if len(input) > 6*limits.MaxArgByteCount+3*limits.MaxArgCount+1024 {
		return nil, errors.New("rg arguments exceed the JSON byte limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	for _, expected := range [...]json.Token{json.Delim('{'), "args", json.Delim('[')} {
		if token, err := decoder.Token(); err != nil || token != expected {
			return nil, invalid
		}
	}
	var argv []string
	for decoder.More() {
		if len(argv) == limits.MaxArgCount {
			return nil, errors.New("rg arguments exceed the argument count limit")
		}
		token, err := decoder.Token()
		word, ok := token.(string)
		if err != nil || !ok {
			return nil, invalid
		}
		argv = append(argv, word)
	}
	for _, expected := range [...]json.Delim{']', '}'} {
		if token, err := decoder.Token(); err != nil || token != expected {
			return nil, invalid
		}
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid
	}
	return argv, nil
}

// Flags served by the staged workspace command.
func harnessRgHasFlag(flag rgArgsFlag) bool {
	switch flag.long {
	case "--regexp", "--fixed-strings", "--ignore-case", "--smart-case", "--word-regexp",
		"--invert-match", "--max-count", "--multiline", "--after-context", "--before-context",
		"--context", "--line-number", "--only-matching", "--files", "--files-with-matches",
		"--files-without-match", "--count", "--glob", "--type", "--type-not", "--hidden", "--no-ignore", "--help", "--version":
		return true
	default:
		return false
	}
}

// Reports search modes with at most one result row per file.
func harnessRgUsesSummary(mode rgArgsMode) bool {
	return mode == rgArgsModeFilesWithMatches || mode == rgArgsModeFilesWithoutMatch || mode == rgArgsModeCount
}

// A flag by its name, and whether only a search over refs takes it.
func harnessRgFlagOf(name string) (rgArgsFlag, bool) {
	if flag, ok := rgArgsFlagByName[name]; ok {
		return flag, false
	}
	flag, evsOutput := rgEvsOutputFlags[name]
	return flag, evsOutput
}

// Visits options after the shared parser validates their spelling and value syntax.
// A refused option stays refused even if a later option overrides the same parsed field.
func harnessRgRefusedFlag(argv []string, remote bool) string {
	for index := 0; index < len(argv); index++ {
		arg := argv[index]
		if arg == "--" {
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		if strings.HasPrefix(arg, "--") {
			name, _, attached := strings.Cut(arg, "=")
			flag, evsOutput := harnessRgFlagOf(name)
			if !harnessRgHasFlag(flag) && !(remote && (evsOutput || flag.long == "--ur-max-read" || flag.long == "--ur-untrusted")) {
				return name
			}
			if flag.value != "" && !attached {
				index++
			}
			continue
		}
		for offset := 1; offset < len(arg); offset++ {
			name := "-" + arg[offset:offset+1]
			flag, evsOutput := harnessRgFlagOf(name)
			if !harnessRgHasFlag(flag) && !(remote && evsOutput) {
				return name
			}
			if flag.value != "" {
				if offset+1 == len(arg) {
					index++
				}
				break
			}
		}
	}
	return ""
}

// What a refused option is answered with: the one it is nearest to, or all that the workspace's rg takes where it is near
// none, as a letter is.
func harnessRgFlagAdvice(refused string) string {
	names := []string{}
	for _, flag := range rgArgsFlags {
		if harnessRgHasFlag(flag) {
			names = append(names, flag.long)
		}
	}
	if nearest := harnessNearestNames(refused, names); strings.HasPrefix(refused, "--") && 0 < len(nearest) {
		return ". The nearest it takes is " + nearest[0] + ", and --help lists them all."
	}
	return ". It takes " + harnessReadbackNames(names) + "."
}

// Lists only options admitted by this tool.
func harnessRgHelp() string {
	var help strings.Builder
	help.WriteString("rg workspace\n\nUsage\n  rg [OPTIONS] PATTERN [PATH ...]\n  rg --files [OPTIONS] [PATH ...]\n\n" +
		"Paths are relative to the run's workspace. Omit paths to search from its root. " +
		"Use -- to end options. Standard input is unavailable. Use ./- for a file named -. " +
		"Globs apply to discovered paths relative to the workspace root. " +
		"Search recognizes UTF-8 and UTF-16 byte-order marks. Binary detection uses decoded text. " +
		"Multiline counts support positive matching with zero context.\n\nOptions\n")
	for _, flag := range rgArgsFlags {
		if harnessRgHasFlag(flag) {
			help.WriteString("  " + flag.usage() + "\n")
		}
	}
	return help.String()
}

const (
	harnessRgOutputLimit       = "output byte limit"
	harnessRgReadLimit         = "workspace read limit"
	harnessRgDirEntryLimit     = "directory entry limit"
	harnessRgListedEntryLimit  = "listed entry limit"
	harnessRgDepthLimit        = "directory depth limit"
	harnessRgIgnoreLimit       = "ignore-file byte limit"
	harnessRgStopPrefix        = "[sidecar] rg stopped at the "
	harnessRgStopSuffix        = ". Narrow the workspace paths.\n"
	harnessRgNoMatch           = "exit 1 (no match)\n"
	harnessRgQuietMatch        = "exit 0 (a match)\n"
	harnessRgResultFooterBytes = len(harnessRgStopPrefix) + len(harnessRgStopSuffix) + len(harnessRgNoMatch) +
		max(len(harnessRgOutputLimit), len(harnessRgReadLimit), len(harnessRgDirEntryLimit),
			len(harnessRgListedEntryLimit), len(harnessRgDepthLimit), len(harnessRgIgnoreLimit))
)

// Holds complete workspace stdout and stderr records.
type harnessRgPipeOutput struct {
	stdout, stderr []byte
}

// Collects complete pipe records and reserves room for the Harness trailer.
type harnessRgOutput struct {
	fence     func(string) string
	untrusted harnessRgPipeOutput
	harnessRgPipeOutput
	remaining int
	matched   bool
	failed    bool
	// The diagnostics go into the result's own field, and not into its text.
	apart bool
	// -q asked for the status alone, so a match has a line of its own.
	quiet bool
	stop  string
	// What a spent read budget over refs left, in place of the stop's own line (rgUnsearchedFiles.notice).
	unsearched string
	// The counts of every file --json printed, or --stats searched, for the summary.
	json rgPrintJsonStats
	// What is near a search that found nothing, said after all else, or how many lines have its number only as part of a
	// longer one.
	near string
	// The words of the call, for one that is said back.
	argv []string
	// What the search says of itself, not rg: the lines of the output that are ours.
	own []string
	// The whole output of a search over refs is checked before it is shown (withheld). Only there are lines kept.
	checked bool
	// The lines that printed in parts, or in another form as --json's base64 and escapes are: as the files hold them, which
	// the check for a protected credential reads beside the output, and as the live check left them, which the check for a
	// token it left reads. The two are one text until the live check hid something in a line, and only then is there a
	// second copy, since either can be as long as the search's read budget.
	read, shown []byte
	hid         bool
}

// Shares the staging allowance across files and diagnostics.
type harnessRgFileOutput struct {
	output *harnessRgOutput
	pipe   *harnessRgPipeOutput
}

// Selects the default pipe for the workspace and ordinary command diagnostics.
func (self *harnessRgOutput) trustedFile() harnessRgFileOutput {
	return harnessRgFileOutput{output: self, pipe: &self.harnessRgPipeOutput}
}

// Counts the extra bytes after Harness JSON replaces each malformed UTF-8 byte.
func harnessRgReplacementBytes[Text string | []byte](text Text, decodeRune func(Text) (rune, int)) uint64 {
	var extra uint64
	for len(text) != 0 {
		if text[0] < utf8.RuneSelf {
			text = text[1:]
			continue
		}
		scalar, width := decodeRune(text)
		if scalar == utf8.RuneError && width == 1 {
			extra += uint64(utf8.RuneLen(utf8.RuneError) - 1)
		}
		text = text[width:]
	}
	return extra
}

// How many bytes the output has left, for a printer to make no more of a line than that.
func (self *harnessRgOutput) room() int { return self.remaining }

// Refuses a whole record once even its known lower bound cannot fit.
func (self *harnessRgOutput) fits(count uint64) bool {
	if self.remaining < 0 || count > uint64(self.remaining) {
		self.stop = harnessRgOutputLimit
		return false
	}
	return true
}

// Reserves space for a complete model-visible record. Exact exhaustion ends the walk.
func (self *harnessRgOutput) take(count uint64) bool {
	if !self.fits(count) {
		return false
	}
	self.remaining -= int(count)
	if self.remaining == 0 {
		self.stop = harnessRgOutputLimit
	}
	return true
}

// Admits a complete stdout or stderr record, accounting for the JSON-visible text.
func (self *harnessRgOutput) appendRecord(dst *[]byte, parts ...string) bool {
	var count uint64
	for _, part := range parts {
		count += uint64(len(part))
	}
	if !self.fits(count) {
		return false
	}
	// The raw lower bound fits, so stage the fragments once before repairing
	// their byte count. A UTF-8 scalar can span adjacent fragments.
	staged := *dst
	for _, part := range parts {
		staged = append(staged, part...)
	}
	if self.take(count + harnessRgReplacementBytes(staged[len(*dst):], utf8.DecodeRune)) {
		*dst = staged
	}
	return self.stop == ""
}

// Says one line of ours, marked so, among the diagnostics.
func (self *harnessRgOutput) say(failed bool, line string) {
	held := len(self.stderr)
	self.diagnostic(failed, line)
	if held < len(self.stderr) {
		self.own = append(self.own, line)
	}
}

// Prints bounded stderr without formatting the complete diagnostic up front.
func (self *harnessRgOutput) diagnostic(failed bool, parts ...string) bool {
	return self.trustedFile().diagnostic(failed, parts...)
}

// Emits a complete ordinary output record in the file's trust section.
func (self harnessRgFileOutput) stdout(parts ...string) bool {
	return self.output.appendRecord(&self.pipe.stdout, parts...)
}

// Tracks selected lines and the occurrences counted inside their sink ranges.
type harnessRgSummaryCounts struct {
	selected             uint64
	occurrences          uint64
	countLineOccurrences bool
	// The physical lines the selections touch, which --stats counts.
	lineCount uint64
}

// Charges the complete summary record the reducer produces for an admitted file.
func (self harnessRgFileOutput) summary(args *rgArgs, file rgWalkFile, counts *harnessRgSummaryCounts, binaryQuit bool) {
	input := rgSummaryInput{
		Path: file.DisplayPath, SearchOutcome: rgSummarySearchComplete,
		SelectedLineCount: counts.selected, OccurrenceCount: counts.occurrences,
	}
	if binaryQuit {
		input.SearchOutcome = rgSummarySearchBinaryQuit
		input.SelectedLineCount = 0
		input.OccurrenceCount = 0
	} else if args.Mode == rgArgsModeFilesWithMatches && counts.selected != 0 {
		input.SearchOutcome = rgSummarySearchIncomplete
	}
	options := rgSummaryPrintOptions{PrefixCountPath: file.PrefixPath}
	result := rgPrintSummary(args, options, rgSummarySources{
		Search: func(yield func(rgSummaryInput) bool) { yield(input) },
	})
	self.output.matched = self.output.matched || result.ExitCode == 0
	if result.Stdout != "" {
		self.stdout(result.Stdout)
	}
}

// Emits a diagnostic in the same trust section as its file and path.
func (self harnessRgFileOutput) diagnostic(failed bool, parts ...string) bool {
	self.output.failed = self.output.failed || failed
	return self.output.appendRecord(&self.pipe.stderr, parts...)
}

// The reference emits one stdout warning for each binary file with a settled match.
func (self harnessRgFileOutput) binaryWarning(file rgWalkFile, offset int) int {
	path, separator := "", ""
	if file.PrefixPath {
		path, separator = file.DisplayPath, ": "
	}
	message := "WARNING: stopped searching binary file after match"
	if file.Explicit {
		message = "binary file matches"
	}
	line := path + separator + message + ` (found "\0" byte around offset ` + strconv.Itoa(offset) + ")\n"
	self.stdout(line)
	return len(line)
}

// Prints traversal errors and nonfatal ignore-file diagnostics.
func (self *harnessRgOutput) walkIssue(issue rgWalkIssue) bool {
	return self.trustedFile().walkIssue(issue)
}

// Prints a file's retained diagnostic with the rest of its trust section.
func (self harnessRgFileOutput) walkIssue(issue rgWalkIssue) bool {
	if issue.Ignore == nil {
		if issue.Path == "" {
			return self.diagnostic(true, "rg: ", issue.Err.Error(), "\n")
		}
		if errors.Is(issue.Err, fs.ErrNotExist) {
			return self.diagnostic(true, "rg: ", issue.Path, ": IO error for operation on ", issue.Path,
				": No such file or directory (os error 2)\n")
		}
		return self.diagnostic(true, "rg: ", issue.Path, ": ", issue.Err.Error(), "\n")
	}
	rule := issue.Ignore
	var parts []string
	if !issue.IgnoreContinuation {
		parts = append(parts, "rg: ")
	}
	if rule.Line > 0 {
		parts = append(parts, rgWalkChildPath(issue.Path, rule.File), ": line ", strconv.Itoa(rule.Line), ": ")
	}
	return self.globIssue(issue.IgnoreParent, rule, parts...)
}

// Emits a complete glob diagnostic against the same output cap as other stderr records.
func (self harnessRgFileOutput) globIssue(failed bool, rule *rgWalkIgnoreIssue, parts ...string) bool {
	if rule.Glob != "" {
		parts = append(parts, "error parsing glob '", rule.Glob, "': ")
	}
	return self.diagnostic(failed, append(parts, rule.Message, "\n")...)
}

// Visits complete matcher records, keeping separators in their trust section.
func (self harnessRgFileOutput) lineVisitor(hasContext bool) func(rgPrintLineRecord) rgPrintLineDecision {
	betweenFiles := hasContext && len(self.pipe.stdout) != 0
	return func(record rgPrintLineRecord) rgPrintLineDecision {
		count := record.byteCount()
		if betweenFiles {
			count += uint64(len(rgPrintLineContextBreak))
		}
		if !self.output.fits(count) {
			return rgPrintLineReject
		}
		count += harnessRgReplacementBytes(record.prefix, utf8.DecodeRune)
		count += harnessRgReplacementBytes(record.contents, utf8.DecodeRune)
		if !self.output.take(count) {
			return rgPrintLineReject
		}
		if betweenFiles {
			self.pipe.stdout = append(self.pipe.stdout, rgPrintLineContextBreak...)
			betweenFiles = false
		}
		self.pipe.stdout = record.appendTo(self.pipe.stdout)
		if self.output.stop != "" {
			return rgPrintLineAcceptAndStop
		}
		return rgPrintLineAccept
	}
}

// Keeps a line for the checks of the whole output where printed does not hold it as it is.
func (self *harnessRgOutput) keepLine(printed []byte, read []byte, shown []byte) {
	if !self.checked {
		return
	}
	if !self.hid && !bytes.Equal(read, shown) {
		self.hid, self.shown = true, bytes.Clone(self.read)
	}
	if !bytes.Contains(printed, bytes.TrimSuffix(read, []byte{'\n'})) {
		self.read = append(self.read, read...)
	}
	if self.hid && !bytes.Contains(printed, bytes.TrimSuffix(shown, []byte{'\n'})) {
		self.shown = append(self.shown, shown...)
	}
}

// The kept lines as the live check left them.
func (self *harnessRgOutput) shownLines() []byte {
	if self.hid {
		return self.shown
	}
	return self.read
}

// Admits whole lines, or one of --json's objects. read is the file's own text they are of, and shown the same as the live
// check left it.
func (self harnessRgFileOutput) wholeLine(line []byte, read []byte, shown []byte) rgPrintLineDecision {
	if self.output.stop != "" {
		return rgPrintLineReject
	}
	self.output.keepLine(line, read, shown)
	held := len(self.pipe.stdout)
	more := self.output.appendRecord(&self.pipe.stdout, string(line))
	switch {
	case more:
		return rgPrintLineAccept
	case held < len(self.pipe.stdout):
		return rgPrintLineAcceptAndStop
	default:
		return rgPrintLineReject
	}
}

// Stops as soon as the aggregate body budget is spent, including reads that ended with a read or encoding error.
func (self *harnessRgOutput) afterRead(remaining int64) bool {
	if self.stop == "" && remaining == 0 {
		self.stop = harnessRgReadLimit
	}
	return self.stop == ""
}

// Settles the workspace output and verifies its model-visible byte limit.
func (self *harnessRgOutput) result(limit int) (*HarnessToolResult, error) {
	status := 0
	if self.failed {
		status = 2
	} else if !self.matched {
		status = 1
	}
	fenced := func(foreign string) string {
		switch {
		case foreign == "":
			return ""
		case self.fence != nil:
			return self.fence(foreign) + "\n"
		}
		return harnessUntrustedFence("evs", foreign) + "\n"
	}
	foreign := string(self.untrusted.stdout) + string(self.untrusted.stderr)
	text, diagnostics := "", ""
	if self.apart {
		text = string(self.stdout) + fenced(string(self.untrusted.stdout))
		diagnostics = string(self.stderr) + fenced(string(self.untrusted.stderr))
	} else {
		text = string(self.stdout) + string(self.stderr) + fenced(foreign)
	}
	var trailer string
	if self.stop != "" {
		trailer = harnessRgStopPrefix + self.stop + harnessRgStopSuffix
	}
	if self.stop == harnessRgReadLimit && self.unsearched != "" {
		trailer = self.unsearched
	}
	visible := uint64(len(text)+len(diagnostics)) + harnessRgReplacementBytes(text+diagnostics, utf8.DecodeRuneInString) +
		uint64(len(trailer)+len(harnessRgStatusText(status)))
	if limit < 0 || visible > uint64(limit) {
		return nil, errHarnessDesignTooLarge
	}
	result := harnessRgResult(text+trailer, status, self.stop)
	if self.quiet && status == 0 {
		result = harnessRgQuietResult(text+trailer, self.stop)
	}
	result.diagnostics, result.own = diagnostics, append(self.own, trailer)
	self.addNear(result)
	if foreign != "" {
		result.Trust = HarnessToolUntrusted
	}
	return result, nil
}

// Puts what is near last: after the status for a model (projectResult), among the diagnostics at a terminal.
func (self *harnessRgOutput) addNear(result *HarnessToolResult) {
	if self.apart {
		result.diagnostics += self.near
		return
	}
	result.near = self.near
}

// Formats the visible status line for a failed search or a search with no match.
func harnessRgStatusText(status int) string {
	switch status {
	case 1:
		return harnessRgNoMatch
	case 2:
		return "exit 2\n"
	}
	return ""
}

// Includes the command status in both the UI details and the nonzero text trailer.
func harnessRgResult(text string, status int, stop string) *HarnessToolResult {
	text += harnessRgStatusText(status)
	details, _ := json.Marshal(struct {
		ExitCode int    `json:"exit_code"`
		Stop     string `json:"stop,omitempty"`
	}{ExitCode: status, Stop: stop})
	return &HarnessToolResult{Text: text, Details: details, Trust: HarnessToolTrusted}
}

// The result of a -q that found a match, which no output of its own tells.
func harnessRgQuietResult(text string, stop string) *HarnessToolResult {
	details, _ := json.Marshal(struct {
		ExitCode int    `json:"exit_code"`
		Stop     string `json:"stop,omitempty"`
		Quiet    bool   `json:"quiet"`
	}{Stop: stop, Quiet: true})
	return &HarnessToolResult{Text: text + harnessRgQuietMatch, Details: details, Trust: HarnessToolTrusted}
}

// Apply the live check before a rendered line, diagnostic or file name
// reaches a tool event. An expanded marker still counts against the cap.
func (self *harnessRgTool) Execute(ctx context.Context, _ string, input []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	result, err := self.settled(ctx, func() (*HarnessToolResult, error) { return self.searchInput(ctx, input) })
	if err != nil {
		return nil, err
	}
	return self.projectResult(ctx, result)
}

// A push, or a signed change of the network's configuration, that lands while a search runs ends it before any of it is
// shown: half of what it found would tell of another state. It starts over at the new one, attemptCount times in all.
func (self *harnessRgTool) settled(ctx context.Context, search func() (*HarnessToolResult, error)) (*HarnessToolResult, error) {
	for attempt := 1; ; attempt += 1 {
		result, err := search()
		if attempt < self.search.attemptCount && errors.Is(err, ErrSearchCursorExpired) && ctx.Err() == nil {
			continue
		}
		return result, err
	}
}

// Direct terminal paths have no network. A network result must use its
// own active redactor. Never transfer private fills across environments.
func (self *harnessRgTool) projectResult(ctx context.Context, result *HarnessToolResult) (*HarnessToolResult, error) {
	text, err := self.redact(ctx, []byte(result.Text))
	if err != nil {
		return nil, err
	}
	result.Text = string(text)
	if result.diagnostics != "" {
		diagnostics, err := self.redact(ctx, []byte(result.diagnostics))
		if err != nil {
			return nil, err
		}
		result.diagnostics = string(diagnostics)
	}
	if result.near != "" {
		near, err := self.redact(ctx, []byte(result.near))
		if err != nil {
			return nil, err
		}
		result.near = string(near)
		result.Text += result.near
	}
	shown := result.Text + result.diagnostics
	visible := uint64(len(shown)) + harnessRgReplacementBytes(shown, utf8.DecodeRuneInString)
	if self.settings.OutputByteCount < 0 || visible > uint64(self.settings.OutputByteCount) {
		return nil, errHarnessDesignTooLarge
	}
	return result, nil
}

// Applies the caller's live check to text that is about to be shown. A terminal's own files have none.
func (self *harnessRgTool) redact(ctx context.Context, text []byte) ([]byte, error) {
	where := &RedactWhere{Place: "tool_result"}
	if self.harness != nil {
		if self.harness.liveCheck == nil {
			return nil, ErrRedactionListUnavailable
		}
		var fills *ScrubRunFills
		if call, ok := HarnessCallFromContext(ctx); ok && call.Run() != nil {
			runId := call.Run().Id()
			where.RunId = &runId
			fills = call.Run().ScrubFills()
		}
		return []byte(self.harness.liveCheck.RedactText(string(text), where, fills, nil)), nil
	}
	if self.access != nil && self.access.Redactor != nil {
		where.RunId = evsReadContextOf(ctx).RunId
		// one token as written refuses the whole result, so a value nobody answered for is its marker there
		where.Masked = self.access.Secret != nil || self.access.Shown != nil
		clean, _ := self.access.Redactor.RedactAt(where, text)
		return clean, nil
	}
	return text, nil
}

// Validates the whole request before resolving workspace authority.
func (self *harnessRgTool) searchInput(ctx context.Context, input []byte) (*HarnessToolResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limits := defaultRgArgsSettings()
	argv, err := harnessRgArgs(input, limits)
	if err != nil {
		return nil, err
	}
	args, display, err := rgParseOperandArgs(argv, limits, true)
	var refused string
	remote := self.access != nil
	if err == nil && args != nil {
		for _, name := range args.Paths {
			remote = remote || isEvsPlaceText(name)
		}
	} else if err != nil {
		// refused before any operand was read apart from the options
		remote = remote || slices.ContainsFunc(argv, isEvsPlaceText)
	}
	if err == nil {
		refused = harnessRgRefusedFlag(argv, remote)
		if refused == "" && display != rgArgsDisplayNone {
			text := "ur rg workspace (ripgrep " + rgArgsReferenceVersion + " reference)\n"
			if display != rgArgsDisplayVersion {
				text = harnessRgHelp()
				if self.access != nil || self.local != nil || self.harness != nil && self.harness.network != nil {
					text += "\nSearch /evs/<repo>[@<ref>][/<path>] with --ur-max-read=<size>. Use --ur-untrusted=include to taint this run and show untrusted matches.\n\nOptions of a search over /evs alone\n" + rgEvsHelp()
				}
			}
			if len(text) > self.settings.OutputByteCount {
				return nil, errHarnessDesignTooLarge
			}
			return harnessRgResult(text, 0, ""), nil
		}
	}
	if self.settings.OutputByteCount <= harnessRgResultFooterBytes {
		return nil, errHarnessDesignTooLarge
	}
	output := harnessRgOutput{remaining: self.settings.OutputByteCount - harnessRgResultFooterBytes, apart: self.apart, argv: argv}
	if err != nil {
		var invalid *rgArgsError
		if !errors.As(err, &invalid) || invalid.Kind == rgArgsErrorUsage || invalid.Flag == "" {
			output.diagnostic(true, err.Error(), "\n")
			return output.result(self.settings.OutputByteCount)
		}
		refused = invalid.Flag
	}
	if refused != "" {
		if remote {
			output.diagnostic(true, rgEvsRefusal(refused), "\n")
			return output.result(self.settings.OutputByteCount)
		}
		output.diagnostic(true, "not supported by ur rg workspace: ", strconv.Quote(refused), harnessRgFlagAdvice(refused), "\n")
		return output.result(self.settings.OutputByteCount)
	}

	// Preflight the complete argv before any workspace authority or path is opened.
	for _, name := range args.Paths {
		if isEvsPlaceText(name) && self.access == nil && (self.harness == nil || self.harness.network == nil) {
			output.diagnostic(true, "rg: EVS paths require EVS search. This tool serves the local workspace.\n")
			return output.result(self.settings.OutputByteCount)
		}
	}
	operands := make([]rgWalkOperand, 0, len(args.Paths))
	for _, name := range args.Paths {
		switch name {
		case "-":
			output.diagnostic(true, "rg: standard input is unavailable in workspace rg. Use ./- for a file named -.\n")
			return output.result(self.settings.OutputByteCount)
		case "":
			output.diagnostic(true, "rg: an empty path does not name a workspace entry\n")
			return output.result(self.settings.OutputByteCount)
		}
		if isEvsPlaceText(name) {
			continue
		}
		operand := rgWalkWorkspaceOperand(name)
		if operand.err != nil {
			output.diagnostic(true, "rg: ", operand.err.Error(), "\n")
			return output.result(self.settings.OutputByteCount)
		}
		operands = append(operands, operand)
	}

	output.quiet = args.Quiet
	if args.ListTypes {
		types, err := rgTypeGlobs(args.TypeChanges)
		if err != nil {
			output.diagnostic(true, "rg: ", err.Error(), "\n")
		} else {
			output.matched = output.trustedFile().stdout(rgTypeListText(types))
		}
		return output.result(self.settings.OutputByteCount)
	}
	summaryMode := harnessRgUsesSummary(args.Mode)
	fileType, err := rgCompileTypeFilters(args.TypeFilters, args.TypeChanges...)
	if err != nil {
		output.diagnostic(true, "rg: ", strings.TrimPrefix(err.Error(), "rg: "), "\n")
		return output.result(self.settings.OutputByteCount)
	}
	ignoreCaseFrom := len(args.Globs)
	if args.GlobsIgnoreCase {
		ignoreCaseFrom = 0
	}
	globOverrides, globIssue, err := rgCompileGlobOverridesFrom(ctx, slices.Concat(args.Globs, args.IgnoreCaseGlobs), ignoreCaseFrom)
	if err != nil {
		return nil, err
	}
	if globIssue != nil {
		output.trustedFile().globIssue(true, globIssue, "rg: ")
		return output.result(self.settings.OutputByteCount)
	}

	maxCountZero := args.Mode != rgArgsModeFiles && args.MaxCount != nil && *args.MaxCount == 0
	if summaryMode && maxCountZero {
		return output.result(self.settings.OutputByteCount)
	}
	options := rgWalkOptions{
		Hidden: args.Hidden, NoIgnore: args.NoIgnore, GlobOverrides: globOverrides, FileType: fileType,
		WorkspaceParentIgnores: true, MaxDepth: args.MaxDepth, Ignores: rgWalkIgnoreChoice{
			NoDot: args.NoIgnoreDot, NoVcs: args.NoIgnoreVcs, NoParent: args.NoIgnoreParent,
			NoRequireGit: args.NoRequireGit, IgnoreCase: args.IgnoreFileIgnoreCase,
		},
	}
	if args.FollowLinks {
		options.LinkMode = rgWalkLinksAll
	}
	if loaded, err := self.loadNamedFiles(ctx, limits, args, &options, &output); err != nil {
		return nil, err
	} else if !loaded {
		return output.result(self.settings.OutputByteCount)
	}
	if len(args.PatternFiles) != 0 && len(args.Patterns) == 0 && !args.InvertMatch {
		// files that hold no pattern leave nothing to look for
		return output.result(self.settings.OutputByteCount)
	}
	var compiled *rgCompiledPatterns
	if args.Mode != rgArgsModeFiles {
		compiled, err = rgCompilePatterns(ctx, args, defaultRgPatternSettings())
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if maxCountZero {
				// ripgrep searches nothing then, and never looks at the pattern
				return output.result(self.settings.OutputByteCount)
			}
			var patternError *rgPatternError
			if errors.As(err, &patternError) && patternError.diagnostic != nil {
				if len(patternError.diagnostic.pattern) >= output.remaining {
					output.failed, output.stop = true, harnessRgOutputLimit
					return output.result(self.settings.OutputByteCount)
				}
				if stderr, ok := rgRenderPatternDiagnostic(*patternError.diagnostic, false); ok {
					output.diagnostic(true, stderr)
					return output.result(self.settings.OutputByteCount)
				}
			}
			output.diagnostic(true, err.Error(), "\n")
			return output.result(self.settings.OutputByteCount)
		}
	}
	if args.Mode == rgArgsModeCount && compiled.multiline && (args.InvertMatch || args.BeforeContextLineCount != 0 || args.AfterContextLineCount != 0) {
		output.diagnostic(true, "rg: multiline counts require positive matching with zero context in workspace rg.\n")
		return output.result(self.settings.OutputByteCount)
	}
	if remote {
		return self.evs(ctx, options, args, compiled, &output)
	}
	workspace := self.local
	if workspace == nil {
		workspace, err = harnessCallWorkspace(ctx)
		if err != nil {
			return nil, err
		}
	}
	query := func() (*SearchQuery, error) { return rgWorkspaceQuery(args, compiled) }
	root, err := rgSparseRoot(ctx, self.sparseHost(ctx, workspace), self.search.sparse, query, func(ctx context.Context) (rgWalkDirectory, error) {
		if args.Mode != rgArgsModeFiles || self.local != nil {
			// a terminal's directory keeps no index of its names
			return rgWalkWorkspaceRoot(ctx, workspace, options, self.search.walk, len(operands) > 0)
		}
		if err := workspace.usable(); err != nil {
			return nil, err
		}
		return workspace.names.snapshot().directory(), nil
	})
	if err != nil {
		return nil, err
	}
	plan := rgWalkPlan{roots: []rgWalkDirectory{root}, operands: operands}
	defer plan.close()
	if maxCountZero {
		if err := plan.usable(ctx); err != nil {
			return nil, err
		}
		return output.result(self.settings.OutputByteCount)
	}
	return self.walk(ctx, plan, workspace, options, args, compiled, &output)
}

// What a match of a workspace search needs of the index's keys: nothing where every file is read whatever it holds.
func rgWorkspaceQuery(args *rgArgs, compiled *rgCompiledPatterns) (*SearchQuery, error) {
	if args.readsEveryFile() {
		return &SearchQuery{}, nil
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		return nil, err
	}
	return rgIndexQuery(normalizer, compiled)
}

// What a workspace's sparse worktrees are asked for through: the tool's own, else the call's network.
func (self *harnessRgTool) sparseHost(ctx context.Context, workspace *harnessWorkspace) rgSparseHost {
	if self.host != nil || self.local != nil {
		return self.host
	}
	call, _ := HarnessCallFromContext(ctx)
	return newRgSparseAgentHost(self.harness, call, workspace)
}

// The BOM selects a UTF-16 byte order. Other input is searched as UTF-8 or raw bytes.
func harnessRgUTF16Order(content []byte) binary.ByteOrder {
	switch {
	case bytes.HasPrefix(content, []byte{0xff, 0xfe}):
		return binary.LittleEndian
	case bytes.HasPrefix(content, []byte{0xfe, 0xff}):
		return binary.BigEndian
	default:
		return nil
	}
}

// Bounds the decoded backing allocation for both file search strategies.
func harnessRgUTF16Capacity(byteCount int) (int, error) {
	// One unit or trailing byte emits at most three bytes. A surrogate pair emits four.
	const maxUTF8BytesPerCodeUnit = 3
	codeUnitCount := byteCount/2 + byteCount%2
	if codeUnitCount > (math.MaxInt-utf8.UTFMax)/maxUTF8BytesPerCodeUnit {
		return 0, errors.New("decoded UTF-16 text exceeds the address space")
	}
	return codeUnitCount * maxUTF8BytesPerCodeUnit, nil
}

// Decodes a complete file for searches that operate on the decoded slice.
func harnessRgDecodeText(content []byte) ([]byte, error) {
	if rest, ok := bytes.CutPrefix(content, []byte{0xef, 0xbb, 0xbf}); ok {
		return rest, nil
	}
	order := harnessRgUTF16Order(content)
	if order == nil {
		return content, nil
	}

	// The BOM sniffer and the UTF-16 decoder each consume one leading marker of this encoding.
	content = content[2:]
	if len(content) >= 2 && order.Uint16(content) == 0xfeff {
		content = content[2:]
	}
	capacity, err := harnessRgUTF16Capacity(len(content))
	if err != nil {
		return nil, err
	}
	text := make([]byte, 0, capacity)
	for len(content) >= 2 {
		scalar := rune(order.Uint16(content))
		content = content[2:]
		if 0xd800 <= scalar && scalar <= 0xdbff {
			if len(content) < 2 {
				// A high surrogate and an incomplete following unit are one malformed sequence.
				content = nil
			} else if paired := utf16.DecodeRune(scalar, rune(order.Uint16(content))); paired != utf8.RuneError {
				scalar = paired
				content = content[2:]
			}
		}
		text = utf8.AppendRune(text, scalar)
	}
	if len(content) != 0 {
		text = utf8.AppendRune(text, utf8.RuneError)
	}
	return text, nil
}

// The 15.2.0 transcoder reads the byte left by its three-byte BOM probe,
// then bounded raw frames. Destinations below four bytes use its tiny staging.
const (
	harnessRgUTF16FrameBytes = 8 * 1024
	harnessRgUTF16TinyBytes  = 7
)

// Retains only the partial units and decoded bytes needed between line-buffer fills.
type harnessRgUTF16Reader struct {
	raw       []byte
	order     binary.ByteOrder
	position  int
	frameEnd  int
	lead      byte
	hasLead   bool
	surrogate uint16
	bmp       uint16
	hasBMP    bool
	tiny      [harnessRgUTF16TinyBytes]byte
	tinyStart int
	tinyEnd   int
	exhausted bool
}

// Keeps the original raw frame alignment even when the decoder removes a second BOM.
func newHarnessRgUTF16Reader(content []byte, order binary.ByteOrder) *harnessRgUTF16Reader {
	raw := content[2:]
	reader := &harnessRgUTF16Reader{raw: raw, order: order, frameEnd: min(len(raw), 1)}
	if len(raw) >= 2 && order.Uint16(raw) == 0xfeff {
		reader.position = 2
	}
	return reader
}

// Reads one decoded frame or the next part of a tiny staged frame.
func (self *harnessRgUTF16Reader) read(dst []byte) int {
	if self.exhausted || len(dst) == 0 {
		return 0
	}
	if self.tinyStart < self.tinyEnd {
		return self.readTiny(dst)
	}
	target := dst
	tiny := len(dst) < utf8.UTFMax
	if tiny {
		target = self.tiny[:]
	}
	for {
		if self.position >= self.frameEnd {
			self.frameEnd += min(harnessRgUTF16FrameBytes, len(self.raw)-self.frameEnd)
		}
		self.exhausted = self.position == len(self.raw)
		count := self.decodeFrame(target)
		if count != 0 {
			if tiny {
				self.tinyStart, self.tinyEnd = 0, count
				return self.readTiny(dst)
			}
			return count
		}
		if self.exhausted {
			return 0
		}
	}
}

// Drains staged bytes at the size requested by the current line fill.
func (self *harnessRgUTF16Reader) readTiny(dst []byte) int {
	count := copy(dst, self.tiny[self.tinyStart:self.tinyEnd])
	self.tinyStart += count
	return count
}

// Takes a complete unit or retains its one available byte until the next raw frame.
func (self *harnessRgUTF16Reader) takeUnit() (uint16, bool) {
	if self.hasLead {
		pair := [2]byte{self.lead, self.raw[self.position]}
		self.position++
		self.hasLead = false
		return self.order.Uint16(pair[:]), true
	}
	if self.frameEnd-self.position == 1 {
		self.lead = self.raw[self.position]
		self.position++
		self.hasLead = true
		return 0, false
	}
	unit := self.order.Uint16(self.raw[self.position:])
	self.position += 2
	return unit, true
}

// Decodes the available source frame. ASCII runs can use the last destination
// bytes, while starting another scalar reserves space for a full UTF-8 rune.
func (self *harnessRgUTF16Reader) decodeFrame(dst []byte) int {
	var written int
	if self.hasBMP {
		written += utf8.EncodeRune(dst, rune(self.bmp))
		self.hasBMP = false
	}
	for len(dst)-written >= utf8.UTFMax && self.position < self.frameEnd {
		if !self.hasLead && self.surrogate == 0 {
			for self.position+2 <= self.frameEnd && written < len(dst) {
				unit := self.order.Uint16(self.raw[self.position:])
				if unit >= utf8.RuneSelf {
					break
				}
				dst[written] = byte(unit)
				self.position += 2
				written++
			}
			if len(dst)-written < utf8.UTFMax || self.position == self.frameEnd {
				break
			}
			// With complete units available, a malformed high surrogate leaves the next unit unread.
			if self.frameEnd-self.position >= 4 {
				scalar := rune(self.order.Uint16(self.raw[self.position:]))
				self.position += 2
				if 0xd800 <= scalar && scalar <= 0xdbff {
					scalar = utf16.DecodeRune(scalar, rune(self.order.Uint16(self.raw[self.position:])))
					if scalar != utf8.RuneError {
						self.position += 2
					}
				}
				written += utf8.EncodeRune(dst[written:], scalar)
				continue
			}
		}

		unit, ok := self.takeUnit()
		if !ok {
			break
		}
		if 0xd800 <= unit && unit <= 0xdbff {
			if self.surrogate != 0 {
				written += utf8.EncodeRune(dst[written:], utf8.RuneError)
			}
			self.surrogate = unit
			continue
		}
		if self.surrogate != 0 {
			scalar := utf16.DecodeRune(rune(self.surrogate), rune(unit))
			self.surrogate = 0
			written += utf8.EncodeRune(dst[written:], scalar)
			if scalar != utf8.RuneError {
				continue
			}
			if len(dst)-written < utf8.RuneLen(utf8.RuneError) {
				self.bmp, self.hasBMP = unit, true
				return written
			}
		}
		written += utf8.EncodeRune(dst[written:], rune(unit))
	}
	if self.exhausted && (self.hasLead || self.surrogate != 0) {
		// One replacement covers a pending high surrogate and incomplete unit together.
		written += utf8.EncodeRune(dst[written:], utf8.RuneError)
		self.hasLead, self.surrogate = false, 0
	}
	return written
}

// The Darwin ripgrep 15.2.0 reader starts with this capacity and retains it across sorted files.
const harnessRgReferenceLineBufferBytes = 64 * 1024

// Replays the reference's line fills over bytes already granted by the workspace.
// The search keeps complete lines while the reader retains any incomplete line.
type harnessRgLineBuffer struct {
	text          []byte
	utf16         *harnessRgUTF16Reader
	capacity      *int
	firstRead     int
	start         int
	readEnd       int
	lineEnd       int
	retainedLines uint64
	keepContext   bool
	binaryAt      int
	// No NUL is looked for: --text reads a binary file as any other.
	noBinary   bool
	explicit   bool
	binarySeen bool
	eof        bool
	// The search ended before the text did, at -m, at --stop-on-nonmatch or because its printer asked, and stood here.
	stopped bool
	passed  int
}

// The bytes ripgrep counts as searched: those it had passed where it stopped, all of them at the end of the text, and at
// a NUL those it had let go of.
func (self *harnessRgLineBuffer) searchedByteCount() int {
	switch {
	case self.stopped:
		return self.passed
	case self.eof:
		return self.readEnd
	}
	return self.start
}

// Drops old lines once, leaving the requested before-context and the last line for gap detection.
func (self *harnessRgLineBuffer) roll(ctx context.Context, before uint64, visited int) bool {
	if !self.keepContext {
		self.start = self.lineEnd
		return ctx.Err() == nil
	}
	for 0 < self.retainedLines && (before < self.retainedLines-1 || self.start < visited) {
		if ctx.Err() != nil {
			return false
		}
		lf := bytes.IndexByte(self.text[self.start:self.lineEnd], '\n')
		if lf < 0 {
			self.start = self.lineEnd
		} else {
			self.start += lf + 1
		}
		self.retainedLines--
	}
	return ctx.Err() == nil
}

// A discovered file quits before searching the fill that first contains a NUL.
// An explicit file uses NUL as a line terminator from that fill onward.
func (self *harnessRgLineBuffer) fill(ctx context.Context) (rgPatternSpan, bool) {
	if self.eof {
		return rgPatternSpan{}, false
	}
	for ctx.Err() == nil {
		if self.readEnd-self.start == *self.capacity {
			// The reference triples the buffer. Saturation keeps the logical count representable.
			if *self.capacity > math.MaxInt/3 {
				*self.capacity = math.MaxInt
			} else {
				*self.capacity *= 3
			}
		}
		start := self.readEnd
		readCount := min(*self.capacity-(start-self.start), len(self.text)-start)
		if self.utf16 != nil {
			readCount = self.utf16.read(self.text[start : start+readCount])
			if self.binaryAt < 0 && !self.noBinary {
				if offset := bytes.IndexByte(self.text[start:start+readCount], 0); offset >= 0 {
					self.binaryAt = start + offset
				}
			}
		} else if self.firstRead != 0 {
			// Without a UTF-8 BOM the detector first returns its at-most-three probe bytes.
			readCount = min(readCount, self.firstRead)
			self.firstRead -= readCount
		}
		self.readEnd += readCount
		if readCount == 0 {
			self.eof = true
			return self.advance(self.readEnd)
		}
		if self.binaryAt >= start && self.binaryAt < self.readEnd {
			self.binarySeen = true
			if !self.explicit {
				return rgPatternSpan{}, false
			}
		}
		chunk := self.text[start:self.readEnd]
		if self.binarySeen {
			for index, value := range chunk {
				if value == 0 {
					chunk[index] = '\n'
				}
			}
		}
		if last := bytes.LastIndexByte(chunk, '\n'); last >= 0 {
			return self.advance(start + last + 1)
		}
	}
	return rgPatternSpan{}, false
}

// Returns only newly available lines and advances the next search offset.
func (self *harnessRgLineBuffer) advance(end int) (rgPatternSpan, bool) {
	start := self.lineEnd
	self.lineEnd = end
	if self.keepContext && start < end {
		self.retainedLines += uint64(bytes.Count(self.text[start:end], []byte{'\n'}))
		if self.text[end-1] != '\n' {
			self.retainedLines++
		}
	}
	return rgPatternSpan{Start: start, End: end}, start < end
}

// Sets up the shared record formatter for a workspace file.
func harnessRgLinePrinter(
	ctx context.Context, args *rgArgs, compiled *rgCompiledPatterns, file rgWalkFile,
	text []byte, visit func(rgPrintLineRecord) rgPrintLineDecision,
) rgPrintLineOutput {
	printer := rgPrintLineOutput{ctx: ctx, args: args, compiled: compiled, text: text, visit: visit}
	if file.PrefixPath {
		printer.pathPrefixByteCount = len(file.DisplayPath) + 1
		printer.prefix = append([]byte(file.DisplayPath), 0)
	}
	return printer
}

// Rediscovers occurrences within one confirmed selection using the sink's input bounds.
func harnessRgSummaryOccurrences(ctx context.Context, machine *rgPatternMachine, text []byte, span rgPatternSpan, multiline bool, crlf bool) (uint64, error) {
	const lookAhead = 128
	end := span.End
	if multiline {
		end += min(lookAhead, len(text)-end)
	} else if text[end-1] == '\n' {
		end--
		if crlf && span.Start < end && text[end-1] == '\r' {
			end--
		}
	}
	matches := rgPatternMatches{machine: machine, text: text[:end], next: span.Start, prevEnd: -1}
	var count uint64
	for {
		match, found, err := matches.take(ctx)
		if err != nil {
			return 0, err
		}
		if !found || match.Start >= span.End {
			// Rediscovery can miss a selection already made by the searcher.
			return max(count, 1), nil
		}
		count++
	}
}

// Reuses the line-mode matcher and renderer across reference fills without copying the input. Like the reference it has
// two ways through a fill, which differ in what follows the last line -m allows, and so in where the search stands then:
//
//	matches  it looks for the next match, and with -v for the next line without one. Past the limit the after-context
//	         still owed is told apart by the pattern, and the search stands behind the last line that this selected
//	lines    it looks at each line alone, with --passthru, --null-data and, once a line is selected, --stop-on-nonmatch.
//	         Past the limit no line matches any more: each is context, or selected with -v
func harnessRgPrintBufferedLines(
	ctx context.Context, args *rgArgs, compiled *rgCompiledPatterns, file rgWalkFile,
	buffer *harnessRgLineBuffer, visit func(rgPrintLineRecord) rgPrintLineDecision, summary *harnessRgSummaryCounts, printed rgPrintFile,
) (bool, error) {
	patterns := *compiled
	matched := false
	// the limit of -m is reached, and the search stopped at it
	limited, stopped := false, false
	// what was offered past a NUL and not printed
	contextRefused, matchRefused := false, false
	var printer rgPrintLineOutput
	machine := newRgPatternMachine(patterns.program)
	// Counts one selected line for a search that prints only counts.
	count := func(line rgPatternSpan) bool {
		if summary == nil {
			return true
		}
		summary.selected++
		summary.lineCount++
		if summary.countLineOccurrences {
			held := rgPatternSpan{Start: line.Start - buffer.start, End: line.End - buffer.start}
			occurrences, err := harnessRgSummaryOccurrences(ctx, printer.machine(), buffer.text[buffer.start:buffer.lineEnd], held, false, patterns.crlf)
			if err != nil {
				printer.err = err
				return false
			}
			summary.occurrences += occurrences
		}
		return true
	}
	printer = harnessRgLinePrinter(ctx, args, &patterns, file, buffer.text, func(record rgPrintLineRecord) rgPrintLineDecision {
		if args.Mode == rgArgsModeLines && buffer.binarySeen && record.Kind != rgPrintLineBreak {
			if record.Kind == rgPrintLineMatch {
				matched, matchRefused = true, true
				if printed != nil {
					printed.stopAtNul()
					printed.record(record)
				}
			} else {
				contextRefused = true
			}
			return rgPrintLineReject
		}
		record.follows = buffer.start < record.Text.Start
		return visit(record)
	})
	buffer.keepContext = args.BeforeContextLineCount > 0 || args.AfterContextLineCount > 0
	var lineNumberBase uint64
	selected := func(hit rgPatternHit) bool {
		before := buffer.passed
		if hit.StartsSelection {
			buffer.passed = hit.Text.End
			matched = matched || !buffer.binarySeen
			if !count(hit.Text) {
				return false
			}
			if summary != nil && args.Mode == rgArgsModeFilesWithMatches && !args.Stats {
				printer.counts.Stopped = true
				return false
			}
		}
		kept := printer.hit(hit)
		if contextRefused {
			// the search comes to a line only once the context before it is printed
			buffer.passed = before
		}
		return kept
	}
	// Passes the lines without a match that begin at start or next after it, and the match that ends them: with -v they are
	// looked for together, whatever part of them was wanted.
	passUnmatched := func(start int, end int) error {
		matches, inRun := patterns, false
		matches.invertMatch, matches.hasMaxCount = false, false
		buffer.passed = end
		_, err := matches.scanLines(ctx, machine, buffer.text[start:end], func(hit rgPatternHit) bool {
			if inRun {
				buffer.passed = start + hit.Text.End
			}
			return !inRun
		}, func(rgPatternLine) bool {
			inRun = true
			return true
		})
		return err
	}
	// Where the last line that a scan came to begins.
	lineStart := 0
	// Searches the complete lines of span up to the limit.
	scan := func(span rgPatternSpan, selected func(rgPatternHit) bool, unselected func(rgPatternLine) bool) error {
		var lastNumber, selections uint64
		var err error
		limited, err = patterns.scanLines(ctx, machine, buffer.text[span.Start:span.End], func(hit rgPatternHit) bool {
			lastNumber = hit.LineNumber
			if hit.StartsSelection {
				selections++
			}
			hit.LineNumber += lineNumberBase
			hit.Text.Start += span.Start
			hit.Text.End += span.Start
			hit.Match.Start += span.Start
			hit.Match.End += span.Start
			lineStart = hit.Text.Start
			return selected(hit)
		}, func(line rgPatternLine) bool {
			lastNumber = line.number
			line.number += lineNumberBase
			line.text.Start += span.Start
			line.text.End += span.Start
			lineStart = line.text.Start
			return unselected(line)
		})
		lineNumberBase += lastNumber
		if patterns.hasMaxCount {
			patterns.maxCount -= selections
		}
		return err
	}
	// Looks at each line of span alone.
	eachLine := func(span rgPatternSpan) error {
		selected := func(hit rgPatternHit) bool {
			if hit.StartsSelection {
				// the context owed was offered line by line, without a line passed over before
				printer.afterContextLeft = 0
			}
			return selected(hit)
		}
		unselected := func(line rgPatternLine) bool {
			if !printer.unselectedLine(line) {
				return false
			}
			printer.counts.Stopped = args.StopOnNonmatch && printer.counts.Matched
			return !printer.counts.Stopped
		}
		for span.Start < span.End && !printer.counts.Stopped && printer.err == nil && ctx.Err() == nil {
			if limited && printer.afterContextLeft == 0 && !args.Passthru {
				stopped = true
				return nil
			}
			line := rgPatternLineAt(buffer.text[:span.End], span.Start, lineNumberBase+1)
			span.Start, buffer.passed = line.text.End, line.text.End
			if !limited {
				if err := scan(line.text, selected, unselected); err != nil {
					return err
				}
				continue
			}
			lineNumberBase++
			if !patterns.invertMatch {
				unselected(line)
			} else {
				selected(rgPatternHit{LineNumber: line.number, Text: line.text, StartsSelection: true})
			}
		}
		return nil
	}
	// Looks for one match after the other in span.
	eachMatch := func(span rgPatternSpan) error {
		if !limited {
			// the line that ended the first run of lines without a match, which --stop-on-nonmatch passes over
			ended := 0
			if err := scan(span, selected, func(line rgPatternLine) bool {
				if args.StopOnNonmatch && printer.counts.Matched {
					ended = line.text.End
					return false
				}
				return printer.unselectedLine(line)
			}); err != nil || printer.err != nil {
				return err
			}
			if printer.counts.Stopped {
				if !patterns.invertMatch || !matchRefused && !contextRefused {
					return nil
				}
				if printer.counts.Stopped = limited || contextRefused || printer.afterContextLeft != 0; printer.counts.Stopped {
					return passUnmatched(lineStart, span.End)
				}
				// a line refused past a NUL ends this fill alone, where no context is owed
				matchRefused = false
				buffer.passed = span.End
				return nil
			}
			if ended != 0 {
				return eachLine(rgPatternSpan{Start: ended, End: span.End})
			}
			if !limited {
				return nil
			}
			if patterns.invertMatch {
				if err := passUnmatched(lineStart, span.End); err != nil {
					return err
				}
			}
		} else if patterns.invertMatch {
			// past the limit the reference finds no match, so a later fill that still owes context begins with a run of
			// lines without one, whose first it selects
			line := rgPatternLineAt(buffer.text[:span.End], span.Start, printer.lastLine.number+1)
			if !selected(rgPatternHit{LineNumber: line.number, Text: line.text, StartsSelection: true}) {
				return nil
			}
			buffer.passed = span.End
		}
		printer.limitedMatch = func(line rgPatternLine) bool {
			buffer.passed = line.text.End
			return count(line.text)
		}
		if !printer.afterContext(span.End, true) {
			return nil
		}
		stopped = printer.afterContextLeft == 0
		return nil
	}
	for !buffer.eof && !printer.counts.Stopped && !stopped && ctx.Err() == nil {
		if !buffer.roll(ctx, args.BeforeContextLineCount, printer.lastLine.text.End) {
			break
		}
		span, ok := buffer.fill(ctx)
		if !ok {
			break
		}
		printer.text = buffer.text[:buffer.readEnd]
		buffer.passed = span.Start
		search := eachMatch
		if args.Passthru || args.NullData || args.StopOnNonmatch && (!patterns.invertMatch || printer.counts.Matched) {
			search = eachLine
		}
		if err := search(span); err != nil {
			return matched, err
		}
		if printer.err != nil {
			break
		}
	}
	buffer.stopped = printer.counts.Stopped || stopped
	return matched, printer.scanError()
}

// A true multiline search checks a fixed prefix and then only selected and context spans.
// The standard sink records a match before stopping an explicitly named binary file.
type harnessRgMultilineBinary struct {
	printer rgPrintLineOutput
	summary *harnessRgSummaryCounts
	// The printer that takes a match's lines together, where one does.
	file                 rgPrintFile
	explicit             bool
	detectBinary         bool
	binaryAt             int
	matched              bool
	afterContextDeferred bool
}

// Detects binary data at the next span the reference would send to the standard sink.
func (self *harnessRgMultilineBinary) detect(span rgPatternSpan) bool {
	if !self.detectBinary {
		return false
	}
	if self.binaryAt < 0 {
		if offset := bytes.IndexByte(self.printer.text[span.Start:span.End], 0); offset >= 0 {
			self.binaryAt = span.Start + offset
		}
	}
	return self.binaryAt >= 0 && !(self.file != nil && self.explicit && self.file.printsPastNul())
}

// Emits the separator when context leaves a gap after an earlier sunk line.
func (self *harnessRgMultilineBinary) breakBefore(start int) bool {
	printer := &self.printer
	hasContext := printer.args.BeforeContextLineCount > 0 || printer.args.AfterContextLineCount > 0
	if hasContext && printer.lastLine.number != 0 && printer.lastLine.text.End < start {
		return printer.emit(rgPrintLineRecord{Kind: rgPrintLineBreak, contents: []byte(rgPrintLineContextBreak)})
	}
	return true
}

// Supplies owed context. At a proved frontier, a record that can change when
// the raw match quota is reached waits for the next selection or the end of search.
func (self *harnessRgMultilineBinary) afterContext(upto int, limited, quotaPending bool) bool {
	printer := &self.printer
	self.afterContextDeferred = false
	for 0 < printer.afterContextLeft && printer.lastLine.text.End < upto {
		if printer.ctx.Err() != nil {
			return false
		}
		line := rgPatternLineAt(printer.text[:upto], printer.lastLine.text.End, printer.lastLine.number+1)
		if self.detect(line.text) {
			return false
		}
		if harnessRgUsesSummary(printer.args.Mode) {
			// Summary sinks visit context for binary detection and emit no context records.
			printer.lastLine = line
			printer.afterContextLeft--
			continue
		}
		if quotaPending && (self.file != nil || printer.args.OnlyMatching || printer.args.LineNumber || printer.pathPrefixByteCount > 0) {
			// The reference classifies limited context with a match on one line without its LF.
			text := rgLimitedText(printer.text[line.text.Start:line.text.End], printer.compiled.crlf)
			_, found, err := printer.machine().find(printer.ctx, text, 0)
			if err != nil {
				printer.err = err
				return false
			}
			if found != printer.compiled.invertMatch {
				self.afterContextDeferred = true
				return true
			}
		}
		if !printer.afterContextLine(line, limited) {
			return false
		}
	}
	return true
}

// Supplies before-context in physical line order, returning the start of its owed span.
func (self *harnessRgMultilineBinary) beforeContext(group rgPatternLine) (int, bool) {
	printer := &self.printer
	start, number := group.text.Start, group.number
	lower := printer.lastLine.text.End
	for left := printer.args.BeforeContextLineCount; left > 0 && lower < start; left-- {
		if printer.ctx.Err() != nil {
			return start, false
		}
		start = lower + bytes.LastIndexByte(printer.text[lower:start-1], '\n') + 1
		number--
	}
	beforeStart := start
	for start < group.text.Start {
		if printer.ctx.Err() != nil {
			return beforeStart, false
		}
		line := rgPatternLineAt(printer.text[:group.text.Start], start, number)
		if !self.breakBefore(start) || self.detect(line.text) || !printer.contextLine(line, false) {
			return beforeStart, false
		}
		printer.lastLine = line
		start, number = line.text.End, number+1
	}
	return beforeStart, true
}

// Checks the full selected span for binary data before admitting individual output records.
func (self *harnessRgMultilineBinary) selected(group rgPatternLine, limited bool) bool {
	if !self.afterContext(group.text.Start, limited, false) {
		return false
	}
	beforeStart, complete := self.beforeContext(group)
	if !complete {
		// A stopped visitor can still count a selection with clean required context and text.
		if !self.matched && self.printer.counts.Stopped && self.binaryAt < 0 &&
			bytes.IndexByte(self.printer.text[beforeStart:group.text.End], 0) < 0 {
			self.matched = true
		}
		return false
	}
	binary := self.detect(group.text)
	if (binary && !self.explicit) || !self.breakBefore(group.text.Start) {
		return false
	}
	self.matched = true
	if binary {
		if self.file != nil {
			self.file.stopAtNul()
			self.file.group(self.printer.text, group)
		}
		return false
	}
	printer := &self.printer
	if self.summary != nil {
		self.summary.lineCount += rgPhysicalLineCount(printer.text[group.text.Start:group.text.End])
		if printer.args.Mode == rgArgsModeCount || printer.args.Stats {
			count, err := harnessRgSummaryOccurrences(printer.ctx, printer.machine(), printer.text, group.text, true, false)
			if err != nil {
				printer.err = err
				return false
			}
			self.summary.selected += count
			self.summary.occurrences += count
		} else {
			self.summary.selected++
		}
		if printer.args.Mode == rgArgsModeFilesWithMatches && !printer.args.Stats {
			return false
		}
	}
	if printer.args.OnlyMatching {
		last, complete := printer.printMultilineSelection(group)
		if !complete {
			return false
		}
		printer.lastLine = last
	} else if self.file != nil {
		decision := self.file.group(printer.text, group)
		printer.counts.Stopped = decision != rgPrintLineAccept
		if printer.counts.Stopped {
			return false
		}
		lines := printer.text[group.text.Start:group.text.End]
		last := group.text.Start + bytes.LastIndexByte(lines[:len(lines)-1], '\n') + 1
		earlierLineCount := uint64(bytes.Count(lines[:last-group.text.Start], []byte{'\n'}))
		printer.lastLine = rgPatternLineAt(printer.text[:group.text.End], last, group.number+earlierLineCount)
	} else {
		for start, number := group.text.Start, group.number; start < group.text.End; number++ {
			line := rgPatternLineAt(printer.text[:group.text.End], start, number)
			if !printer.line(rgPrintLineMatch, number, line.text) {
				return false
			}
			printer.lastLine = line
			start = line.text.End
		}
	}
	printer.afterContextLeft = printer.args.AfterContextLineCount
	return true
}

// Prints a line between the matches, which --passthru shows as context.
func (self *harnessRgMultilineBinary) passed(line rgPatternLine) bool {
	if self.detect(line.text) || !self.printer.contextLine(line, false) {
		return false
	}
	self.printer.lastLine = line
	return true
}

// Drives the shared multiline matcher and merges adjacent positive selections before sinking a group.
func harnessRgPrintMultilineBinary(
	ctx context.Context, args *rgArgs, compiled *rgCompiledPatterns, file rgWalkFile, text []byte,
	firstNUL int, visit func(rgPrintLineRecord) rgPrintLineDecision, summary *harnessRgSummaryCounts, printed rgPrintFile,
) (matched bool, binaryAt int, searchedByteCount int, err error) {
	// The explicit multiline summary sink keeps the decoded slice and never quits on NUL.
	binary := harnessRgMultilineBinary{
		explicit: file.Explicit, summary: summary, file: printed, binaryAt: -1,
		detectBinary: firstNUL >= 0 && (summary == nil || !file.Explicit),
	}
	if binary.detectBinary && firstNUL < harnessRgReferenceLineBufferBytes {
		if !file.Explicit {
			// the NUL ends the search before it begins
			return false, firstNUL, 0, ctx.Err()
		}
		binary.binaryAt = firstNUL
	}
	binary.printer = harnessRgLinePrinter(ctx, args, compiled, file, text, visit)
	var group rgPatternLine
	var rawMatches uint64
	// How far the search has come, which --json and --stats count as searched where the search ends early.
	passed := 0
	keepGoing := true
	// Where the line begins at which a group or the context after it was refused.
	refusedAt := -1
	settleGroup := func(limited bool) bool {
		if group.number != 0 {
			keepGoing = binary.selected(group, limited)
			group = rgPatternLine{}
		}
		return keepGoing
	}
	var unselectedLine func(rgPatternLine) bool
	if !compiled.invertMatch {
		unselectedLine = func(line rgPatternLine) bool {
			// A proved nonselected line ends the preceding group before the matcher advances.
			if binary.afterContextDeferred {
				return true
			}
			if settleGroup(false) {
				if args.Passthru {
					keepGoing = binary.passed(line)
				} else {
					keepGoing = binary.afterContext(line.text.End, false, compiled.hasMaxCount)
				}
			}
			if !keepGoing {
				refusedAt = line.text.Start
			}
			return keepGoing
		}
	} else if args.Passthru {
		unselectedLine = func(line rgPatternLine) bool {
			keepGoing = binary.passed(line)
			return keepGoing
		}
	}
	limited, err := compiled.scanWithProgress(ctx, text, func(hit rgPatternHit) bool {
		next := rgPatternLine{number: hit.LineNumber, text: hit.Text}
		passed = hit.Text.End
		if hit.HasMatch {
			passed = hit.Match.End
			if hit.Match.Start == passed && passed < len(text) {
				// an empty match is stepped over, or it would be found again
				passed += 1
			}
		}
		if compiled.invertMatch {
			keepGoing = binary.selected(next, false)
			return keepGoing
		}
		rawMatches++
		if group.number != 0 {
			if next.text.Start <= group.text.End {
				group.text.End = max(group.text.End, next.text.End)
				return true
			}
			limited := compiled.hasMaxCount && rawMatches >= compiled.maxCount
			if !settleGroup(limited) {
				return false
			}
			// The new hit proves the gap, including lines passed while earlier context was deferred.
			keepGoing = binary.afterContext(next.text.Start, limited, compiled.hasMaxCount && !limited)
			if !keepGoing {
				return false
			}
		}
		group = next
		return true
	}, unselectedLine)
	if err != nil {
		return binary.matched, binary.binaryAt, passed, err
	}
	if keepGoing && ctx.Err() == nil {
		if !settleGroup(limited) {
			// nothing follows to be looked for
			refusedAt = len(text)
		} else if args.Passthru {
			// past the limit of -m every line left is context
			for last := binary.printer.lastLine; last.text.End < len(text) && keepGoing && ctx.Err() == nil; last = binary.printer.lastLine {
				keepGoing = binary.passed(rgPatternLineAt(text, last.text.End, last.number+1))
			}
		} else {
			binary.afterContext(len(text), limited, false)
		}
	}
	if 0 <= binary.binaryAt && 0 <= refusedAt {
		// the reference offers a group only after it looked for the match that follows
		passed = len(text)
		next := *compiled
		next.hasMaxCount = false
		if err := next.scan(ctx, text[refusedAt:], func(hit rgPatternHit) bool {
			passed = refusedAt + hit.Match.End
			return false
		}); err != nil {
			return binary.matched, binary.binaryAt, passed, err
		}
	}
	if keepGoing {
		// at the limit of -m too: the reference then finds no further match, and passes the rest
		passed = len(text)
	}
	if args.quietJson && 0 <= firstNUL && firstNUL < harnessRgReferenceLineBufferBytes {
		// --json's printer ends a file at its NUL with -q too, where nothing is printed
		passed = min(passed, firstNUL)
	}
	if 0 <= binary.binaryAt {
		passed = min(passed, binary.binaryAt)
	}
	return binary.matched, binary.binaryAt, passed, binary.printer.scanError()
}

// Visits each file once and stops before offering the next file when a byte budget is exhausted.
func (self *harnessRgTool) walk(ctx context.Context, plan rgWalkPlan, workspace *harnessWorkspace, options rgWalkOptions, args *rgArgs, compiled *rgCompiledPatterns, output *harnessRgOutput) (*HarnessToolResult, error) {
	workspaceFileLimit := self.search.readByteCount
	if workspace != nil {
		workspaceFileLimit = min(self.settings.GrepFileByteCount, workspace.CapByteCount())
	}
	readRemaining := self.search.readByteCount
	if compiled != nil && min(workspaceFileLimit, readRemaining) <= 0 {
		return nil, errors.New("rg needs positive workspace read byte limits")
	}
	summaryMode := harnessRgUsesSummary(args.Mode)
	scanArgs := args
	if summaryMode {
		fileArgs := *args
		fileArgs.LineNumber, fileArgs.OnlyMatching = false, false
		scanArgs = &fileArgs
	}
	jsonMode := args.Mode == rgArgsModeJson
	textMode := args.needsTextPrinter()
	if textMode {
		// the printer finds the parts of a line itself
		fileArgs := *args
		fileArgs.OnlyMatching = false
		scanArgs = &fileArgs
	}
	started := RealClock{}.Now()
	hasContext := args.BeforeContextLineCount > 0 || args.AfterContextLineCount > 0
	// The shared compiler accounts for both bytes and line or text assertions.
	lineBuffered := compiled != nil && !compiled.multiline
	lineBufferCapacity := harnessRgReferenceLineBufferBytes
	implicitWorkspace := len(args.Paths) == 0
	walkIssue := func(issue rgWalkIssue) bool {
		if issue.Ignore != nil {
			// Ripgrep tags ignore lines with the implicit `.` operand. The root already uses `.`.
			if implicitWorkspace && issue.Ignore.Line > 0 && issue.Path != "." {
				issue.Path = rgWalkChildPath(".", issue.Path)
			}
		} else if errors.Is(issue.Err, fs.ErrNotExist) && harnessNamesMadeFolder(ctx, issue.Path) {
			// an empty one, which has nothing to find
			return true
		} else if summaryMode && issue.Path != "" && errors.Is(issue.Err, fs.ErrNotExist) {
			return output.diagnostic(true, "rg: ", issue.Path, ": No such file or directory (os error 2)\n")
		}
		return output.walkIssue(issue)
	}
	var terminal error
	unsearched := &rgUnsearchedFiles{}
	near, numbers := self.nearOf(ctx, args.Patterns, args.FixedStrings, false, args, &plan), self.numbersOf(args.Patterns, args.FixedStrings, args)
	// Counts a file that was judged without being read among those --json's summary counts as searched.
	countRuledOut := func(file rgWalkFile, byteCount uint64) {
		if jsonMode && (args.MaxFileByteCount == nil || file.Explicit || byteCount <= *args.MaxFileByteCount) {
			output.json.addRuledOut(byteCount)
		}
	}
	visit := func(file rgWalkFile) bool {
		if args.WithFilename || args.NoFilename {
			file.PrefixPath = args.WithFilename
		}
		if !jsonMode {
			file.DisplayPath = args.shownPath(file.DisplayPath)
		}
		fileOutput := output.trustedFile()
		directory, remote := plan.roots[file.source].(*rgEvsDirectory)
		unsearched.fileCount += 1
		if unsearched.counting {
			ruledOut := false
			if remote {
				_, ruledOut = directory.ref.candidates.excludes(ctx, file.HeldPath, false)
			}
			if !ruledOut {
				unsearched.unsearchedCount += 1
			} else if byteCount, searched := directory.ref.candidates.ruledOutByteCount(file.HeldPath); searched {
				countRuledOut(file, byteCount)
			}
			return ctx.Err() == nil
		}
		// afterRead for a file of a ref: a spent budget ends the reading, and the walk counts what it leaves
		afterRead := func(remaining int64) bool {
			if remote && output.stop == "" && remaining == 0 {
				unsearched.counting = true
				return true
			}
			return output.afterRead(remaining)
		}
		// --max-filesize never holds back a file that was named
		sizeLimited := args.MaxFileByteCount != nil && !file.Explicit
		if remote && args.Mode == rgArgsModeFiles {
			if sizeLimited {
				past, err := directory.ref.isPast(ctx, file.HeldPath, *args.MaxFileByteCount)
				if err != nil {
					terminal = err
					return false
				}
				if past {
					return true
				}
			}
			if directory.ref.names[file.HeldPath].untrusted {
				if !args.IncludeUntrusted {
					directory.ref.withheld++
					return true
				}
				fileOutput.pipe = &output.untrusted
			}
		}
		if args.Mode == rgArgsModeFiles {
			output.matched = true
			if args.Quiet {
				return false
			}
			terminator := "\n"
			if args.Null {
				terminator = "\x00"
			}
			return fileOutput.stdout(file.DisplayPath, terminator)
		}
		limit := min(workspaceFileLimit, readRemaining)
		if sparse := rgSparseSearchOf(plan.roots[file.source]); sparse != nil {
			if unfetched := sparse.visited(ctx, file); unfetched != nil && unfetched.ruledOut {
				if args.Mode != rgArgsModeFilesWithoutMatch && !(args.Mode == rgArgsModeCount && args.IncludeZero) {
					countRuledOut(file, unfetched.byteCount)
					return true
				}
				fileOutput.summary(args, file, &harnessRgSummaryCounts{}, false)
				return output.stop == "" && !(args.Quiet && output.matched)
			}
		}
		if remote {
			limit = readRemaining
			// a file without a match has a line of its own
			negative := args.Mode == rgArgsModeFilesWithoutMatch || args.Mode == rgArgsModeCount && args.IncludeZero
			if info, excluded := directory.ref.candidates.excludes(ctx, file.HeldPath, negative); excluded {
				if !negative || info.Mode == EvsGitModeSymlink {
					// a link is no file of its own, with a match or without
					if byteCount, searched := directory.ref.candidates.ruledOutByteCount(file.HeldPath); searched {
						countRuledOut(file, byteCount)
						near.rules(directory, file)
					}
					return true
				}
				if sizeLimited {
					past, err := directory.ref.isPast(ctx, file.HeldPath, *args.MaxFileByteCount)
					if err != nil {
						terminal = err
						return false
					}
					if past {
						return true
					}
				}
				if !directory.ref.repo.Allow(string(directory.ref.ref), file.HeldPath) {
					terminal = errHarnessDesignNotAllowed
					return false
				}
				if err := directory.ref.mark(ctx, info); err != nil {
					terminal = err
					return false
				}
				if harnessEvsTrust(info, Id{}) == harnessDesignTrustUntrusted {
					if !args.IncludeUntrusted {
						directory.ref.withheld++
						return true
					}
					fileOutput.pipe = &output.untrusted
				}
				fileOutput.summary(args, file, &harnessRgSummaryCounts{}, false)
				return output.stop == "" && !(args.Quiet && output.matched)
			}
			if sizeLimited && *args.MaxFileByteCount < uint64(limit) {
				limit = int64(*args.MaxFileByteCount)
			} else {
				sizeLimited = false
			}
		}
		read, err := file.readCounted(limit)
		if !read.cached {
			readRemaining -= read.byteCount
		}
		content := read.content
		if remote && directory.ref.names[file.HeldPath].untrusted {
			fileOutput.pipe = &output.untrusted
		}
		var sourceError *rgWalkSourceError
		if errors.As(err, &sourceError) || errors.Is(err, ErrHarnessWorkspaceRemoved) || ctx.Err() != nil {
			terminal = err
			if ctx.Err() != nil {
				terminal = ctx.Err()
			}
			return false
		}
		if errors.Is(err, errRgWalkReadLimit) && remote && sizeLimited {
			return true
		}
		if errors.Is(err, errRgWalkReadLimit) && remote {
			unsearched.counting = true
			unsearched.unsearchedCount += 1
			return true
		}
		if errors.Is(err, errRgWalkReadLimit) && limit < workspaceFileLimit {
			output.stop = harnessRgReadLimit
			return false
		}
		if errors.Is(err, errRgWalkWithheld) {
			if jsonMode && read.unmatched {
				// as where the index had ruled it out
				output.json.add(rgPrintJsonStats{searchCount: 1, searchedByteCount: uint64(read.unmatchedByteCount)})
			}
			return afterRead(readRemaining)
		}
		var utf16Reader *harnessRgUTF16Reader
		firstRead, binaryAt := 0, -1
		noBinary := args.Text || args.NullData
		if err == nil {
			if order := harnessRgUTF16Order(content); lineBuffered && order != nil && !args.NullData && (args.Encoding == "" || args.Encoding == "auto") {
				utf16Reader = newHarnessRgUTF16Reader(content, order)
				var capacity int
				capacity, err = harnessRgUTF16Capacity(len(content) - 2)
				if err == nil {
					// Keep the decoder's write-space check tied to the logical line buffer at EOF.
					content = make([]byte, capacity+utf8.UTFMax)
				}
			} else {
				if !bytes.HasPrefix(content, []byte{0xef, 0xbb, 0xbf}) {
					firstRead = min(3, len(content))
				}
				content, err = args.searchText(content)
				if !noBinary {
					binaryAt = bytes.IndexByte(content, 0)
				}
			}
		}
		if err != nil {
			walkIssue(rgWalkIssue{Path: file.DisplayPath, Err: err})
			return afterRead(readRemaining)
		}

		// --binary searches a file the walk found as it does a named one: to its first match past a NUL
		explicit := file.Explicit || args.Binary
		printFile := file
		printFile.Explicit = explicit
		var printRecord func(rgPrintLineRecord) rgPrintLineDecision
		var summary *harnessRgSummaryCounts
		var printed *rgPrintJsonFile
		var shown *rgPrintTextFile
		// the same printer as either, and nil without one
		var printer rgPrintFile
		searchStarted := RealClock{}.Now()
		redact := func(text []byte) ([]byte, error) { return self.redact(ctx, text) }
		if summaryMode {
			summary = &harnessRgSummaryCounts{countLineOccurrences: args.Stats || args.Mode == rgArgsModeCount && args.OnlyMatching && !args.InvertMatch}
			printFile.PrefixPath = false
			printRecord = func(rgPrintLineRecord) rgPrintLineDecision { return rgPrintLineAccept }
		} else if jsonMode {
			printed = newRgPrintJsonFile(ctx, args, compiled, file.DisplayPath, output, redact, fileOutput.wholeLine)
			printFile.PrefixPath = false
			printer, printRecord = printed, printed.record
		} else if textMode {
			linePath := ""
			if file.PrefixPath {
				linePath = file.DisplayPath
			}
			shown = newRgPrintTextFile(ctx, args, compiled, linePath, len(fileOutput.pipe.stdout) != 0, self.search.readByteCount, output, redact, fileOutput.wholeLine)
			printFile.PrefixPath = false
			printer, printRecord = shown, shown.record
		} else {
			printRecord = fileOutput.lineVisitor(hasContext)
		}
		if numbers != nil {
			print := printRecord
			printRecord = func(record rgPrintLineRecord) rgPrintLineDecision {
				if record.Kind == rgPrintLineMatch {
					numbers.found(string(record.contents))
				}
				return print(record)
			}
		}
		mayHaveLaterFiles := len(args.Paths) != 1 || !file.Explicit
		var matched bool
		warningAt := -1
		searchedByteCount := 0
		switch {
		case !lineBuffered && (args.Mode == rgArgsModeCount || printer != nil || args.Stats || binaryAt >= 0 && (!summaryMode || !explicit)):
			matched, warningAt, searchedByteCount, err = harnessRgPrintMultilineBinary(ctx, scanArgs, compiled, printFile, content, binaryAt, printRecord, summary, printer)
		case lineBuffered && (printer != nil || args.Stats || args.StopOnNonmatch || utf16Reader != nil || binaryAt >= 0 ||
			summary != nil && (summary.countLineOccurrences || compiled.hasMaxCount && (args.Passthru || args.AfterContextLineCount != 0)) ||
			mayHaveLaterFiles && len(content) >= lineBufferCapacity):
			buffer := harnessRgLineBuffer{
				text: content, utf16: utf16Reader, capacity: &lineBufferCapacity, firstRead: firstRead,
				binaryAt: binaryAt, noBinary: noBinary, explicit: explicit,
			}
			matched, err = harnessRgPrintBufferedLines(ctx, scanArgs, compiled, printFile, &buffer, printRecord, summary, printer)
			if buffer.binarySeen {
				warningAt = buffer.binaryAt
			}
			searchedByteCount = buffer.searchedByteCount()
		case summaryMode:
			err = compiled.scan(ctx, content, func(hit rgPatternHit) bool {
				if hit.StartsSelection {
					summary.selected++
				}
				return args.Mode != rgArgsModeFilesWithMatches
			})
		default:
			options := rgPrintLineOptions{Path: file.DisplayPath, PrefixPath: file.PrefixPath}
			var counts rgPrintLineCounts
			counts, err = rgPrintLines(ctx, args, compiled, content, options, printRecord)
			matched = counts.Matched
		}
		if err != nil {
			terminal = err
			return false
		}
		if summaryMode {
			fileOutput.summary(args, file, summary, !explicit && warningAt >= 0)
			if args.Stats {
				stats := rgPrintJsonStats{
					elapsed: RealClock{}.Now().Sub(searchStarted), searchCount: 1, searchedByteCount: uint64(searchedByteCount),
					matchedLineCount: summary.lineCount, matchCount: summary.occurrences,
				}
				if summary.selected != 0 {
					stats.matchedSearchCount = 1
				}
				output.json.add(stats)
			} else if args.Quiet && output.matched {
				return false
			}
		} else if jsonMode {
			if printed.err != nil {
				terminal = printed.err
				return false
			}
			printed.searchedByteCount = searchedByteCount
			printed.finish(warningAt)
			output.matched = output.matched || printed.matched
			output.json.add(printed.stats)
		} else {
			if shown != nil {
				if shown.err != nil {
					terminal = shown.err
					return false
				}
				shown.finish(searchedByteCount)
				output.json.add(shown.stats)
			}
			output.matched = output.matched || matched
			if matched && warningAt >= 0 && output.stop == "" {
				warned := file
				warned.Explicit = explicit
				output.json.printedByteCount += uint64(fileOutput.binaryWarning(warned, warningAt))
			}
		}
		if output.matched {
			near = nil
		} else if fileOutput.pipe != &output.untrusted && utf16Reader == nil {
			near.read(file.DisplayPath, content)
		}
		return afterRead(readRemaining)
	}
	offer := visit
	var held []rgWalkFile
	if args.sortsFiles() {
		offer = func(file rgWalkFile) bool {
			held = append(held, file)
			return ctx.Err() == nil
		}
	}
	plan.readySparse(options, self.search.walk)
	result, err := plan.walk(ctx, options, self.search.walk, offer, walkIssue)
	if err != nil {
		return nil, err
	}
	if args.sortsFiles() {
		if err := rgSortFiles(ctx, plan, args, held); err != nil {
			return nil, err
		}
		for _, file := range held {
			// the walk's own reads end with it, and the ref's pin outlives it
			directory := &rgEvsDirectory{ref: plan.roots[file.source].(*rgEvsDirectory).ref, dir: path.Dir(file.HeldPath)}
			name := path.Base(file.HeldPath)
			file.readCounted = func(limit int64) (rgWalkRead, error) { return directory.readFileCounted(ctx, name, limit) }
			if !visit(file) {
				break
			}
		}
	}
	if terminal != nil {
		return nil, terminal
	}
	if (jsonMode || args.quietJson) && output.stop != harnessRgOutputLimit {
		output.trustedFile().stdout(string(rgPrintJsonSummary(&output.json, RealClock{}.Now().Sub(started))))
	} else if args.Stats && args.Mode != rgArgsModeFiles && output.stop != harnessRgOutputLimit {
		output.trustedFile().stdout(rgPrintStats(&output.json, RealClock{}.Now().Sub(started)))
	}
	if 0 < unsearched.unsearchedCount && output.stop == "" {
		output.stop = harnessRgReadLimit
		output.unsearched = unsearched.notice(self.search.readByteCount)
	}
	output.refNotices(plan)
	output.sparseNotices(plan)
	switch result.Stop {
	case rgWalkDirectoryEntryLimit:
		output.stop = harnessRgDirEntryLimit
	case rgWalkListedEntryLimit:
		output.stop = harnessRgListedEntryLimit
	case rgWalkDepthLimit:
		output.stop = harnessRgDepthLimit
	case rgWalkIgnoreByteLimit:
		output.stop = harnessRgIgnoreLimit
	}
	self.sayNear(ctx, near, output)
	self.sayNumbers(numbers, output.argv, output)
	if compiled != nil && implicitWorkspace && result.Stop == rgWalkComplete && result.FileCount == 0 && output.stop == "" {
		output.diagnostic(true, "rg: No files were searched, which means ripgrep probably applied a filter you didn't expect.\n"+
			"Running with --debug will show why files are being skipped.\n")
		self.emptyNotice(ctx, output)
	}
	return output.result(self.settings.OutputByteCount)
}

// Says that the agent's own workspace holds nothing to search, after what rg says of it, which speaks of filters. A
// terminal's search has rg's words alone.
func (self *harnessRgTool) emptyNotice(ctx context.Context, output *harnessRgOutput) {
	call, ok := HarnessCallFromContext(ctx)
	if self.harness == nil || !ok || output.stop != "" || !harnessWorkspaceEmpty(call.Workspace()) {
		return
	}
	nothing := &harnessEmptySearch{harness: self.harness, workspace: call.Workspace(), folder: "."}
	notice := "[sidecar] " + strings.Join(nothing.lines(ctx), " ") + "\n"
	if len(notice) < output.remaining {
		output.say(true, notice)
	}
}
