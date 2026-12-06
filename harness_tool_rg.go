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
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const HarnessToolRg = "rg"

const harnessRgDescription = "Search text or list files in this run's local workspace. Pass the words after rg as args. Use --help for the workspace options."

// HarnessRgToolSpec allows a Harness to opt in through HarnessArgs.Tools.
func HarnessRgToolSpec() *HarnessToolSpec {
	return &HarnessToolSpec{
		Name:     HarnessToolRg,
		Profiles: []HarnessProfile{HarnessProfileLocal},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil || harness.settings == nil {
				return nil, errors.New("rg needs the Harness's settings")
			}
			return &harnessRgTool{settings: harness.settings, search: defaultHarnessRgSettings()}, nil
		},
	}
}

// The bounded local search leg. Each call may read one authorized workspace.
type harnessRgTool struct {
	settings *HarnessSettings
	search   harnessRgSettings
}

// The workspace preview's local traversal and aggregate file-body limits.
type harnessRgSettings struct {
	walk rgWalkSettings
	// Bounds local file bytes across the visit, excluding the separate ignore-file budget. Positive for line search.
	readByteCount int64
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
	}
}

// The registration's tool name.
func (self *harnessRgTool) Name() string { return HarnessToolRg }

// The workspace capability as offered to the model.
func (self *harnessRgTool) Description() string { return harnessRgDescription }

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
		"--context", "--line-number", "--only-matching", "--files", "--hidden", "--no-ignore",
		"--help", "--version":
		return true
	default:
		return false
	}
}

// Visits options after the shared parser validates their spelling and value syntax.
// A refused option stays refused even if a later option overrides the same parsed field.
func harnessRgRefusedFlag(argv []string) string {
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
			flag := rgArgsFlagByName[name]
			if !harnessRgHasFlag(flag) {
				return name
			}
			if flag.value != "" && !attached {
				index++
			}
			continue
		}
		for offset := 1; offset < len(arg); offset++ {
			name := "-" + arg[offset:offset+1]
			flag := rgArgsFlagByName[name]
			if !harnessRgHasFlag(flag) {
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

// Lists only options admitted by this tool.
func harnessRgHelp() string {
	var help strings.Builder
	help.WriteString("rg workspace\n\nUsage\n  rg [OPTIONS] PATTERN [PATH ...]\n  rg --files [OPTIONS] [PATH ...]\n\n" +
		"Paths are relative to the run's workspace. Omit paths to search from its root. " +
		"Use -- to end options. Standard input is unavailable. Use ./- for a file named -. " +
		"Line search recognizes UTF-8 and UTF-16 byte-order marks. Binary search is unavailable.\n\nOptions\n")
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
	harnessRgResultFooterBytes = len(harnessRgStopPrefix) + len(harnessRgStopSuffix) + len(harnessRgNoMatch) +
		max(len(harnessRgOutputLimit), len(harnessRgReadLimit), len(harnessRgDirEntryLimit),
			len(harnessRgListedEntryLimit), len(harnessRgDepthLimit), len(harnessRgIgnoreLimit))
)

// Collects complete pipe records and reserves room for the Harness trailer.
type harnessRgOutput struct {
	stdout, stderr []byte
	remaining      int
	matched        bool
	failed         bool
	stop           string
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

// Refuses a whole record once even its known lower bound cannot fit.
func (self *harnessRgOutput) fits(count uint64) bool {
	if count > uint64(self.remaining) {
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

// Appends bounded stderr without formatting the complete diagnostic up front.
func (self *harnessRgOutput) diagnostic(failed bool, parts ...string) bool {
	self.failed = self.failed || failed
	var count uint64
	for _, part := range parts {
		count += uint64(len(part))
	}
	if !self.fits(count) {
		return false
	}
	// Diagnostic fragments join at text boundaries, with a delimiter around any raw path.
	for _, part := range parts {
		count += harnessRgReplacementBytes(part, utf8.DecodeRuneInString)
	}
	if self.take(count) {
		for _, part := range parts {
			self.stderr = append(self.stderr, part...)
		}
	}
	return self.stop == ""
}

// Prints traversal errors and nonfatal ignore-file diagnostics.
func (self *harnessRgOutput) walkIssue(issue rgWalkIssue) bool {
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
	parts := []string{"rg: "}
	if rule.Line > 0 {
		parts = append(parts, rgWalkChildPath(issue.Path, rule.File), ": line ", strconv.Itoa(rule.Line), ": ")
	}
	if rule.Glob != "" {
		parts = append(parts, "error parsing glob '", rule.Glob, "': ")
	}
	return self.diagnostic(false, append(parts, rule.Message, "\n")...)
}

// Stops as soon as the aggregate body budget is spent, including reads that ended with a read or encoding error.
func (self *harnessRgOutput) afterRead(remaining int64) bool {
	if self.stop == "" && remaining == 0 {
		self.stop = harnessRgReadLimit
	}
	return self.stop == ""
}

// Settles the stdout, stderr and completion status once no more files can be visited.
func (self *harnessRgOutput) result() *HarnessToolResult {
	status := 0
	if self.failed {
		status = 2
	} else if !self.matched {
		status = 1
	}
	output := append(self.stdout, self.stderr...)
	if self.stop != "" {
		output = append(output, harnessRgStopPrefix+self.stop+harnessRgStopSuffix...)
	}
	return harnessRgResult(string(output), status, self.stop)
}

// Includes the command status in both the UI details and the nonzero text trailer.
func harnessRgResult(text string, status int, stop string) *HarnessToolResult {
	switch status {
	case 1:
		text += harnessRgNoMatch
	case 2:
		text += "exit 2\n"
	}
	details, _ := json.Marshal(struct {
		ExitCode int    `json:"exit_code"`
		Stop     string `json:"stop,omitempty"`
	}{ExitCode: status, Stop: stop})
	return &HarnessToolResult{Text: text, Details: details, Trust: HarnessToolTrusted}
}

// Validates the whole request before resolving workspace authority.
func (self *harnessRgTool) Execute(ctx context.Context, _ string, input []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limits := defaultRgArgsSettings()
	argv, err := harnessRgArgs(input, limits)
	if err != nil {
		return nil, err
	}
	args, display, err := rgParseArgs(argv, limits)
	var refused string
	if err == nil {
		refused = harnessRgRefusedFlag(argv)
		if refused == "" && display != rgArgsDisplayNone {
			text := "ur rg workspace (ripgrep " + rgArgsReferenceVersion + " reference)\n"
			if display != rgArgsDisplayVersion {
				text = harnessRgHelp()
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
	output := harnessRgOutput{remaining: self.settings.OutputByteCount - harnessRgResultFooterBytes}
	if err != nil {
		var invalid *rgArgsError
		if !errors.As(err, &invalid) || invalid.Kind == rgArgsErrorUsage || invalid.Flag == "" {
			output.diagnostic(true, err.Error(), "\n")
			return output.result(), nil
		}
		refused = invalid.Flag
	}
	if refused != "" {
		output.diagnostic(true, "not supported by ur rg workspace: ", strconv.Quote(refused), ". Use --help for workspace options.\n")
		return output.result(), nil
	}

	// Classify every operand before requesting workspace authority or opening any path.
	for _, path := range args.Paths {
		if strings.HasPrefix(path, "ur://") {
			output.diagnostic(true, "rg: EVS paths require EVS search. This tool serves the local workspace.\n")
			return output.result(), nil
		}
	}
	for _, path := range args.Paths {
		if path == "-" {
			output.diagnostic(true, "rg: standard input is unavailable in workspace rg. Use ./- for a file named -.\n")
			return output.result(), nil
		}
		if _, err := harnessWorkspacePath(path); err != nil {
			output.diagnostic(true, "rg: ", err.Error(), "\n")
			return output.result(), nil
		}
		if path == "" {
			output.diagnostic(true, "rg: an empty path does not name a workspace entry\n")
			return output.result(), nil
		}
	}

	var compiled *rgCompiledPatterns
	if args.Mode == rgArgsModeLines {
		compiled, err = rgCompilePatterns(ctx, args, defaultRgPatternSettings())
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			var patternError *rgPatternError
			if errors.As(err, &patternError) && patternError.diagnostic != nil {
				if len(patternError.diagnostic.pattern) >= output.remaining {
					output.failed, output.stop = true, harnessRgOutputLimit
					return output.result(), nil
				}
				if stderr, ok := rgRenderPatternDiagnostic(*patternError.diagnostic, false); ok {
					output.diagnostic(true, stderr)
					return output.result(), nil
				}
			}
			output.diagnostic(true, err.Error(), "\n")
			return output.result(), nil
		}
	}
	workspace, err := harnessCallWorkspace(ctx)
	if err != nil {
		return nil, err
	}
	if args.Mode == rgArgsModeLines && args.MaxCount != nil && *args.MaxCount == 0 {
		if err := workspace.usable(); err != nil {
			return nil, err
		}
		return output.result(), ctx.Err()
	}
	return self.walk(ctx, workspace, args, compiled, &output)
}

// Interprets the reference's initial BOMs before the matcher or binary check uses the text.
// The caller charges the authorized raw input and budgets output records after decoding.
func harnessRgDecodeText(content []byte) ([]byte, error) {
	if rest, ok := bytes.CutPrefix(content, []byte{0xef, 0xbb, 0xbf}); ok {
		return rest, nil
	}
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(content, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(content, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return content, nil
	}

	// The BOM sniffer and the UTF-16 decoder each consume one leading marker of this encoding.
	content = content[2:]
	if len(content) >= 2 && order.Uint16(content) == 0xfeff {
		content = content[2:]
	}
	// One UTF-16 unit or trailing byte emits at most three UTF-8 bytes.
	// A surrogate pair consumes two units and emits at most four.
	const maxUTF8BytesPerCodeUnit = 3
	codeUnitCount := len(content)/2 + len(content)%2
	if codeUnitCount > math.MaxInt/maxUTF8BytesPerCodeUnit {
		return nil, errors.New("decoded UTF-16 text exceeds the address space")
	}
	text := make([]byte, 0, codeUnitCount*maxUTF8BytesPerCodeUnit)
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

// Visits each file once and stops before offering the next file when a byte budget is exhausted.
func (self *harnessRgTool) walk(ctx context.Context, workspace *harnessWorkspace, args *rgArgs, compiled *rgCompiledPatterns, output *harnessRgOutput) (*HarnessToolResult, error) {
	fileLimit := min(self.settings.GrepFileByteCount, workspace.CapByteCount())
	readRemaining := self.search.readByteCount
	if args.Mode == rgArgsModeLines && min(fileLimit, readRemaining) <= 0 {
		return nil, errors.New("rg needs positive workspace read byte limits")
	}
	hasContext := args.BeforeContextLineCount > 0 || args.AfterContextLineCount > 0
	var terminal error
	visit := func(file rgWalkFile) bool {
		if args.Mode == rgArgsModeFiles {
			output.matched = true
			count := uint64(len(file.DisplayPath)) + 1
			if output.fits(count) && output.take(count+harnessRgReplacementBytes(file.DisplayPath, utf8.DecodeRuneInString)) {
				output.stdout = append(output.stdout, file.DisplayPath...)
				output.stdout = append(output.stdout, '\n')
			}
			return output.stop == ""
		}
		limit := min(fileLimit, readRemaining)
		content, err := file.read(limit)
		readRemaining -= int64(len(content))
		if errors.Is(err, ErrHarnessWorkspaceRemoved) || ctx.Err() != nil {
			terminal = err
			if ctx.Err() != nil {
				terminal = ctx.Err()
			}
			return false
		}
		if errors.Is(err, errRgWalkReadLimit) && limit < fileLimit {
			output.stop = harnessRgReadLimit
			return false
		}
		if err == nil {
			content, err = harnessRgDecodeText(content)
		}
		if err != nil {
			output.walkIssue(rgWalkIssue{Path: file.DisplayPath, Err: err})
			return output.afterRead(readRemaining)
		}
		if bytes.IndexByte(content, 0) >= 0 {
			output.diagnostic(true, "rg: ", file.DisplayPath, ": binary search is unavailable in workspace rg\n")
			return output.afterRead(readRemaining)
		}

		betweenFiles := hasContext && len(output.stdout) != 0
		options := rgPrintLineOptions{Path: file.DisplayPath, PrefixPath: file.PrefixPath}
		counts, err := rgPrintLines(ctx, args, compiled, content, options, func(record rgPrintLineRecord) rgPrintLineDecision {
			count := record.byteCount()
			if betweenFiles {
				count += uint64(len(rgPrintLineContextBreak))
			}
			if !output.fits(count) {
				return rgPrintLineReject
			}
			count += harnessRgReplacementBytes(record.prefix, utf8.DecodeRune)
			count += harnessRgReplacementBytes(record.contents, utf8.DecodeRune)
			if !output.take(count) {
				return rgPrintLineReject
			}
			if betweenFiles {
				output.stdout = append(output.stdout, rgPrintLineContextBreak...)
				betweenFiles = false
			}
			output.stdout = record.appendTo(output.stdout)
			if output.stop != "" {
				return rgPrintLineAcceptAndStop
			}
			return rgPrintLineAccept
		})
		if err != nil {
			terminal = err
			return false
		}
		output.matched = output.matched || counts.Matched
		return output.afterRead(readRemaining)
	}
	result, err := rgWalkWorkspace(ctx, workspace, args.Paths, rgWalkOptions{Hidden: args.Hidden, NoIgnore: args.NoIgnore},
		self.search.walk, visit, output.walkIssue)
	if err != nil {
		return nil, err
	}
	if terminal != nil {
		return nil, terminal
	}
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
	return output.result(), nil
}
