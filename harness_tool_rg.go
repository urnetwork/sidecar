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
		"Search recognizes UTF-8 and UTF-16 byte-order marks. Binary detection uses decoded text.\n\nOptions\n")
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

// Admits a complete stdout or stderr record, accounting for the JSON-visible text.
func (self *harnessRgOutput) appendRecord(dst *[]byte, parts ...string) bool {
	var count uint64
	for _, part := range parts {
		count += uint64(len(part))
	}
	if !self.fits(count) {
		return false
	}
	// Fragments join at text boundaries, with a delimiter around any raw path.
	for _, part := range parts {
		count += harnessRgReplacementBytes(part, utf8.DecodeRuneInString)
	}
	if self.take(count) {
		for _, part := range parts {
			*dst = append(*dst, part...)
		}
	}
	return self.stop == ""
}

// Prints bounded stderr without formatting the complete diagnostic up front.
func (self *harnessRgOutput) diagnostic(failed bool, parts ...string) bool {
	self.failed = self.failed || failed
	return self.appendRecord(&self.stderr, parts...)
}

// The reference emits one stdout warning for each binary file with a settled match.
func (self *harnessRgOutput) binaryWarning(file rgWalkFile, offset int) {
	path, separator := "", ""
	if file.PrefixPath {
		path, separator = file.DisplayPath, ": "
	}
	message := "WARNING: stopped searching binary file after match"
	if file.Explicit {
		message = "binary file matches"
	}
	self.appendRecord(&self.stdout, path, separator, message, ` (found "\0" byte around offset `, strconv.Itoa(offset), ")\n")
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
	explicit      bool
	binarySeen    bool
	eof           bool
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
			if self.binaryAt < 0 {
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

// Reuses the line-mode matcher and renderer across reference fills without copying the input.
func harnessRgPrintBufferedLines(
	ctx context.Context, args *rgArgs, compiled *rgCompiledPatterns, file rgWalkFile,
	buffer *harnessRgLineBuffer, visit func(rgPrintLineRecord) rgPrintLineDecision,
) (bool, error) {
	patterns := *compiled
	matched := false
	printer := harnessRgLinePrinter(ctx, args, &patterns, file, buffer.text, func(record rgPrintLineRecord) rgPrintLineDecision {
		if buffer.binarySeen && record.Kind != rgPrintLineBreak {
			matched = matched || record.Kind == rgPrintLineMatch
			return rgPrintLineReject
		}
		return visit(record)
	})
	machine := newRgPatternMachine(patterns.program)
	buffer.keepContext = args.BeforeContextLineCount > 0 || args.AfterContextLineCount > 0
	var lineNumberBase uint64
	limited := false
	for !buffer.eof && !printer.counts.Stopped && ctx.Err() == nil {
		if limited && printer.afterContextLeft == 0 {
			break
		}
		if !buffer.roll(ctx, args.BeforeContextLineCount, printer.lastLine.text.End) {
			break
		}
		span, ok := buffer.fill(ctx)
		if !ok {
			break
		}
		printer.text = buffer.text[:buffer.readEnd]
		if !limited {
			var lastNumber, selections uint64
			var err error
			limited, err = patterns.scanLines(ctx, machine, buffer.text[span.Start:span.End], func(hit rgPatternHit) bool {
				lastNumber = hit.LineNumber
				if hit.StartsSelection {
					selections++
					matched = matched || !buffer.binarySeen
				}
				hit.LineNumber += lineNumberBase
				hit.Text.Start += span.Start
				hit.Text.End += span.Start
				hit.Match.Start += span.Start
				hit.Match.End += span.Start
				return printer.hit(hit)
			}, func(line rgPatternLine) bool {
				lastNumber = line.number
				line.number += lineNumberBase
				line.text.Start += span.Start
				line.text.End += span.Start
				return printer.unselectedLine(line)
			})
			if err != nil {
				return matched, err
			}
			lineNumberBase += lastNumber
			if patterns.hasMaxCount {
				patterns.maxCount -= selections
			}
		}
		if limited && !printer.counts.Stopped && !printer.afterContext(span.End, true) {
			break
		}
		if printer.err != nil {
			break
		}
	}
	return matched, printer.scanError()
}

// A true multiline search checks a fixed prefix and then only selected and context spans.
// The standard sink records a match before stopping an explicitly named binary file.
type harnessRgMultilineBinary struct {
	printer              rgPrintLineOutput
	explicit             bool
	binaryAt             int
	matched              bool
	afterContextDeferred bool
}

// Detects binary data at the next span the reference would send to the standard sink.
func (self *harnessRgMultilineBinary) detect(span rgPatternSpan) bool {
	if self.binaryAt < 0 {
		if offset := bytes.IndexByte(self.printer.text[span.Start:span.End], 0); offset >= 0 {
			self.binaryAt = span.Start + offset
		}
	}
	return self.binaryAt >= 0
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
		if quotaPending && (printer.args.OnlyMatching || printer.args.LineNumber || printer.pathPrefixByteCount > 0) {
			// The reference classifies limited context with a match on one line without its LF.
			text := bytes.TrimSuffix(printer.text[line.text.Start:line.text.End], []byte{'\n'})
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
		return false
	}
	printer := &self.printer
	if printer.args.OnlyMatching {
		last, complete := printer.printMultilineSelection(group)
		if !complete {
			return false
		}
		printer.lastLine = last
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

// Drives the shared multiline matcher and merges adjacent positive selections before sinking a group.
func harnessRgPrintMultilineBinary(
	ctx context.Context, args *rgArgs, compiled *rgCompiledPatterns, file rgWalkFile, text []byte,
	firstNUL int, visit func(rgPrintLineRecord) rgPrintLineDecision,
) (bool, int, error) {
	binary := harnessRgMultilineBinary{explicit: file.Explicit, binaryAt: -1}
	if 0 <= firstNUL && firstNUL < harnessRgReferenceLineBufferBytes {
		if !file.Explicit {
			return false, firstNUL, ctx.Err()
		}
		binary.binaryAt = firstNUL
	}
	binary.printer = harnessRgLinePrinter(ctx, args, compiled, file, text, visit)
	var group rgPatternLine
	var rawMatches uint64
	keepGoing := true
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
			if !settleGroup(false) {
				return false
			}
			keepGoing = binary.afterContext(line.text.End, false, compiled.hasMaxCount)
			return keepGoing
		}
	}
	limited, err := compiled.scanWithProgress(ctx, text, func(hit rgPatternHit) bool {
		next := rgPatternLine{number: hit.LineNumber, text: hit.Text}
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
		return binary.matched, binary.binaryAt, err
	}
	if keepGoing && ctx.Err() == nil && settleGroup(limited) {
		binary.afterContext(len(text), limited, false)
	}
	return binary.matched, binary.binaryAt, binary.printer.scanError()
}

// Visits each file once and stops before offering the next file when a byte budget is exhausted.
func (self *harnessRgTool) walk(ctx context.Context, workspace *harnessWorkspace, args *rgArgs, compiled *rgCompiledPatterns, output *harnessRgOutput) (*HarnessToolResult, error) {
	fileLimit := min(self.settings.GrepFileByteCount, workspace.CapByteCount())
	readRemaining := self.search.readByteCount
	if args.Mode == rgArgsModeLines && min(fileLimit, readRemaining) <= 0 {
		return nil, errors.New("rg needs positive workspace read byte limits")
	}
	hasContext := args.BeforeContextLineCount > 0 || args.AfterContextLineCount > 0
	// The shared compiler accounts for both bytes and line or text assertions.
	lineBuffered := compiled != nil && !compiled.multiline
	lineBufferCapacity := harnessRgReferenceLineBufferBytes
	var terminal error
	visit := func(file rgWalkFile) bool {
		if args.Mode == rgArgsModeFiles {
			output.matched = true
			return output.appendRecord(&output.stdout, file.DisplayPath, "\n")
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
		var utf16Reader *harnessRgUTF16Reader
		firstRead, binaryAt := 0, -1
		if err == nil {
			if order := harnessRgUTF16Order(content); lineBuffered && order != nil {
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
				content, err = harnessRgDecodeText(content)
				binaryAt = bytes.IndexByte(content, 0)
			}
		}
		if err != nil {
			output.walkIssue(rgWalkIssue{Path: file.DisplayPath, Err: err})
			return output.afterRead(readRemaining)
		}

		betweenFiles := hasContext && len(output.stdout) != 0
		printRecord := func(record rgPrintLineRecord) rgPrintLineDecision {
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
		}
		mayHaveLaterFiles := len(args.Paths) != 1 || !file.Explicit
		var matched bool
		warningAt := -1
		switch {
		case binaryAt >= 0 && !lineBuffered:
			matched, warningAt, err = harnessRgPrintMultilineBinary(ctx, args, compiled, file, content, binaryAt, printRecord)
		case utf16Reader != nil || binaryAt >= 0 || (lineBuffered && mayHaveLaterFiles && len(content) >= lineBufferCapacity):
			buffer := harnessRgLineBuffer{
				text: content, utf16: utf16Reader, capacity: &lineBufferCapacity, firstRead: firstRead,
				binaryAt: binaryAt, explicit: file.Explicit,
			}
			matched, err = harnessRgPrintBufferedLines(ctx, args, compiled, file, &buffer, printRecord)
			if buffer.binarySeen {
				warningAt = buffer.binaryAt
			}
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
		output.matched = output.matched || matched
		if matched && warningAt >= 0 && output.stop == "" {
			output.binaryWarning(file, warningAt)
		}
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
