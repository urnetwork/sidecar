//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// Runs GNU argv grep on an authorized local workspace (DESIGN-COMPUTE §32.4).
// The private adapter uses the walker's rooted link provider where it is available.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	harnessGnuGrepStopPrefix   = "[sidecar] grep stopped at the "
	harnessGnuGrepQuietSuccess = "exit 0 (a match)\n"
	harnessGnuGrepFooterBytes  = len(harnessGnuGrepStopPrefix) + len(harnessRgStopSuffix) +
		max(len(harnessRgNoMatch), len(harnessGnuGrepQuietSuccess)) +
		max(len(harnessRgOutputLimit), len(harnessRgReadLimit), len(harnessRgDirEntryLimit),
			len(harnessRgListedEntryLimit), len(harnessRgDepthLimit), len(harnessRgIgnoreLimit))
)

// Parses a GNU-only envelope and shares the workspace's traversal, file, and result limits.
func harnessExecuteGnuGrep(ctx context.Context, input []byte, settings *HarnessSettings, search harnessRgSettings, gnu rgGnuSettings) (*HarnessToolResult, error) {
	return (&harnessRgTool{settings: settings, search: search}).grep(ctx, input, gnu)
}

// The alias uses GNU parsing, matching and printing and the shared ref reader.
func (self *harnessRgTool) grep(ctx context.Context, input []byte, gnu rgGnuSettings) (*HarnessToolResult, error) {
	settings, search := self.settings, self.search
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limits := defaultRgArgsSettings()
	argv, err := harnessRgArgs(input, limits)
	if err != nil {
		return nil, fmt.Errorf("grep: invalid argv envelope: %w", err)
	}
	if settings.OutputByteCount <= harnessGnuGrepFooterBytes {
		return nil, errHarnessDesignTooLarge
	}
	output := &harnessRgOutput{remaining: settings.OutputByteCount - harnessGnuGrepFooterBytes, apart: self.apart}
	args, err := rgParseGnuArgs(argv, limits)
	if err != nil {
		return harnessGnuGrepFailure(ctx, output, err)
	}
	if args.Recursion == rgGnuDereferenceRecursive && !rgWalkWorkspaceLinksSupported {
		return harnessGnuGrepFailure(ctx, output, errors.New("grep: -R requires rooted symbolic-link resolution"))
	}
	if search.readByteCount <= 0 || settings.GrepFileByteCount <= 0 {
		return nil, errors.New("grep needs positive workspace read byte limits")
	}
	if gnu.MaxFilePatternCount <= 0 || gnu.MaxIntervalCount <= 0 || gnu.MaxClassNameByteCount <= 1 || gnu.MinFillByteCount <= 0 {
		return nil, errors.New("grep needs positive GNU grep limits")
	}
	var access *RgAccess
	if self.access != nil || self.harness != nil && self.harness.network != nil {
		for _, name := range args.Paths {
			if isEvsPlaceText(name) {
				ctx, access, err = self.boundAccess(ctx)
				if err != nil {
					return nil, err
				}
				search.readByteCount, err = access.readBudget(&rgArgs{})
				if err != nil {
					return nil, err
				}
				if args.Paths, err = access.expand(args.Paths); err != nil {
					return nil, err
				}
				break
			}
		}
	}
	if self.access != nil && access == nil && 0 < len(args.Paths) {
		return nil, errHarnessDesignNotAllowed
	}
	readRemaining := search.readByteCount
	if requested := args.MaxReadByteCount; requested != 0 {
		if requested > math.MaxInt64 || (requested-1)/4 >= uint64(search.readByteCount) {
			return harnessGnuGrepFailure(ctx, output, errors.New("grep: --ur-max-read exceeds four times the workspace read allowance"))
		}
		readRemaining = int64(requested)
	}
	workspace, err := self.callWorkspace(ctx)
	if err != nil {
		return nil, err
	}
	fileLimit := settings.GrepFileByteCount
	if workspace != nil {
		fileLimit = min(fileLimit, workspace.CapByteCount())
	}
	patternArgs := *args
	if access != nil {
		// The shared resolver accepts local pattern files. The plan holds the
		// original operands to their authority before any result can escape.
		patternArgs.IncludeUntrusted = false
		patternArgs.Paths = nil
		for _, name := range args.Paths {
			if isEvsPlaceText(name) {
				if _, _, err := access.operand(name); err != nil {
					return nil, err
				}
				patternArgs.Paths = append(patternArgs.Paths, ".")
			} else {
				patternArgs.Paths = append(patternArgs.Paths, name)
			}
		}
	}
	patterns, err := harnessResolveGrepPatterns(ctx, self.callWorkspace, &patternArgs, search.walk, gnu, fileLimit, &readRemaining)
	if err != nil {
		if errors.Is(err, errHarnessGrepAggregateReadLimit) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if workspace != nil {
				if err := workspace.usable(); err != nil {
					return nil, err
				}
			}
			output.stop = harnessRgReadLimit
			return harnessGnuGrepResult(output, 1, args.Quiet), nil
		}
		return harnessGnuGrepFailure(ctx, output, err)
	}
	if rgGnuSkipOperands(args, patterns) {
		return harnessGnuGrepResult(output, 1, args.Quiet), nil
	}
	compiled, err := rgCompileGnuPatterns(ctx, patterns, rgGnuPatternOptions{
		Mode: args.PatternMode, IgnoreCase: args.Case == rgArgsCaseInsensitive, WholeWord: args.WordRegexp, WholeLine: args.WholeLine,
	}, defaultRgPatternSettings(), gnu)
	if err != nil {
		return harnessGnuGrepFailure(ctx, output, err)
	}
	filter, err := harnessGnuGrepFilter(ctx, args.PathFilters, gnu)
	if err != nil {
		return harnessGnuGrepFailure(ctx, output, err)
	}
	indexQuery := func() (*SearchQuery, error) {
		normalizer, err := indexNewNormalizer(indexLinkedTables())
		if err != nil {
			return nil, err
		}
		return rgIndexQuery(normalizer, &rgCompiledPatterns{expression: compiled.expression, program: compiled, invertMatch: args.InvertMatch})
	}
	root := func(ctx context.Context, options rgWalkOptions) (rgWalkDirectory, error) {
		return rgSparseRoot(ctx, self.sparseHost(ctx, workspace), search.sparse, indexQuery, func(ctx context.Context) (rgWalkDirectory, error) {
			return rgWalkWorkspaceRoot(ctx, workspace, options, search.walk, 0 < len(args.Paths))
		})
	}
	var plan *rgWalkPlan
	if access != nil {
		query, err := indexQuery()
		if err != nil {
			return nil, err
		}
		plan = &rgWalkPlan{}
		defer plan.close()
		if _, err = self.bindRoots(ctx, plan, access, rgWalkOptions{}, &args.rgArgs, query, output); err != nil {
			return nil, err
		}
	}
	nearTool, nearArgs := *self, args.rgArgs
	// -s asks for no messages either
	nearTool.nearAccess, nearArgs.Quiet = access, args.Quiet || args.NoMessages
	hasBar := args.PatternMode == rgGnuBasic && slices.ContainsFunc(patterns, func(pattern string) bool { return strings.Contains(strings.ReplaceAll(pattern, `\|`, ""), "|") })
	near := nearTool.nearOf(ctx, patterns, args.PatternMode == rgGnuFixed, hasBar, &nearArgs, plan)
	numbers := nearTool.numbersOf(patterns, args.PatternMode == rgGnuFixed, &nearArgs)
	pipe := &output.harnessRgPipeOutput
	printer := newRgPrintGnuOutput(ctx, args, patterns, compiled, harnessGnuGrepContextRequested(argv), gnu,
		func(text []byte) ([]byte, error) { return self.redact(ctx, text) },
		func(record rgPrintGnuRecord) rgPrintLineDecision {
			count := record.byteCount()
			if !output.fits(count) {
				return rgPrintLineReject
			}
			count += harnessRgReplacementBytes(record.filename, utf8.DecodeRuneInString)
			count += harnessRgReplacementBytes(record.content, utf8.DecodeRune)
			if !output.take(count) {
				return rgPrintLineReject
			}
			output.keepLine(record.content, record.read, record.shown)
			if record.Kind == rgPrintGnuMatch {
				numbers.found(string(record.content))
			}
			pipe.stdout = record.appendTo(pipe.stdout)
			if output.stop != "" {
				return rgPrintLineAcceptAndStop
			}
			return rgPrintLineAccept
		})
	err = harnessGnuGrepWalk(ctx, root, args, search.walk, fileLimit, readRemaining, filter, printer, output, plan, &pipe, near)
	if err != nil {
		return nil, err
	}
	if printer.exitCode(output.failed) == 1 {
		nearTool.sayNear(ctx, near, output)
	}
	nearTool.sayNumbers(numbers, argv, output)
	if plan != nil {
		if err := plan.usable(ctx); err != nil {
			return nil, err
		}
		output.refNotices(*plan)
	}
	result := harnessGnuGrepResult(output, printer.exitCode(output.failed), args.Quiet)
	if access != nil {
		if err := self.withheld(ctx, access, result.Text+result.diagnostics+result.near, output); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// The files beside those of /evs: a terminal's directory, or the run's workspace. An external caller has none, since
// it may name only those.
func (self *harnessRgTool) callWorkspace(ctx context.Context) (*harnessWorkspace, error) {
	if self.local != nil || self.access != nil {
		return self.local, nil
	}
	return harnessCallWorkspace(ctx)
}

// Keeps invocation errors distinct from context and workspace revocation, which withhold the result.
func harnessGnuGrepFailure(ctx context.Context, output *harnessRgOutput, err error) (*HarnessToolResult, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, ErrHarnessWorkspaceRemoved) {
		return nil, err
	}
	message := err.Error()
	if !strings.HasPrefix(message, "grep: ") {
		message = "grep: " + message
	}
	output.diagnostic(true, message, "\n")
	status := 2
	var directoryValue *rgGnuDirectoryValueError
	if errors.As(err, &directoryValue) {
		status = 1
	}
	return harnessGnuGrepResult(output, status, false), nil
}

// Looks for an explicit zero context flag on already validated words. Value words are skipped
// under the same GNU option table, including the optional argument to --color.
func harnessGnuGrepContextRequested(argv []string) bool {
	for index := 0; index < len(argv); index++ {
		word := argv[index]
		switch {
		case word == "--":
			return false
		case strings.HasPrefix(word, "--"):
			name, _, attached := strings.Cut(word, "=")
			flag, _ := rgGnuResolveLongFlag(name)
			switch rgGnuFlagAction(flag) {
			case "-A", "-B", "-C":
				return true
			case "--color":
				continue
			}
			if flag.value != "" && !attached {
				index++
			}
		case len(word) > 1 && word[0] == '-':
			for offset := 1; offset < len(word); offset++ {
				name := "-" + word[offset:offset+1]
				switch name {
				case "-A", "-B", "-C":
					return true
				}
				if rgGnuArgsFlagByName[name].value != "" {
					if offset+1 == len(word) {
						index++
					}
					break
				}
			}
		}
	}
	return false
}

// Charges raw bytes inside each authorized file lease. Pattern files have already spent from readRemaining.
// Effective -L -m0 checks an open through the same lease without admitting a file body. root opens the workspace for a
// walk with no plan of its own.
func harnessGnuGrepWalk(ctx context.Context, root func(context.Context, rgWalkOptions) (rgWalkDirectory, error), args *rgGnuArgs, walk rgWalkSettings,
	fileLimit int64, readRemaining int64, cliFilter func(rgWalkCandidate) bool, printer *rgPrintGnuOutput, output *harnessRgOutput, plan *rgWalkPlan, pipe **harnessRgPipeOutput, near *harnessRgNear,
) error {
	namesOnly := args.MaxCount != nil && *args.MaxCount == 0
	if !namesOnly && readRemaining == 0 {
		output.stop = harnessRgReadLimit
		return nil
	}
	skipDirectories := args.Recursion == rgGnuSkipDirectories
	filesOnly := skipDirectories || args.Recursion == rgGnuFilesOnly
	probeDirectories := rgWalkWorkspaceDirectoryProbeSupported && filesOnly
	summarizeDirectory := probeDirectories && !skipDirectories && (args.Mode == rgArgsModeCount || args.Mode == rgArgsModeFilesWithoutMatch)
	var excludedTerminalDirectory string
	var terminal error
	visitIssue := func(issue rgWalkIssue) bool {
		excluded := excludedTerminalDirectory != "" && issue.Path == excludedTerminalDirectory
		excludedTerminalDirectory = ""
		isDirectory := errors.Is(issue.Err, errRgWalkIsDirectory)
		if isDirectory && (skipDirectories || excluded) {
			return output.stop == ""
		}
		if summarizeDirectory && isDirectory {
			// The typed issue follows a successful no-body open. GNU counts or lists
			// that directory with zero selections and still reports the path error.
			_, terminal = printer.printFile(nil, rgPrintLineOptions{Path: issue.Path, PrefixPath: len(args.Paths) > 1})
			if terminal != nil {
				return false
			}
		}
		return harnessGnuGrepWalkIssue(output, args.NoMessages, issue)
	}
	visitedUnfetched := func(file rgWalkFile) *rgSparseFile {
		if sparse := rgSparseSearchOf(plan.roots[file.source]); sparse != nil {
			return sparse.visited(ctx, file)
		}
		return nil
	}
	visit := func(file rgWalkFile) bool {
		if !printer.continuing() {
			return false
		}
		var content []byte
		var err error
		limit := min(fileLimit, readRemaining)
		*pipe = &output.harnessRgPipeOutput
		var directory *rgEvsDirectory
		if plan != nil {
			directory, _ = plan.roots[file.source].(*rgEvsDirectory)
		}
		if directory != nil {
			if args.Mode != rgArgsModeFilesWithoutMatch && args.Mode != rgArgsModeCount {
				if _, skipped := directory.ref.candidates.excludes(ctx, file.Path, false); skipped {
					near.rules(directory, file)
					return true
				}
			}
			read, readErr := file.readCounted(readRemaining)
			if !read.cached {
				readRemaining -= read.byteCount
			}
			if errors.Is(readErr, errRgWalkWithheld) {
				return output.afterRead(readRemaining)
			}
			if errors.Is(readErr, errRgWalkReadLimit) {
				output.stop = harnessRgReadLimit
				return false
			}
			if readErr != nil {
				terminal = readErr
				return false
			}
			if directory.ref.names[file.Path].untrusted {
				*pipe = &output.untrusted
			}
			if !namesOnly {
				content = read.content
			}
		} else if namesOnly {
			err = file.probe()
		} else if unfetched := visitedUnfetched(file); unfetched != nil && unfetched.ruledOut {
			// no line of it is selected, which a count and a list of the files without a match still say
			if args.Mode != rgArgsModeFilesWithoutMatch && args.Mode != rgArgsModeCount {
				return true
			}
		} else {
			content, err = file.read(limit)
			readRemaining -= int64(len(content))
		}
		switch {
		case ctx.Err() != nil:
			terminal = ctx.Err()
			return false
		case errors.Is(err, ErrHarnessWorkspaceRemoved):
			terminal = err
			return false
		case !namesOnly && errors.Is(err, errRgWalkReadLimit) && limit < fileLimit:
			output.stop = harnessRgReadLimit
			return false
		case errors.Is(err, errRgWalkWithheld):
			// counted, and said once the search ends (rg_sparse.go)
			return output.afterRead(readRemaining)
		case err != nil:
			return visitIssue(rgWalkIssue{Path: file.DisplayPath, Err: err}) && (namesOnly || output.afterRead(readRemaining))
		}
		_, terminal = printer.printFile(content, rgPrintLineOptions{Path: file.DisplayPath, PrefixPath: file.PrefixPath})
		if terminal != nil || !printer.continuing() {
			return false
		}
		if printer.counts.Matched {
			near = nil
		} else if *pipe != &output.untrusted {
			near.read(file.DisplayPath, content)
		}
		return namesOnly || output.afterRead(readRemaining)
	}
	options := rgWalkOptions{
		Hidden: args.Hidden, FilesOnly: filesOnly, Filter: cliFilter, ClassifyNotDirectory: true,
		ProbeDirectoryOperands: probeDirectories,
	}
	if rgWalkWorkspaceDirectoryProbeSupported && !filesOnly && cliFilter != nil {
		for _, filter := range args.PathFilters {
			if filter.Kind == rgGnuExcludeDirectory {
				options.ProbeExcludedDirectoryOperands = true
				break
			}
		}
	}
	if probeDirectories && cliFilter != nil {
		options.Filter = func(candidate rgWalkCandidate) bool {
			admitted := cliFilter(candidate)
			if !admitted && candidate.Explicit && candidate.IsDirectory {
				// For an already-authorized terminal directory, GNU reports open
				// failures even if a CLI exclusion suppresses a successful open.
				excludedTerminalDirectory = candidate.DisplayPath
				return true
			}
			return admitted
		}
	}
	if rgWalkWorkspaceLinksSupported {
		options.LinkMode = rgWalkLinksExplicit
		if args.Recursion == rgGnuDereferenceRecursive {
			options.LinkMode = rgWalkLinksAll
		}
	}
	if plan == nil {
		held, err := root(ctx, options)
		if err != nil {
			return err
		}
		plan = &rgWalkPlan{roots: []rgWalkDirectory{held}}
		defer plan.close()
		for _, name := range args.Paths {
			plan.operands = append(plan.operands, rgWalkWorkspaceOperand(name))
		}
	} else {
		// Remote names never follow links and never probe local descriptors.
		options.LinkMode = rgWalkLinksNone
		options.ProbeDirectoryOperands = false
		options.ProbeExcludedDirectoryOperands = false
	}
	plan.readySparse(options, walk)
	result, err := plan.walk(ctx, options, walk, visit, visitIssue)
	if err != nil {
		return err
	}
	if terminal != nil {
		return terminal
	}
	output.sparseNotices(*plan)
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
	return nil
}

// Writes diagnostics in traversal order. -s suppresses suppressible path messages but keeps their error status.
func harnessGnuGrepWalkIssue(output *harnessRgOutput, noMessages bool, issue rgWalkIssue) bool {
	if issue.Ignore != nil {
		rule := issue.Ignore
		file := rgWalkChildPath(issue.Path, rule.File)
		line := ""
		if rule.Line > 0 {
			line = fmt.Sprintf(":%d", rule.Line)
		}
		return output.diagnostic(false, "grep: ", file, line, ": ", rule.Message, "\n")
	}
	if errors.Is(issue.Err, errRgWalkDirectoryCycle) {
		if noMessages {
			return output.stop == ""
		}
		return output.diagnostic(false, "grep: ", issue.Path, ": warning: recursive directory loop\n")
	}
	output.failed = true
	if noMessages {
		return output.stop == ""
	}
	message := issue.Err.Error()
	switch {
	case errors.Is(issue.Err, errRgWalkIsDirectory):
		message = "Is a directory"
	case errors.Is(issue.Err, errRgWalkNotDirectory):
		message = "Not a directory"
	case errors.Is(issue.Err, errRgWalkLinkLoop):
		message = "Too many levels of symbolic links"
	case errors.Is(issue.Err, fs.ErrNotExist):
		message = "No such file or directory"
	case errors.Is(issue.Err, fs.ErrPermission):
		message = "Permission denied"
	case errors.Is(issue.Err, errRgWalkReadLimit):
		message = "file byte limit reached"
	case errors.Is(issue.Err, errRgWalkIrregular):
		message = "expected a regular file or directory"
	}
	if issue.Path == "" {
		return output.diagnostic(true, "grep: ", message, "\n")
	}
	return output.diagnostic(true, "grep: ", issue.Path, ": ", message, "\n")
}

// Delivers GNU stdout, then diagnostics and the Harness's bounded result trailer. A terminal's
// diagnostics are answered apart, as rg's are.
func harnessGnuGrepResult(output *harnessRgOutput, status int, quiet bool) *HarnessToolResult {
	fenced := func(foreign string) string {
		if foreign == "" {
			return ""
		}
		return harnessUntrustedFence("evs", foreign) + "\n"
	}
	foreign := string(output.untrusted.stdout) + string(output.untrusted.stderr)
	text, diagnostics := string(output.stdout)+string(output.stderr)+fenced(foreign), ""
	if output.apart {
		text = string(output.stdout) + fenced(string(output.untrusted.stdout))
		diagnostics = string(output.stderr) + fenced(string(output.untrusted.stderr))
	}
	own := output.own
	if output.stop != "" {
		stop := harnessGnuGrepStopPrefix + output.stop + harnessRgStopSuffix
		text, own = text+stop, append(own, stop)
	}
	matched := quiet && status == 0
	if matched && !output.apart {
		text += harnessGnuGrepQuietSuccess
	}
	result := harnessRgResult(text, status, output.stop)
	if matched && output.apart {
		// says in its details that the text's last line is the status and no match
		result = harnessRgQuietResult(text, output.stop)
	}
	result.diagnostics, result.own = diagnostics, own
	if foreign != "" {
		result.Trust = HarnessToolUntrusted
	}
	if status == 1 && output.failed && !output.apart {
		result.Text = strings.TrimSuffix(result.Text, harnessRgNoMatch) + "exit 1\n"
	}
	output.addNear(result)
	return result
}

// One bounded C-locale file or directory rule. Wildcards use GNU's suffix boundary at repeated slashes.
type harnessGnuGrepPathRule struct {
	kind     rgGnuPathFilterKind
	program  *rgPatternProgram
	wildcard bool
}

// Compiles the ordered GNU rules under one shared syntax and instruction allowance.
func harnessGnuGrepFilter(ctx context.Context, filters []rgGnuPathFilter, gnu rgGnuSettings) (func(rgWalkCandidate) bool, error) {
	if len(filters) == 0 {
		return nil, nil
	}
	build := &rgPatternBuild{ctx: ctx, settings: defaultRgPatternSettings()}
	remaining := build.settings.MaxInstructionCount
	var fileRules, directoryRules []harnessGnuGrepPathRule
	var largest *rgPatternProgram
	for _, filter := range filters {
		glob := filter.Glob
		if filter.Kind == rgGnuExcludeDirectory {
			glob = strings.TrimRight(glob, "/")
			if glob == "" && filter.Glob != "" {
				glob = "/"
			}
		}
		program, wildcard, err := harnessCompileGnuPathGlob(build, glob, remaining, gnu)
		if err != nil {
			return nil, err
		}
		remaining -= len(program.instructions)
		if largest == nil || len(largest.instructions) < len(program.instructions) {
			largest = program
		}
		rule := harnessGnuGrepPathRule{kind: filter.Kind, program: program, wildcard: wildcard}
		if filter.Kind == rgGnuExcludeDirectory {
			directoryRules = append(directoryRules, rule)
		} else {
			fileRules = append(fileRules, rule)
		}
	}

	// The walk invokes its metadata filter serially. One bounded set of queues serves every rule.
	machine := newRgPatternMachine(largest)
	return func(candidate rgWalkCandidate) bool {
		name := candidate.Name
		if candidate.Explicit {
			name = candidate.DisplayPath
		}
		rules := fileRules
		if candidate.IsDirectory {
			rules = directoryRules
		}
		nameBytes := []byte(name)
		for index := len(rules) - 1; 0 <= index; index-- {
			rule := rules[index]
			machine.program = rule.program
			if harnessGnuPathGlobMatches(ctx, machine, nameBytes, candidate.Explicit, rule.wildcard) {
				return rule.kind == rgGnuIncludeFile
			}
		}
		// With no matching rule, exclude by default only if the first file rule was an include.
		return len(rules) == 0 || rules[0].kind != rgGnuIncludeFile
	}, nil
}

// Lowers byte-oriented fnmatch tokens onto the shared regular-expression instructions.
// Unlike gitignore, GNU file globs have no special double-star or brace operators.
func harnessCompileGnuPathGlob(build *rgPatternBuild, glob string, instructionLimit int, gnu rgGnuSettings) (*rgPatternProgram, bool, error) {
	wildcard := false
	suffixes := make(map[int]*syntax.Regexp)
	var compile func(int, int) (*syntax.Regexp, error)
	compile = func(offset int, depth int) (*syntax.Regexp, error) {
		if tail := suffixes[offset]; tail != nil {
			return tail, nil
		}
		parser := &rgGnuPatternParser{rgPatternParser: rgPatternParser{build: build, text: glob, pos: offset, allowLf: true}, gnu: gnu}
		var parts []*syntax.Regexp
		for parser.pos < len(glob) {
			if err := parser.step(depth); err != nil {
				return nil, err
			}
			start := parser.pos
			value := glob[start]
			parser.pos++
			var node *syntax.Regexp
			switch value {
			case '*', '?':
				wildcard = true
				node = parser.classNode([]rgRuneRange{{lo: 0, hi: 0xff}})
				if value == '*' {
					for parser.pos < len(glob) && glob[parser.pos] == '*' {
						parser.pos++
					}
					node = &syntax.Regexp{Op: syntax.OpStar, Sub: []*syntax.Regexp{node}}
				}
			case '[':
				wildcard = true
				exits, err := harnessGnuPathGlobBracket(parser, depth)
				if err != nil {
					return nil, err
				}
				switch {
				case len(exits) == 0:
					node = &syntax.Regexp{Op: syntax.OpNoMatch}
					parser.pos = len(glob)
				case len(exits) == 1:
					node = parser.classNode(rgNormalizeRanges(exits[0].ranges))
					parser.pos = exits[0].end
				default:
					alternatives := make([]*syntax.Regexp, 0, len(exits))
					for _, exit := range exits {
						tail, err := compile(exit.end, depth+1)
						if err != nil {
							return nil, err
						}
						alternatives = append(alternatives, rgJoinPattern(syntax.OpConcat, []*syntax.Regexp{
							parser.classNode(rgNormalizeRanges(exit.ranges)), tail,
						}))
					}
					node = rgJoinPattern(syntax.OpAlternate, alternatives)
					parser.pos = len(glob)
				}
			case '\\':
				if parser.pos < len(glob) {
					value = glob[parser.pos]
					parser.pos++
				} else if wildcard {
					node = &syntax.Regexp{Op: syntax.OpNoMatch}
				}
			}
			if node == nil {
				var err error
				node, err = parser.byteLiteral(value, start)
				if err != nil {
					return nil, err
				}
			}
			parts = append(parts, node)
		}
		expression := rgJoinPattern(syntax.OpConcat, parts)
		suffixes[offset] = expression
		return expression, nil
	}
	expression, err := compile(0, 0)
	if err != nil {
		return nil, false, err
	}
	// Shared suffixes can expand into many paths. Bound that expansion before
	// the depth check visits every occurrence of a suffix.
	if !rgPatternExpansionFits(build.ctx, expression, instructionLimit) {
		if err := build.ctx.Err(); err != nil {
			return nil, false, err
		}
		return nil, false, errors.New("grep: path filters exceed the instruction limit")
	}
	if err := rgCheckPatternDepth(build.ctx, expression, 0, build.settings.MaxNestingDepth); err != nil {
		return nil, false, err
	}
	program, err := syntax.Compile(expression.Simplify())
	if err != nil {
		return nil, false, err
	}
	executable, err := rgBuildPatternProgram(build.ctx, program, build.annotations, instructionLimit)
	return executable, wildcard, err
}

// Bytes accepted by one bracket expression that resume at the same glob byte offset.
type harnessGnuPathGlobBracketExit struct {
	end    int
	ranges []rgRuneRange
}

// Reads a fnmatch class in member order. Once a byte matches, GNU skips the rest of the class
// structurally. That can preserve earlier matches through an unknown class name and can close
// at a different bracket when the unmatched path consumes a raw range endpoint.
func harnessGnuPathGlobBracket(parser *rgGnuPatternParser, depth int) ([]harnessGnuPathGlobBracketExit, error) {
	text := parser.text
	literalEnd := parser.pos
	negated := parser.pos < len(text) && (text[parser.pos] == '!' || text[parser.pos] == '^')
	if negated {
		parser.pos++
	}
	first := parser.pos
	unmatched := parser.domain()
	var exits []harnessGnuPathGlobBracketExit
	skipEnds := make(map[int]int)
	for parser.pos < len(text) {
		if text[parser.pos] == ']' && parser.pos != first {
			parser.pos++
			if negated && len(unmatched) != 0 {
				exits = append(exits, harnessGnuPathGlobBracketExit{end: parser.pos, ranges: unmatched})
			}
			return exits, nil
		}
		item, err := harnessGnuPathGlobMember(parser, depth, false)
		if err != nil {
			var invalid *rgPatternError
			if errors.As(err, &invalid) && invalid.Kind == rgPatternSyntaxError {
				return exits, nil
			}
			return nil, err
		}
		ranges := item.ranges
		if item.isLiteral {
			high := item.literal
			if parser.pos < len(text) && text[parser.pos] == '-' && parser.pos+1 == len(text) {
				// The unmatched scan needs a range endpoint here. Earlier accepted
				// bytes already took their own skip path.
				return exits, nil
			}
			if parser.pos+1 < len(text) && text[parser.pos] == '-' && text[parser.pos+1] != ']' {
				parser.pos++
				end, err := harnessGnuPathGlobMember(parser, depth, true)
				if err != nil {
					var invalid *rgPatternError
					if errors.As(err, &invalid) && invalid.Kind == rgPatternSyntaxError {
						return exits, nil
					}
					return nil, err
				}
				if !end.isLiteral {
					continue
				}
				high = end.literal
			}
			if item.literal <= high {
				ranges = []rgRuneRange{{lo: item.literal, hi: high}}
			}
		}
		if len(ranges) == 0 {
			continue
		}
		ranges = rgNormalizeRanges(ranges)
		accepted := rgIntersectRanges(unmatched, ranges)
		if len(accepted) == 0 {
			continue
		}
		unmatched = rgSubtractRanges(unmatched, ranges)
		if !negated {
			end, err := harnessGnuPathGlobSkipClass(parser, depth, skipEnds)
			if err != nil {
				return nil, err
			}
			if end >= 0 {
				index := 0
				for index < len(exits) && exits[index].end != end {
					index++
				}
				if index == len(exits) {
					exits = append(exits, harnessGnuPathGlobBracketExit{end: end})
				}
				exits[index].ranges = append(exits[index].ranges, accepted...)
			}
		}
		if len(unmatched) == 0 {
			return exits, nil
		}
	}
	// Only a still-unmatched opening bracket reaches the literal fallback.
	// A byte that matched a member already took the structural skip path.
	if rgRangesContain(unmatched, '[') {
		exits = append(exits, harnessGnuPathGlobBracketExit{
			end: literalEnd, ranges: []rgRuneRange{{lo: '[', hi: '['}},
		})
	}
	return exits, nil
}

// Lexes a possible POSIX class from its opening bracket. A non-name byte leaves
// the bracket literal. A complete name is classified separately by the matcher.
func harnessGnuPathGlobClassEnd(text string, start, nameByteLimit int) (end int, tooLong bool) {
	for count := 0; count < nameByteLimit; count++ {
		position := start + 2 + count
		if position >= len(text) {
			return 0, false
		}
		if text[position] == ':' && position+1 < len(text) && text[position+1] == ']' {
			return position + 2, false
		}
		if text[position] < 'a' || text[position] >= 'z' {
			return 0, false
		}
	}
	return 0, true
}

// Skips the rest of a class after a match. Named classes need only be structurally valid
// here. The cache shares the scan across earlier accepting members.
func harnessGnuPathGlobSkipClass(parser *rgGnuPatternParser, depth int, ends map[int]int) (int, error) {
	text := parser.text
	var visited []int
	end := -1
scan:
	for position := parser.pos; position < len(text); position++ {
		if cached, ok := ends[position]; ok {
			end = cached
			break
		}
		if err := parser.step(depth); err != nil {
			return 0, err
		}
		visited = append(visited, position)
		switch text[position] {
		case ']':
			end = position + 1
			break scan
		case '\\':
			position++
		case '[':
			if position+1 >= len(text) {
				continue
			}
			switch text[position+1] {
			case ':':
				// The matched path counts the closing colon against its limit as well.
				classEnd, tooLong := harnessGnuPathGlobClassEnd(text, position, parser.gnu.MaxClassNameByteCount-1)
				if tooLong {
					break scan
				}
				if classEnd != 0 {
					position = classEnd - 1
				}
			case '=':
				if position+4 >= len(text) || text[position+3] != '=' || text[position+4] != ']' {
					break scan
				}
				position += 4
			case '.':
				closeMarker := position + 2
				for closeMarker+1 < len(text) && (text[closeMarker] != '.' || text[closeMarker+1] != ']') {
					if err := parser.step(depth); err != nil {
						return 0, err
					}
					closeMarker++
				}
				if closeMarker+1 >= len(text) {
					break scan
				}
				position = closeMarker + 1
			}
		}
	}
	for _, position := range visited {
		ends[position] = end
	}
	return end, nil
}

// The pinned gnulib build recognizes POSIX names as standalone members. Its main
// scan reads dot and equivalence markup, and range endpoints, as raw or quoted bytes.
func harnessGnuPathGlobMember(parser *rgGnuPatternParser, depth int, rangeEnd bool) (rgPatternAtomValue, error) {
	text, start := parser.text, parser.pos
	if !rangeEnd && strings.HasPrefix(text[start:], "[:") {
		end, tooLong := harnessGnuPathGlobClassEnd(text, start, parser.gnu.MaxClassNameByteCount)
		if tooLong {
			return rgPatternAtomValue{}, parser.failure(rgPatternSyntaxError, start, "glob character class name is too long")
		}
		if end != 0 {
			// Membership uses the shared portable POSIX name table.
			return parser.bracketItem(depth)
		}
	}
	if err := parser.step(depth); err != nil {
		return rgPatternAtomValue{}, err
	}
	if err := parser.chargeRanges(1); err != nil {
		return rgPatternAtomValue{}, err
	}
	if text[start] == '\\' {
		start++
		if start == len(text) {
			return rgPatternAtomValue{}, parser.failure(rgPatternSyntaxError, start-1, "unfinished glob escape")
		}
	}
	parser.pos = start + 1
	return rgPatternAtomValue{isLiteral: true, literal: rune(text[start])}, nil
}

// Runs the same byte instructions with start positions allowed only at the whole name or a GNU suffix.
// The whole-name discovery case uses the leaf name supplied by the walker.
func harnessGnuPathGlobMatches(ctx context.Context, machine *rgPatternMachine, name []byte, explicit, wildcard bool) bool {
	if machine.program.start == 0 {
		return false
	}
	run, next := &machine.first, &machine.second
	run.dense, next.dense = run.dense[:0], next.dense[:0]
	for position := 0; position <= len(name); position++ {
		if ctx.Err() != nil {
			return false
		}
		if position == 0 || (explicit && name[position-1] == '/' &&
			(!wildcard || position == len(name) || name[position] != '/')) {
			machine.add(run, rgPatternThread{pc: machine.program.start}, name, position)
		}
		for _, thread := range run.dense {
			instruction := machine.program.instructions[thread.pc]
			switch instruction.op {
			case rgPatternAccept:
				if position == len(name) {
					return true
				}
			case rgPatternByte:
				if position < len(name) && instruction.byteRange.lo <= name[position] && name[position] <= instruction.byteRange.hi {
					thread.pc = instruction.out
					machine.add(next, thread, name, position+1)
				}
			}
		}
		if !explicit && len(next.dense) == 0 {
			return false
		}
		run.dense = run.dense[:0]
		run, next = next, run
	}
	return false
}
