//go:build !ios_extension

// Reduces the bundled rg's M11 summary modes to pipe output and exit status.
// Sources supply paths in traversal order and the completed search decisions.

package sidecar

import (
	"iter"
	"math"
	"strconv"
	"strings"
)

// Stderr holds the diagnostic's exact pipe bytes, including any terminators.
// A failure with empty stderr still affects the exit status.
type rgSummaryDiagnostic struct {
	Stderr  string
	IsError bool
}

// Distinguishes a final decision from an incomplete search and a walk that
// quit on binary data. Explicit binary paths use the scanner's normal outcome.
type rgSummarySearchOutcome uint8

const (
	rgSummarySearchIncomplete rgSummarySearchOutcome = iota
	rgSummarySearchComplete
	rgSummarySearchBinaryQuit
)

// One resolved file or, when Path is empty, a diagnostic. A complete search
// certifies the counts for -c and proves a zero count for --files-without-match.
// A positive selected count alone settles -l, so it can stop at the first hit.
type rgSummaryInput struct {
	Path          string
	SearchOutcome rgSummarySearchOutcome
	// The effective line count for -c. A multiline selection may span physical lines.
	SelectedLineCount uint64
	// The nonoverlapping matches for -co, including the engine's empty matches.
	OccurrenceCount uint64
	Diagnostic      rgSummaryDiagnostic
}

// Each source yields lazily in walker order and stops when its visitor returns
// false. The reducer needs only the eligible paths and diagnostics from listing.
type rgSummarySources struct {
	List   iter.Seq[rgSummaryInput]
	Search iter.Seq[rgSummaryInput]
}

// The count path decision comes from resolved invocation paths. A sole explicit
// file omits its path, while a directory containing one file still prefixes it.
// A nil result cap is unlimited. The caller can reserve room for trusted notices
// and the status line before supplying the combined stdout and stderr cap.
type rgSummaryPrintOptions struct {
	PrefixCountPath    bool
	MaxResultByteCount *uint64
}

// Exhaustion means zero bytes remain and the source has not been advanced
// again. Overflow identifies a complete record that could not fit. The caller
// can use its traversal state to tell whether any work remained at exhaustion.
type rgSummaryCapStop uint8

const (
	rgSummaryCapNone rgSummaryCapStop = iota
	rgSummaryCapExhausted
	rgSummaryCapOverflow
)

// Keeps pipe streams, the observed status and the files actually printed.
// PrintedMatchCount sums the values on emitted count rows. If their sum
// exceeds uint64, the count saturates and PrintedMatchCountOverflow is set.
type rgSummaryResult struct {
	Stdout                    string
	Stderr                    string
	ExitCode                  int
	ResultCapStop             rgSummaryCapStop
	PrintedFileCount          int
	PrintedMatchCount         uint64
	PrintedMatchCountOverflow bool
}

// Formats the Harness status trailer after stdout and stderr.
func (self rgSummaryResult) statusLine() string {
	switch self.ExitCode {
	case 1:
		return "exit 1 (no match)\n"
	case 2:
		return "exit 2\n"
	default:
		return ""
	}
}

// Consumes the selected summary source until it finishes, the result cap is
// full or a complete record would take it over the cap. Exit status follows
// observed decisions even if their output is suppressed or the record is refused.
func rgPrintSummary(args *rgArgs, options rgSummaryPrintOptions, sources rgSummarySources) rgSummaryResult {
	result := rgSummaryResult{ExitCode: 1}
	var inputs iter.Seq[rgSummaryInput]
	switch args.Mode {
	case rgArgsModeFiles:
		inputs = sources.List
	case rgArgsModeFilesWithMatches, rgArgsModeFilesWithoutMatch, rgArgsModeCount:
		if args.MaxCount != nil && *args.MaxCount == 0 {
			return result
		}
		inputs = sources.Search
	}
	if inputs == nil {
		return result
	}

	resultBytesLeft := uint64(math.MaxUint64)
	if options.MaxResultByteCount != nil {
		resultBytesLeft = *options.MaxResultByteCount
	}
	if resultBytesLeft == 0 {
		result.ResultCapStop = rgSummaryCapExhausted
		return result
	}
	takeRecord := func(byteCount uint64) bool {
		if resultBytesLeft < byteCount {
			result.ResultCapStop = rgSummaryCapOverflow
			return false
		}
		resultBytesLeft -= byteCount
		return true
	}

	var stdout, stderr strings.Builder
	failed := false
	for input := range inputs {
		if input.Path == "" {
			diagnostic := input.Diagnostic
			failed = failed || diagnostic.IsError
			if !takeRecord(uint64(len(diagnostic.Stderr))) {
				break
			}
			stderr.WriteString(diagnostic.Stderr)
			if resultBytesLeft == 0 {
				break
			}
			continue
		}

		value := input.Path
		prefixPath := false
		var count uint64
		switch args.Mode {
		case rgArgsModeFilesWithMatches:
			if input.SelectedLineCount == 0 {
				continue
			}
		case rgArgsModeFilesWithoutMatch:
			if input.SearchOutcome == rgSummarySearchBinaryQuit {
				// Ripgrep records success for a walked binary without emitting its path.
				result.ExitCode = 0
				continue
			}
			if input.SearchOutcome != rgSummarySearchComplete || input.SelectedLineCount != 0 {
				continue
			}
		case rgArgsModeCount:
			if input.SearchOutcome != rgSummarySearchComplete {
				continue
			}
			count = input.SelectedLineCount
			// Inverted matching selects whole lines, including when -o is set.
			if args.OnlyMatching && !args.InvertMatch {
				count = input.OccurrenceCount
			}
			if count == 0 && !args.IncludeZero {
				continue
			}
			value = strconv.FormatUint(count, 10)
			prefixPath = options.PrefixCountPath
		}

		if args.Mode != rgArgsModeCount || count != 0 {
			result.ExitCode = 0
		}
		if args.Quiet {
			break
		}
		// a NUL stands for what follows a path, not for what follows a count
		terminator := args.lineTerminator()
		if args.Null && args.Mode != rgArgsModeCount {
			terminator = "\x00"
		}
		recordByteCount := uint64(len(value) + len(terminator))
		if prefixPath {
			recordByteCount += uint64(len(input.Path)) + 1
		}
		if !takeRecord(recordByteCount) {
			break
		}
		if prefixPath {
			stdout.WriteString(input.Path)
			if args.Null {
				stdout.WriteByte(0)
			} else {
				stdout.WriteByte(':')
			}
		}
		stdout.WriteString(value)
		stdout.WriteString(terminator)
		result.PrintedFileCount++
		if math.MaxUint64-result.PrintedMatchCount < count {
			result.PrintedMatchCount = math.MaxUint64
			result.PrintedMatchCountOverflow = true
		} else {
			result.PrintedMatchCount += count
		}
		if resultBytesLeft == 0 {
			break
		}
	}

	if resultBytesLeft == 0 {
		result.ResultCapStop = rgSummaryCapExhausted
	}
	if failed {
		result.ExitCode = 2
	}
	result.Stdout = stdout.String()
	result.Stderr = stderr.String()
	return result
}
