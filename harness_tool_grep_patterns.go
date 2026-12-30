//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// Resolves GNU grep pattern operands in the authorized local workspace (DESIGN-COMPUTE §32.4).
// A pattern file uses the same rooted byte reader and per-call allowance as a searched file.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

var (
	// The shared allowance is distinct from a per-file refusal or a compiler input limit.
	errHarnessGrepAggregateReadLimit = fmt.Errorf("workspace read limit reached: %w", errRgWalkReadLimit)
	errHarnessGrepPatternByteLimit   = fmt.Errorf("expanded patterns exceed the argument limits: %w", errRgWalkReadLimit)
)

// Resolves the ordered -e and -f operands. The caller supplies the remaining raw byte allowance
// after applying device and request limits and passes the remainder on to the search.
// gnu.MaxFilePatternCount counts lines across all -f operands in a call.
func harnessResolveGrepPatterns(ctx context.Context, callWorkspace func(context.Context) (*harnessWorkspace, error), args *rgGnuArgs, walk rgWalkSettings, gnu rgGnuSettings, fileByteLimit int64, remainingReadByteCount *int64) ([]string, error) {
	if remainingReadByteCount == nil || *remainingReadByteCount < 0 || fileByteLimit < 0 || walk.MaxDirectoryDepth < 0 {
		return nil, errors.New("grep: invalid workspace read limits")
	}
	if len(args.Paths) == 0 {
		return nil, errors.New("grep: provide a path to search")
	}
	if args.IncludeUntrusted {
		return nil, errors.New("grep: untrusted inclusion requires an authorized EVS search")
	}
	for _, name := range args.Paths {
		if _, err := harnessGrepWorkspacePath(name); err != nil {
			return nil, err
		}
	}

	// Hold every file operand to its workspace form before opening any file body.
	patternPaths := make([]string, len(args.PatternSources))
	for index, source := range args.PatternSources {
		if source.Kind == rgGnuPatternText {
			continue
		}
		if source.Kind != rgGnuPatternFile {
			return nil, errors.New("grep: invalid pattern source")
		}
		held, err := harnessGrepWorkspacePath(source.Value)
		if err != nil {
			return nil, err
		}
		displayPath := strings.ReplaceAll(source.Value, "\\", "/")
		if held == "." || strings.HasSuffix(displayPath, "/") || strings.HasSuffix(displayPath, "/.") {
			return nil, fmt.Errorf("grep: pattern file %q: %w", source.Value, errRgWalkIrregular)
		}
		if strings.Count(held, "/") > walk.MaxDirectoryDepth {
			return nil, fmt.Errorf("grep: pattern file %q exceeds the workspace depth limit", source.Value)
		}
		patternPaths[index] = held
	}

	workspace, err := callWorkspace(ctx)
	if err != nil {
		return nil, err
	}
	usable := func() error { return ctx.Err() }
	var root *rgWalkWorkspaceDirectory
	if workspace != nil {
		root = &rgWalkWorkspaceDirectory{workspace: workspace, root: workspace.root}
		usable = func() error { return root.usable(ctx) }
		fileByteLimit = min(fileByteLimit, workspace.CapByteCount())
	}
	if err := usable(); err != nil {
		return nil, err
	}
	limits := defaultRgArgsSettings()
	patternBytesRemaining := limits.MaxArgByteCount
	patternCountRemaining := limits.MaxArgCount
	filePatternCountRemaining := gnu.MaxFilePatternCount
	var patterns []string
	for index, source := range args.PatternSources {
		text := source.Value
		held := patternPaths[index]
		fromFile := held != ""
		if fromFile {
			if root == nil {
				return nil, fmt.Errorf("grep: pattern file %q can't be read beside a ur:// path; give its patterns with -e", source.Value)
			}
			// One final LF separates file records and does not become a trailing empty pattern.
			patternByteLimit := int64(patternBytesRemaining) + 1
			callByteLimit := *remainingReadByteCount
			limit := min(fileByteLimit, callByteLimit, patternByteLimit)
			content, err := harnessReadGrepPatternFile(ctx, root, held, limit)
			*remainingReadByteCount -= int64(len(content))
			if err != nil {
				if errors.Is(err, errRgWalkReadLimit) {
					switch {
					case callByteLimit < min(fileByteLimit, patternByteLimit):
						err = errHarnessGrepAggregateReadLimit
					case patternByteLimit < fileByteLimit && patternByteLimit <= callByteLimit:
						err = errHarnessGrepPatternByteLimit
					}
				}
				return nil, fmt.Errorf("grep: pattern file %q: %w", source.Value, err)
			}
			if len(content) == 0 {
				continue
			}
			text = string(bytes.TrimSuffix(content, []byte("\n")))
		}

		count := strings.Count(text, "\n") + 1
		if fromFile {
			if count > filePatternCountRemaining {
				return nil, fmt.Errorf("grep: pattern files exceed %d patterns", gnu.MaxFilePatternCount)
			}
			filePatternCountRemaining -= count
		}
		if len(text) > patternBytesRemaining || count > patternCountRemaining {
			return nil, errors.New("grep: expanded patterns exceed the argument limits")
		}
		patternBytesRemaining -= len(text)
		patternCountRemaining -= count
		patterns = append(patterns, text)
	}
	if err := usable(); err != nil {
		return nil, err
	}
	return patterns, nil
}

// Admits only explicit workspace operands. EVS operands require their own version and trust checks.
func harnessGrepWorkspacePath(name string) (string, error) {
	switch {
	case name == "":
		return "", errors.New("grep: provide a workspace path")
	case name == "-":
		return "", errors.New("grep: standard input is unavailable; use ./- for a file named -")
	case strings.HasPrefix(name, "ur://"):
		return "", errors.New("grep: EVS paths require an authorized EVS search")
	default:
		return harnessWorkspacePath(name)
	}
}

// Opens only the components of one explicit pattern file. It uses the authorized reader without
// enumerating a directory, opening any ignore files, or following a symbolic link.
func harnessReadGrepPatternFile(ctx context.Context, directory rgWalkDirectory, held string, limit int64) ([]byte, error) {
	components := strings.Split(held, "/")
	last := len(components) - 1
	for _, component := range components[:last] {
		entry, err := directory.entry(ctx, component)
		if err != nil {
			return nil, err
		}
		if entry.mode.Type() != fs.ModeDir {
			return nil, errRgWalkIrregular
		}
		child, err := directory.openDirectory(ctx, entry)
		if err != nil {
			return nil, err
		}
		defer child.close()
		directory = child
	}
	return directory.readFile(ctx, components[last], limit)
}
