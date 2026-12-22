//go:build !ios_extension

// The ordered ripgrep command-line glob overrides used by workspace discovery.

package sidecar

import (
	"context"
	"slices"
	"strings"
)

// Identifies a literal override's path or basename and whether it only applies to directories.
type rgWalkGlobLiteral struct {
	text          string
	basename      bool
	directoryOnly bool
}

// The last decision from the literal rules and the ordered expressions that can override it.
type rgWalkGlobOverrides struct {
	literals   map[rgWalkGlobLiteral]rgWalkIgnorePattern
	patterns   []rgWalkIgnorePattern
	hasInclude bool
}

// Compiles the shared argument parser's bounded glob operands in their original order.
// Each operand is a single line for glob grammar purposes, even if it contains a newline.
func rgCompileGlobOverrides(ctx context.Context, globs []string) (*rgWalkGlobOverrides, *rgWalkIgnoreIssue, error) {
	return rgCompileGlobOverridesFrom(ctx, globs, len(globs))
}

// The same, where the globs from ignoreCaseFrom on match without regard to case.
func rgCompileGlobOverridesFrom(ctx context.Context, globs []string, ignoreCaseFrom int) (*rgWalkGlobOverrides, *rgWalkIgnoreIssue, error) {
	if len(globs) == 0 {
		return nil, nil, nil
	}
	overrides := &rgWalkGlobOverrides{literals: make(map[rgWalkGlobLiteral]rgWalkIgnorePattern)}
	type overrideKey struct {
		rgWalkIgnorePatternKey
		ignoreCase bool
	}
	patternsByKey := make(map[overrideKey]rgWalkIgnorePattern)
	var build rgWalkGlobBuild
	for index, glob := range globs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		line := rgWalkNormalizeGlobLine(glob)
		if line.original == "" {
			continue
		}
		translated, err := rgWalkTranslateGlob(line.key.glob, false)
		if err != nil {
			return nil, &rgWalkIgnoreIssue{Glob: line.original, Message: err.Error()}, ctx.Err()
		}
		build.add("", translated)
		if build.issue.Message != "" {
			// Later line errors still take precedence over a failed match-set build.
			continue
		}
		pattern := rgWalkIgnorePattern{directoryOnly: line.key.directoryOnly, line: index + 1, match: rgWalkIgnoreExclude}
		if !line.negated {
			pattern.match = rgWalkIgnoreInclude
			overrides.hasInclude = true
		}
		key := overrideKey{rgWalkIgnorePatternKey: line.key, ignoreCase: ignoreCaseFrom <= index}
		if literal, ok := rgWalkGlobLiteralOf(line.key); ok && !key.ignoreCase {
			overrides.literals[literal] = pattern
			continue
		}
		pattern.expression = patternsByKey[key].expression
		if pattern.expression == nil {
			pattern.expression, err = rgWalkGlobExpression(translated, key.ignoreCase)
			if err != nil {
				build.issue = rgWalkIgnoreIssue{Message: "Sidecar could not compile the glob match set"}
				continue
			}
		}
		patternsByKey[key] = pattern
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if build.issue.Message != "" {
		return nil, &build.issue, nil
	}
	if len(patternsByKey) == 0 && len(overrides.literals) == 0 {
		return nil, nil, nil
	}
	overrides.patterns = make([]rgWalkIgnorePattern, 0, len(patternsByKey))
	for _, pattern := range patternsByKey {
		overrides.patterns = append(overrides.patterns, pattern)
	}
	slices.SortFunc(overrides.patterns, func(a, b rgWalkIgnorePattern) int { return b.line - a.line })
	return overrides, nil, ctx.Err()
}

// Uses direct lookup for ordinary literals. Other globs retain the byte-regexp grammar.
func rgWalkGlobLiteralOf(key rgWalkIgnorePatternKey) (rgWalkGlobLiteral, bool) {
	text, basename := strings.CutPrefix(key.glob, "**/")
	if text == "" || strings.ContainsAny(text, `\*?[]{}`) || basename && strings.Contains(text, "/") {
		return rgWalkGlobLiteral{}, false
	}
	return rgWalkGlobLiteral{text: text, basename: basename, directoryOnly: key.directoryOnly}, true
}

// Matches the logical workspace spelling, preserving meaningful interior dot and separator components.
func (self *rgWalkGlobOverrides) match(ctx context.Context, path string, isDirectory bool) (rgWalkIgnoreMatch, error) {
	if err := ctx.Err(); err != nil {
		return rgWalkIgnoreUnmatched, err
	}
	// Ripgrep's directory matcher and its override matcher each strip one leading ./.
	path = strings.TrimPrefix(strings.TrimPrefix(path, "./"), "./")
	basename := path[strings.LastIndexByte(path, '/')+1:]
	var last rgWalkIgnorePattern
	for _, key := range [...]rgWalkGlobLiteral{
		{text: path}, {text: basename, basename: true},
		{text: path, directoryOnly: true}, {text: basename, basename: true, directoryOnly: true},
	} {
		if !key.directoryOnly || isDirectory {
			if pattern := self.literals[key]; last.line < pattern.line {
				last = pattern
			}
		}
	}
	var bytePath string
	for _, pattern := range self.patterns {
		if pattern.line <= last.line {
			break
		}
		if err := ctx.Err(); err != nil {
			return rgWalkIgnoreUnmatched, err
		}
		if pattern.directoryOnly && !isDirectory {
			continue
		}
		if bytePath == "" {
			bytePath = rgWalkIgnoreByteText(path)
		}
		if pattern.expression.MatchString(bytePath) {
			return pattern.match, ctx.Err()
		}
	}
	if last.line != 0 {
		return last.match, ctx.Err()
	}
	if self.hasInclude && !isDirectory {
		return rgWalkIgnoreExclude, ctx.Err()
	}
	return rgWalkIgnoreUnmatched, ctx.Err()
}
