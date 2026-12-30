//go:build !ios_extension && !sidecar_http

// git grep (DESIGN-COMPUTE §13.5's grep row, §19.7; R-GIT-3; GIT-M14-01): tracked files searched line by line, as stock
// git's grep searches the worktree:
//
//	patterns  RE2 regular expressions (Go's regexp), or fixed strings with -F, each given as the first argument or
//	          with -e, a line matching where any matches; -i folds case. RE2 is not PCRE nor git's default basic
//	          syntax: a pattern RE2 refuses answers its error, `fatal: command line, '<pattern>': …`, never a silent
//	          miss; -E is taken and changes nothing, RE2 being extended already
//	files     the index's tracked paths in its order, narrowed by the paths given: a file's worktree content, a path
//	          the worktree does not hold by design (outside the sparse prefix, or a folding collision's unwritten side)
//	          its blob, fetched lazily through the promisor, which taints as GIT-M13-02 says; a deleted file, a link
//	          and a gitlink are not searched, as git's grep of the worktree passes them over
//	answers   `<path>:<line>` for each matching line, `<path>:<n>:<line>` with -n, each path once with -l, and
//	          `Binary file <path> matches` for a file holding a NUL in its first BinarySniffByteCount bytes; exit status
//	          1 where nothing matched
//
// A GitRepository is one command's: not safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
)

// A pattern RE2 refuses.
var ErrGitGrepPattern = errors.New("git: a pattern RE2 refuses")

// What grep is asked.
type GitGrepArgs struct {
	Patterns    []string
	Fixed       bool
	IgnoreCase  bool
	LineNumbers bool
	FilesOnly   bool
	Paths       []string
}

// One match.
type GitGrepMatch struct {
	Path string
	// The line's number, 1-based, and its text with no end; 0 and "" for a binary file's.
	Line   int
	Text   string
	Binary bool
}

// The patterns as one RE2 expression: each compiled on its own first, so a refusal names the pattern RE2 refused.
func gitGrepExpression(args *GitGrepArgs) (*regexp.Regexp, error) {
	parts := []string{}
	for _, pattern := range args.Patterns {
		expression := pattern
		if args.Fixed {
			expression = regexp.QuoteMeta(pattern)
		}
		if _, err := regexp.Compile(expression); err != nil {
			return nil, fmt.Errorf("%w: command line, '%s': %s", ErrGitGrepPattern, pattern, strings.TrimPrefix(err.Error(), "regexp: "))
		}
		parts = append(parts, "(?:"+expression+")")
	}
	expression := strings.Join(parts, "|")
	if args.IgnoreCase {
		expression = "(?i)" + expression
	}
	return regexp.Compile(expression)
}

// Searches the tracked files: see the file header.
func (self *GitRepository) Grep(ctx context.Context, args *GitGrepArgs) ([]*GitGrepMatch, error) {
	if len(args.Patterns) == 0 {
		return nil, fmt.Errorf("%w: no pattern given", ErrGitGrepPattern)
	}
	expression, err := gitGrepExpression(args)
	if err != nil {
		return nil, err
	}
	index, err := self.worktree.ReadIndex()
	if err != nil {
		return nil, err
	}
	matches := []*GitGrepMatch{}
	searched := map[string]bool{}
	for _, entry := range index.Entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if searched[entry.Path] || entry.Mode == EvsGitModeGitlink || entry.Mode == EvsGitModeSymlink || !gitPathspecMatch(entry.Path, args.Paths) {
			continue
		}
		searched[entry.Path] = true
		content, err := self.grepContent(ctx, entry)
		if err != nil {
			return nil, err
		}
		if content == nil {
			continue
		}
		if gitDiffBinary(content, self.settings) {
			if expression.Match(content) {
				matches = append(matches, &GitGrepMatch{Path: entry.Path, Binary: true})
			}
			continue
		}
		for number, line := range gitDiffRecords(content) {
			text := bytes.TrimSuffix(line, []byte("\n"))
			if !expression.Match(text) {
				continue
			}
			matches = append(matches, &GitGrepMatch{Path: entry.Path, Line: number + 1, Text: string(text)})
			if args.FilesOnly {
				break
			}
		}
	}
	return matches, nil
}

// What grep searches of one tracked path: its worktree file, or its blob where the worktree does not hold it by
// design; nil for a deleted file or one that is no regular file.
func (self *GitRepository) grepContent(ctx context.Context, entry *GitIndexEntry) ([]byte, error) {
	if entry.Unwritten {
		if _, content, err := self.objects.ReadGitObject(ctx, entry.Oid); err != nil {
			return nil, err
		} else {
			return content, nil
		}
	}
	info, err := self.fileSystem.Lstat(entry.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil
	}
	side, err := self.worktreeSide(entry.Path, info, entry)
	if err != nil {
		return nil, err
	}
	return side.content, nil
}

// Bundled boolean short flags, as git's option parser takes them (-in, -nl): whether arg is one, each letter applied;
// a letter no boolean flag of grep's is refused as git refuses it.
func gitGrepBundle(arg string, grepArgs *GitGrepArgs) (bool, error) {
	if len(arg) < 3 || arg[0] != '-' || arg[1] == '-' {
		return false, nil
	}
	for _, letter := range arg[1:] {
		switch letter {
		case 'n':
			grepArgs.LineNumbers = true
		case 'i':
			grepArgs.IgnoreCase = true
		case 'l':
			grepArgs.FilesOnly = true
		case 'F':
			grepArgs.Fixed = true
		case 'E':
		default:
			return true, &gitUnknownOptionError{option: "-" + string(letter)}
		}
	}
	return true, nil
}

// grep [-n] [-i] [-l] [-F] [-E] (-e <pattern>... | <pattern>) [--] [<path>...]: its lines as git prints them.
func gitRunGrep(ctx context.Context, args *GitRunArgs, settings *GitSettings, rest *gitArgs, out *gitRunOutput) error {
	grepArgs := &GitGrepArgs{}
	positionals := []string{}
	for arg, ok := rest.next(); ok; arg, ok = rest.next() {
		if rest.paths {
			grepArgs.Paths = append(grepArgs.Paths, arg)
			continue
		}
		if value, matched, err := rest.value(arg, "", "-e"); err != nil || matched {
			if err != nil {
				return err
			}
			grepArgs.Patterns = append(grepArgs.Patterns, value)
			continue
		}
		switch arg {
		case "--":
			rest.paths = true
		case "-n", "--line-number":
			grepArgs.LineNumbers = true
		case "-i", "--ignore-case":
			grepArgs.IgnoreCase = true
		case "-l", "--files-with-matches", "--name-only":
			grepArgs.FilesOnly = true
		case "-F", "--fixed-strings":
			grepArgs.Fixed = true
		case "-E", "--extended-regexp":
		default:
			if bundled, err := gitGrepBundle(arg, grepArgs); err != nil || bundled {
				if err != nil {
					return err
				}
				continue
			}
			if strings.HasPrefix(arg, "-") && arg != "-" {
				return &gitUnknownOptionError{option: arg}
			}
			positionals = append(positionals, arg)
		}
	}
	if len(grepArgs.Patterns) == 0 {
		if len(positionals) == 0 {
			out.fail(128, errors.New("no pattern given"))
			return nil
		}
		grepArgs.Patterns, positionals = positionals[:1], positionals[1:]
	}
	grepArgs.Paths = append(positionals, grepArgs.Paths...)
	repository, err := gitRunOpen(ctx, args, settings)
	if err != nil {
		return err
	}
	if len(grepArgs.Paths) == 0 && args.Prefix != "" {
		grepArgs.Paths = []string{"."}
	}
	if grepArgs.Paths, err = args.allFromTop(grepArgs.Paths, nil); err != nil {
		return err
	}
	matches, err := repository.Grep(ctx, grepArgs)
	if errors.Is(err, ErrGitGrepPattern) {
		out.fail(128, errors.New(strings.TrimPrefix(err.Error(), ErrGitGrepPattern.Error()+": ")))
		return nil
	}
	if err != nil {
		return err
	}
	if len(matches) == 0 {
		out.exitCode = 1
		return nil
	}
	shown := map[string]bool{}
	for _, match := range matches {
		path := gitQuotePath(args.fromFolder(match.Path))
		switch {
		case grepArgs.FilesOnly:
			if !shown[match.Path] {
				shown[match.Path] = true
				out.out(path)
			}
		case match.Binary:
			out.out("Binary file " + path + " matches")
		case grepArgs.LineNumbers:
			out.out(path + ":" + strconv.Itoa(match.Line) + ":" + match.Text)
		default:
			out.out(path + ":" + match.Text)
		}
	}
	return nil
}
