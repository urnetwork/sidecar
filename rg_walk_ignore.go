//go:build !ios_extension

// The bundled rg's directory-local ignore rules (DESIGN-COMPUTE §32.4).
// A walker supplies the bounded bytes of each authorized ignore file when it enters a directory.
// The glob syntax follows ripgrep 15.2.0's ignore and globset crates, licensed in third_party/ripgrep-help/LICENSE-MIT.

package sidecar

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Inputs for one directory. A Git root may come from authorized workspace metadata or an EVS git-mode ref.
type rgWalkIgnoreFiles struct {
	RgIgnore  []byte
	Ignore    []byte
	GitIgnore []byte
	GitRoot   bool
}

// A malformed rule in one of the current directory's files, for the caller's diagnostic handling.
type rgWalkIgnoreIssue struct {
	File    string
	Line    int
	Message string
}

// A negated rule and the absence of a rule are distinct. The walker uses this when applying other filters.
type rgWalkIgnoreMatch uint8

const (
	rgWalkIgnoreUnmatched rgWalkIgnoreMatch = iota
	rgWalkIgnoreInclude
	rgWalkIgnoreExclude
)

// Families in decreasing precedence, across the whole directory ancestry.
const (
	rgWalkIgnoreRgFamily = iota
	rgWalkIgnoreDotFamily
	rgWalkIgnoreGitFamily
	rgWalkIgnoreFamilyCount
)

// An immutable directory scope. The family lists share ancestor rules between sibling scopes.
// Names are canonical path components from the walker's authorized listing. Scopes can be used concurrently.
type rgWalkIgnore struct {
	base     string
	disabled bool
	inGit    bool
	rules    [rgWalkIgnoreFamilyCount]*rgWalkIgnoreRuleFile
}

// Compiled rules from one directory, with the nearest earlier file of the same family.
type rgWalkIgnoreRuleFile struct {
	baseByteCount int
	patterns      []rgWalkIgnorePattern
	parent        *rgWalkIgnoreRuleFile
}

// One rule from an ignore file. A trailing / restricts the match to directories.
type rgWalkIgnorePattern struct {
	expression    *regexp.Regexp
	directoryOnly bool
	match         rgWalkIgnoreMatch
}

// Starts a walk at an authorized root.
func newRgWalkIgnore(noIgnore bool, files rgWalkIgnoreFiles) (rgWalkIgnore, []rgWalkIgnoreIssue) {
	return rgWalkIgnore{disabled: noIgnore}.enter("", files)
}

// Adds this directory's files after checking the directory entry, or when the walker explicitly selects it.
func (self rgWalkIgnore) enter(name string, files rgWalkIgnoreFiles) (rgWalkIgnore, []rgWalkIgnoreIssue) {
	if self.disabled {
		return self, nil
	}
	if name != "" {
		self.base += rgWalkIgnoreByteText(name) + "/"
	}
	if files.GitRoot {
		self.inGit = true
		self.rules[rgWalkIgnoreGitFamily] = nil
	}
	var contents [rgWalkIgnoreFamilyCount][]byte
	contents[rgWalkIgnoreRgFamily] = files.RgIgnore
	contents[rgWalkIgnoreDotFamily] = files.Ignore
	if self.inGit {
		contents[rgWalkIgnoreGitFamily] = files.GitIgnore
	}
	fileNames := [rgWalkIgnoreFamilyCount]string{".rgignore", ".ignore", ".gitignore"}
	var issues []rgWalkIgnoreIssue
	for family, content := range contents {
		patterns, fileIssues := rgWalkIgnoreParse(content, fileNames[family])
		issues = append(issues, fileIssues...)
		if len(patterns) != 0 {
			self.rules[family] = &rgWalkIgnoreRuleFile{
				baseByteCount: len(self.base),
				patterns:      patterns,
				parent:        self.rules[family],
			}
		}
	}
	return self, issues
}

// Checks a direct child entry. A walker prunes an excluded directory before loading its own files.
func (self rgWalkIgnore) match(name string, isDirectory bool) rgWalkIgnoreMatch {
	if self.rules == [rgWalkIgnoreFamilyCount]*rgWalkIgnoreRuleFile{} {
		return rgWalkIgnoreUnmatched
	}
	filePath := self.base + rgWalkIgnoreByteText(name)
	for _, rules := range self.rules {
		for rules != nil {
			relative := filePath[rules.baseByteCount:]
			for index := len(rules.patterns) - 1; index >= 0; index -= 1 {
				pattern := rules.patterns[index]
				if (!pattern.directoryOnly || isDirectory) && pattern.expression.MatchString(relative) {
					return pattern.match
				}
			}
			rules = rules.parent
		}
	}
	return rgWalkIgnoreUnmatched
}

// Gives each path byte its own regexp character, including invalid UTF-8 in a directory entry.
func rgWalkIgnoreByteText(name string) string {
	for index := 0; index < len(name); index += 1 {
		if name[index] >= utf8.RuneSelf {
			var text strings.Builder
			text.Grow(len(name))
			text.WriteString(name[:index])
			for ; index < len(name); index += 1 {
				text.WriteRune(rune(name[index]))
			}
			return text.String()
		}
	}
	return name
}

// Reads valid UTF-8 lines, keeping valid globs around malformed ones. A bad UTF-8 line ends the file.
func rgWalkIgnoreParse(content []byte, fileName string) ([]rgWalkIgnorePattern, []rgWalkIgnoreIssue) {
	var patterns []rgWalkIgnorePattern
	var issues []rgWalkIgnoreIssue
	remaining := string(content)
	for lineNumber := 1; remaining != ""; lineNumber += 1 {
		line, rest, newline := strings.Cut(remaining, "\n")
		remaining = rest
		if !utf8.ValidString(line) {
			// The reference suppresses a standalone I/O diagnostic from an ignore file.
			if len(issues) != 0 {
				issues = append(issues, rgWalkIgnoreIssue{fileName, lineNumber, "stream did not contain valid UTF-8"})
			}
			break
		}
		if newline {
			line = strings.TrimSuffix(line, "\r")
		}
		if lineNumber == 1 {
			line = strings.TrimLeft(line, "\ufeff")
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasSuffix(line, `\ `) {
			line = strings.TrimRightFunc(line, unicode.IsSpace)
		}
		if line == "" {
			continue
		}
		glob, include := strings.CutPrefix(line, "!")
		glob, rooted := strings.CutPrefix(glob, "/")
		glob, directoryOnly := strings.CutSuffix(glob, "/")
		if directoryOnly {
			glob = strings.TrimSuffix(glob, `\`)
		}
		if !rooted && !strings.Contains(glob, "/") && glob != "**" {
			glob = "**/" + glob
		}
		if strings.HasSuffix(glob, "/**") {
			glob += "/*"
		}
		expression, err := rgWalkIgnoreCompileGlob(glob)
		if err != nil {
			message := fmt.Sprintf("error parsing glob '%s': %s", line, err)
			issues = append(issues, rgWalkIgnoreIssue{fileName, lineNumber, message})
			continue
		}
		match := rgWalkIgnoreExclude
		if include {
			match = rgWalkIgnoreInclude
		}
		patterns = append(patterns, rgWalkIgnorePattern{expression, directoryOnly, match})
	}
	return patterns, issues
}

// The previous token in a branch matters when ** consumes an adjoining slash.
type rgWalkIgnoreGlobToken uint8

const (
	rgWalkIgnoreGlobOrdinary rgWalkIgnoreGlobToken = iota
	rgWalkIgnoreGlobRecursivePrefix
	rgWalkIgnoreGlobRecursiveSuffix
)

// Offsets in the regexp for the current branch and its last token. A negative last offset means no tokens.
type rgWalkIgnoreGlobBranch struct {
	start      int
	lastOffset int
	lastToken  rgWalkIgnoreGlobToken
}

// Position of an open alternate group and the branch that contains it.
type rgWalkIgnoreGlobGroup struct {
	start  int
	parent rgWalkIgnoreGlobBranch
}

// Translates the reference's byte glob syntax to a full-path regexp, without backtracking through wildcard chains.
func rgWalkIgnoreCompileGlob(glob string) (*regexp.Regexp, error) {
	const prefix = `(?s)\A`
	expression := []byte(prefix)
	branch := rgWalkIgnoreGlobBranch{start: len(expression), lastOffset: -1}
	var groups []rgWalkIgnoreGlobGroup
	unclosedClass := false
	for offset := 0; offset < len(glob); {
		index := offset
		offset += 1
		tokenOffset := len(expression)
		token := rgWalkIgnoreGlobOrdinary
		switch c := glob[index]; c {
		case '?':
			expression = append(expression, `[^/]`...)
		case '*':
			if offset == len(glob) || glob[offset] != '*' {
				expression = append(expression, `[^/]*`...)
				break
			}
			offset += 1
			slash := offset < len(glob) && glob[offset] == '/'
			if branch.lastOffset < 0 {
				if offset == len(glob) || slash {
					expression = append(expression, `(?:/?|.*/)`...)
					token = rgWalkIgnoreGlobRecursivePrefix
					if slash {
						offset += 1
					}
				} else {
					expression = append(expression, `[^/]*`...)
				}
				break
			}
			previous := glob[index-1]
			afterSeparator := previous == '/' || (len(groups) != 0 && (previous == '{' || previous == ','))
			suffix := offset == len(glob) || (len(groups) != 0 && (glob[offset] == ',' || glob[offset] == '}'))
			if !afterSeparator || (!slash && !suffix) {
				expression = append(expression, `[^/]*`...)
				break
			}
			if slash {
				offset += 1
			}
			tokenOffset = branch.lastOffset
			switch branch.lastToken {
			case rgWalkIgnoreGlobRecursivePrefix, rgWalkIgnoreGlobRecursiveSuffix:
				token = branch.lastToken
			default:
				expression = expression[:tokenOffset]
				if suffix {
					expression = append(expression, `/.*`...)
					token = rgWalkIgnoreGlobRecursiveSuffix
				} else {
					expression = append(expression, `(?:/|/.*/)`...)
				}
			}
		case '[':
			if !unclosedClass {
				class, consumed, err := rgWalkIgnoreAppendClass(expression, glob[offset:])
				if err != nil {
					return nil, err
				}
				if consumed != 0 {
					expression = class
					offset += consumed
					break
				}
				unclosedClass = true
			}
			expression = rgWalkIgnoreAppendLiteral(expression, '[')
		case '{':
			groups = append(groups, rgWalkIgnoreGlobGroup{start: tokenOffset, parent: branch})
			expression = append(expression, "(?:"...)
			branch = rgWalkIgnoreGlobBranch{start: len(expression), lastOffset: -1}
			continue
		case ',':
			if len(groups) == 0 {
				expression = rgWalkIgnoreAppendLiteral(expression, c)
				break
			}
			if len(expression) != branch.start {
				expression = append(expression, '|')
			}
			branch = rgWalkIgnoreGlobBranch{start: len(expression), lastOffset: -1}
			continue
		case '}':
			if len(groups) == 0 {
				return nil, errors.New("unopened alternate group; missing '{' (maybe escape '}' with '[}]'?)")
			}
			group := groups[len(groups)-1]
			groups = groups[:len(groups)-1]
			if len(expression) == group.start+len("(?:") {
				expression = expression[:group.start]
			} else {
				if len(expression) == branch.start {
					expression = expression[:len(expression)-1]
				}
				expression = append(expression, ')')
			}
			branch = group.parent
			tokenOffset = group.start
		case '\\':
			if offset == len(glob) {
				return nil, errors.New(`dangling '\'`)
			}
			expression = rgWalkIgnoreAppendLiteral(expression, glob[offset])
			offset += 1
		default:
			expression = rgWalkIgnoreAppendLiteral(expression, c)
		}
		branch.lastOffset, branch.lastToken = tokenOffset, token
	}
	if len(groups) != 0 {
		return nil, errors.New("unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)")
	}
	if branch.lastToken == rgWalkIgnoreGlobRecursivePrefix && branch.lastOffset == len(prefix) {
		expression = append(expression[:len(prefix)], `.*`...)
	}
	return regexp.Compile(string(append(expression, `\z`...)))
}

// Emits a character class. Zero bytes consumed leaves an unclosed [ to be matched literally.
func rgWalkIgnoreAppendClass(expression []byte, glob string) ([]byte, int, error) {
	expression = append(expression, '[')
	offset := 0
	if len(glob) != 0 && (glob[0] == '!' || glob[0] == '^') {
		expression = append(expression, '^')
		offset += 1
	}
	first, pendingRange := true, false
	var rangeStart rune
	var rangeEndOffset int
	for offset < len(glob) {
		c, size := utf8.DecodeRuneInString(glob[offset:])
		offset += size
		switch {
		case c == ']' && !first:
			if pendingRange {
				expression = rgWalkIgnoreAppendLiteral(expression, '-')
			}
			return append(expression, ']'), offset, nil
		case c == '-' && !first && !pendingRange:
			pendingRange = true
		case pendingRange:
			if c < rangeStart {
				return nil, 0, fmt.Errorf("invalid range; '%c' > '%c'", rangeStart, c)
			}
			expression = expression[:rangeEndOffset]
			if c != rangeStart {
				expression = append(expression, '-')
				for _, b := range []byte(string(c)) {
					expression = rgWalkIgnoreAppendLiteral(expression, b)
				}
			}
			pendingRange = false
		default:
			for _, b := range []byte(string(c)) {
				expression = rgWalkIgnoreAppendLiteral(expression, b)
			}
			rangeStart = c
			rangeEndOffset = len(expression)
		}
		first = false
	}
	return nil, 0, nil
}

// Quotes a single byte in both ordinary regexp syntax and character classes.
func rgWalkIgnoreAppendLiteral(expression []byte, b byte) []byte {
	const hex = "0123456789abcdef"
	return append(expression, '\\', 'x', hex[b>>4], hex[b&15])
}
