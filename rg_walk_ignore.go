//go:build !ios_extension

// The bundled rg's directory-local ignore rules (DESIGN-COMPUTE §32.4).
// A walker supplies the bounded bytes of each authorized ignore file when it enters a directory.
// The glob syntax follows ripgrep 15.2.0's ignore and globset crates, licensed in third_party/ripgrep-help/LICENSE-MIT.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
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
	// The rules match without regard to case.
	IgnoreCase bool
}

// An ignore-file or command-line glob diagnostic, split for the caller's output budget.
// Only an individual ignore-file line carries a line number.
type rgWalkIgnoreIssue struct {
	File    string
	Line    int
	Glob    string
	Message string
}

// Delivers an issue while parsing. A false result stops the walk at the caller's output limit.
type rgWalkIgnoreIssueVisitor func(rgWalkIgnoreIssue) bool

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
	line          int
}

// Starts a walk at an authorized root. A nil visitor discards diagnostic text.
func newRgWalkIgnore(noIgnore bool, files rgWalkIgnoreFiles, visitIssue rgWalkIgnoreIssueVisitor) (rgWalkIgnore, bool) {
	return rgWalkIgnore{disabled: noIgnore}.enter("", files, visitIssue)
}

// Adds this directory's files after checking the directory entry, or when the walker explicitly selects it.
// An empty name adds files to the current directory. A stopped entry yields no scope.
func (self rgWalkIgnore) enter(name string, files rgWalkIgnoreFiles, visitIssue rgWalkIgnoreIssueVisitor) (rgWalkIgnore, bool) {
	if self.disabled {
		return self, true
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
	contents[rgWalkIgnoreGitFamily] = files.GitIgnore
	fileNames := [rgWalkIgnoreFamilyCount]string{".rgignore", ".ignore", ".gitignore"}
	for family, content := range contents {
		// Ripgrep reports malformed .gitignore rules outside a repository as well.
		keepPatterns := family != rgWalkIgnoreGitFamily || self.inGit
		patterns, complete := rgWalkIgnoreParse(content, fileNames[family], keepPatterns, files.IgnoreCase, visitIssue)
		if !complete {
			return rgWalkIgnore{}, false
		}
		if len(patterns) != 0 {
			self.rules[family] = &rgWalkIgnoreRuleFile{
				baseByteCount: len(self.base),
				patterns:      patterns,
				parent:        self.rules[family],
			}
		}
	}
	return self, true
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

// What the files of --ignore-file say of a path counted from the root, the last one named first.
func rgWalkIgnoreFilesMatch(files []*rgWalkIgnoreRuleFile, path string, isDirectory bool) rgWalkIgnoreMatch {
	if len(files) == 0 {
		return rgWalkIgnoreUnmatched
	}
	text := rgWalkIgnoreByteText(path)
	for _, file := range files {
		for index := len(file.patterns) - 1; 0 <= index; index -= 1 {
			pattern := file.patterns[index]
			if (!pattern.directoryOnly || isDirectory) && pattern.expression.MatchString(text) {
				return pattern.match
			}
		}
	}
	return rgWalkIgnoreUnmatched
}

// Compiles a translated glob against a whole path.
func rgWalkGlobExpression(translated rgWalkIgnoreGlob, ignoreCase bool) (*regexp.Regexp, error) {
	flags := "(?s)"
	if ignoreCase {
		flags = "(?si)"
	}
	return regexp.Compile(flags + `\A` + string(translated.expression) + `\z`)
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

// Identifies equivalent rules in one file. The final occurrence decides their action and order.
type rgWalkIgnorePatternKey struct {
	glob          string
	directoryOnly bool
}

// An ignore or override line after removing comments and normalizing its anchoring.
type rgWalkGlobLine struct {
	original string
	key      rgWalkIgnorePatternKey
	negated  bool
}

// Interprets one gitignore-style operand. An empty original means the line supplied no rule.
func rgWalkNormalizeGlobLine(line string) rgWalkGlobLine {
	if strings.HasPrefix(line, "#") {
		return rgWalkGlobLine{}
	}
	if !strings.HasSuffix(line, `\ `) {
		line = strings.TrimRightFunc(line, unicode.IsSpace)
	}
	if line == "" {
		return rgWalkGlobLine{}
	}
	glob, negated := strings.CutPrefix(line, "!")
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
	return rgWalkGlobLine{original: line, key: rgWalkIgnorePatternKey{glob: glob, directoryOnly: directoryOnly}, negated: negated}
}

// Tracks build failures in the order globset checks its regular-expression strategies.
type rgWalkGlobBuild struct {
	issue                   rgWalkIgnoreIssue
	regexCount              int
	requiredExtensionFailed bool
}

// Accounts for each translated glob before deduplication and records its first applicable failure.
func (self *rgWalkGlobBuild) add(fileName string, translated rgWalkIgnoreGlob) {
	strategy := translated.strategy()
	regexIndex := self.regexCount
	if strategy == rgWalkIgnoreRegexSet {
		self.regexCount += 1
	}
	if !translated.exceedsReferenceNesting() {
		return
	}
	if strategy == rgWalkIgnoreRequiredExtension && !self.requiredExtensionFailed {
		self.issue = rgWalkIgnoreIssue{
			File: fileName, Glob: "(?-u)^" + string(translated.expression) + "$", Message: "error parsing pattern 0",
		}
		self.requiredExtensionFailed = true
	} else if self.issue.Message == "" {
		self.issue = rgWalkIgnoreIssue{File: fileName, Message: fmt.Sprintf("error parsing pattern %d", regexIndex)}
	}
}

// Reads valid UTF-8 lines and visits diagnostics in order. Active files retain each valid glob's last occurrence.
func rgWalkIgnoreParse(content []byte, fileName string, keepPatterns bool, ignoreCase bool, visitIssue rgWalkIgnoreIssueVisitor) ([]rgWalkIgnorePattern, bool) {
	var patternsByKey map[rgWalkIgnorePatternKey]rgWalkIgnorePattern
	var build rgWalkGlobBuild
	hadMalformedRule := false
	for lineNumber := 1; len(content) != 0; lineNumber += 1 {
		lineBytes, rest, newline := bytes.Cut(content, []byte{'\n'})
		content = rest
		if !utf8.Valid(lineBytes) {
			// The reference suppresses a standalone I/O diagnostic from an ignore file.
			if hadMalformedRule && visitIssue != nil && !visitIssue(rgWalkIgnoreIssue{
				File: fileName, Line: lineNumber, Message: "stream did not contain valid UTF-8",
			}) {
				return nil, false
			}
			break
		}
		line := string(lineBytes)
		if newline {
			line = strings.TrimSuffix(line, "\r")
		}
		if lineNumber == 1 {
			line = strings.TrimLeft(line, "\ufeff")
		}
		globLine := rgWalkNormalizeGlobLine(line)
		if globLine.original == "" {
			continue
		}
		translated, err := rgWalkIgnoreTranslateGlob(globLine.key.glob)
		if err != nil {
			hadMalformedRule = true
			if visitIssue != nil && !visitIssue(rgWalkIgnoreIssue{
				File: fileName, Line: lineNumber, Glob: globLine.original, Message: err.Error(),
			}) {
				return nil, false
			}
			continue
		}
		build.add(fileName, translated)
		if build.issue.Message != "" {
			patternsByKey = nil
			continue
		}
		if !keepPatterns {
			continue
		}
		key := globLine.key
		pattern, exists := patternsByKey[key]
		if !exists {
			expression, err := rgWalkGlobExpression(translated, ignoreCase)
			if err != nil {
				build.issue = rgWalkIgnoreIssue{File: fileName, Message: "Sidecar could not compile the ignore match set"}
				patternsByKey = nil
				continue
			}
			pattern = rgWalkIgnorePattern{expression: expression, directoryOnly: key.directoryOnly}
			if patternsByKey == nil {
				patternsByKey = make(map[rgWalkIgnorePatternKey]rgWalkIgnorePattern)
			}
		}
		pattern.match = rgWalkIgnoreExclude
		if globLine.negated {
			pattern.match = rgWalkIgnoreInclude
		}
		pattern.line = lineNumber
		patternsByKey[key] = pattern
	}
	if build.issue.Message != "" && visitIssue != nil && !visitIssue(build.issue) {
		return nil, false
	}
	var patterns []rgWalkIgnorePattern
	if len(patternsByKey) != 0 {
		patterns = make([]rgWalkIgnorePattern, 0, len(patternsByKey))
		for _, pattern := range patternsByKey {
			patterns = append(patterns, pattern)
		}
		slices.SortFunc(patterns, func(a, b rgWalkIgnorePattern) int { return a.line - b.line })
	}
	return patterns, true
}

// The previous token in a branch matters when ** consumes an adjoining slash.
type rgWalkIgnoreGlobToken uint8

const (
	rgWalkIgnoreGlobOrdinary rgWalkIgnoreGlobToken = iota
	rgWalkIgnoreGlobLiteral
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

// The translated body of a byte regexp and the token boundaries used by globset's match strategies.
type rgWalkIgnoreGlob struct {
	expression   []byte
	literalStart int
	hasGroups    bool
}

const rgWalkIgnoreRecursivePrefix = `(?:/?|.*/)`

// Translates the reference's byte glob syntax into the body shared by the Go and reference regexps.
func rgWalkIgnoreTranslateGlob(glob string) (rgWalkIgnoreGlob, error) {
	return rgWalkTranslateGlob(glob, true)
}

// Translates a byte glob with the caller's policy on unclosed character classes.
func rgWalkTranslateGlob(glob string, allowUnclosedClass bool) (rgWalkIgnoreGlob, error) {
	var translated rgWalkIgnoreGlob
	var expression []byte
	branch := rgWalkIgnoreGlobBranch{lastOffset: -1}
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
					expression = append(expression, rgWalkIgnoreRecursivePrefix...)
					token = rgWalkIgnoreGlobRecursivePrefix
					if slash {
						offset += 1
					}
				} else {
					tokenOffset += len(`[^/]*`)
					expression = append(expression, `[^/]*[^/]*`...)
				}
				break
			}
			previous := glob[index-1]
			afterSeparator := previous == '/' || (len(groups) != 0 && (previous == '{' || previous == ','))
			suffix := offset == len(glob) || (len(groups) != 0 && (glob[offset] == ',' || glob[offset] == '}'))
			if !afterSeparator || (!slash && !suffix) {
				tokenOffset += len(`[^/]*`)
				expression = append(expression, `[^/]*[^/]*`...)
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
					return rgWalkIgnoreGlob{}, err
				}
				if consumed != 0 {
					expression = class
					offset += consumed
					break
				}
				if !allowUnclosedClass {
					return rgWalkIgnoreGlob{}, errors.New("unclosed character class; missing ']'")
				}
				unclosedClass = true
			}
			expression = rgWalkIgnoreAppendLiteral(expression, '[')
			token = rgWalkIgnoreGlobLiteral
		case '{':
			translated.hasGroups = true
			groups = append(groups, rgWalkIgnoreGlobGroup{start: tokenOffset, parent: branch})
			expression = append(expression, "(?:"...)
			branch = rgWalkIgnoreGlobBranch{start: len(expression), lastOffset: -1}
			continue
		case ',':
			if len(groups) == 0 {
				expression = rgWalkIgnoreAppendLiteral(expression, c)
				token = rgWalkIgnoreGlobLiteral
				break
			}
			if len(expression) != branch.start {
				expression = append(expression, '|')
			}
			branch = rgWalkIgnoreGlobBranch{start: len(expression), lastOffset: -1}
			continue
		case '}':
			if len(groups) == 0 {
				return rgWalkIgnoreGlob{}, errors.New("unopened alternate group; missing '{' (maybe escape '}' with '[}]'?)")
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
				return rgWalkIgnoreGlob{}, errors.New(`dangling '\'`)
			}
			expression = rgWalkIgnoreAppendLiteral(expression, glob[offset])
			offset += 1
			token = rgWalkIgnoreGlobLiteral
		default:
			expression = rgWalkIgnoreAppendLiteral(expression, c)
			token = rgWalkIgnoreGlobLiteral
		}
		branch.lastOffset, branch.lastToken = tokenOffset, token
		if len(groups) == 0 && token != rgWalkIgnoreGlobLiteral {
			translated.literalStart = len(expression)
		}
	}
	if len(groups) != 0 {
		return rgWalkIgnoreGlob{}, errors.New("unclosed alternate group; missing '}' (maybe escape '{' with '[{]'?)")
	}
	if branch.lastToken == rgWalkIgnoreGlobRecursivePrefix && branch.lastOffset == 0 {
		expression = append(expression[:0], `.*`...)
		translated.literalStart = len(expression)
	}
	translated.expression = expression
	return translated, nil
}

// The strategy determines whether a build diagnostic comes from the combined regexp set or a separate regexp.
type rgWalkIgnoreGlobStrategy uint8

const (
	rgWalkIgnoreOptimized rgWalkIgnoreGlobStrategy = iota
	rgWalkIgnoreRequiredExtension
	rgWalkIgnoreRegexSet
)

// Identifies literal strategies and the separate required-extension compilation from globset.
func (self rgWalkIgnoreGlob) strategy() rgWalkIgnoreGlobStrategy {
	expression := self.expression
	tail := expression[self.literalStart:]
	const extensionPrefix = rgWalkIgnoreRecursivePrefix + `[^/]*`
	if !self.hasGroups && len(tail) != 0 {
		if self.literalStart == 0 || (self.literalStart == len(rgWalkIgnoreRecursivePrefix) &&
			bytes.HasPrefix(expression, []byte(rgWalkIgnoreRecursivePrefix))) {
			return rgWalkIgnoreOptimized
		}
		if self.literalStart == len(extensionPrefix) && bytes.HasPrefix(expression, []byte(extensionPrefix)) &&
			bytes.HasPrefix(tail, []byte(`\.`)) && !bytes.Contains(tail[2:], []byte(`\.`)) && !bytes.ContainsRune(tail, '/') {
			return rgWalkIgnoreOptimized
		}
	}
	if !self.hasGroups && bytes.HasSuffix(expression, []byte(`/.*`)) {
		prefix := expression[:len(expression)-len(`/.*`)]
		literal := true
		for offset := 0; offset < len(prefix); offset = rgWalkIgnoreSkipRegexpLiteral(prefix, offset) {
			if strings.IndexByte(`.*?[()|`, prefix[offset]) >= 0 {
				literal = false
				break
			}
		}
		if literal {
			return rgWalkIgnoreOptimized
		}
	}
	if bytes.LastIndex(tail, []byte(`\.`)) > bytes.LastIndexByte(tail, '/') {
		return rgWalkIgnoreRequiredExtension
	}
	return rgWalkIgnoreRegexSet
}

// Nesting of the emitted regexp's concatenation and alternation before regexp simplification.
type rgWalkIgnoreRegexpLevel struct {
	atomCount        int
	atomDepth        int
	alternativeDepth int
	alternating      bool
}

// A concatenation of two or more atoms adds a node.
func (self rgWalkIgnoreRegexpLevel) branchDepth() int {
	if self.atomCount > 1 {
		return self.atomDepth + 1
	}
	return self.atomDepth
}

// An alternation adds a node over its branches.
func (self rgWalkIgnoreRegexpLevel) depth() int {
	if self.alternating {
		return max(self.branchDepth(), self.alternativeDepth) + 1
	}
	return self.branchDepth()
}

// Checks the Rust regexp parser's AST nesting limit on the restricted syntax produced above.
func (self rgWalkIgnoreGlob) exceedsReferenceNesting() bool {
	const maxReferenceNesting = 250
	expression := self.expression
	level := rgWalkIgnoreRegexpLevel{atomCount: 2} // The two anchors force a root concat.
	var parents []rgWalkIgnoreRegexpLevel
	for offset := 0; offset < len(expression); {
		atomDepth := 0
		switch expression[offset] {
		case '(':
			parents = append(parents, level)
			if len(parents) >= maxReferenceNesting {
				return true
			}
			level = rgWalkIgnoreRegexpLevel{}
			offset += len("(?:")
			continue
		case ')':
			atomDepth = level.depth() + 1
			level = parents[len(parents)-1]
			parents = parents[:len(parents)-1]
			offset += 1
		case '|':
			level = rgWalkIgnoreRegexpLevel{alternativeDepth: max(level.alternativeDepth, level.branchDepth()), alternating: true}
			offset += 1
			continue
		case '[':
			offset += 1
			if expression[offset] == '^' {
				offset += 1
			}
			classItemCount := 0
			for expression[offset] != ']' {
				offset = rgWalkIgnoreSkipRegexpLiteral(expression, offset)
				if expression[offset] == '-' {
					offset = rgWalkIgnoreSkipRegexpLiteral(expression, offset+1)
				}
				classItemCount += 1
			}
			offset += 1
			atomDepth = 1
			if classItemCount > 1 {
				atomDepth += 1
			}
		default:
			offset = rgWalkIgnoreSkipRegexpLiteral(expression, offset)
		}
		if offset < len(expression) && (expression[offset] == '*' || expression[offset] == '?') {
			atomDepth += 1
			offset += 1
		}
		level.atomCount += 1
		level.atomDepth = max(level.atomDepth, atomDepth)
	}
	return level.depth() > maxReferenceNesting
}

// Advances over a plain or escaped byte atom in the emitted expression.
func rgWalkIgnoreSkipRegexpLiteral(expression []byte, offset int) int {
	if expression[offset] != '\\' {
		return offset + 1
	}
	if expression[offset+1] == 'x' {
		return offset + 4
	}
	return offset + 2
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

// Uses globset's escapes, which also work in Go's regexp syntax with byte-mapped paths.
func rgWalkIgnoreAppendLiteral(expression []byte, b byte) []byte {
	if b < utf8.RuneSelf {
		if strings.IndexByte(`\.+*?()|[]{}^$#&-~`, b) >= 0 {
			expression = append(expression, '\\')
		}
		return append(expression, b)
	}
	const hex = "0123456789abcdef"
	return append(expression, '\\', 'x', hex[b>>4], hex[b&15])
}
