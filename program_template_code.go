//go:build !ios_extension && !sidecar_http

// How a run's evidence reads source text (DESIGN-COMPUTE §41.16, §41.17): which of it is code, which a comment and which
// a string, where a function ends, and which text is one test's own. It decides what a test asserts and where a fault may
// go. What a test does is always the suite's to say.
package sidecar

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// The languages of the rows, as the release names them.
const (
	templateGo         = "Go"
	templateJavascript = "TypeScript and JavaScript"
	templatePython     = "Python"
	templateRust       = "Rust"
	templateSwift      = "Swift"
	templateKotlin     = "Kotlin"
)

// What one byte of a source file belongs to.
type templateCodeKind byte

const (
	templateCodePlain templateCodeKind = iota
	templateCodeComment
	templateCodeString
)

// The kind of each byte of text. A string or a comment that never ends takes the rest of the file, so nothing after it
// is read as code.
func templateCodeKinds(language, text string) []templateCodeKind {
	kinds := make([]templateCodeKind, len(text))
	for at := 0; at < len(text); {
		size, kind := templateCodeToken(language, text, at)
		for i := at; i < at+size; i++ {
			kinds[i] = kind
		}
		at += size
	}
	return kinds
}

// The comment or the string that starts at a byte of text, whole, or that byte alone as code.
func templateCodeToken(language, text string, at int) (int, templateCodeKind) {
	rest := text[at:]
	line := strings.IndexByte(rest, '\n')
	if line < 0 {
		line = len(rest)
	}
	switch {
	case language == templatePython && rest[0] == '#', language != templatePython && strings.HasPrefix(rest, "//"):
		return line, templateCodeComment
	case language != templatePython && strings.HasPrefix(rest, "/*"):
		return templateCommentEnd(rest, language == templateRust || language == templateSwift || language == templateKotlin), templateCodeComment
	case language == templateRust && (rest[0] == 'r' || rest[0] == 'b') && (at == 0 || !templateNameByte(text[at-1])):
		if raw := templateRustRaw().FindStringSubmatch(rest); raw != nil {
			end := strings.Index(rest[len(raw[0]):], `"`+raw[1])
			if end < 0 {
				return len(rest), templateCodeString
			}
			return len(raw[0]) + end + 1 + len(raw[1]), templateCodeString
		}
		return 1, templateCodePlain
	case language != templateGo && language != templateRust && language != templateJavascript && strings.HasPrefix(rest, `"""`),
		language == templatePython && strings.HasPrefix(rest, "'''"):
		return templateStringEnd(rest, rest[:3], len(rest), true), templateCodeString
	case rest[0] == '`' && (language == templateGo || language == templateJavascript):
		return templateStringEnd(rest, "`", len(rest), language == templateJavascript), templateCodeString
	case rest[0] == '"':
		if language == templateRust {
			// one goes on over lines there
			line = len(rest)
		}
		return templateStringEnd(rest, `"`, line, true), templateCodeString
	case rest[0] == '\'' && language != templateSwift:
		if language == templateRust && !templateRustChar().MatchString(rest) {
			// a lifetime
			return 1, templateCodePlain
		}
		return templateStringEnd(rest, "'", line, true), templateCodeString
	}
	return 1, templateCodePlain
}

var (
	templateRustRaw = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^b?r(#*)"`)
	})
	templateRustChar = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\'\n])'`)
	})
)

// Whether a byte can be inside a name.
func templateNameByte(letter byte) bool {
	return letter == '_' || '0' <= letter && letter <= '9' || 'a' <= letter && letter <= 'z' || 'A' <= letter && letter <= 'Z' || utf8.RuneSelf <= letter
}

// The length of the block comment text starts with.
func templateCommentEnd(text string, nested bool) int {
	depth := 1
	for at := 2; at < len(text)-1; at++ {
		switch {
		case text[at] == '*' && text[at+1] == '/':
			if depth--; depth == 0 {
				return at + 2
			}
			at++
		case nested && text[at] == '/' && text[at+1] == '*':
			depth++
			at++
		}
	}
	return len(text)
}

// The length of the string text starts with, limit where nothing closes it before there.
func templateStringEnd(text, mark string, limit int, escapes bool) int {
	for at := len(mark); at < limit; at++ {
		if escapes && text[at] == '\\' {
			at++
			continue
		}
		if strings.HasPrefix(text[at:], mark) {
			return min(at+len(mark), limit)
		}
	}
	return limit
}

// Where the block ends that the first plain opening mark at or after from starts, past its closing one, and where that
// mark is. False where there is none.
func templateBlock(text string, kinds []templateCodeKind, from int, opening, closing byte) (int, int, bool) {
	depth, start := 0, -1
	for at := from; at < len(text); at++ {
		if kinds[at] != templateCodePlain {
			continue
		}
		switch text[at] {
		case opening:
			if start < 0 {
				start = at
			}
			depth++
		case closing:
			if start < 0 {
				return 0, 0, false
			}
			if depth--; depth == 0 {
				return start, at + 1, true
			}
		}
	}
	return 0, 0, false
}

// Where a Python block ends whose first line has this indent: before the next line of code that is no deeper. from is
// the end of that first line.
func templateIndented(text string, kinds []templateCodeKind, from int, indent int) int {
	end := from
	for at := from; at < len(text); {
		line := strings.IndexByte(text[at:], '\n')
		if line < 0 {
			line = len(text) - at
		} else {
			line++
		}
		body := strings.TrimLeft(text[at:at+line], " \t")
		inside := at != 0 && kinds[at-1] == templateCodeString && kinds[at] == templateCodeString
		if words := strings.TrimSpace(body); inside || words != "" && line-len(body) > indent {
			end = at + line
		} else if words != "" && kinds[at+line-len(body)] != templateCodeComment {
			break
		}
		at += line
	}
	return end
}

// One test of a repository's own: its text from the declaration on, and what stands above it that belongs to it.
type templateTestText struct {
	name string
	file string
	// Its marks or attributes, each on its line.
	above string
	body  string
}

// How each language declares a test. A Rust one is any function whose attributes say so.
var templateTestDeclaration = sync.OnceValue(func() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		templateGo:         regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)\w*)\(`),
		templatePython:     regexp.MustCompile(`(?m)^[ \t]*(?:async )?def (test\w*)\(`),
		templateRust:       regexp.MustCompile(`(?m)^[ \t]*(?:pub )?(?:async )?fn (\w+)\(`),
		templateJavascript: regexp.MustCompile(`(?m)^[ \t]*(?:test|it)(?:\.\w+)*\(\s*()['"` + "`" + `]`),
	}
})

// Every test a language's files declare, by file and place.
func templateTestTexts(language string, files map[string]string) []templateTestText {
	declaration := templateTestDeclaration()[language]
	if declaration == nil {
		return nil
	}
	var tests []templateTestText
	for name, text := range files {
		if templateLanguageOf(name) != language || templateVendored(name) || language != templateRust && !templateTestFile(name) {
			continue
		}
		kinds := templateCodeKinds(language, text)
		for _, match := range declaration.FindAllStringSubmatchIndex(text, -1) {
			start := match[0]
			if kinds[match[1]-1] == templateCodeComment || kinds[start] != templateCodePlain {
				continue
			}
			test := templateTestText{file: name, name: text[match[2]:match[3]]}
			above := templateAbove(text, kinds, start)
			test.above = text[above:start]
			switch language {
			case templateJavascript:
				// its name is the string its call starts with
				quote := match[1] - 1
				size, _ := templateCodeToken(language, text, quote)
				if size < 2 {
					continue
				}
				test.name = text[quote+1 : quote+size-1]
				_, end, ok := templateBlock(text, kinds, start, '(', ')')
				if !ok {
					continue
				}
				test.body = text[quote+size : end]
			case templatePython:
				indent := len(text[start:match[1]]) - len(strings.TrimLeft(text[start:match[1]], " \t"))
				_, signature, ok := templateBlock(text, kinds, start, '(', ')')
				if !ok {
					continue
				}
				line := strings.IndexByte(text[signature:], '\n')
				if line < 0 {
					test.body = text[signature:]
					break
				}
				test.body = text[signature:templateIndented(text, kinds, signature+line+1, indent)]
			default:
				if language == templateRust && !templateRustTest(test.above) {
					continue
				}
				from, end, ok := templateBlock(text, kinds, match[1], '{', '}')
				if !ok {
					continue
				}
				test.body = text[from:end]
			}
			tests = append(tests, test)
		}
	}
	slices.SortStableFunc(tests, func(a, b templateTestText) int { return strings.Compare(a.file, b.file) })
	return tests
}

// Whether a Rust function's attributes make it a test, by the standard harness or another crate's.
func templateRustTest(above string) bool {
	return slices.ContainsFunc(strings.Split(above, "\n"), func(line string) bool {
		line = strings.TrimSpace(line)
		return strings.HasPrefix(line, "#[") && (strings.HasSuffix(line, "test]") || strings.Contains(line, "test("))
	})
}

// Where the marks begin that stand on the lines right above a declaration, one that goes on over lines whole.
func templateAbove(text string, kinds []templateCodeKind, start int) int {
	start = strings.LastIndexByte(text[:start], '\n') + 1
	// brackets closed below the line and not opened yet
	open := 0
	for at := start; at != 0; {
		line := strings.LastIndexByte(text[:at-1], '\n') + 1
		for i := line; i < at; i++ {
			if kinds[i] != templateCodePlain {
				continue
			}
			switch text[i] {
			case ')', ']', '}':
				open++
			case '(', '[', '{':
				open--
			}
		}
		words := strings.TrimSpace(text[line : at-1])
		first := line + strings.Index(text[line:at], words)
		at = line
		if open == 0 && (strings.HasPrefix(words, "@") || strings.HasPrefix(words, "#[")) {
			start = line
		} else if open < 0 || open == 0 && (words == "" || kinds[first] != templateCodeComment) {
			break
		}
	}
	return start
}

// Whether a suite's report means this test by a name of it.
func (self *templateTestText) named(language, id string) bool {
	switch language {
	case templateGo:
		place := "/" + self.name
		if directory := path.Dir(self.file); directory != "." {
			place = "/" + directory + place
		}
		return strings.Contains("/"+id+"/", place+"/")
	case templatePython:
		id, _, _ = strings.Cut(id, "[")
		module := strings.ReplaceAll(strings.TrimSuffix(self.file, ".py"), "/", ".")
		class, name, ok := strings.Cut(id, "/")
		return ok && name == self.name && (class == module || strings.HasPrefix(class, module+"."))
	case templateRust:
		_, name, ok := strings.Cut(id, "/")
		return ok && name[strings.LastIndex(name, ":")+1:] == self.name
	case templateJavascript:
		return strings.Contains("/"+id, "/"+self.file+"/") && strings.HasSuffix(id, self.name)
	}
	return false
}

// The forms in which a test says what it expects. A crash is no assertion, and neither is a log line or an error's own
// text, which Go's `err.Error()` is.
var templateAssertion = sync.OnceValue(func() map[string]*regexp.Regexp {
	return map[string]*regexp.Regexp{
		templateGo:         regexp.MustCompile(`\b\w+\.(?:Error\([^)]|(?:Errorf|Fatal|Fatalf|Fail|FailNow)\()|\b(?:assert|require)\w*[.(]`),
		templateJavascript: regexp.MustCompile(`\bexpect\w*(?:\.\w+)*\(|\bassert\w*[.(]`),
		templatePython:     regexp.MustCompile(`\bassert\b|\bself\.(?:assert\w+|fail)\(|\bpytest\.raises\(`),
		templateRust:       regexp.MustCompile(`\b(?:debug_|prop_)?assert\w*!`),
	}
})

// Whether the test asserts something in its own body.
func (self *templateTestText) asserts(language string) bool {
	return templateAssertion()[language].MatchString(templateCodeOnly(language, self.body))
}

// Two tests of the same meaning have the same key: their code without comments, spaces and their own names.
func (self *templateTestText) key(language string) string {
	kept := templateCodeText(language, strings.TrimSpace(self.above)+"\n"+self.body)
	return regexp.MustCompile(`\b`+regexp.QuoteMeta(self.name)+`\b`).ReplaceAllString(kept, "")
}

// text with its comments and what its strings say blanked, each byte in its place.
func templateCodeOnly(language, text string) string {
	kinds, blank := templateCodeKinds(language, text), []byte(text)
	for i, kind := range kinds {
		if kind != templateCodePlain && blank[i] != '\n' {
			blank[i] = ' '
		}
	}
	return string(blank)
}

// text without its comments, each run of spaces outside a string as one.
func templateCodeText(language, text string) string {
	var kept strings.Builder
	space := false
	for i, kind := range templateCodeKinds(language, text) {
		switch {
		case kind == templateCodeComment, kind == templateCodePlain && strings.IndexByte(" \t\r\n", text[i]) >= 0:
			space = true
		default:
			if space && kept.Len() != 0 {
				kept.WriteByte(' ')
			}
			space = false
			kept.WriteByte(text[i])
		}
	}
	return kept.String()
}

// Where a Rust file's own code is: each of its bytes that no test holds and that is no space, in order. Rust keeps a
// module's tests in its file, behind `#[cfg(test)]` or as `#[test]` functions, which no build but a test's has.
func templateRustCode(text string) []int {
	kinds, tests := templateCodeKinds(templateRust, text), make([]bool, len(text))
	for _, mark := range []string{"#[cfg(test)]", "#[test]"} {
		for at := 0; ; {
			next := strings.Index(text[at:], mark)
			if next < 0 {
				break
			}
			at += next
			if kinds[at] != templateCodePlain {
				at += len(mark)
				continue
			}
			// the item it stands before, whose end is a block's or, for `mod tests;`, a semicolon's
			from, end, ok := templateBlock(text, kinds, at+len(mark), '{', '}')
			if !ok || strings.Contains(templateCodeOnly(templateRust, text[at+len(mark):from]), ";") {
				at += len(mark)
				continue
			}
			for i := at; i < end; i++ {
				tests[i] = true
			}
			at = end
		}
	}
	var code []int
	for i := range len(text) {
		if !tests[i] && (kinds[i] == templateCodeString || strings.IndexByte(" \t\r\n", text[i]) < 0) {
			code = append(code, i)
		}
	}
	return code
}

// Whether two versions of a Rust file differ in their tests alone.
func templateRustSame(before, after string) bool {
	left, right := templateRustCode(before), templateRustCode(after)
	return slices.EqualFunc(left, right, func(a, b int) bool { return before[a] == after[b] })
}
