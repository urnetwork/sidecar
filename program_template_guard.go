//go:build !ios_extension && !sidecar_http

// The check runner reads a fixed base configuration. Before delivery a
// separate pass compares the actual candidate with that same base (§41.11).
package sidecar

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// An approved exception is specific to one changed line and one reason.
// Only the trusted approval reader can populate it, for the same base.
type templateSuppression struct {
	File   string
	Line   int
	Before string
	After  string
	Rule   string
	Reason string
}

// The trusted host supplies the base tree, all control paths from its detectors,
// any independently justified lock edits and the person's exact grants.
type templateGuard struct {
	base         map[string]string
	controls     map[string]bool
	locks        map[string]string
	grants       []templateSuppression
	suppressions []string
}

// A change to a policy file cannot become an ordinary fix, even on a new path.
func (self *templateGuard) controlled(file string) bool {
	name := strings.ToLower(file)
	if self.controls[file] || strings.HasPrefix(name, ".ur/") || strings.HasPrefix(name, ".github/") ||
		strings.HasPrefix(name, ".gitlab/") || strings.HasPrefix(name, ".circleci/") || strings.HasPrefix(name, ".buildkite/") {
		return true
	}
	leaf := path.Base(name)
	switch leaf {
	case "codeowners", "jenkinsfile", ".gitlab-ci.yml", "agents.md", "makefile",
		// manifests, which hold their tools' settings too, lockfiles and the tools' pinned versions
		"cargo.toml", "pyproject.toml", "package.json", "package.swift", "package.resolved", "go.mod", "go.sum", "go.work", "go.work.sum",
		"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", ".npmrc", ".yarnrc.yml", "uv.toml", "libs.versions.toml",
		"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradle.properties", "gradle-wrapper.properties",
		"mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml", ".tool-versions", ".nvmrc", ".node-version", ".python-version", ".swift-version", "rust-toolchain", "rust-toolchain.toml",
		// what the checks and the tests read
		"pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml", "tox.ini", "setup.cfg", ".coveragerc", "clippy.toml", ".clippy.toml", "deny.toml", ".deny.toml",
		"ruff.toml", ".ruff.toml", "mypy.ini", ".mypy.ini", "pyrightconfig.json", ".importlinter", ".flake8", "cosmic-ray.toml", "rustfmt.toml", ".rustfmt.toml",
		"nextest.toml", "mutants.toml", "staticcheck.conf", ".editorconfig", ".swiftformat", ".swift-format", "sgconfig.yml", "sgconfig.yaml",
		// what a formatter and a linter pass over: Prettier, Black and Ruff read them beside their own lists
		".gitignore", ".ignore":
		return true
	}
	if strings.HasPrefix(name, ".cargo/config") || strings.Contains(name, "/.cargo/config") {
		return true
	}
	for _, prefix := range []string{".golangci", ".gremlins", ".go-arch-lint", ".dependency-cruiser", "stryker.", "stryker-", ".stryker.", ".eslintrc", ".eslintignore", "eslint.config.", "biome.json", ".biome.json", ".prettierrc", ".prettierignore", "prettier.config.", "tsconfig.",
		"swiftlint.", ".swiftlint", ".detekt", "detekt.", "knip.", ".knip.", "vitest.", "vite.config.", "jest.config.", ".mocharc"} {
		if strings.HasPrefix(leaf, prefix) {
			return true
		}
	}
	for _, fragment := range []string{"baseline", "quarantine", "known-violations", "ignorelist", "eslint-suppressions"} {
		if strings.Contains(leaf, fragment) {
			return true
		}
	}
	return strings.HasSuffix(leaf, ".lock") || strings.HasSuffix(leaf, ".lockfile")
}

// Supply a scratch copy to the check runner. Drop newly introduced configs
// and restore removed ones. The guard still sees the actual proposed edits.
func (self *templateGuard) overlay(tree map[string]string) map[string]string {
	scratch := maps.Clone(tree)
	if scratch == nil {
		scratch = map[string]string{}
	}
	for file := range scratch {
		if self.controlled(file) {
			delete(scratch, file)
		}
	}
	for file, contents := range self.base {
		if self.controlled(file) {
			scratch[file] = contents
		}
	}
	return scratch
}

// Match spelling variants with extra whitespace or case differences.
func templateDirective(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, text)
}

// How an attribute, an annotation or a comment starts whose rules may stand on the lines under it, folded.
var templateDirectiveOpeners = []string{"#[", "#![", "@suppress", "@file:", "/*eslint"}

// The last line of the attribute, annotation or comment that starts at a line: that line itself for one that closes on it
// or never does, and for any other line.
func templateDirectiveEnd(lines []string, index int) int {
	text := templateDirective(lines[index])
	for {
		start, comment := -1, false
		for _, opener := range templateDirectiveOpeners {
			if at := strings.Index(text, opener); at >= 0 && (start < 0 || at < start) {
				start, comment = at, strings.HasPrefix(opener, "/*")
			}
		}
		if start < 0 {
			return index
		}
		end, after, closed := index, "", false
		depth, quoted := 0, false
		for rest := text[start+1:]; ; rest = templateDirective(lines[end]) {
			if comment {
				_, after, closed = strings.Cut(rest, "*/")
			} else {
				after, depth, quoted, closed = templateDirectiveClose(rest, depth, quoted)
			}
			if closed {
				break
			}
			if end++; end == len(lines) {
				return index
			}
		}
		if end != index {
			return end
		}
		text = after
	}
}

// What stands after the bracket that closes an attribute or an annotation, read on from the depth and the quoted text the
// line before it ended in. One that has no bracket on its own line is closed by the line's end.
func templateDirectiveClose(text string, depth int, quoted bool) (after string, left int, within bool, closed bool) {
	for i := 0; i < len(text); i++ {
		switch letter := text[i]; {
		case quoted && letter == '\\':
			i++
		case letter == '"':
			quoted = !quoted
		case quoted:
		case letter == '(' || letter == '[' || letter == '{':
			depth++
		case letter == ')' || letter == ']' || letter == '}':
			if depth--; depth <= 0 {
				return text[i+1:], 0, false, true
			}
		}
	}
	return "", depth, quoted, depth <= 0
}

// What the guard reads for a directive at a line: the line, with the rest of what starts on it.
func templateDirectiveSpan(lines []string, index int) string {
	return strings.Join(lines[index:templateDirectiveEnd(lines, index)+1], "\n")
}

// Keep the exact original text of the directive and, for a standalone one, the next
// nonempty line. A line moved by a refactor consumes one existing occurrence.
func templateDirectiveKey(lines []string, index int) string {
	end := templateDirectiveEnd(lines, index)
	line := strings.TrimSpace(lines[index])
	for _, more := range lines[index+1 : end+1] {
		line += "\n" + strings.TrimSpace(more)
	}
	if strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "@") || strings.HasPrefix(line, "/*") {
		for _, next := range lines[end+1:] {
			if text := strings.TrimSpace(next); text != "" {
				return line + "\n" + text
			}
		}
	}
	return line
}

// Where the marker starts in a line's folded text, or -1. Do not mistake a
// regular call such as profit() or exit() for fit() or xit().
func templateDirectiveIndex(text, marker string) int {
	for start := 0; ; {
		i := strings.Index(text[start:], marker)
		if i < 0 {
			return -1
		}
		i += start
		if i == 0 || !unicode.IsLetter(rune(marker[0])) || !(unicode.IsLetter(rune(text[i-1])) || unicode.IsDigit(rune(text[i-1])) || text[i-1] == '_') {
			return i
		}
		start = i + len(marker)
	}
}

// What a refusal may repeat after a suppression's marker: the rest of its
// word and the names of its rules. A tool that takes its rules after a space
// has its own pattern, so another tool's reason is never read as a rule.
// Each compiles at its first refusal: compiled, the two hold over 100 KiB, and
// every process links this file, a phone's network extension included.
var (
	templateDirectiveRules = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^[\w-]{0,32}(?:(?::\s*|\[|\(\s*"?)@?[A-Za-z][\w:./-]{0,63}(?:"?\s*,\s*"?@?[A-Za-z][\w:./-]{0,63}){0,7}"?\)?\]?)?`)
	})
	templateDirectiveSpacedRules = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^[\w-]{0,32}(?:\s+@?[A-Za-z][\w:./-]{0,63}(?:\s*,\s*@?[A-Za-z][\w:./-]{0,63}){0,7})?`)
	})
)

// The directive as the change wrote it, with its rules and without a reason,
// a quoted message or anything else on the line.
func templateDirectiveText(line, marker string, suppression bool) string {
	needle := templateDirective(marker)
	start := templateDirectiveIndex(templateDirective(line), needle)
	if needle == "" || start < 0 {
		return marker
	}
	first, last, folded := -1, 0, 0
	for i, r := range line {
		if unicode.IsSpace(r) {
			continue
		}
		if folded == start {
			first = i
		}
		folded += utf8.RuneLen(unicode.ToLower(r))
		if folded == start+len(needle) {
			last = i + utf8.RuneLen(r)
			break
		}
	}
	if first < 0 || last <= first {
		return marker
	}
	text, rest := line[first:last], line[last:]
	if !suppression {
		text = strings.TrimRight(text, "(.:=")
	} else {
		if strings.HasSuffix(text, "(") {
			text, rest = text[:len(text)-1], "("+rest
		}
		pattern := templateDirectiveRules()
		switch marker {
		case "//lint:ignore", "//lint:file-ignore", "eslint-disable", "swiftlint:disable", "//strykerdisable", "biome-ignore", "#pyright:", "#basedpyright:", "#mypy:", "//gosec:disable", templateEslintMarker:
			pattern = templateDirectiveSpacedRules()
		}
		text += strings.TrimRight(pattern.FindString(rest), ":./- ")
	}
	if strings.Contains(text, "\n") {
		// its rules stood on lines of their own
		text = strings.NewReplacer("( ", "(", "[ ", "[").Replace(strings.Join(strings.Fields(text), " "))
	}
	if strings.Count(text, "(") > strings.Count(text, ")") {
		text += ")"
	}
	if strings.Count(text, "[") > strings.Count(text, "]") {
		text += "]"
	}
	return text
}

// Two markers whose form the folded text can't show: a comment with ESLint's rules for its file, and the line by which
// Go's tools know a generated one.
const (
	templateEslintMarker    = "/* eslint"
	templateGeneratedMarker = "// Code generated"
)

// Whether text sets ESLint's rules for the rest of its file, as `/* eslint no-console: 0 */` does.
func templateEslintComment(text string) bool {
	for {
		_, after, found := strings.Cut(text, "/*")
		if !found {
			return false
		}
		words, rest, _ := strings.Cut(after, "*/")
		if rules, named := strings.CutPrefix(strings.TrimSpace(words), "eslint"); named && strings.TrimLeft(rules, " \t\r\n") != rules && strings.Contains(rules, ":") {
			return true
		}
		text = rest
	}
}

// Distinguish a suppression from a skip, focus or retry. An answer to a
// suppression question can never authorize deleting or disabling a test.
func (self *templateGuard) directive(line string) (string, bool) {
	text := templateDirective(line)
	for _, marker := range []string{"t.skip(", "t.skipf(", "t.skipnow(", "@pytest.mark.skip", "pytest.skip(", "xfail", ".only(", ".only.", ".skip(", ".skip.", "#[ignore", "@disabled", "xctskip", "xit(", "xdescribe(", "fit(", "fdescribe(", "@ignore", "@retry", "retries:", "retry:", "reruns=", ".retry(", ".retries(",
		// a test that passes because it fails
		"it.fails(", "test.fails(", "it.failing(", "test.failing(", "unittest.expectedfailure", "@expectedfailure", "xctexpectfailure", "withknownissue"} {
		if templateDirectiveIndex(text, marker) >= 0 {
			return marker, false
		}
	}
	for _, marker := range []string{"//nolint", "//lint:ignore", "//lint:file-ignore", "#noqa", "#type:ignore", "#pyright:ignore", "eslint-disable", "@ts-ignore", "@ts-expect-error", "#[allow(", "#![allow(", "#[expect(", "#![expect(", "swiftlint:disable", "@suppress", "//strykerdisable", "ast-grep-ignore", "biome-ignore", "istanbulignore", "pragma:nocover", "//nosec", "#nosec", "nosonar",
		// a whole file's or a formatter's own, which one line of a finding never shows
		"#ruff:noqa", "#flake8:noqa", "#basedpyright:ignore", "@ts-nocheck", "@file:suppress", "@file:[suppress", "swiftformat:disable", "swift-format-ignore", "prettier-ignore",
		"#fmt:off", "#fmt:skip", "rustfmt::skip", "mutants::skip", "ktlint-disable",
		"#ruff:disable", "#ruff:ignore", "#ruff:file-ignore", "#ruff:isort:", "#isort:skip", "#isort:off", "#yapf:disable", "swiftformat:options", "//gosec:disable", "//revive:disable",
		"pragma:nobranch", "pragma:nomutate", "/*v8ignore", "/*c8ignore", "//go:buildignore"} {
		if templateDirectiveIndex(text, marker) >= 0 {
			return marker, true
		}
	}
	// a type checker's settings for one file, in a comment of it: only strict asks for more
	for _, marker := range []string{"#pyright:", "#basedpyright:", "#mypy:"} {
		if i := templateDirectiveIndex(text, marker); i >= 0 && text[i+len(marker):] != "strict" {
			return marker, true
		}
	}
	// an attribute under a condition, which may always hold
	if _, attribute, ok := strings.Cut(text, "[cfg_attr("); ok {
		for _, marker := range []string{"allow(", "expect("} {
			if templateDirectiveIndex(attribute, marker) >= 0 {
				return "[cfg_attr(", true
			}
		}
		for _, marker := range []string{",ignore)", ",ignore=", ",ignore,"} {
			if strings.Contains(attribute, marker) {
				return "[cfg_attr(", false
			}
		}
	}
	if templateEslintComment(line) {
		return templateEslintMarker, true
	}
	if text, generated := strings.CutPrefix(line, templateGeneratedMarker+" "); generated && strings.HasSuffix(strings.TrimRight(text, "\r"), " DO NOT EDIT.") {
		// Go's linters pass over a file that says so
		return templateGeneratedMarker, true
	}
	for _, marker := range self.suppressions {
		if needle := templateDirective(marker); needle != "" && strings.Contains(text, needle) {
			return marker, true
		}
	}
	return "", false
}

// A grant binds the exact target, replacement and rule, with a visible reason.
func (self *templateGuard) allowed(file string, line int, before, after string) bool {
	for _, grant := range self.grants {
		if grant.File == file && grant.Line == line && grant.Before == before && grant.After == after && grant.Rule != "" && strings.TrimSpace(grant.Reason) != "" &&
			strings.Contains(after, grant.Rule) && strings.Contains(after, grant.Reason) {
			return true
		}
	}
	return false
}

// Refuse a new or widened directive at its actual line. Never copy the rest of
// the repository line into a diagnostic that might reach a notification.
func (self *templateGuard) inspect(file, before, after string) error {
	original := strings.Split(before, "\n")
	current := strings.Split(after, "\n")
	existing := map[string]int{}
	for i := range original {
		if marker, _ := self.directive(templateDirectiveSpan(original, i)); marker != "" {
			existing[templateDirectiveKey(original, i)]++
		}
	}
	for i, line := range current {
		span := templateDirectiveSpan(current, i)
		marker, suppression := self.directive(span)
		if marker == "" {
			continue
		}
		key := templateDirectiveKey(current, i)
		if existing[key] > 0 {
			existing[key]--
			continue
		}
		if suppression && i < len(original) && self.allowed(file, i+1, original[i], line) {
			continue
		}
		return fmt.Errorf("Refused: your change adds `%s` at %s:%d. Fix the finding, or leave it and say why.", templateDirectiveText(span, marker, suppression), file, i+1)
	}
	return nil
}

// Every directive of a file, by its key.
func (self *templateGuard) directives(text string) map[string]int {
	lines, counts := strings.Split(text, "\n"), map[string]int{}
	for i := range lines {
		if marker, _ := self.directive(templateDirectiveSpan(lines, i)); marker != "" {
			counts[templateDirectiveKey(lines, i)]++
		}
	}
	return counts
}

// Whether a file merged from an open branch has a suppression that neither the default branch has now nor the branch
// itself added, which its own run's guard passed. fork and branch are the file where the branch began and where it is.
func (self *templateGuard) restores(fork, branch, current, merged string) bool {
	began, added, stands := self.directives(fork), self.directives(branch), self.directives(current)
	for key, count := range self.directives(merged) {
		if stands[key]+max(added[key]-began[key], 0) < count {
			return true
		}
	}
	return false
}

// Even a justified lock edit must name an actual lock file.
func templateLockFile(file string) bool {
	leaf := path.Base(file)
	return leaf == "go.sum" || leaf == "package-lock.json" || leaf == "pnpm-lock.yaml" || strings.HasSuffix(leaf, ".lock") || strings.HasSuffix(leaf, ".lockfile")
}

// Check the full tree and reject aliases before a push. Deleted or skipped
// test ids are checked separately from the two complete machine reports.
func (self *templateGuard) review(tree map[string]string) error {
	if self.base == nil || tree == nil {
		return ErrProgramInvalid
	}
	paths := maps.Clone(self.base)
	maps.Copy(paths, tree)
	seen := map[string]bool{}
	for _, file := range slices.Sorted(maps.Keys(paths)) {
		key := strings.ToLower(file)
		if !templatePath(file) || seen[key] {
			return ErrProgramInvalid
		}
		seen[key] = true
		old, exists := self.base[file]
		content, present := tree[file]
		if old == content && exists == present {
			continue
		}
		if self.controlled(file) {
			if expected, ok := self.locks[file]; !ok || !templateLockFile(file) || !present || expected != content {
				return fmt.Errorf("Refused: your change edits the check configuration at %s. Propose it separately.", file)
			}
			continue
		}
		if err := self.takes(file, old, content); err != nil {
			return err
		}
	}
	return nil
}

// Refuses one source file's change by itself: text no one can inspect, or a new or wider directive.
func (self *templateGuard) takes(file, before, after string) error {
	if !utf8.ValidString(after) || strings.IndexByte(after, 0) >= 0 || !utf8.ValidString(before) || strings.IndexByte(before, 0) >= 0 {
		return fmt.Errorf("Refused: cannot inspect %s as source text.", file)
	}
	return self.inspect(file, before, after)
}
