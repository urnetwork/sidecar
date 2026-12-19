//go:build !ios_extension && !sidecar_http

// The check runner reads a fixed base configuration. Before delivery a
// separate pass compares the actual candidate with that same base (§41.11).
package sidecar

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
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
	case "codeowners", "jenkinsfile", ".gitlab-ci.yml", "agents.md", "makefile", "cargo.toml", "pyproject.toml", "package.json",
		"pytest.ini", "pytest.toml", "tox.ini", ".coveragerc", "clippy.toml", "deny.toml", "ruff.toml", "biome.json",
		"tsconfig.json", "go.mod", "go.sum", "package-lock.json", "pnpm-lock.yaml", "gradle-wrapper.properties":
		return true
	}
	for _, prefix := range []string{".golangci", ".dependency-cruiser", "stryker.", "stryker-", ".eslintrc", "eslint.config.", "swiftlint.", ".swiftlint", ".detekt", "detekt.", "knip.", "vitest.config.", "jest.config."} {
		if strings.HasPrefix(leaf, prefix) {
			return true
		}
	}
	for _, fragment := range []string{"baseline", "quarantine", "known-violations", "ignorelist"} {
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

// Keep the exact original line and, for a standalone directive, the next
// nonempty line. A line moved by a refactor consumes one existing occurrence.
func templateDirectiveKey(lines []string, index int) string {
	line := strings.TrimSpace(lines[index])
	if strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "@") || strings.HasPrefix(line, "/*") {
		for _, next := range lines[index+1:] {
			if text := strings.TrimSpace(next); text != "" {
				return line + "\n" + text
			}
		}
	}
	return line
}

// Do not mistake a regular call such as profit() or exit() for fit() or xit().
func templateDirectiveFound(text, marker string) bool {
	for {
		i := strings.Index(text, marker)
		if i < 0 {
			return false
		}
		if i == 0 || !unicode.IsLetter(rune(marker[0])) || !(unicode.IsLetter(rune(text[i-1])) || unicode.IsDigit(rune(text[i-1])) || text[i-1] == '_') {
			return true
		}
		text = text[i+len(marker):]
	}
}

// Distinguish a suppression from a skip, focus or retry. An answer to a
// suppression question can never authorize deleting or disabling a test.
func (self *templateGuard) directive(line string) (string, bool) {
	text := templateDirective(line)
	for _, marker := range []string{"t.skip(", "t.skipf(", "t.skipnow(", "@pytest.mark.skip", "pytest.skip(", "xfail", ".only(", ".only.", ".skip(", ".skip.", "#[ignore", "@disabled", "xctskip", "xit(", "xdescribe(", "fit(", "fdescribe(", "@ignore", "@retry", "retries:", "retry:", "reruns=", ".retry(", ".retries("} {
		if templateDirectiveFound(text, marker) {
			return marker, false
		}
	}
	for _, marker := range []string{"//nolint", "//lint:ignore", "//lint:file-ignore", "#noqa", "#type:ignore", "#pyright:ignore", "eslint-disable", "@ts-ignore", "@ts-expect-error", "#[allow(", "#![allow(", "#[expect(", "#![expect(", "swiftlint:disable", "@suppress", "//strykerdisable", "ast-grep-ignore", "biome-ignore", "istanbulignore", "pragma:nocover", "//nosec", "#nosec", "nosonar"} {
		if templateDirectiveFound(text, marker) {
			return marker, true
		}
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
	for i, line := range original {
		if marker, _ := self.directive(line); marker != "" {
			existing[templateDirectiveKey(original, i)]++
		}
	}
	for i, line := range current {
		marker, suppression := self.directive(line)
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
		return fmt.Errorf("Refused: your change adds %s at %s:%d. Fix the finding, or leave it and say why.", marker, file, i+1)
	}
	return nil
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
		if !utf8.ValidString(content) || strings.IndexByte(content, 0) >= 0 || !utf8.ValidString(old) || strings.IndexByte(old, 0) >= 0 {
			return fmt.Errorf("Refused: cannot inspect %s as source text.", file)
		}
		if err := self.inspect(file, old, content); err != nil {
			return err
		}
	}
	return nil
}
