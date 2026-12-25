//go:build !ios_extension && !sidecar_http

// A scripted fixer cannot change what checks mean or override their results.
package sidecar

import (
	"maps"
	"strings"
	"testing"
)

// Checks read a scratch copy of the base rules after edits, additions and deletions.
func TestProgramTemplateControlOverlay(t *testing.T) {
	guard := templateGuard{base: map[string]string{".golangci.yml": "errcheck: on", "ci/custom": "original", "api/user.go": "old", "go.sum": "pinned"}, controls: map[string]bool{"ci/custom": true}}
	tree := map[string]string{".golangci.yml": "errcheck: off", "api/user.go": "new", ".github/workflows/ur.yml": "retry: 5"}
	overlay := guard.overlay(tree)
	if !maps.Equal(overlay, map[string]string{".golangci.yml": "errcheck: on", "ci/custom": "original", "api/user.go": "new", "go.sum": "pinned"}) || tree[".golangci.yml"] != "errcheck: off" || guard.review(tree) == nil {
		t.Fatalf("wrong scratch overlay %+v", overlay)
	}
	overlay["ci/custom"] = "edited"
	if guard.base["ci/custom"] != "original" {
		t.Fatal("base changed")
	}
	for _, path := range []string{".golangci.yml", "ci/custom", ".github/workflows/ur-guardrails.yml", "/absolute", "x/../y", ".Git/config", "CODEOWNERS", ".ur/mutation/score.json", "stryker.conf.json", ".dependency-cruiser-known-violations.json", "quarantine.json", "go.sum", "API/USER.GO"} {
		candidate := maps.Clone(guard.base)
		candidate[path] = "weaken"
		if guard.review(candidate) == nil {
			t.Errorf("accepted %q", path)
		}
	}
	guard.locks = map[string]string{"go.sum": "justified", ".golangci.yml": "unrelated"}
	candidate := maps.Clone(guard.base)
	candidate["go.sum"] = "justified"
	if err := guard.review(candidate); err != nil {
		t.Fatal(err)
	}
	candidate[".golangci.yml"] = "unrelated"
	if guard.review(candidate) == nil {
		t.Fatal("lock exception granted a config edit")
	}
}

// Whatever a check of a release reads as its settings, and whatever a release installs, is the base's in every check and
// no fix's to change (§41.10, §41.11), without a host naming it. So are the other names those tools read by themselves.
func TestProgramTemplateGuardHoldsEverySetting(t *testing.T) {
	names := map[string]string{}
	for _, program := range readTemplateRelease(templateReleaseFiles()) {
		for _, check := range program.Template.Checks {
			for _, name := range check.Config {
				names[name] = check.Tool + " of " + program.Template.Id
			}
		}
		for _, file := range program.Template.Install {
			names[file.Path] = "the install of " + program.Template.Id
		}
	}
	if len(names) < 10 {
		t.Fatalf("the release names %d settings", len(names))
	}
	for name, tool := range map[string]string{
		"web/eslint-suppressions.json": "ESLint", ".eslintignore": "ESLint", ".prettierignore": "Prettier", "web/tsconfig.base.json": "TypeScript", "biome.jsonc": "Biome", "web/vite.config.ts": "Vitest", "vitest.workspace.ts": "Vitest",
		".ruff.toml": "Ruff", "tools/pyrightconfig.json": "basedpyright", ".importlinter": "import-linter", ".rustfmt.toml": "rustfmt", ".cargo/config.toml": "Cargo", "engine/.cargo/config": "Cargo", ".cargo/mutants.toml": "cargo-mutants",
		"rust-toolchain.toml": "Cargo", "app/build.gradle.kts": "detekt", "gradle/libs.versions.toml": "Gradle", "Package.swift": "Swift", ".editorconfig": "ktlint", "staticcheck.conf": "staticcheck", "mise.toml": "mise",
		".biome.json": "Biome", "web/.biome.jsonc": "Biome", ".stryker.config.json": "StrykerJS", ".swift-version": "SwiftFormat", "mise.local.toml": "mise", ".gitignore": "Prettier", "web/.gitignore": "Black", ".ignore": "Ruff",
	} {
		names[name] = tool
	}
	for name, tool := range names {
		base := map[string]string{name: "the base's settings", "api/user.go": "parse()"}
		guard := templateGuard{base: base}
		candidate := map[string]string{name: "weaker settings", "api/user.go": "parse()"}
		if guard.review(candidate) == nil {
			t.Errorf("a fix may change %s, which %s reads", name, tool)
		}
		if read := guard.overlay(candidate); read[name] != base[name] {
			t.Errorf("%s reads the fix's own %s", tool, name)
		}
		delete(candidate, name)
		if guard.review(candidate) == nil || guard.overlay(candidate)[name] != base[name] {
			t.Errorf("a fix may delete %s, which %s reads", name, tool)
		}
		added := templateGuard{base: map[string]string{"api/user.go": "parse()"}}
		if _, read := added.overlay(base)[name]; read || added.review(base) == nil {
			t.Errorf("a fix may add %s, which %s reads", name, tool)
		}
	}
	// a program's own files stay its fixer's
	guard := templateGuard{}
	for _, name := range []string{"api/user.go", "web/src/vitestHelper.ts", "src/config.ts", "tests/conftest.py", "app/Build.kt", "docs/README.md", "src/biome.ts"} {
		if guard.controlled(name) {
			t.Errorf("%s is held as a check's settings", name)
		}
	}
}

// A new or wider suppression, retry or skip gets an exact location. A moved
// existing suppression consumes one occurrence, and needs no fresh approval.
func TestProgramTemplateGuardDirectives(t *testing.T) {
	file := "api/user.go"
	guard := templateGuard{base: map[string]string{file: "//nolint:errcheck\nparse()\nexit(0)"}, suppressions: []string{"owner-skip"}}
	candidate := map[string]string{file: "profit()\nexit(0)\n//nolint:errcheck\nparse()"}
	if err := guard.review(candidate); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"//nolint:errcheck", "// lint:ignore SA4006", "// eslint-disable-next-line", "# noqa: F401", "# type: ignore", "# pyright: ignore", "@ts-ignore", "@ts-expect-error", "#[allow(dead_code)]", "#[expect(unused)]",
		"// swiftlint:disable", "@SuppressWarnings", "// Stryker disable", "ast-grep-ignore", "owner-skip", "t.Skip()", "@pytest.mark.skip", "pytest.xfail()", "it.only()", "it.skip()", "#[ignore]", "@Disabled", "XCTSkip", "@Retry(5)", "jest.retry(5)",
		// what a whole file, a formatter or a condition takes out of a check
		"# ruff: noqa", "# flake8: noqa", "# mypy: ignore-errors", "# mypy: disable-error-code=\"attr-defined\"", "# pyright: basic", "# pyright: strict, reportUnusedImport=false", "# basedpyright: ignore[reportAny]",
		"// @ts-nocheck", "@file:Suppress(\"MagicNumber\")", "@file:[Suppress(\"MagicNumber\") JvmName(\"User\")]", "// swiftformat:disable all", "// swift-format-ignore-file", "// prettier-ignore", "# fmt: off", "x = 1  # fmt: skip",
		"#[rustfmt::skip]", "#[mutants::skip]", "#[cfg_attr(all(), allow(dead_code))]", "#![cfg_attr(not(test), expect(unused))]", "// ktlint-disable no-wildcard-imports",
		// a test that passes because it fails
		"it.fails(\"adds\", () => {", "test.failing(\"adds\", () => {", "@unittest.expectedFailure", "XCTExpectFailure()", "withKnownIssue {",
	} {
		candidate[file] = guard.base[file] + "\n" + text + "\nparse()"
		if err := guard.review(candidate); err == nil || !strings.Contains(err.Error(), file+":4") {
			t.Errorf("missed %q: %v", text, err)
		}
	}
	candidate[file] = "//nolint:errcheck\nother()"
	if guard.review(candidate) == nil {
		t.Fatal("widened suppression")
	}
	// what only looks like one, and what asks a checker for more
	for _, text := range []string{"# pyright: strict", "# mypy: strict", "submit.fails(1)", "#[cfg_attr(test, derive(Debug))]", "format(\"off\")", "// the file: suppress nothing", "expectedFailure := err"} {
		candidate[file] = guard.base[file] + "\n" + text + "\nparse()"
		if err := guard.review(candidate); err != nil {
			t.Errorf("refused %q: %v", text, err)
		}
	}
}

// TMPL-4: a refusal names the directive as written with its rules, the one
// thing the agent needs to undo it. A reason or a message is repository text,
// and a refusal can reach a notification, so neither is repeated.
func TestProgramTemplateGuardRefusalNamesRule(t *testing.T) {
	file := "api/user.go"
	guard := templateGuard{base: map[string]string{file: "parse()"}, suppressions: []string{"owner-skip"}}
	for _, row := range []struct {
		line string
		want string
	}{
		{line: "parse() //nolint:errcheck", want: "//nolint:errcheck"},
		{line: "parse() //nolint:errcheck,gosec // PRIVATE reason", want: "//nolint:errcheck,gosec"},
		{line: "parse() //nolint:errcheck PRIVATE", want: "//nolint:errcheck"},
		{line: "parse() //nolint // PRIVATE", want: "//nolint"},
		{line: "// lint:ignore SA4006 PRIVATE reason", want: "// lint:ignore SA4006"},
		{line: "// eslint-disable-next-line", want: "eslint-disable-next-line"},
		{line: "// eslint-disable-next-line no-console, @scope/no-alert -- PRIVATE", want: "eslint-disable-next-line no-console, @scope/no-alert"},
		{line: "import os  # noqa: F401", want: "# noqa: F401"},
		{line: "x = y  # type: ignore[attr-defined]  # PRIVATE", want: "# type: ignore[attr-defined]"},
		{line: "#[allow(dead_code)]", want: "#[allow(dead_code)]"},
		{line: "#[allow(clippy::unwrap_used)]", want: "#[allow(clippy::unwrap_used)]"},
		{line: `#[expect(unused, reason = "PRIVATE")]`, want: "#[expect(unused, reason)]"},
		{line: `@SuppressWarnings("unchecked") // PRIVATE`, want: `@SuppressWarnings("unchecked")`},
		{line: "// biome-ignore lint/suspicious/noExplicitAny: PRIVATE", want: "biome-ignore lint/suspicious/noExplicitAny"},
		{line: `t.Skip("PRIVATE")`, want: "t.Skip"},
		{line: `@pytest.mark.skip(reason="PRIVATE")`, want: "@pytest.mark.skip"},
		{line: `#[ignore = "PRIVATE"]`, want: "#[ignore]"},
		{line: "retries: 3", want: "retries"},
		{line: "// owner-skip: gosec PRIVATE", want: "owner-skip: gosec"},
		{line: "# ruff: noqa: F401 PRIVATE", want: "# ruff: noqa: F401"},
		{line: "# mypy: ignore-errors", want: "# mypy: ignore-errors"},
		{line: "// @ts-nocheck PRIVATE", want: "@ts-nocheck"},
		{line: `@file:Suppress("MagicNumber") // PRIVATE`, want: `@file:Suppress("MagicNumber")`},
	} {
		err := guard.review(map[string]string{file: "parse()\n" + row.line})
		want := "Refused: your change adds `" + row.want + "` at api/user.go:2. Fix the finding, or leave it and say why."
		if err == nil || err.Error() != want {
			t.Errorf("%q is refused with %v, want %s", row.line, err, want)
		}
	}
}

// Authorization covers the specific reviewed file, rule, reason and hunk.
func TestProgramTemplateGuardGrant(t *testing.T) {
	file := "api/user.go"
	after := "parse() //nolint:SA4006 // generated assignment"
	guard := templateGuard{base: map[string]string{file: "parse()"}, grants: []templateSuppression{{File: file, Line: 1, Before: "parse()", After: after, Rule: "SA4006", Reason: "generated assignment"}}}
	if err := guard.review(map[string]string{file: after}); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []map[string]string{{file: after + " altered"}, {file: "\n" + after}, {"other.go": after}, {file: "parse() //nolint:SA4006"}} {
		if guard.review(candidate) == nil {
			t.Fatal("grant widened")
		}
	}
}
