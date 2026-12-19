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
