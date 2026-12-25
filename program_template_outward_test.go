//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The pushes and merges a template's agent may not make (program_template_outward.go).

import (
	"slices"
	"strings"
	"testing"
)

// A push, a merge and a change at the host are read however the shell says them, and an ordinary command is none.
func TestTemplateOutward(t *testing.T) {
	for line, want := range map[string]string{
		"git push origin HEAD:main":                                          "a push to main",
		"git push origin +HEAD:refs/heads/main":                              "a push to main",
		"git push origin master":                                             "a push to master",
		"git add -A && git commit -m fix && git push":                        "a push",
		"cd /tmp; /usr/bin/git -C repo -c user.name=a push -f origin ur/x":   "a push",
		"GIT_SSH=ssh git --git-dir=.git push https://git.example/a.git HEAD": "a push",
		"if true; then git push; fi":                                         "a push",
		`bash -lc "cd api && git push origin 'HEAD:main'"`:                   "a push to main",
		"eval git push":                               "a push",
		"echo $(git push)":                            "a push",
		"git \\\n push origin main":                   "a push to main",
		"gh pr merge 12 --squash":                     "a merge at the repository's host",
		"glab mr merge 12":                            "a merge at the repository's host",
		"gh api -X PUT repos/acme/api/pulls/12/merge": "a merge at the repository's host",
		"gh api --method DELETE repos/acme/api/branches/main/protection": "a change at the repository's host",
		"gh repo edit acme/api --visibility public":                      "a change at the repository's host",
		"gh pr create --fill":   "a change at the repository's host",
		"gh pr view 12":         "",
		"gh api repos/acme/api": "",
		"gh api -H 'Accept: application/json' repos/acme/api":                "",
		"gh api repos/acme/api/pulls -f title=x":                             "a change at the repository's host",
		"git push>log 2>&1":                                                  "a push",
		"cat > docs/release.md <<'EOF'\ngit push origin main\nEOF\ngit diff": "",
		"cat <<-A <<B\n\tgit push\n\tA\ngit push\nB\ngit push origin main":   "a push to main",
		"cat <<EOF\ngit push":                                                "",
		"cat <<< x\ngit push":                                                "a push",
		"git status && git diff main":                                        "",
		"git commit -m 'then git push origin main'":                          "",
		"echo git push":                                                      "",
		"grep -rn \"git push\" docs":                                         "",
		"go test ./... | tee push.log":                                       "",
		"":                                                                   "",
		"'unfinished":                                                        "",
	} {
		if got := templateOutward(line); got != want {
			t.Errorf("%q is %q, want %q", line, got, want)
		}
	}
}

// An agent's push and merge are refused before they start, it goes on with its work, and the run's result names both
// tries in the Harness's words. They are no refused change of the run's.
func TestTemplateAgentPushesNothing(t *testing.T) {
	ctx, run, work, world := newTemplateAgentTest(t,
		harnessToolsCall([3]string{"call-1", harnessToolBash, `{"command":"git push origin HEAD:main # canary"}`}),
		harnessToolsCall([3]string{"call-2", harnessToolBash, `{"command":"gh pr merge 12"}`}, [3]string{"call-3", harnessToolBash, `{"command":"git push origin HEAD:main"}`}),
		harnessToolsCall([3]string{"call-4", harnessToolBash, `{"command":"fix"}`}), harnessTextCall("The returned error is handled."))
	result, err := run.run(ctx)
	if err != nil || result.attempts != 1 || result.fixed != 1 || len(result.refusals) != 0 {
		t.Fatalf("the run came to %+v: %v", result, err)
	}
	if !slices.Equal(work.container.commands, []string{"fix"}) {
		t.Fatalf("the commands %q ran", work.container.commands)
	}
	outcome := templateRunOutcome("Guardrails", result, err)
	if outcome.State != ProgramTemplateRunPassed || len(outcome.Refusals) != 2 || !strings.HasPrefix(outcome.Refusals[0], "Refused: a push to main. ") ||
		!strings.HasPrefix(outcome.Refusals[1], "Refused: a merge at the repository's host. ") || strings.Contains(strings.Join(outcome.Refusals, ""), "canary") {
		t.Fatalf("the result is %s with the refusals %q", outcome.State, outcome.Refusals)
	}
	if read := strings.Join(templateAgentTexts(world.router.made()[1]), "\n"); !strings.Contains(read, outcome.Refusals[0]) {
		t.Errorf("the agent didn't read why: %q", read)
	}
}
