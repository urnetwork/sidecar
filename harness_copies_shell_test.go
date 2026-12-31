//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	_ "github.com/urnetwork/sidecar/scriptevs"
)

// SHL-14. What a person would type works from beginning to end in an agent's script: into a repository's folder, change a file,
// commit and push, with no clone and no other path.
func TestAgentsScriptChangesAGitRepositoryInItsFolder(t *testing.T) {
	run := sidecar.RunCopiesScriptForTest(t)
	const told = "\n[sidecar] /evs/boat is a Git repository: its changes stay on this device until git -C /evs/boat add -A, git -C /evs/boat commit -m \"...\" and git -C /evs/boat push\n"
	for _, step := range []struct {
		script  string
		version uint64
		// Whether it ends with exit 1.
		fails bool
		says  []string
		never string
	}{
		{script: `cd /evs/boat && sed -i 's/wick/glass/' src/lamp.txt && git commit -am "Glass" && git push`, version: 3,
			says: []string{"1 file changed, 1 insertion(+), 1 deletion(-)", "main -> main", told}},
		{script: `cd /evs/boat/src; printf 'oak\n' > new.txt; git add new.txt; git status -s; git commit -qm Oak; git push; git log --oneline | wc -l`, version: 4,
			says: []string{"A  new.txt", "main -> main", "4\n"}, never: "[main"},
		{script: `mkdir -p /evs/boat/docs && cp /evs/boat/README.md /evs/boat/docs/first.md && cd /evs/boat && git add -A && git commit -m Docs && git push -u origin main`, version: 5,
			says: []string{"create mode 100644 docs/first.md", "main -> main"}, never: told},
		{script: `cd /evs/boat; grep -c glass src/lamp.txt; cat docs/first.md; git status -s; git diff HEAD~3 --stat | tail -1`, version: 5,
			says: []string{"1\nRead me first.\n 3 files changed"}},
		// what we say of git is no output of its own: no script takes it for some, and no reader for a program's
		{script: `cd /evs/boat; [ -z "$(git add README.md 2>&1; git status -s 2>&1)" ] && echo clean`, version: 5,
			says: []string{"clean\n[sidecar] Nothing was added: README.md is as it was."}},
		// the call that puts a line back gives the file's very bytes, without a newline at its end and with those that end its lines
		{script: `cp /evs/house/list.csv /tmp/was.csv; sed -i 's/Pier [6]/Dock 9/' /evs/house/list.csv; grep -c Dock /evs/house/list.csv`, version: 5,
			says: []string{"1\n[sidecar] changed 1 file, 1 line; new 1 file, 2 lines\n[sidecar] The place held another number", "\n  to put that line back: ur evs undo /evs/house/list.csv --version 4 --line 2\n"}},
		{script: `ur evs undo /evs/house/list.csv --version 4 --line 2; cmp /tmp/was.csv /evs/house/list.csv && echo the same`, version: 5, says: []string{"the same\n"}},
		// a repository that nobody made takes no file, and says so with a / at its end too
		{script: `mv /evs/house/list.csv /evs/attic/`, version: 5, fails: true, says: []string{"mv: cannot move '/evs/house/list.csv' to '/evs/attic/': there is no repository \"attic\". There are 2: boat, house\n",
			"\n[sidecar] Nothing was moved: /evs/house/list.csv is where it was, and can be changed there\n[sidecar] Your person named no repository \"attic\", and only they make one. Use one that there is: /evs/boat, /evs/house"}},
		{script: `cat /evs/attic/list.csv`, version: 5, fails: true, says: []string{"[sidecar] /evs/attic/list.csv isn't there. There is /evs/house/list.csv"}},
		// each file of a repository of files is saved as it is written, so the same words end well there too
		{script: `cd /evs/house && printf 'due\n' > rent.md && git add -A && git commit -m Rent && git push && echo all`, version: 5,
			says: []string{"all\n", "\n[sidecar] /evs/house saves each file as it is written, so nothing is left to push"}},
	} {
		answer, version := run(step.script)
		if version != step.version {
			t.Errorf("%s: boat stands at version %d, not %d: %s", step.script, version, step.version, answer)
		}
		if strings.Contains(answer, "> [sidecar]") || strings.Contains(answer, "[sidecar] exit 1") != step.fails {
			t.Errorf("%s: %s", step.script, answer)
		}
		for _, want := range step.says {
			if !strings.Contains(answer, want) {
				t.Errorf("%s: no %q in %s", step.script, want, answer)
			}
		}
		if step.never != "" && strings.Contains(answer, step.never) {
			t.Errorf("%s: says again what was said: %s", step.script, answer)
		}
	}
}

// SHL-14. That git writes a repository isn't known at each moment, since a client says it of the newest version alone. A
// script that finds it unknown changes the repository all the same, whatever looked at it before, and reads the changes of
// its own run and not what stands on main. The first change is told by its lines too, known or not.
func TestAgentsScriptChangesAGitRepositoryWhoseModeIsUnknown(t *testing.T) {
	const change = `sed -i 's/first/twice/' /evs/boat/README.md`
	run := func(script string) [2]any {
		return [2]any{sidecar.HarnessToolUrBash, map[string]any{"command": script}}
	}
	git := func(words ...string) [2]any { return [2]any{sidecar.HarnessToolGit, map[string]any{"args": words}} }
	for name, before := range map[string][][2]any{
		"at once": {},
		"after looks by the script": {run(`find /evs/boat -type f -name '*lamp*' -exec sed -i 's/first/twice/' {} +`), run(`git -C /evs/boat status`),
			run(`cat /evs/boat/README.md`), run(`cat /evs/boat/src/lamp.txt`)},
		"after git's own": {git("status"), git("-C", "/evs/boat", "status")},
		"after a change":  {run(`sed -i 's/wick/glass/' /evs/boat/src/lamp.txt`)},
	} {
		for _, known := range []string{"never", "before", "always"} {
			callCount := 0
			call := sidecar.CallCopiesToolForTest(t, func() bool { return known == "never" || known == "before" && len(before) <= callCount })
			for _, one := range before {
				call(one[0].(string), one[1].(map[string]any))
				callCount += 1
			}
			changed, version := call(sidecar.HarnessToolUrBash, map[string]any{"command": change})
			if version != 2 || strings.Contains(changed, "denied") || !strings.Contains(changed, "[sidecar] changed /evs/boat/README.md: 1 line changed") {
				t.Errorf("%s, known %s, at version %d: %s", name, known, version, changed)
				continue
			}
			call("write", map[string]any{"path": "/evs/boat/src/lamp.txt", "content": "oil\nlamp\n"})
			for script, want := range map[string]string{`cat /evs/boat/README.md`: "Read me twice.", `grep -c oil /evs/boat/src/lamp.txt`: "1\n", `sed -n 1p /evs/boat/src/lamp.txt`: "oil\n",
				`git -C /evs/boat status -s`: " M README.md\n M src/lamp.txt\n"} {
				if answer, _ := call(sidecar.HarnessToolUrBash, map[string]any{"command": script}); !strings.HasPrefix(answer, want) {
					t.Errorf("%s, known %s: %s says %q", name, known, script, answer)
				}
			}
			if pushed, version := call(sidecar.HarnessToolUrBash, map[string]any{"command": `cd /evs/boat && git commit -qam Oil && git push`}); version != 3 || !strings.Contains(pushed, "main -> main") {
				t.Errorf("%s, known %s, at version %d: %s", name, known, version, pushed)
			}
		}
	}
}
