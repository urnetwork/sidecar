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
		// the call that puts a file back gives its very bytes, without a newline at its end and with those that end its lines
		{script: `cp /evs/house/list.csv /tmp/was.csv; sed -i 's/Pier 6/Dock 9/' /evs/house/list.csv; grep -c Dock /evs/house/list.csv`, version: 5,
			says: []string{"1\n[sidecar] changed 1 file, 1 line; new 1 file, 2 lines\n[sidecar] The place held another number", "\n  to put the file back: ur evs read /evs/house/list.csv --version 3 > /evs/house/list.csv\n"}},
		{script: `ur evs read /evs/house/list.csv --version 3 > /evs/house/list.csv; cmp /tmp/was.csv /evs/house/list.csv && echo the same`, version: 5, says: []string{"the same\n"}},
		// a repository that nobody made takes no file, and says so with a / at its end too
		{script: `mv /evs/house/list.csv /evs/attic/`, version: 5, fails: true, says: []string{"mv: cannot move '/evs/house/list.csv' to '/evs/attic/': there is no repository \"attic\". There are 2: boat, house\n",
			"\n[sidecar] Nothing was moved: /evs/house/list.csv is where it was, and can be changed there\n[sidecar] A new repository is made by your person alone. Do all the rest of what they asked now. Then ask them in your last message to run: ur repo create attic"}},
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
