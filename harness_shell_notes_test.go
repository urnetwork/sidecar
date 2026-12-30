//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"path"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A shell whose scripts are functions, for what is said beside a script's output. The commands themselves are package
// bash's, and what they tell the watch is tested there.
type testNoteShell struct {
	t   *testing.T
	run func(script *testNoteScript)
}

type testNoteScript struct {
	*testing.T
	ctx    context.Context
	script *HarnessScript
	end    *HarnessScriptEnd
}

func (self *testNoteShell) RunScript(ctx context.Context, script *HarnessScript) (*HarnessScriptEnd, error) {
	run := &testNoteScript{T: self.t, ctx: ctx, script: script, end: &HarnessScriptEnd{Temporary: "scratch"}}
	self.run(run)
	return run.end, nil
}

func (self *testNoteScript) list(repoId Id, folder string) {
	if err := self.script.Files(self.ctx, DaemonMethodScriptList, &ScriptPlace{RepoId: repoId, Path: folder}, &ScriptListReply{}); err != nil {
		self.Error(err)
	}
}

func (self *testNoteScript) read(repoId Id, name string) (string, uint64) {
	reply := &ScriptReadReply{}
	if err := self.script.Files(self.ctx, DaemonMethodScriptRead, &ScriptReadParams{ScriptPlace: ScriptPlace{RepoId: repoId, Path: name}}, reply); err != nil {
		self.Error(err)
	}
	if reply.Refusal != nil {
		return "", 0
	}
	return string(reply.Content), reply.Version.Version
}

func (self *testNoteScript) save(repoId Id, changes ...*ScriptChange) {
	reply := &ScriptSaveReply{}
	if err := self.script.Files(self.ctx, DaemonMethodScriptSave, &ScriptSaveParams{RepoId: repoId, Changes: changes}, reply); err != nil || reply.Refusal != nil {
		self.Errorf("not saved: %v %+v", err, reply.Refusal)
	}
}

// Searches files for a word as grep does, and tells the watch of it.
func (self *testNoteScript) grep(repoId Id, folder string, word string, names ...string) {
	watch := self.script.Watch.Search(&HarnessScriptSearch{Patterns: []string{word}, Places: []string{folder}})
	found := false
	for _, name := range names {
		text, _ := self.read(repoId, name)
		watch.File(path.Join(folder, name))
		for i, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			if strings.Contains(line, word) {
				found = true
				self.end.Stdout += name + ":" + line + "\n"
				continue
			}
			watch.Line(i+1, []byte(line))
		}
	}
	watch.End(found)
}

type testNoteWorld struct {
	*harnessTestWorld
	network *harnessTestNetwork
	repoId  Id
	repo    *harnessTestEvsRepo
	shell   *testNoteShell
	agent   *harnessAgent
	calls   int
}

// A network with the repository shed, whose agent has ur_bash.
func newTestNoteWorld(t *testing.T) *testNoteWorld {
	t.Helper()
	network := newHarnessTestNetwork()
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.names = map[Id]string{repoId: "shed"}
	shell := &testNoteShell{t: t}
	spec := &HarnessToolSpec{Name: HarnessToolUrBash, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: func(harness *Harness) (HarnessTool, error) {
		return &harnessShellTool{harness: harness, shell: shell}, nil
	}}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{HarnessToolUrBash: spec}, &HarnessArgs{Network: network})
	return &testNoteWorld{harnessTestWorld: world, network: network, repoId: repoId, repo: repo, shell: shell,
		agent: world.agent(t, &HarnessAgentSpec{Tools: []string{HarnessToolUrBash}}).(*harnessAgent)}
}

// What the model reads of a script, and its members.
func (self *testNoteWorld) answer(t *testing.T, script string, run func(script *testNoteScript)) (string, *harnessShellResult) {
	t.Helper()
	self.shell.run = run
	self.calls += 1
	id := strings.Repeat("s", self.calls)
	self.router.script(harnessToolsCall(shellCall(id, script)), harnessTextCall("Done."))
	harnessPromptIdle(t, self.agent, "go on")
	harnessAwaitIdle(t, self.agent)
	made := self.router.made()
	text := testHarnessAskToolText(t, made[len(made)-1], id)
	result := &harnessShellResult{}
	if err := json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(text, HarnessUntrustedBegin+"\n"), "\n"+HarnessUntrustedEnd)), result); err != nil {
		t.Fatalf("%s: %s", text, err)
	}
	return text, result
}

// What a stranger wrote and the script didn't look at is no part of what is said beside its output, and nothing that is
// said there taints or marks the run.
func TestShellNotesNeitherTaintNorMark(t *testing.T) {
	world := newTestNoteWorld(t)
	vaultId, vault := world.network.addRepo(protocol.RepoKind_REPO_KIND_VAULT)
	world.network.names[vaultId] = "vault"
	world.repo.put("in/a.md", "a stranger's words\n", NewId(), &EvsPushProvenance{Tainted: true})
	world.repo.put("in/sums.csv", "who,sum\nstranger,1\n", NewId(), nil)
	world.repo.put("own/sums.csv", "who,sum\nOrin,2\n", world.network.identity.SidecarId, &EvsPushProvenance{})
	vault.put("keys/sums.csv", "who,sum\nhidden,3\n", world.network.identity.SidecarId, &EvsPushProvenance{})
	text, result := world.answer(t, "printf 'mine\\n' > in/a.md; find . -name sums.csv", func(script *testNoteScript) {
		script.save(world.repoId, &ScriptChange{Path: "in/a.md", Content: []byte("mine\n"), BaseVersion: 3})
		for _, folder := range []string{"in", "own"} {
			script.list(world.repoId, folder)
		}
		script.list(vaultId, "keys")
		script.end.Stdout = "in/sums.csv\nown/sums.csv\nkeys/sums.csv\n"
	})
	if result.Changed != "changed /evs/shed/in/a.md, 1 line now" {
		t.Errorf("changed: %s", result.Changed)
	}
	if strings.Contains(text, "stranger") || strings.Contains(text, "hidden") || strings.Contains(result.Files, "/vault") || strings.HasPrefix(text, HarnessUntrustedBegin) {
		t.Errorf("the model reads %s", text)
	}
	run := world.agent.run
	if marks, err := run.Marks(); run.Tainted() || err != nil || marks != 0 {
		t.Errorf("tainted %t, marks %d %v", run.Tainted(), marks, err)
	}
	// a script that read the stranger's own words has them marked, and the lines beside them too
	world.repo.put("in/b.md", "a stranger's lamp\n", NewId(), &EvsPushProvenance{Tainted: true})
	text, result = world.answer(t, "sed -i s/lamp/torch/ in/b.md", func(script *testNoteScript) {
		script.read(world.repoId, "in/b.md")
		script.save(world.repoId, &ScriptChange{Path: "in/b.md", Content: []byte("a stranger's torch\n"), BaseVersion: 3})
	})
	if !strings.Contains(result.Changed, "1 - a stranger's lamp") || !strings.HasPrefix(text, HarnessUntrustedBegin) || !strings.HasSuffix(text, HarnessUntrustedEnd) || !run.Tainted() {
		t.Errorf("the model reads %s", text)
	}
}

// A line that holds one of the daemon's own credentials takes the note with it, and not the answer.
func TestShellNotesLeaveOutACredential(t *testing.T) {
	world := newTestNoteWorld(t)
	world.network.credential = "daemon-credential"
	world.repo.put("a.md", "daemon-credential\nlamp\n", world.network.identity.SidecarId, &EvsPushProvenance{})
	text, result := world.answer(t, "printf 'torch\\n' > a.md", func(script *testNoteScript) {
		script.save(world.repoId, &ScriptChange{Path: "a.md", Content: []byte("torch\n"), BaseVersion: 3})
		script.end.Stdout = "done\n"
	})
	if strings.Contains(text, "daemon-credential") || result.Changed != "" || result.Stdout != "done\n" {
		t.Errorf("the model reads %s", text)
	}
}

// What changed is told from before the script to after it, whatever it did in between, with where a file went and what a
// new one was made after.
func TestShellSaysWhatItChanged(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("list.csv", "who,place\nOrin,Quay 4\nTamsin,Quay 41\n", own, &EvsPushProvenance{})
	world.repo.put("old.md", "old\n", own, &EvsPushProvenance{})
	world.repo.put("gone.md", "gone\n", own, &EvsPushProvenance{})
	world.repo.put("away.md", "away\n", own, &EvsPushProvenance{})
	world.repo.put("1/a.csv", "day,who,sum\n2025-05-04,Orin,2\n", own, &EvsPushProvenance{})
	world.repo.put("2/a.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
	_, result := world.answer(t, "a script", func(script *testNoteScript) {
		script.read(world.repoId, "1/a.csv")
		script.read(world.repoId, "2/a.csv")
		// twice, and told of once
		script.save(world.repoId, &ScriptChange{Path: "list.csv", Content: []byte("who,place\nOrin,Pier 9\n"), BaseVersion: 3})
		script.save(world.repoId, &ScriptChange{Path: "list.csv", Content: []byte("who,place\nOrin,Pier 9\nTamsin,Pier 91\n"), BaseVersion: 4})
		script.save(world.repoId, &ScriptChange{Path: "attic/old.md", Content: []byte("old\n")}, &ScriptChange{Path: "old.md", Remove: true, BaseVersion: 3})
		script.script.Watch.Moved("/evs/shed/old.md", "/evs/shed/attic/old.md")
		script.save(world.repoId, &ScriptChange{Path: "gone.md", Remove: true, BaseVersion: 3})
		script.save(world.repoId, &ScriptChange{Path: "away.md", Remove: true, BaseVersion: 3})
		script.script.Watch.Moved("/evs/shed/away.md", "/tmp/away.md")
		script.save(world.repoId, &ScriptChange{Path: "sums.csv", Content: []byte("Orin,5\nwho,0\n")})
		// made and taken away again
		script.save(world.repoId, &ScriptChange{Path: "part.md", Content: []byte("x\n")})
		script.save(world.repoId, &ScriptChange{Path: "part.md", Remove: true, BaseVersion: 4})
	})
	want := `changed /evs/shed/list.csv: 2 lines changed (columns who,place)
  2 - Orin,Quay 4
  2 + Orin,Pier 9
  3 - Tamsin,Quay 41
  3 + Tamsin,Pier 91
moved /evs/shed/old.md to /evs/shed/attic/old.md. Nothing else is in its folder
deleted /evs/shed/gone.md. Version 3 of it is kept: ur evs read /evs/shed/gone.md --version 3
moved /evs/shed/away.md to /tmp/away.md, out of your person's files
new /evs/shed/sums.csv, 2 lines, after reading 2 files: /evs/shed/1/a.csv, /evs/shed/2/a.csv. Beside it: 1/, 2/, attic/, list.csv
  1 + Orin,5
  2 + who,0
  its first row isn't a header: Orin,5
  line 2 holds a header's words, not a row's: who,0`
	if result.Changed != want {
		t.Errorf("got\n%s\nwant\n%s", result.Changed, want)
	}
}

// Tables that are alike are told apart, a row comes with the names of its columns, and a file that has older versions is
// said to have them.
func TestShellTellsFilesApart(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("1/a.csv", "day,who,sum\n2025-05-04,Orin,2\n2025-05-09,Wren,4\n", own, &EvsPushProvenance{})
	world.repo.put("2/a.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
	_, result := world.answer(t, "grep -r Orin /evs/shed", func(script *testNoteScript) {
		script.grep(world.repoId, "/evs/shed", "Orin", "1/a.csv", "2/a.csv")
	})
	day := harnessNoteDay(testHarnessTime.UnixMilli())
	want := "/evs/shed/1/a.csv  2 rows; 2025-05-04 to 2025-05-09; last changed " + day + "; columns day,who,sum; this is version 3, and the older ones: ur evs history /evs/shed/1/a.csv\n" +
		"/evs/shed/2/a.csv  1 row; 2026-05-04 to 2026-05-04; last changed " + day + "; the same columns; this is version 3, and the older ones: ur evs history /evs/shed/2/a.csv"
	if result.Files != want || result.Near != "" || result.Changed != "" {
		t.Errorf("got\n%s\nwant\n%s", result.Files, want)
	}
	// a listing alone tells them apart too
	_, result = world.answer(t, "find /evs/shed -name a.csv", func(script *testNoteScript) {
		script.list(world.repoId, "1")
		script.list(world.repoId, "2")
		script.end.Stdout = "/evs/shed/1/a.csv\n/evs/shed/2/a.csv\n"
	})
	if !strings.Contains(result.Files, "/evs/shed/1/a.csv  2 rows; 2025-05-04 to 2025-05-09;") || strings.Contains(result.Files, "history") {
		t.Errorf("files: %s", result.Files)
	}
	// what the output has already isn't said again
	_, result = world.answer(t, "cat /evs/shed/2/a.csv", func(script *testNoteScript) {
		script.end.Stdout, _ = script.read(world.repoId, "2/a.csv")
	})
	if result.Files != "/evs/shed/2/a.csv  this is version 3, and the older ones: ur evs history /evs/shed/2/a.csv" {
		t.Errorf("files: %s", result.Files)
	}
}

// A search that finds nothing is answered with what is near, of files that the script itself read, and one that finds
// something isn't.
func TestShellSaysWhatIsNear(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("a.md", "one lamp, blue\n", own, &EvsPushProvenance{})
	world.repo.put("b.csv", "who,what,days\nOrin,ladder,12\n", own, &EvsPushProvenance{})
	_, result := world.answer(t, "grep -r 'blue lamp' /evs/shed", func(script *testNoteScript) {
		script.grep(world.repoId, "/evs/shed", "blue lamp", "a.md", "b.csv")
		script.end.Status = 1
	})
	want := `Nothing holds "blue lamp". The nearest of 2 files searched:
  /evs/shed/a.md:1  2 of 2 words: blue, lamp   "one lamp, blue"
Files that hold each word: blue 1, lamp 1`
	if result.Near != want || result.Stdout != "" || result.ExitCode != 1 {
		t.Errorf("got\n%s\nwant\n%s", result.Near, want)
	}
	_, result = world.answer(t, "grep -r laddder /evs/shed", func(script *testNoteScript) {
		script.grep(world.repoId, "/evs/shed", "laddder", "a.md", "b.csv")
	})
	if !strings.Contains(result.Near, `ladder  in 1 file, as /evs/shed/b.csv:2   "Orin,ladder,12" (columns who,what,days)`) {
		t.Errorf("near: %s", result.Near)
	}
	_, result = world.answer(t, "grep -r laddder /evs/shed || grep -r lamp /evs/shed", func(script *testNoteScript) {
		script.grep(world.repoId, "/evs/shed", "laddder", "a.md", "b.csv")
		script.grep(world.repoId, "/evs/shed", "lamp", "a.md", "b.csv")
	})
	if result.Near != "" {
		t.Errorf("near: %s", result.Near)
	}
}
