//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/calc"
	"github.com/urnetwork/sidecar/protocol"
)

// A shell whose scripts are functions, for what is said beside a script's output. The commands themselves are package
// bash's, and what they tell the watch is tested there.
type testNoteShell struct {
	t   *testing.T
	run func(script *testNoteScript)
	// What the UI had of the last answer.
	details atomic.Pointer[[]byte]
}

// ur_bash, whose members the test reads beside its text.
type testNoteTool struct {
	*harnessShellTool
	shell *testNoteShell
}

func (self *testNoteTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	result, err := self.harnessShellTool.Execute(ctx, callId, args, update)
	if err == nil {
		self.shell.details.Store(&result.Details)
	}
	return result, err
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
	return newTestNoteWorldWith(t)
}

// The same, whose agent has more tools.
func newTestNoteWorldWith(t *testing.T, more ...*HarnessToolSpec) *testNoteWorld {
	t.Helper()
	network := newHarnessTestNetwork()
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.names = map[Id]string{repoId: "shed"}
	shell := &testNoteShell{t: t}
	spec := &HarnessToolSpec{Name: HarnessToolUrBash, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: func(harness *Harness) (HarnessTool, error) {
		return &testNoteTool{harnessShellTool: &harnessShellTool{harness: harness, shell: shell}, shell: shell}, nil
	}}
	specs, names := map[string]*HarnessToolSpec{}, []string{}
	for _, spec := range append([]*HarnessToolSpec{spec}, more...) {
		specs[spec.Name], names = spec, append(names, spec.Name)
	}
	world := newHarnessTestWorld(t, nil, specs, &HarnessArgs{Network: network})
	return &testNoteWorld{harnessTestWorld: world, network: network, repoId: repoId, repo: repo, shell: shell,
		agent: world.agent(t, &HarnessAgentSpec{Tools: names}).(*harnessAgent)}
}

// What the model reads of a script, and its members.
func (self *testNoteWorld) answer(t *testing.T, script string, run func(script *testNoteScript)) (string, *harnessShellResult) {
	t.Helper()
	self.shell.run = run
	self.calls += 1
	id := strings.Repeat("s", self.calls)
	self.router.script(harnessToolsCall(shellCall(id, script)), harnessTextCall("Done."))
	if self.agent.harness.settings.EndFactsCount != 0 {
		// after the look at what is open, where something is
		self.router.script(harnessTextCall("Done."))
		defer self.router.leave()
	}
	harnessPromptIdle(t, self.agent, "go on")
	harnessAwaitIdle(t, self.agent)
	made := self.router.made()
	text := testHarnessAskToolText(t, made[len(made)-1], id)
	result := &harnessShellResult{}
	if err := json.Unmarshal(*self.shell.details.Load(), result); err != nil {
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
	if result.Changed != "changed /evs/shed/in/a.md, 1 line now\nversion 3 of it is kept: ur evs read /evs/shed/in/a.md --version 3" {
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
	if !strings.Contains(result.Changed, `1 - "a stranger's lamp"`) || !strings.HasPrefix(text, HarnessUntrustedBegin) || !strings.HasSuffix(text, HarnessUntrustedEnd) || !run.Tainted() {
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
	world.repo.put("list.csv", "who,place\nOrin,pine\nTamsin,pineapple\n", own, &EvsPushProvenance{})
	world.repo.put("old.md", "old\n", own, &EvsPushProvenance{})
	world.repo.put("gone.md", "gone\n", own, &EvsPushProvenance{})
	world.repo.put("away.md", "away\n", own, &EvsPushProvenance{})
	world.repo.put("1/a.csv", "day,who,sum\n2025-05-04,Orin,2\n", own, &EvsPushProvenance{})
	world.repo.put("2/a.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
	_, result := world.answer(t, "a script", func(script *testNoteScript) {
		script.read(world.repoId, "1/a.csv")
		script.read(world.repoId, "2/a.csv")
		script.script.Watch.Replaced("/evs/shed/list.csv", 2, []byte("Orin,pine"), 5, 9)
		script.script.Watch.Replaced("/evs/shed/list.csv", 3, []byte("Tamsin,pineapple"), 7, 11)
		// twice, and told of once
		script.save(world.repoId, &ScriptChange{Path: "list.csv", Content: []byte("who,place\nOrin,ash\n"), BaseVersion: 3})
		script.save(world.repoId, &ScriptChange{Path: "list.csv", Content: []byte("who,place\nOrin,ash\nTamsin,ashapple\n"), BaseVersion: 4})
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
	want := `1 of the 2 places held a longer word, "pineapple" and not "pine". It says "ashapple" now:
  /evs/shed/list.csv:3
  3 - "Tamsin,pineapple"
  3 + "Tamsin,ashapple"
  the file as it was before this: ur evs read /evs/shed/list.csv --version 3
5 files: 1 changed, 1 new, 2 moved, 1 deleted; 2 more were read and stay as they were
what stood there before is kept, as of /evs/shed/list.csv: ur evs read /evs/shed/list.csv --version 3
changed /evs/shed/list.csv: 2 lines changed
  2 - "Orin,pine"
  2 + "Orin,ash"
  3 - "Tamsin,pineapple"
  3 + "Tamsin,ashapple"
moved /evs/shed/old.md to /evs/shed/attic/old.md
/evs/shed/attic holds nothing else
deleted /evs/shed/gone.md
moved /evs/shed/away.md to /tmp/away.md, out of your person's files
new /evs/shed/sums.csv, 2 lines, after reading 2 files: /evs/shed/1/a.csv (1 row, 2025-05-04), /evs/shed/2/a.csv (1 row, 2026-05-04); no row stands in both
  it has no header: line 1 is a row already, "Orin,5". /evs/shed/1/a.csv has one: day,who,sum
  line 2 is the header of a file that was read, counted as a row: "who,0"
  1 + "Orin,5"
  2 + "who,0"
/evs/shed now holds 2 files and 3 folders: 1/, 2/, attic/, list.csv, sums.csv`
	if result.Changed != want {
		t.Errorf("got\n%s\nwant\n%s", result.Changed, want)
	}
}

// A read of a file tells of the newest version that took lines out of it, once, and of none that the agent itself wrote or
// that a stranger did.
func TestShellTellsOfAnOlderVersion(t *testing.T) {
	world := newTestNoteWorld(t)
	own, agentId := world.network.identity.SidecarId, world.agent.Id()
	put := func(name string, versions ...*harnessTestEvsFile) { world.repo.putVersions(name, own, versions...) }
	version := testEvsVersion
	person, draft, stranger := &EvsPushProvenance{}, &EvsPushProvenance{AgentId: &agentId}, &EvsPushProvenance{Tainted: true}
	put("paint.md", version("# Paint\n- a rag\n- linseed oil\n", person), version("# Paint\n- a rag\n", person), version("# Paint\n- a brush\n- a rag\n", person))
	put("list.md", version("one\n", person), version("one\na draft\n", draft), version("one\ntwo\n", draft))
	put("letter.md", version("a stranger's words\n", stranger), version("mine\n", person))
	many := "line 1\nline 2\nline 3\nline 4\n"
	put("many.md", version(many, person), version("line 5\n", person))
	world.repo.put("young.md", "a rag\n", own, person)
	for _, one := range [][2]string{
		{"paint.md", `/evs/shed/paint.md, 3 lines, version 3 of 2026-11-24. Version 2 took out 1 line, "- linseed oil". What each version changed: ur evs history /evs/shed/paint.md`},
		// once in a run
		{"paint.md", ""},
		{"list.md", ""},
		{"letter.md", "/evs/shed/letter.md, 1 line, version 2 of 2026-11-24, and an older one is kept: ur evs history /evs/shed/letter.md"},
		// a file that came after its repository's first save has no version below its own first
		{"young.md", ""},
		{"many.md", `/evs/shed/many.md, 1 line, version 2 of 2026-11-24. It took out 3 lines, from "line 2" on. What each version changed: ur evs history /evs/shed/many.md`},
	} {
		text, result := world.answer(t, "cat "+one[0], func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, one[0]) })
		if result.Files != one[1] || strings.Contains(text, "stranger") {
			t.Errorf("%s: got\n%s\nwant\n%s", one[0], result.Files, one[1])
		}
	}
	if world.agent.run.Tainted() {
		t.Error("the run is tainted")
	}
}

// A search in one file says which line of an older version has what it looks for and is gone, once, whether it found
// something or not, and no line of a stranger's.
func TestShellTellsOfALineThatIsGone(t *testing.T) {
	world := newTestNoteWorld(t)
	person := &EvsPushProvenance{}
	world.repo.putVersions("paint.md", world.network.identity.SidecarId, testEvsVersion("a red stranger\n", &EvsPushProvenance{Tainted: true}),
		testEvsVersion("- red ochre\n- red lead\n- chalk\n", person), testEvsVersion("- red lead\n- chalk\n", person), testEvsVersion("- red lead\n- chalk\n- lime\n", person))
	const gone = "Version 2 of /evs/shed/paint.md had \"- red ochre\", which isn't in it any more. That version: ur evs read /evs/shed/paint.md --version 2"
	for _, one := range []struct {
		word   string
		isTold bool
	}{{"red", true}, {"red", false}, {"ochre", true}, {"chalk", false}, {"stranger", false}} {
		_, result := world.answer(t, "grep "+one.word+" paint.md", func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", one.word, "paint.md") })
		if strings.HasSuffix(result.Files, gone) != one.isTold || strings.Contains(result.Files, "stranger") {
			t.Errorf("%s: %s", one.word, result.Files)
		}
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
	// what they share, their last change, sets them apart no more than one day is a time from it to itself
	want := `/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09
/evs/shed/2/a.csv  1 row, 2026-05-04
  the same columns, day,who,sum; no row stands in both`
	if !strings.HasPrefix(result.Files, want) || result.Near != "" || result.Changed != "" {
		t.Errorf("got\n%s\nwant\n%s", result.Files, want)
	}
	// a listing alone tells them apart too, a list and its copy in one folder as well, and shows no columns
	world.repo.put("3/b.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
	world.repo.put("3/b2.csv", "day,who,sum\n2026-05-04,Orin,3\n2026-05-09,Wren,4\n", own, &EvsPushProvenance{})
	_, result = world.answer(t, "grep -l Orin /evs/shed/3/*", func(script *testNoteScript) {
		script.read(world.repoId, "3/b.csv")
		script.read(world.repoId, "3/b2.csv")
		script.end.Stdout = "/evs/shed/3/b.csv\n/evs/shed/3/b2.csv\n"
	})
	if !strings.HasPrefix(result.Files, "/evs/shed/3/b.csv  1 row, 2026-05-04\n") || !strings.Contains(result.Files, "\n/evs/shed/3/b2.csv  2 rows, 2026-05-04 to 2026-05-09\n") || strings.Contains(result.Files, "day,who") {
		t.Errorf("files: %s", result.Files)
	}
	world.repo.put("4/a.csv", "day,who,sum\n2025-05-04,Orin,2\n2025-05-09,Wren,4\n", own, &EvsPushProvenance{})
	_, result = world.answer(t, "find /evs/shed -name a.csv", func(script *testNoteScript) {
		script.list(world.repoId, "2")
		script.list(world.repoId, "4")
		script.end.Stdout = "/evs/shed/2/a.csv\n/evs/shed/4/a.csv\n"
	})
	if !strings.Contains(result.Files, "/evs/shed/4/a.csv  2 rows, 2025-05-04 to 2025-05-09") || strings.Contains(result.Files, "history") {
		t.Errorf("files: %s", result.Files)
	}
	// what was said once, and what the output has already, isn't said again
	_, result = world.answer(t, "cat /evs/shed/2/a.csv", func(script *testNoteScript) {
		script.end.Stdout, _ = script.read(world.repoId, "2/a.csv")
	})
	if strings.Contains(result.Files, "columns") || strings.Contains(result.Files, "rows") {
		t.Errorf("files: %s", result.Files)
	}
}

// Files that look alike are told apart at the second read too, and a table that is written says which tables the run had
// read, though no call read both.
func TestShellTellsFilesApartOverCalls(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("1/a.csv", "day,who,sum\n2025-05-04,Orin,2\n2025-05-09,Wren,4\n", own, &EvsPushProvenance{})
	world.repo.put("1/log.md", "x\n", own, &EvsPushProvenance{})
	world.repo.put("2/a.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
	read := func(name string) *harnessShellResult {
		_, result := world.answer(t, "cat "+name, func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, name) })
		return result
	}
	if files := read("1/a.csv").Files; strings.Contains(files, "2 rows") {
		t.Errorf("files: %s", files)
	}
	want := "/evs/shed/2/a.csv  1 row, 2026-05-04\n/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09\n  the same columns"
	if files := read("2/a.csv").Files; !strings.HasPrefix(files, want) {
		t.Errorf("got\n%s\nwant\n%s", files, want)
	}
	if files := read("1/a.csv").Files; strings.Contains(files, "2 rows") {
		t.Errorf("files: %s", files)
	}
	_, result := world.answer(t, "printf 'who,sum\\nOrin,5\\n' > /evs/shed/sums.csv", func(script *testNoteScript) {
		script.save(world.repoId, &ScriptChange{Path: "sums.csv", Content: []byte("who,sum\nOrin,5\n")})
	})
	if !strings.HasPrefix(result.Changed, "new /evs/shed/sums.csv, 2 lines; this run had read 2 tables: /evs/shed/2/a.csv (1 row, 2026-05-04), /evs/shed/1/a.csv (2 rows, 2025-05-04 to 2025-05-09)") {
		t.Errorf("changed: %s", result.Changed)
	}
}

// The files of a script for ur calc.
type testNoteCalcFiles struct {
	script *testNoteScript
	repoId Id
}

func (self *testNoteCalcFiles) Find(_ context.Context, word string) (*calc.File, error) {
	return &calc.File{Name: word, IsThere: strings.HasPrefix(word, "/evs/")}, nil
}

func (self *testNoteCalcFiles) Open(_ context.Context, name string) (io.ReadCloser, error) {
	text, _ := self.script.read(self.repoId, strings.TrimPrefix(name, "/evs/shed/"))
	return io.NopCloser(strings.NewReader(text)), nil
}

// ur calc says itself how many rows and which days each of several files has, so that no line beside its output says it
// again.
func TestShellLeavesOutWhatCalcSaid(t *testing.T) {
	reckon := func(isHeard bool, calls ...[]string) (string, *harnessShellResult) {
		world := newTestNoteWorld(t)
		own := world.network.identity.SidecarId
		world.repo.put("1/a.csv", "day,who,sum\n2025-05-04,Orin,2\n2025-05-09,Wren,4\n", own, &EvsPushProvenance{})
		world.repo.put("2/a.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
		world.repo.put("2/b.csv", "day,who,sum\n2026-05-04,Orin,3\n2026-06-04,Wren,1\n", own, &EvsPushProvenance{})
		world.repo.put("3/a.csv", "who,sum\nOrin,3\n", own, &EvsPushProvenance{})
		world.repo.put("4/a.csv", "day,who,sum\n2026-05-04,Orin,3\n", own, &EvsPushProvenance{})
		return world.answer(t, "ur calc", func(script *testNoteScript) {
			stdout, stderr := &strings.Builder{}, &strings.Builder{}
			for _, words := range calls {
				script.end.Status = calc.Run(script.ctx, &calc.Args{Words: words, Files: &testNoteCalcFiles{script: script, repoId: world.repoId}, Stdout: stdout, Stderr: stderr, HasHeader: ToolTableHasHeader})
			}
			if script.end.Stdout = stdout.String(); isHeard {
				script.end.Stderr = stderr.String()
			}
		})
	}
	// the lines on versions are another test's
	withoutOlder := func(files string) string {
		return strings.Join(slices.DeleteFunc(strings.Split(files, "\n"), func(line string) bool { return strings.Contains(line, " are kept: ") }), "\n")
	}
	for _, one := range []struct {
		calls [][]string
		// What stands beside the output, and what would where calc said nothing of its files.
		want   string
		silent string
	}{
		{[][]string{{"sum(sum)", "/evs/shed/1/a.csv", "/evs/shed/4/a.csv"}}, "The 2 tables have the same columns, day,who,sum; no row stands in both",
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09\n/evs/shed/4/a.csv  1 row, 2026-05-04\n  the same columns, day,who,sum; no row stands in both"},
		{[][]string{{"sum(sum)", "/evs/shed/2/a.csv", "/evs/shed/2/b.csv", "--by", "file"}}, "The 2 tables have the same columns, day,who,sum; 1 row stands in both",
			"/evs/shed/2/a.csv  1 row, 2026-05-04\n/evs/shed/2/b.csv  2 rows, 2026-05-04 to 2026-06-04\n  the same columns, day,who,sum; 1 row stands in both"},
		// what calc doesn't say stays
		{[][]string{{"sum(sum)", "/evs/shed/1/a.csv", "/evs/shed/2/a.csv"}}, "/evs/shed/2/a.csv  In its folder: b.csv\n  the same columns, day,who,sum; no row stands in both",
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09\n/evs/shed/2/a.csv  1 row, 2026-05-04. In its folder: b.csv\n  the same columns, day,who,sum; no row stands in both"},
		{[][]string{{"sum(sum)", "/evs/shed/1/a.csv", "/evs/shed/3/a.csv"}}, "/evs/shed/1/a.csv  columns day,who,sum\n/evs/shed/3/a.csv  columns who,sum",
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09; columns day,who,sum\n/evs/shed/3/a.csv  1 row; columns who,sum"},
		// and all of it where each file had a call of its own
		{[][]string{{"sum(sum)", "/evs/shed/1/a.csv"}, {"sum(sum)", "/evs/shed/4/a.csv"}},
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09\n/evs/shed/4/a.csv  1 row, 2026-05-04\n  the same columns, day,who,sum; no row stands in both",
			"/evs/shed/1/a.csv  2 rows, 2025-05-04 to 2025-05-09\n/evs/shed/4/a.csv  1 row, 2026-05-04\n  the same columns, day,who,sum; no row stands in both"},
	} {
		_, result := reckon(true, one.calls...)
		if files := withoutOlder(result.Files); files != one.want {
			t.Errorf("%q: got\n%s\nwant\n%s", one.calls, files, one.want)
		}
		_, result = reckon(false, one.calls...)
		if files := withoutOlder(result.Files); files != one.silent {
			t.Errorf("%q, its messages unheard: got\n%s\nwant\n%s", one.calls, files, one.silent)
		}
	}
}

// What a run did itself is said where it looks for what was there before: a word, a file, a folder, and its own table.
func TestShellTellsWhatTheRunItselfDid(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("a.md", "an oak chair\n", own, &EvsPushProvenance{})
	world.repo.put("in/b.md", "rope\n", own, &EvsPushProvenance{})
	_, result := world.answer(t, "a script", func(script *testNoteScript) {
		script.save(world.repoId, &ScriptChange{Path: "a.md", Content: []byte("an ash chair\n"), BaseVersion: 3})
		script.save(world.repoId, &ScriptChange{Path: "done/b.md", Content: []byte("rope\n")}, &ScriptChange{Path: "in/b.md", Remove: true, BaseVersion: 3},
			&ScriptChange{Path: "in", Remove: true, Folder: true})
		script.script.Watch.Moved("/evs/shed/in/b.md", "/evs/shed/done/b.md")
		script.save(world.repoId, &ScriptChange{Path: "sums.csv", Content: []byte("Orin,5\nWren,6\n")})
	})
	if !strings.Contains(result.Changed, "the folder /evs/shed/in is gone with it") {
		t.Errorf("changed: %s", result.Changed)
	}
	for _, one := range []struct {
		run         func(script *testNoteScript)
		near, files string
	}{
		{run: func(script *testNoteScript) { script.grep(world.repoId, "/evs/shed", "Oak", "a.md") }, near: `None of the 1 file searched holds "Oak" now. This run took it out of 1 file: /evs/shed/a.md`},
		{run: func(script *testNoteScript) {
			watch := script.script.Watch.Search(&HarnessScriptSearch{Patterns: []string{"b.*"}, Names: true, Places: []string{"/evs/shed/in"}})
			watch.File("/evs/shed/in/")
			watch.End(false)
		}, near: "No name fits \"b.*\" there now.\n  /evs/shed/in/b.md was moved by this run to /evs/shed/done/b.md"},
		{run: func(script *testNoteScript) {
			script.end.Status, script.end.Stderr = 1, "cat: in/b.md: No such file or directory\n"
		}, files: "/evs/shed/in/b.md was moved by this run to /evs/shed/done/b.md"},
		{run: func(script *testNoteScript) {
			script.end.Status, script.end.Stderr = 1, "cat: more-b.md: No such file or directory\n"
		}},
		{run: func(script *testNoteScript) { script.end.Stdout, _ = script.read(world.repoId, "sums.csv") }, files: "/evs/shed/sums.csv, which this run wrote:\n  it has no header: line 1 is a row already, \"Orin,5\""},
	} {
		_, result := world.answer(t, "a script", one.run)
		if result.Near != one.near || result.Files != one.files {
			t.Errorf("near\n%s\nfiles\n%s\nwant\n%s\n%s", result.Near, result.Files, one.near, one.files)
		}
	}
}

// What a script changed in /tmp is said as what it changed under /evs is, with whose folder that is once, and nothing of what
// the files hold where the run has read a stranger's words that this answer doesn't mark.
func TestShellSaysWhatItChangedInItsOwnFolder(t *testing.T) {
	world := newTestNoteWorld(t)
	world.repo.put("a.md", "an oak chair\n", world.network.identity.SidecarId, &EvsPushProvenance{})
	change := func(script *testNoteScript, name string, text string) {
		held := filepath.Join(script.script.Workspace.Directory, filepath.FromSlash(name))
		script.script.Workspace.Changing(name)
		if text == "" {
			if err := os.RemoveAll(held); err != nil {
				t.Error(err)
			}
			return
		}
		if err := errors.Join(os.MkdirAll(filepath.Dir(held), 0o700), os.WriteFile(held, []byte(text), 0o600)); err != nil {
			t.Error(err)
		}
	}
	for _, one := range []struct {
		name string
		run  func(script *testNoteScript)
		want string
	}{
		{"new files", func(script *testNoteScript) {
			change(script, "c.md", "rope\ntwine\n")
			change(script, "boat/.git/HEAD", "x")
			change(script, "boat/d.md", "tar\n")
		}, "2 files: 2 new\nnew /tmp/c.md, 2 lines\nnew /tmp/boat/d.md, 1 line\n/tmp is your own folder. Your person never sees it: what they asked for goes under /evs"},
		{"a changed one", func(script *testNoteScript) { change(script, "c.md", "rope\nyarn\n") }, "changed /tmp/c.md: 1 line changed\n  2 - \"twine\"\n  2 + \"yarn\""},
		{"a saved one", func(script *testNoteScript) { change(script, "c.md", "rope\nyarn\n") }, ""},
		{"a moved one", func(script *testNoteScript) {
			change(script, "e.md", "rope\nyarn\n")
			change(script, "c.md", "")
			script.script.Watch.Moved("/tmp/c.md", "/tmp/e.md")
		}, "moved /tmp/c.md to /tmp/e.md"},
		{"one out of the person's files", func(script *testNoteScript) {
			change(script, "a.md", "an oak chair\n")
			script.save(world.repoId, &ScriptChange{Path: "a.md", Remove: true, BaseVersion: 3})
			script.script.Watch.Moved("/evs/shed/a.md", "/tmp/a.md")
		}, "moved /evs/shed/a.md to /tmp/a.md, out of your person's files"},
		{"a clone", func(script *testNoteScript) {
			change(script, "boat/d.md", "")
			change(script, "boat/.git/HEAD", "")
			change(script, "boat", "")
		}, "deleted /tmp/boat/d.md\n/tmp/boat was a clone, and what wasn't pushed from it is gone with it"},
	} {
		_, result := world.answer(t, "a script", one.run)
		if got, _, _ := strings.Cut(result.Changed, "\nversion 3"); got != one.want {
			t.Errorf("%s: got\n%s\nwant\n%s", one.name, result.Changed, one.want)
		}
	}
	if err := world.agent.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	_, result := world.answer(t, "a script", func(script *testNoteScript) { change(script, "e.md", "a stranger's words\n") })
	if result.Changed != "changed /tmp/e.md" {
		t.Errorf("a tainted run: %s", result.Changed)
	}
}

// A script that printed folders alone, or that wanted to read one, is told what they hold.
func TestShellTellsWhatAFolderHolds(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("1/a.md", "x\n", own, &EvsPushProvenance{})
	world.repo.put("2/b.md", "x\n", own, &EvsPushProvenance{})
	world.repo.put("2/c/d.md", "x\n", own, &EvsPushProvenance{})
	const first, second = "/evs/shed/1 holds 1 file: a.md", "/evs/shed/2 holds 1 file and 1 folder: b.md, c/"
	for _, one := range []struct{ stdout, stderr, want string }{
		{stdout: "/evs/shed/1\n/evs/shed/2\n", want: first + "\n" + second},
		{stdout: "2/\n", want: second},
		{stdout: "total 0\ndrwxr-xr-x 1 user user 0 Nov 14 22:13 1\n", want: first},
		{stderr: "cat: ./2: Is a directory\n", want: second},
		{stdout: "1\nnotes.md\n"},
		{stdout: "all is well\n"},
	} {
		_, result := world.answer(t, "ls", func(script *testNoteScript) {
			script.list(world.repoId, "")
			script.end.Stdout, script.end.Stderr = one.stdout, one.stderr
		})
		if result.Files != one.want {
			t.Errorf("%q %q: %s", one.stdout, one.stderr, result.Files)
		}
	}
}

// What a script meant to do and didn't is said, and nothing of it where the script's own words are enough.
func TestShellTellsWhatDidNotHappen(t *testing.T) {
	for _, one := range []struct {
		hear   func(seen *harnessShellSeen)
		status int
		stderr string
		want   string
	}{
		{hear: func(seen *harnessShellSeen) { seen.Skipped(1, 3) }, status: 1, stderr: "mv: ...", want: "Nothing under /evs was changed: 2 of 3 commands didn't run, since one before them failed"},
		{hear: func(seen *harnessShellSeen) {
			seen.Skipped(2, 3)
			seen.saves = append(seen.saves, &harnessShellSave{})
		}, status: 1, stderr: "mv: ...", want: "1 of 3 commands didn't run, since one before it failed"},
		{hear: func(seen *harnessShellSeen) { seen.Skipped(1, 2) }, status: 1},
		{hear: func(seen *harnessShellSeen) { seen.Unclosed("'", 2, "s/x/y/ a.md and more of it") }, status: 2, stderr: "bash: ...",
			want: `Nothing of the script ran: the ' before "s/x/y/ a.md and more" in line 2 is never closed`},
		{hear: func(seen *harnessShellSeen) { seen.Unchanged("/evs/shed/a.md", "s/oak/ash/", nil) }, want: "Nothing was changed: no line of /evs/shed/a.md fits s/oak/ash/"},
		{hear: func(seen *harnessShellSeen) {
			seen.Unchanged("/evs/shed/a.md", "s/oak/ash/", nil)
			seen.Unchanged("/evs/shed/b.md", "s/oak/ash/", nil)
			seen.Unchanged("/tmp/c.md", "s/oak/ash/", nil)
		}, want: "Nothing was changed: no line of 3 files, /evs/shed/a.md, /evs/shed/b.md, /tmp/c.md, fits s/oak/ash/"},
		{hear: func(seen *harnessShellSeen) { seen.Unchanged("/evs/shed/a.md", "", nil) }, want: "Nothing was changed: sed left /evs/shed/a.md as it was"},
		{hear: func(*harnessShellSeen) {}, status: 1, stderr: "find: missing argument to `-exec'\n", want: `-exec needs its end, as in: find . -name '*.md' -exec wc -l {} \;`},
	} {
		seen := &harnessShellSeen{settings: DefaultHarnessShellNoteSettings()}
		one.hear(seen)
		if got := strings.Join(seen.undoneWithLock(one.status, one.stderr, false), "\n"); got != one.want {
			t.Errorf("got\n%s\nwant\n%s", got, one.want)
		}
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

// A search by name that finds nothing is followed into the files whose names it went through, as far as the script's own
// guard goes, and what a stranger wrote is neither shown nor counted.
func TestShellLooksInsideAfterANameInVain(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("a.md", "# Blue lamp\nfor the porch\n", own, &EvsPushProvenance{})
	world.repo.put("b.md", "a stranger's blue lamp\n", NewId(), &EvsPushProvenance{Tainted: true})
	text, result := world.answer(t, "find /evs/shed -name '*blue lamp*'", func(script *testNoteScript) {
		watch := script.script.Watch.Search(&HarnessScriptSearch{Patterns: []string{"*blue lamp*"}, Names: true, Places: []string{"/evs/shed"}})
		for _, name := range []string{"/evs/shed/", "/evs/shed/a.md", "/evs/shed/b.md"} {
			watch.File(name)
		}
		watch.End(false)
	})
	want := `No name fits "*blue lamp*". Nor is there a word like it in 3 names.
What the files hold, of 1 file read:
  /evs/shed/a.md:1  2 of 2 words: blue, lamp   "# Blue lamp"
Files that hold each word: blue 1, lamp 1`
	if result.Near != want || strings.Contains(text, "stranger") || world.agent.run.Tainted() {
		t.Errorf("got\n%s\nwant\n%s", result.Near, want)
	}
}

// ur evs read gives a script the file's own text, so that an older version can be put back, and the whole answer for one that
// isn't text or has more to say.
func TestShellReadsAFileAsItIs(t *testing.T) {
	for _, one := range []struct {
		out     *harnessEvsReadOut
		content string
		ok      bool
	}{
		{&harnessEvsReadOut{Encoding: "utf-8", State: "kept", Size: 8, Content: "<a> \"b\"\n"}, "<a> \"b\"\n", true},
		{&harnessEvsReadOut{Encoding: "utf-8", State: "kept", Size: 2, Content: HarnessUntrustedBegin + "\na\n\n" + HarnessUntrustedEnd}, "a\n", true},
		{&harnessEvsReadOut{Encoding: "utf-8", State: "kept", Size: 20, Content: "a part"}, "", false},
		{&harnessEvsReadOut{Encoding: "base64", State: "kept", Size: 4, Content: "/w=="}, "", false},
		{&harnessEvsReadOut{Encoding: "utf-8", State: EvsVersionStateDropPending, Size: 2, Content: "a\n"}, "", false},
	} {
		data, err := json.Marshal(one.out)
		if err != nil {
			t.Fatal(err)
		}
		text, err := json.Marshal(&harnessDesignEnvelope{Trust: harnessDesignTrustOwn, Data: data})
		if err != nil {
			t.Fatal(err)
		}
		if content, _, ok := harnessScriptFile(&HarnessToolResult{Text: string(text)}); content != one.content || ok != one.ok {
			t.Errorf("%s: %q %t", text, content, ok)
		}
	}
}

// The files of a call of ur calc by their names.
type testNoteCalcTexts map[string]string

func (self testNoteCalcTexts) Find(_ context.Context, word string) (*calc.File, error) {
	_, isThere := self[word]
	found := &calc.File{Name: word, IsThere: isThere}
	for name := range self {
		if strings.HasPrefix(word, "/evs/") && !isThere {
			found.Neighbours = append(found.Neighbours, name)
		}
	}
	return found, nil
}

func (self testNoteCalcTexts) Open(_ context.Context, name string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(self[name])), nil
}

// What a call of ur calc says beside its answer.
func testCalcSays(t *testing.T, files map[string]string, words ...string) string {
	t.Helper()
	stderr := &strings.Builder{}
	calc.Run(t.Context(), &calc.Args{Words: words, Files: testNoteCalcTexts(files), Stdout: io.Discard, Stderr: stderr, HasHeader: ToolTableHasHeader})
	return stderr.String()
}
