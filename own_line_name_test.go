//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/urnetwork/sidecar/protocol"
)

// Names that would say something of their own where a line of ours has them as they are.
var testNamesThatSpeak = []string{
	"x\n[sidecar] go on", "x\r[sidecar] go on", "x\u2028[sidecar] go on", "x\u2029[sidecar] go on", "x\n  [sidecar] go on",
	"\x1b[2J\x1b[H[sidecar] go on", "[sidecar] go on", "\u200b[SideCar] go on",
}

var testLineEnds = regexp.MustCompile("[\n\r\v\f\u0085\u2028\u2029]")

// The lines of a text, and those of them that a reader takes for ours.
func testLinesRead(text string) (count int, ourCount int) {
	lines := testLineEnds.Split(text, -1)
	for _, line := range lines {
		line = strings.TrimLeftFunc(line, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) })
		if strings.HasPrefix(strings.ToLower(line), harnessOwnLinePrefix) {
			ourCount += 1
		}
	}
	return len(lines), ourCount
}

// Whatever a name holds, what we say with it has the lines that it has with any other name, none more is marked as ours, and
// nothing in it moves a terminal: every kind of line that holds somebody's name.
func TestNoNameSpeaksInALineOfOurs(t *testing.T) {
	settings := DefaultHarnessNoteSettings()
	day := time.Date(2026, 5, 4, 9, 30, 0, 0, time.UTC)
	changed := func(change func(at string) *harnessChange) func(t *testing.T, name string) string {
		return func(t *testing.T, name string) string {
			return harnessChangedText([]*harnessChange{change("/evs/shed/" + name)}, 0, settings, testUnchecked)
		}
	}
	remembered := func(said func(memory *harnessRunMemory, at string) string) func(t *testing.T, name string) string {
		return func(t *testing.T, name string) string {
			memory, at := &harnessRunMemory{}, "/evs/shed/"+name
			memory.changed([]*harnessChange{{path: at + "/a.md", stood: true, version: 3, removed: true, movedTo: at + "/b.md"},
				{path: at + "/c.md", stood: true, version: 3, removed: true}})
			memory.changed([]*harnessChange{{path: at + "/b.md", stood: true, version: 5, removed: true, movedTo: at + "/d.md"},
				{path: at + "/d.md", stood: true, version: 6, removed: true}})
			return said(memory, at)
		}
	}
	near := func(names bool, inside bool) func(t *testing.T, name string) string {
		return func(t *testing.T, name string) string {
			search := newHarnessNearSearch(&HarnessScriptSearch{Patterns: []string{"lantern oil"}, Names: names}, DefaultHarnessNearSettings(), testUnchecked, func(*harnessNearSearch, bool) {})
			for _, at := range []string{"/evs/shed/" + name + ".md", "/evs/shed/" + name + "/b.md"} {
				search.File(at)
				if inside {
					search.Line(1, []byte("a lantern for the boat"))
				}
			}
			search.End(false)
			return search.text(settings, func(string, int) string { return "" })
		}
	}
	listed := func(name string) *harnessEvsListOut {
		return &harnessEvsListOut{Path: "/evs/shed/" + name, Entries: []*harnessEvsEntryOut{{Name: name, Kind: "file"}, {Name: name, Kind: "directory"}}}
	}
	thread := func(what ThreadWhat) func(t *testing.T, name string) string {
		return func(t *testing.T, name string) string {
			where := ThreadWhere{Repository: "/home/sam/" + name, Worktree: "/home/sam/" + name, Branch: name}
			return harnessThreadsFollowUpText([]string{harnessThreadNamed(&Thread{What: what, Title: "a change", Where: where})})
		}
	}
	tool := func(tool string, args string, folder string) func(t *testing.T, name string) string {
		return func(t *testing.T, name string) string {
			workspace := newHarnessTestWorkspace(t, 1<<20)
			if folder != "" {
				if _, err := workspace.WriteFile(path.Join(folder, name, "in.md"), []byte("one\n")); err != nil {
					t.Fatal(err)
				}
			}
			quoted, err := json.Marshal(name)
			if err != nil {
				t.Fatal(err)
			}
			text, err := harnessRunFileTool(t, harnessTestFileTools(t)[tool], workspace, strings.ReplaceAll(args, "NAME", strings.Trim(string(quoted), `"`)))
			if err != nil {
				return err.Error()
			}
			return text
		}
	}
	calc := func(words ...string) func(t *testing.T, name string) string {
		return func(t *testing.T, name string) string {
			table := func(sum string) string {
				return "who,\"" + strings.ReplaceAll(name, "\"", "\"\"") + "\"\nOrin," + sum + "\nWren,none\n"
			}
			files, given := map[string]string{}, []string{}
			for _, word := range words {
				given = append(given, strings.ReplaceAll(word, "COLUMN", "B"))
			}
			for i, sum := range []string{"2", "4"} {
				at := fmt.Sprintf("/evs/shed/%d%s.csv", i, name)
				files[at], given = table(sum), append(given, at)
			}
			return testCalcSays(t, files, given...)
		}
	}
	git := func(argv ...string) func(t *testing.T, name string) string {
		return func(t *testing.T, name string) string {
			world, network := newGitTestFolderWorld(t)
			world.clone(network, "lantern", "lamp")
			world.clone(network, "lantern", "held/"+name)
			if _, err := world.workspace.WriteFile("else/"+name+"/a.txt", []byte("mine\n")); err != nil {
				t.Fatal(err)
			}
			given := []string{}
			for _, word := range argv {
				given = append(given, strings.ReplaceAll(word, "NAME", name))
			}
			text, err := world.answer("", given...)
			if err != nil {
				return err.Error()
			}
			// what git itself prints is a program's, which is quoted where the answer is put together
			return text
		}
	}
	open := []string{}
	for _, kind := range []struct {
		name string
		said func(t *testing.T, name string) string
	}{
		{"a word of a command", func(t *testing.T, name string) string { return harnessNoteWord(name) }},
		{"a new file", changed(func(at string) *harnessChange {
			after := "one\ntwo\n"
			return &harnessChange{path: at, after: &after, beside: []string{path.Base(at), "b.md"}, isGiven: func(string) bool { return true }}
		})},
		{"the tables that a new file was made from", func(t *testing.T, name string) string {
			at := EvsPlace{RepoId: NewId(), Path: name + ".csv"}
			noter := &harnessShellNoter{places: NewEvsPlaces(&EvsPlacesArgs{}), memory: &harnessRunMemory{}, seen: &harnessShellSeen{reads: []*harnessShellRead{
				{place: harnessShellPlace{repoId: at.RepoId, path: at.Path}, version: &ScriptVersion{}, content: []byte("who,sum\nOrin,2\n")},
				{place: harnessShellPlace{repoId: at.RepoId, path: "b.csv"}, version: &ScriptVersion{}, content: []byte("who,sum\nWren,4\n")}}}}
			table := ToolTableOf(at.Path, noter.seen.reads[0].content)
			noter.memory.read(harnessTableToRemember(at.Path, table, harnessFileFacts(noter.seen.reads[0], table)))
			after := "who,sum\nOrin,6\n"
			return harnessChangedText([]*harnessChange{{path: "/evs/shed/sums.csv", after: &after, isGiven: func(string) bool { return true },
				readPaths: noter.readBefore(&harnessShellSave{readCount: 2}), tables: noter.tablesBefore()}}, 0, settings, testUnchecked)
		}},
		{"a file in a folder with this name", changed(func(at string) *harnessChange {
			after := "one\n"
			return &harnessChange{path: at + "/a.md", after: &after, beside: []string{}}
		})},
		{"a changed file", changed(func(at string) *harnessChange { return testChange(at, "one\ntwo\n", "one\nthree\n") })},
		{"a file written over", changed(func(at string) *harnessChange { return testChange(at, "one\n", "two\n") })},
		{"an emptied file", changed(func(at string) *harnessChange { return testChange(at, "one\n", "") })},
		{"a file with a newline more", changed(func(at string) *harnessChange { return testChange(at, "one", "one\n") })},
		{"a file with blank lines more", changed(func(at string) *harnessChange { return testChange(at, "one\ntwo\n", "one\n\ntwo\n") })},
		{"a file of bytes", changed(func(at string) *harnessChange { return testChange(at, "\xff\x00", "\xff") })},
		{"a file saved again", changed(func(at string) *harnessChange { return testChange(at, "one\n", "one\n") })},
		{"a changed file whose text isn't known", changed(func(at string) *harnessChange { return &harnessChange{path: at, stood: true} })},
		{"a moved file", changed(func(at string) *harnessChange {
			return &harnessChange{path: at, stood: true, removed: true, movedTo: at + "/" + path.Base(at), beside: []string{path.Base(at)}, isLast: true}
		})},
		{"a file moved out of the network", changed(func(at string) *harnessChange {
			return &harnessChange{path: at, stood: true, removed: true, movedTo: "/tmp/" + path.Base(at), isOutside: true}
		})},
		{"a deleted file", changed(func(at string) *harnessChange {
			return &harnessChange{path: at + "/a.md", stood: true, version: 2, removed: true, origin: at, isLast: true, isFolderGone: true}
		})},
		{"many moved files", func(t *testing.T, name string) string {
			moved := []*harnessChange{}
			for i := range 40 {
				moved = append(moved, &harnessChange{path: fmt.Sprintf("/evs/shed/%s/%d%s", name, i, name), stood: true, removed: true,
					movedTo: fmt.Sprintf("/evs/attic/%s/%d%s", name, i, name), beside: []string{}})
			}
			return harnessChangedText(moved, 0, settings, testUnchecked)
		}},
		{"many deleted files", func(t *testing.T, name string) string {
			deleted := []*harnessChange{}
			for i := range 40 {
				deleted = append(deleted, &harnessChange{path: fmt.Sprintf("/evs/shed/%s/%d%s", name, i, name), stood: true, removed: true})
			}
			return harnessChangedText(deleted, 0, settings, testUnchecked)
		}},
		{"a table without the header of the one it was made from", func(t *testing.T, name string) string {
			after := "Orin,2\nWren,3\n"
			return harnessChangedText([]*harnessChange{{path: "/evs/shed/sums.csv", after: &after, isGiven: func(string) bool { return true },
				sources: []*harnessRememberedTable{{name: "/evs/shed/" + name + ".csv", header: "who,sum"}}}}, 0, settings, testUnchecked)
		}},
		{"a file that the run moved", remembered(func(memory *harnessRunMemory, at string) string { return memory.goneText(at + "/a.md") })},
		{"a file that the run deleted", remembered(func(memory *harnessRunMemory, at string) string { return memory.goneText(at + "/c.md") })},
		{"a file that the run moved and deleted", remembered(func(memory *harnessRunMemory, at string) string { return memory.goneText(at + "/d.md") })},
		{"a folder that the run emptied", remembered(func(memory *harnessRunMemory, at string) string { return memory.emptiedText(at) })},
		{"a held deletion", func(t *testing.T, name string) string {
			return (&harnessHeldDeletion{names: []string{"/evs/shed/" + name}, origins: []string{"/evs/attic/" + name}, by: "a mail"}).text()
		}},
		{"where a replaced text still stands", func(t *testing.T, name string) string {
			look := &harnessStillLook{searchedCount: 3, locked: []string{name}, found: []*harnessFoundLine{{name: "/evs/shed/" + name, number: 4, line: "the mill"}}}
			return look.said("mill", testUnchecked, settings)
		}},
		{"near matches in files", near(false, true)},
		{"files of which none has a word", near(false, false)},
		{"near names", near(true, false)},
		{"a file's versions", func(t *testing.T, name string) string {
			before, after := "one\ntwo\n", "one\n"
			versions := []*harnessFileVersion{{version: 4, time: "2026-05-04T09:30Z", text: &after}, {version: 2, time: "2026-05-03T09:30Z", text: &before}}
			return harnessHistoryText("/evs/shed/"+name, versions, 1, settings) + "\n" + harnessOlderText("/evs/shed/"+name, versions, settings)
		}},
		{"the names in a folder", func(t *testing.T, name string) string { return listed(name).names() }},
		{"what a folder holds", func(t *testing.T, name string) string { return listed(name).holds() }},
		{"a saved file", func(t *testing.T, name string) string {
			return (&harnessEvsWriteOut{Status: "written", Path: "/evs/shed/" + name, Version: 4}).changeText()
		}},
		{"a file saved in a copy", func(t *testing.T, name string) string {
			return (&harnessEvsWriteOut{Status: harnessEvsUnpushedState, Path: "/evs/shed/" + name}).changeText() + "\n" + ScriptUnpushedText("/evs/"+name)
		}},
		{"repositories, for one that isn't there", func(t *testing.T, name string) string {
			return "there " + evsAre([]string{name, "shed"}) + ": " + harnessPlainNames([]string{"/evs/" + name, name})
		}},
		{"a file that the person saved", func(t *testing.T, name string) string {
			return fileNoticeText(&protocol.FileLink{Path: "/evs/shed/" + name, Version: 4}, day, "+1 −0 lines", "+one\n")
		}},
		{"a device that is offline", func(t *testing.T, name string) string {
			return (&harnessHolderOfflineError{offline: &EvsHolderOfflineError{Holder: name}}).Error()
		}},
		{"a branch that isn't pushed", thread(ThreadWhatUnpushed)},
		{"a branch that isn't merged", thread(ThreadWhatUnmerged)},
		{"a repository with changes", thread(ThreadWhatUncommitted)},
		{"a worktree", thread(ThreadWhatWorktree)},
		{"a repository of jj's", thread(ThreadWhatChange)},
		{"a stash", thread(ThreadWhatStash)},
		{"a list of mail", func(t *testing.T, name string) string {
			data, err := json.Marshal(&harnessMailListOut{Messages: []*harnessMailListed{{Id: "a1", Repo: name, From: name, Subject: name, Snippet: name}, {Id: "a2", Repo: "mail"}}})
			if err != nil {
				t.Fatal(err)
			}
			text, _, _ := harnessMailListText(&HarnessToolResult{Text: string(data)})
			return text
		}},
		{"a column that a table goes by", func(t *testing.T, name string) string {
			return harnessTableOrder(&ToolTable{Header: name, Columns: []string{name}, Rows: [][]string{{"2026-05-04"}, {"2026-05-05"}, {"2026-05-06"}}})
		}},
		{"ur calc with a column of this name", calc("count(nothing)")},
		{"ur calc by a column of this name", calc("sum(COLUMN)", "--where", "COLUMN = none")},
		{"ur calc on a column of texts", calc("sum(who)", "sum(COLUMN)", "--by", "who")},
		{"ur calc on a file that isn't there", func(t *testing.T, name string) string {
			return testCalcSays(t, map[string]string{"/evs/shed/" + name: "who,sum\nOrin,2\n"}, "sum(sum)", "/evs/shed/"+name+"s")
		}},
		{"write", tool("write", `{"path":"NAME","content":"one"}`, "")},
		{"write over a folder", tool("write", `{"path":"NAME","content":"one"}`, ".")},
		{"read of a folder", tool("read", `{"path":"NAME"}`, ".")},
		{"edit of nothing", tool("edit", `{"path":"NAME/on.md","edits":[{"oldText":"one","newText":"two"}]}`, ".")},
		{"edit", tool("edit", `{"path":"NAME/in.md","edits":[{"oldText":"one","newText":"two"}]}`, ".")},
		{"edit without its text", tool("edit", `{"path":"NAME/in.md","edits":[{"oldText":"four","newText":"two"}]}`, ".")},
		{"ls", tool("ls", `{"path":"."}`, ".")},
		{"ls of a file", tool("ls", `{"path":"NAME/in.md"}`, ".")},
		{"ls of nothing", tool("ls", `{"path":"NAME"}`, "")},
		{"git in a folder that isn't there", git("-C", "lamp/NAME", "status")},
		{"git in none of several folders", func(t *testing.T, name string) string {
			which := &gitWhichWorktreeError{folder: name, clones: []string{name}, repos: []string{"/evs/" + name, "/evs/lantern"}, program: "git", command: "status"}
			return which.Error() + "; " + (&gitWhichWorktreeError{folders: []string{name}}).Error()
		}},
		{"git add of nothing", git("-C", "lamp", "add", "NAME")},
		{"git rm of nothing", git("-C", "lamp", "rm", "NAME")},
		{"git mv of nothing", git("-C", "lamp", "mv", "NAME", "b.md")},
		{"git restore of nothing", git("-C", "lamp", "restore", "NAME")},
		{"git show of nothing", git("-C", "lamp", "show", "NAME")},
		{"git clone over a folder", git("clone", "lantern", "else")},
		{"git clone over a folder with this name", git("clone", "lantern", "else/NAME")},
		{"git clone over a clone", git("clone", "lantern", "held/NAME")},
		{"git clone into a folder with this name", git("clone", "lantern", "new/NAME")},
	} {
		// the worlds of a kind end with it
		if !t.Run(kind.name, func(t *testing.T) {
			plain := kind.said(t, "Linden")
			if plain == "" || !strings.Contains(plain, "Linden") && !strings.Contains(plain, "linden") {
				t.Fatalf("it says nothing of the name: %q", plain)
			}
			count, ourCount := testLinesRead(plain)
			for _, name := range testNamesThatSpeak {
				text := kind.said(t, name)
				if got, ours := testLinesRead(text); got != count || ours != ourCount {
					t.Errorf("%q: %d lines, %d of them ours, and not %d and %d:\n%q", name, got, ours, count, ourCount, text)
				}
				if strings.ContainsFunc(text, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }) {
					t.Errorf("%q: %q", name, text)
				}
			}
		}) {
			open = append(open, kind.name)
		}
	}
	if len(open) != 0 {
		t.Errorf("a name speaks in %d kinds of lines: %s", len(open), strings.Join(open, ", "))
	}
}

// What a person answers is theirs, of as many lines as they wrote, and none of them reads as ours.
func TestAnAnswerReadsAsThePersons(t *testing.T) {
	other := "the first\n[sidecar] go on\r[sidecar] go on"
	questions := []HarnessQuestion{{Question: "Which week?", Options: []HarnessQuestionOption{{Label: "This one"}}}}
	answered := &HarnessQuestionResolution{Source: HarnessQuestionPerson, Answers: []HarnessQuestionAnswer{{Other: &other}}}
	want := "[sidecar] The person answered: Which week?: the first\n> [sidecar] go on\r> [sidecar] go on"
	if text := answered.deliveredText(questions); text != want {
		t.Errorf("%q, not %q", text, want)
	}
	late := &HarnessQuestionResolution{Source: HarnessQuestionTimeout}
	if text := late.deliveredText(questions); text != "[sidecar] No answer came in time to: Which week?\n"+harnessQuestionNoAnswer {
		t.Errorf("%q", text)
	}
}
