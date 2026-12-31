//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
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
		{name: "a word of a command", said: func(t *testing.T, name string) string { return harnessNoteWord(name) }},
		{name: "a new file", said: changed(func(at string) *harnessChange {
			after := "one\ntwo\n"
			return &harnessChange{path: at, after: &after, beside: []string{path.Base(at), "b.md"}, isGiven: func(string) bool { return true }}
		})},
		{name: "the tables that a new file was made from", said: func(t *testing.T, name string) string {
			at := EvsPlace{RepoId: NewId(), Path: name + ".csv"}
			noter := &harnessShellNoter{look: &harnessQuietLook{}, places: NewEvsPlaces(&EvsPlacesArgs{}), memory: &harnessRunMemory{}, seen: &harnessShellSeen{reads: []*harnessShellRead{
				{place: harnessShellPlace{repoId: at.RepoId, path: at.Path}, version: &ScriptVersion{}, content: []byte("who,sum\nOrin,2\n")},
				{place: harnessShellPlace{repoId: at.RepoId, path: "b.csv"}, version: &ScriptVersion{}, content: []byte("who,sum\nWren,4\n")}}}}
			table := ToolTableOf(at.Path, noter.seen.reads[0].content)
			noter.memory.read(harnessTableToRemember(at.Path, table, harnessFileFacts(noter.seen.reads[0], table, nil)))
			after := "who,sum\nOrin,6\n"
			return harnessChangedText([]*harnessChange{{path: "/evs/shed/sums.csv", after: &after, isGiven: func(string) bool { return true },
				readPaths: noter.readBefore(&harnessShellSave{readCount: 2}), tables: noter.tablesBefore()}}, 0, settings, testUnchecked)
		}},
		{name: "a file in a folder with this name", said: changed(func(at string) *harnessChange {
			after := "one\n"
			return &harnessChange{path: at + "/a.md", after: &after, beside: []string{}}
		})},
		{name: "a changed file", said: changed(func(at string) *harnessChange { return testChange(at, "one\ntwo\n", "one\nthree\n") })},
		{name: "a file written over", said: changed(func(at string) *harnessChange { return testChange(at, "one\n", "two\n") })},
		{name: "an emptied file", said: changed(func(at string) *harnessChange { return testChange(at, "one\n", "") })},
		{name: "a file with a newline more", said: changed(func(at string) *harnessChange { return testChange(at, "one", "one\n") })},
		{name: "a file with blank lines more", said: changed(func(at string) *harnessChange { return testChange(at, "one\ntwo\n", "one\n\ntwo\n") })},
		{name: "a file of bytes", said: changed(func(at string) *harnessChange { return testChange(at, "\xff\x00", "\xff") })},
		{name: "a file saved again", said: changed(func(at string) *harnessChange { return testChange(at, "one\n", "one\n") })},
		{name: "a changed file whose text isn't known", said: changed(func(at string) *harnessChange { return &harnessChange{path: at, stood: true} })},
		{name: "a moved file", said: changed(func(at string) *harnessChange {
			return &harnessChange{path: at, stood: true, removed: true, movedTo: at + "/" + path.Base(at), beside: []string{path.Base(at)}, isLast: true}
		})},
		{name: "a file moved out of the network", said: changed(func(at string) *harnessChange {
			return &harnessChange{path: at, stood: true, removed: true, movedTo: "/tmp/" + path.Base(at), isOutside: true}
		})},
		{name: "a deleted file", said: changed(func(at string) *harnessChange {
			return &harnessChange{path: at + "/a.md", stood: true, version: 2, removed: true, origin: at, isLast: true, isFolderGone: true}
		})},
		{name: "many moved files", said: func(t *testing.T, name string) string {
			moved := []*harnessChange{}
			for i := range 40 {
				moved = append(moved, &harnessChange{path: fmt.Sprintf("/evs/shed/%s/%d%s", name, i, name), stood: true, removed: true,
					movedTo: fmt.Sprintf("/evs/attic/%s/%d%s", name, i, name), beside: []string{}})
			}
			return harnessChangedText(moved, 0, settings, testUnchecked)
		}},
		{name: "many deleted files", said: func(t *testing.T, name string) string {
			deleted := []*harnessChange{}
			for i := range 40 {
				deleted = append(deleted, &harnessChange{path: fmt.Sprintf("/evs/shed/%s/%d%s", name, i, name), stood: true, removed: true})
			}
			return harnessChangedText(deleted, 0, settings, testUnchecked)
		}},
		{name: "many changed files", said: func(t *testing.T, name string) string {
			edited := []*harnessChange{}
			for i := range 40 {
				edited = append(edited, testChange(fmt.Sprintf("/evs/shed/%d%s", i, name), "one\ntwo\n", "one\nthree\n"))
			}
			return harnessChangedText(edited, 0, settings, testUnchecked)
		}},
		{name: "a new folder", said: changed(func(at string) *harnessChange {
			return &harnessChange{path: at, kind: harnessAskedFolder, isEmpty: true}
		})},
		{name: "new folders", said: func(t *testing.T, name string) string {
			return harnessChangedText([]*harnessChange{{path: "/evs/shed/" + name, kind: harnessAskedFolder}, {path: "/evs/shed/" + name + "/in", kind: harnessAskedFolder, isEmpty: true}},
				0, settings, testUnchecked)
		}},
		{name: "a moved folder", said: changed(func(at string) *harnessChange {
			return &harnessChange{path: at, kind: harnessAskedFolder, stood: true, removed: true, movedTo: "/evs/attic/" + path.Base(at)}
		})},
		{name: "a deleted folder", said: changed(func(at string) *harnessChange {
			return &harnessChange{path: at, kind: harnessAskedFolder, stood: true, removed: true}
		})},
		{name: "a file's mode", said: changed(func(at string) *harnessChange { return &harnessChange{path: at, kind: harnessAskedMode, how: "755"} })},
		{name: "a file's time", said: changed(func(at string) *harnessChange { return &harnessChange{path: at, kind: harnessAskedTime} })},
		{name: "a link", said: func(t *testing.T, name string) string {
			asks := &harnessShellAsks{asked: []*HarnessScriptChange{{Kind: harnessAskedLink, Name: "/tmp/" + name, To: "/evs/shed/" + name}}}
			return harnessChangedText(asks.effects(nil, func(string) bool { return false }), 0, settings, testUnchecked)
		}},
		{name: "why a script changed nothing", said: func(t *testing.T, name string) string {
			at, texts := "/evs/shed/"+name, []string{}
			for _, asks := range []harnessShellAsks{
				{kept: [][2]string{{at, "isn't there"}}},
				{asked: []*HarnessScriptChange{{Kind: harnessAskedTime, Name: at, Err: fs.ErrExist}}},
				{asked: []*HarnessScriptChange{{Kind: harnessAskedWrite, Name: at}}},
				{asked: []*HarnessScriptChange{{Kind: harnessAskedWrite, Name: at}, {Kind: harnessAskedWrite, Name: at + ".md"}}},
				{asked: []*HarnessScriptChange{{Kind: harnessAskedFolder, Name: at, Err: fs.ErrExist}}},
				{meant: []string{"> " + at}},
			} {
				noter := &harnessShellNoter{seen: &harnessShellSeen{settings: DefaultHarnessShellNoteSettings(), asks: asks}}
				texts = append(texts, noter.whyNothing())
			}
			return strings.Join(texts, "\n")
		}},
		{name: "files that git counts", said: func(t *testing.T, name string) string {
			return gitCountedText([]*gitCountedFile{{name: name, lineCount: 1}, {name: "in/" + name, lineCount: 2}}, settings)
		}},
		{name: "git's branches and tags", said: func(t *testing.T, name string) string {
			one, two := EvsGitOid{1}, EvsGitOid{2}
			before := &gitMark{refs: map[string]EvsGitOid{GitBranchPrefix + "a" + name: one, GitTagPrefix + "a" + name: one, GitRemotePrefix + "a" + name: one}}
			after := &gitMark{refs: map[string]EvsGitOid{GitBranchPrefix + "a" + name: two, GitTagPrefix + "b" + name: one, GitRemotePrefix + "b" + name: one}}
			return strings.Join((&gitChanged{command: "fetch"}).refsText(before, after, settings), "\n")
		}},
		{name: "a new repository of git's", said: func(t *testing.T, name string) string {
			return (&gitChanged{command: "init", folder: name}).text(&GitResult{}, "") + (&gitChanged{command: "init", folder: name}).text(&GitResult{Stdout: "Reinitialized "}, "")
		}},
		{name: "a table without the header of the one it was made from", said: func(t *testing.T, name string) string {
			after := "Orin,2\nWren,3\n"
			return harnessChangedText([]*harnessChange{{path: "/evs/shed/sums.csv", after: &after, isGiven: func(string) bool { return true },
				sources: []*harnessRememberedTable{{name: "/evs/shed/" + name + ".csv", header: "who,sum"}}}}, 0, settings, testUnchecked)
		}},
		{name: "a file that the run moved", said: remembered(func(memory *harnessRunMemory, at string) string { return memory.goneText(at + "/a.md") })},
		{name: "a file that the run deleted", said: remembered(func(memory *harnessRunMemory, at string) string { return memory.goneText(at + "/c.md") })},
		{name: "a file that the run moved and deleted", said: remembered(func(memory *harnessRunMemory, at string) string { return memory.goneText(at + "/d.md") })},
		{name: "a folder that the run emptied", said: remembered(func(memory *harnessRunMemory, at string) string { return memory.emptiedText(at) })},
		{name: "a held deletion", said: func(t *testing.T, name string) string {
			return (&harnessHeldDeletion{names: []string{"/evs/shed/" + name}, origins: []string{"/evs/attic/" + name}, by: "a mail"}).text()
		}},
		{name: "a deletion that nobody asked for", said: func(_ *testing.T, name string) string {
			return (&harnessHeldDeletion{names: []string{"/evs/shed/" + name}, origins: []string{""}, unaskedCount: 1}).text()
		}},
		{name: "a deletion that a moved text speaks of", said: func(_ *testing.T, name string) string {
			return (&harnessHeldDeletion{names: []string{"/evs/shed/a.md"}, origins: []string{""}, by: "a file", byBefore: "/evs/shed/" + name}).text()
		}},
		{name: "a move into a year", said: func(_ *testing.T, name string) string {
			from, to, now := "/evs/shed/"+name, "/evs/shed/2026/"+name, day
			return harnessHeldMoveOf(from, to, "Rope\n", "", nil, time.Time{}, now).text() + "\n" + harnessHeldMoveOf(from, to, "Rope, 4 June 2025\n", "", nil, time.Time{}, now).text()
		}},
		{name: "a name that isn't made as another is", said: func(_ *testing.T, name string) string {
			said, _ := harnessNameFormOf("2026-03-21-mast.md", "Mast\n21 March 2026\n").saidOf(name, "Rope\n4 June 2026\n", settings)
			return said
		}},
		{name: "another value", said: func(_ *testing.T, name string) string {
			other := harnessOtherValueOf("keep_hours: 48\nbars: 2\n", "keep_hours: 48\nbars: 3\n", "Keep them 3 days now, not 2.", nil, func(string) bool { return false })
			return other.text("/evs/shed/"+name, false, func(*harnessNamedValue, string) string { return "" }, settings)
		}},
		{name: "where a replaced text still stands", said: func(t *testing.T, name string) string {
			look := &harnessStillLook{searchedCount: 3, locked: []string{name}, found: []*harnessFoundLine{{name: "/evs/shed/" + name, number: 4, line: "the mill"}}}
			return look.said("mill", testUnchecked, settings)
		}},
		{name: "near matches in files", said: near(false, true)},
		{name: "files of which none has a word", said: near(false, false)},
		{name: "a replacement that went into longer numbers", said: func(t *testing.T, name string) string {
			repoId, at := NewId(), "/evs/shed/"+name+".md"
			places := NewEvsPlaces(&EvsPlacesArgs{Names: func() (map[Id]string, error) { return map[Id]string{repoId: "shed"}, nil },
				Kinds: func() map[Id]protocol.RepoKind {
					return map[Id]protocol.RepoKind{repoId: protocol.RepoKind_REPO_KIND_GENERAL}
				}})
			noter := &harnessShellNoter{places: places, memory: &harnessRunMemory{}, seen: &harnessShellSeen{settings: DefaultHarnessShellNoteSettings(), check: testUnchecked,
				saves: []*harnessShellSave{{place: harnessShellPlace{repoId: repoId, path: name + ".md"}, content: []byte("Dock 9\nDock 93\nDock 94\n"), made: []harnessShellMade{{call: 1, version: 4}}}},
				replaced: []*harnessShellReplaced{{text: "Pier 6", wholeCount: 1, partCount: 2, odd: []*harnessOddPlace{
					{name: at, number: 2, line: "Pier 63", to: 7, isNumber: true}, {name: at, number: 3, line: "Pier 64", to: 7, isNumber: true}}}}}}
			text := strings.Join(noter.oddReplacements(), "\n")
			if !strings.Contains(text, "ur evs undo ") {
				t.Errorf("it says no way back: %s", text)
			}
			return text
		}},
		{name: "a number that a replacement left", said: func(t *testing.T, name string) string {
			left := []*HarnessLeftNumber{{Name: "/evs/shed/" + name, Number: 2, Line: "Pier 63", Text: "Pier 6", Instead: "Dock 93", Command: "sed -i 's/Pier [6]/Dock 9/'"}}
			return strings.Join(harnessLeftNumbersOf(left, "", testUnchecked, settings), "\n")
		}},
		{name: "a line that a script would lose", said: func(t *testing.T, name string) string {
			look, texts := &ScriptOddLook{
				Name: func(context.Context, Id, *ScriptChange) string { return "/evs/shed/" + name },
				Read: func(context.Context, Id, *ScriptChange) (string, bool) {
					return "- Tar the hull\n- Mend the net\n", true
				},
			}, []string{}
			for _, now := range []string{"- Mend the net\n- Mend the net\n", "- Buy rope\n- Mend the net\n"} {
				_, text := look.Of(t.Context(), &ScriptSaveParams{Changes: []*ScriptChange{{Path: "a.md", Content: []byte(now), BaseVersion: 3}}})
				texts = append(texts, text)
			}
			return strings.Join(texts, "\n")
		}},
		{name: "a repository that a script didn't find", said: func(t *testing.T, name string) string {
			world := newTestNoteWorld(t)
			_, result := world.answer(t, "mv", func(script *testNoteScript) {
				script.end.Status, script.end.Stderr = 1, "mv: no\n"
				script.script.Watch.Failed("mv", []string{"/evs/shed/" + name, "/evs/" + name}, fmt.Sprintf("there is no repository %q. There is one: shed", name))
			})
			return result.Changed
		}},
		{name: "repositories beside one that isn't there", said: func(t *testing.T, name string) string {
			return RepoAbsentText("none", []string{name, "shed"}) + "\n" + RepoAbsentText(name, []string{"shed"}) + "\n" + RepoAbsentNote(name, RepoMakerPerson, true)
		}},
		{name: "near names", said: near(true, false)},
		{name: "a file's versions", said: func(t *testing.T, name string) string {
			before, after := "one\ntwo\n", "one\n"
			versions := []*harnessFileVersion{{version: 4, time: "2026-05-04T09:30Z", text: &after}, {version: 2, time: "2026-05-03T09:30Z", text: &before}}
			return harnessHistoryText("/evs/shed/"+name, versions, 1, settings) + "\n" + testOlderText("/evs/shed/"+name, versions, settings)
		}},
		{name: "what an older version still has", said: func(t *testing.T, name string) string {
			versions := []*harnessFileVersion{}
			for i, text := range []string{"one\n", "one\ntwo\n"} {
				versions = append(versions, &harnessFileVersion{version: uint64(2 - i), time: "2026-11-24T12:00:00Z", text: &text})
			}
			said := harnessOlderTextOf("/evs/shed/"+name, versions, settings)
			return strings.Join(append([]string{said.text, said.short, harnessGoneSaid("/evs/shed/"+name, 1, "two", "")}, said.stillSaid("/evs/shed/"+name)...), "\n")
		}},
		{name: "a part that a file had itself, and another file's line", said: func(t *testing.T, name string) string {
			part := &harnessOwnPart{name: "/evs/shed/" + name, version: 2, gone: []string{"one", "two"}}
			another := &harnessAnothersLine{came: "three", source: "/evs/shed/" + name, sourceNumber: 1}
			return strings.Join([]string{part.said(false, settings), part.said(true, settings), part.undo(), "it " + another.from()}, "\n")
		}},
		{name: "a changed file whose lines are only counted", said: changed(func(at string) *harnessChange {
			before := testChange(at, "one\ntwo\n", "one\nthree\n")
			before.countedBefore, before.before, before.isCounted = before.before, nil, true
			return before
		})},
		{name: "a file written over whose lines are only counted", said: changed(func(at string) *harnessChange {
			before := testChange(at, "one\ntwo\n", "three\n")
			before.countedBefore, before.before, before.isCounted = before.before, nil, true
			return before
		})},
		{name: "a table without the header that a stranger's has", said: func(t *testing.T, name string) string {
			after := "Orin,5\nWren,4\n"
			return harnessChangedText([]*harnessChange{{path: "/evs/shed/sums.csv", after: &after,
				sources: []*harnessRememberedTable{{name: "/evs/shed/" + name + ".csv", header: "who,sum", isCounted: true}}}}, 0, settings, testUnchecked)
		}},
		{name: "the names in a folder", said: func(t *testing.T, name string) string { return listed(name).names() }},
		{name: "what a folder holds", said: func(t *testing.T, name string) string { return listed(name).holds() }},
		{name: "a saved file", said: func(t *testing.T, name string) string {
			return (&harnessEvsWriteOut{Status: "written", Path: "/evs/shed/" + name, Version: 4}).changeText()
		}},
		{name: "a file saved in a copy", said: func(t *testing.T, name string) string {
			return (&harnessEvsWriteOut{Status: harnessEvsUnpushedState, Path: "/evs/shed/" + name}).changeText() + "\n" + ScriptUnpushedText("/evs/"+name)
		}},
		{name: "repositories, for one that isn't there", said: func(t *testing.T, name string) string {
			return "there " + evsAre([]string{name, "shed"}) + ": " + harnessPlainNames([]string{"/evs/" + name, name})
		}},
		{name: "a file that the person saved", said: func(t *testing.T, name string) string {
			return fileNoticeText(&protocol.FileLink{Path: "/evs/shed/" + name, Version: 4}, day, "+1 −0 lines", "+one\n")
		}},
		{name: "a device that is offline", said: func(t *testing.T, name string) string {
			return (&harnessHolderOfflineError{offline: &EvsHolderOfflineError{Holder: name}}).Error()
		}},
		{name: "a branch that isn't pushed", said: thread(ThreadWhatUnpushed)},
		{name: "a branch that isn't merged", said: thread(ThreadWhatUnmerged)},
		{name: "a repository with changes", said: thread(ThreadWhatUncommitted)},
		{name: "a worktree", said: thread(ThreadWhatWorktree)},
		{name: "a repository of jj's", said: thread(ThreadWhatChange)},
		{name: "a stash", said: thread(ThreadWhatStash)},
		{name: "a list of mail", said: func(t *testing.T, name string) string {
			data, err := json.Marshal(&harnessMailListOut{Messages: []*harnessMailListed{{Id: "a1", Repo: name, From: name, Subject: name, Snippet: name}, {Id: "a2", Repo: "mail"}}})
			if err != nil {
				t.Fatal(err)
			}
			text, _, _ := harnessMailListText(&HarnessToolResult{Text: string(data)})
			return text
		}},
		{name: "a column that a table goes by", said: func(t *testing.T, name string) string {
			return harnessTableOrder(&ToolTable{Header: name, Columns: []string{name}, Rows: [][]string{{"2026-05-04"}, {"2026-05-05"}, {"2026-05-06"}}})
		}},
		{name: "ur calc with a column of this name", said: calc("count(nothing)")},
		{name: "ur calc by a column of this name", said: calc("sum(COLUMN)", "--where", "COLUMN = none")},
		{name: "ur calc on a column of texts", said: calc("sum(who)", "sum(COLUMN)", "--by", "who")},
		{name: "ur calc on a file that isn't there", said: func(t *testing.T, name string) string {
			return testCalcSays(t, map[string]string{"/evs/shed/" + name: "who,sum\nOrin,2\n"}, "sum(sum)", "/evs/shed/"+name+"s")
		}},
		{name: "write", said: tool("write", `{"path":"NAME","content":"one"}`, "")},
		{name: "write over a folder", said: tool("write", `{"path":"NAME","content":"one"}`, ".")},
		{name: "read of a folder", said: tool("read", `{"path":"NAME"}`, ".")},
		{name: "edit of nothing", said: tool("edit", `{"path":"NAME/on.md","edits":[{"oldText":"one","newText":"two"}]}`, ".")},
		{name: "edit", said: tool("edit", `{"path":"NAME/in.md","edits":[{"oldText":"one","newText":"two"}]}`, ".")},
		{name: "edit without its text", said: tool("edit", `{"path":"NAME/in.md","edits":[{"oldText":"four","newText":"two"}]}`, ".")},
		{name: "edit that adds a line", said: tool("edit", `{"path":"NAME/in.md","edits":[{"after":"one","newText":"two"}]}`, ".")},
		{name: "a heading that stays", said: func(t *testing.T, name string) string {
			at := "/evs/shed/" + name
			said := &harnessEditSaid{isAround: true, kept: []*harnessKeptForm{{what: "heading", call: harnessEditCall(at, &harnessEditReplacement{OldText: "# Boat\n\n- tar", NewText: "- tar"})}}}
			change := testChange(at, "# Boat\n", "# Boat\n\n- tar\n")
			change.edited = said
			return said.after(harnessChangedText([]*harnessChange{change}, 0, settings, testUnchecked), testUnchecked)
		}},
		{name: "edit that adds where nothing stands", said: tool("edit", `{"path":"NAME/in.md","edits":[{"after":"four","newText":"two"}]}`, ".")},
		{name: "edit that adds where a line stands twice", said: func(t *testing.T, name string) string {
			_, _, err := harnessApplyEdits("one\ntwo\none\n", []*harnessEditReplacement{{After: "one", NewText: "three"}}, name)
			return err.Error()
		}},
		{name: "a heading that a script would take out", said: func(t *testing.T, name string) string {
			const content = "# Boats\n\nrope\n"
			form := harnessFormLineOf("/evs/shed/"+name+".md", content, "# Boats")
			if form == nil {
				t.Fatal("no heading")
			}
			return form.scriptText("/evs/shed/"+name+".md", "oil\n", true, settings)
		}},
		{name: "ls", said: tool("ls", `{"path":"."}`, ".")},
		{name: "ls of a file", said: tool("ls", `{"path":"NAME/in.md"}`, ".")},
		{name: "ls of nothing", said: tool("ls", `{"path":"NAME"}`, "")},
		{name: "git in a folder that isn't there", said: git("-C", "lamp/NAME", "status")},
		{name: "git in none of several folders", said: func(t *testing.T, name string) string {
			which := &gitWhichWorktreeError{folder: name, clones: []string{name}, repos: []string{"/evs/" + name, "/evs/lantern"}, program: "git", command: "status"}
			return which.Error() + "; " + (&gitWhichWorktreeError{folders: []string{name}}).Error()
		}},
		{name: "git in the only repository", said: func(t *testing.T, name string) string {
			world, network := newGitTestFolderWorld(t)
			boatId := network.repoNamed(t, "lantern")
			network.names[boatId] = name
			network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
				remotes := map[Id]EvsRepoRemote{}
				for repoId := range kinds {
					remotes[repoId] = EvsRepoRemote{RefMode: map[bool]string{true: scriptRefModeGit, false: scriptRefModeFile}[repoId == boatId]}
				}
				return remotes
			}
			text, err := world.answer("", "status", "-s")
			if err != nil {
				t.Fatal(err)
			}
			return text
		}},
		{name: "git add of nothing", said: git("-C", "lamp", "add", "NAME")},
		{name: "git rm of nothing", said: git("-C", "lamp", "rm", "NAME")},
		{name: "git mv of nothing", said: git("-C", "lamp", "mv", "NAME", "b.md")},
		{name: "git restore of nothing", said: git("-C", "lamp", "restore", "NAME")},
		{name: "git show of nothing", said: git("-C", "lamp", "show", "NAME")},
		{name: "git clone over a folder", said: git("clone", "lantern", "else")},
		{name: "git clone over a folder with this name", said: git("clone", "lantern", "else/NAME")},
		{name: "git clone over a clone", said: git("clone", "lantern", "held/NAME")},
		{name: "git clone into a folder with this name", said: git("clone", "lantern", "new/NAME")},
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
