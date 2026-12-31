//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
)

// The edits of a call on a file with this content, as the tools make them: the text after them, what is said beside its lines,
// and why there is none.
func testHeadingEdit(t *testing.T, file string, content string, call string) (string, *harnessEditSaid, error) {
	t.Helper()
	edit, err := harnessParseEditArgs([]byte(call))
	if err != nil {
		t.Fatal(err)
	}
	written, _, _, err := edit.apply(t.Context(), file, []byte(content))
	return string(written), edit.said, err
}

func testHeadingCall(t *testing.T, file string, edits ...*harnessEditReplacement) string {
	t.Helper()
	call, err := json.Marshal(map[string]any{"path": file, "edits": edits})
	if err != nil {
		t.Fatal(err)
	}
	return string(call)
}

// SKL-25. An entry in the place of a heading or of a head row goes below it, and the line stays. A new name for it, a text with a
// heading and an oldText with the line beside it are made as they are asked for.
func TestHarnessEditKeepsTheHeading(t *testing.T) {
	const (
		boat  = "# Boat\n\n- 2 June: tar\n"
		table = "# Moorings\n\n| boat | day |\n| --- | --- |\n| Plum | 3 |\n| Oak | 14 |\n"
		rows  = "boat,day,cost\nPlum,3,40\nOak,14,55\n"
	)
	for name, one := range map[string]struct {
		file, content    string
		oldText, newText string
		want             string
		// what is kept, "" for a change as it was asked for
		kept string
	}{
		"an item":                      {content: boat, oldText: "# Boat", newText: "- 4 June: rope", want: "# Boat\n\n- 4 June: rope\n- 2 June: tar\n", kept: "heading"},
		"with line ends":               {content: boat, oldText: "# Boat\n", newText: "- 4 June: rope\n", want: "# Boat\n\n- 4 June: rope\n- 2 June: tar\n", kept: "heading"},
		"a file named by its heading":  {file: "boat.md", content: boat, oldText: "# Boat", newText: "- 4 June: rope", want: "# Boat\n\n- 4 June: rope\n- 2 June: tar\n", kept: "heading"},
		"lines":                        {content: "## Boat\nShe is blue.\n", oldText: "## Boat", newText: "Hauled out in May.\nTarred in June.", want: "## Boat\nHauled out in May.\nTarred in June.\nShe is blue.\n", kept: "heading"},
		"windows line ends":            {content: "# Boat\r\n\r\n- tar\r\n", oldText: "# Boat", newText: "- rope", want: "# Boat\r\n\r\n- rope\r\n- tar\r\n", kept: "heading"},
		"the last line":                {content: "# Boat", oldText: "# Boat", newText: "- rope", want: "# Boat\n- rope", kept: "heading"},
		"a row below a heading":        {content: "# Boat\n\n| a | b |\n", oldText: "# Boat", newText: "| c | d |", want: "# Boat\n\n| c | d |\n| a | b |\n", kept: "heading"},
		"a table's head row":           {content: table, oldText: "| boat | day |", newText: "| Ash | 5 |", want: strings.Replace(table, "| Plum", "| Ash | 5 |\n| Plum", 1), kept: "head row"},
		"a file's head row":            {file: "a.csv", content: rows, oldText: "boat,day,cost", newText: "Ash,5,60", want: strings.Replace(rows, "Plum", "Ash,5,60\nPlum", 1), kept: "head row"},
		"a file's, with tabs":          {file: "a.tsv", content: strings.ReplaceAll(rows, ",", "\t"), oldText: "boat\tday\tcost", newText: "Ash\t5\t60", want: strings.ReplaceAll(strings.Replace(rows, "Plum", "Ash,5,60\nPlum", 1), ",", "\t"), kept: "head row"},
		"a row with nothing in it":     {file: "a.csv", content: rows, oldText: "boat,day,cost", newText: "Ash,none,none", want: strings.Replace(rows, "Plum", "Ash,none,none\nPlum", 1), kept: "head row"},
		"a new heading":                {content: boat, oldText: "# Boat", newText: "# The boat", want: "# The boat\n\n- 2 June: tar\n"},
		"a heading and an item":        {content: boat, oldText: "# Boat", newText: "# Boat\n\n- 4 June: rope", want: "# Boat\n\n- 4 June: rope\n\n- 2 June: tar\n"},
		"the heading's own words":      {content: boat, oldText: "# Boat", newText: "Boat and shed", want: "Boat and shed\n\n- 2 June: tar\n"},
		"nothing":                      {content: boat, oldText: "# Boat", newText: "", want: "\n- 2 June: tar\n"},
		"the line beside it, too":      {content: boat, oldText: "# Boat\n\n- 2 June: tar", newText: "- 2 June: tar", want: "- 2 June: tar\n"},
		"an item for an item":          {content: boat, oldText: "- 2 June: tar", newText: "- 4 June: rope", want: "# Boat\n\n- 4 June: rope\n"},
		"in a block of code":           {content: "```\n# Boat\n```\n", oldText: "# Boat", newText: "- rope", want: "```\n- rope\n```\n"},
		"another kind of file":         {file: "a.sh", content: "# Boat\ntar\n", oldText: "# Boat", newText: "- rope", want: "- rope\ntar\n"},
		"a new head row":               {file: "a.csv", content: rows, oldText: "boat,day,cost", newText: "name,day,price", want: strings.Replace(rows, "boat,day,cost", "name,day,price", 1)},
		"other names, none of the old": {file: "a.csv", content: rows, oldText: "boat,day,cost", newText: "vessel,date,price", want: strings.Replace(rows, "boat,day,cost", "vessel,date,price", 1)},
		"a new head row of a table":    {content: table, oldText: "| boat | day |", newText: "| boat | when |", want: strings.Replace(table, "day", "when", 1)},
		"a row that isn't the head":    {file: "a.csv", content: rows, oldText: "Plum,3,40", newText: "Ash,5,60", want: strings.Replace(rows, "Plum,3,40", "Ash,5,60", 1)},
	} {
		if one.file == "" {
			one.file = "c.md"
		}
		call := testHeadingCall(t, one.file, &harnessEditReplacement{OldText: one.oldText, NewText: one.newText})
		got, said, err := testHeadingEdit(t, one.file, one.content, call)
		if err != nil || got != one.want {
			t.Errorf("%s: %q, %v\nwant %q", name, got, err, one.want)
			continue
		}
		if one.kept == "" {
			if len(said.kept) != 0 {
				t.Errorf("%s: kept %+v", name, said.kept[0])
			}
			continue
		}
		if len(said.kept) != 1 || said.kept[0].what != one.kept || said.kept[0].call == "" {
			t.Errorf("%s: kept %+v", name, said.kept)
			continue
		}
		// the same call once more changes nothing, and the one that is offered takes the line out, once
		if _, _, err := testHeadingEdit(t, one.file, got, call); err == nil || !strings.HasSuffix(err.Error(), " says that already") {
			t.Errorf("%s once more: %v", name, err)
		}
		out, said, err := testHeadingEdit(t, one.file, got, said.kept[0].call)
		if err != nil || len(said.kept) != 0 || strings.Contains(out, strings.TrimSpace(one.oldText)) || !strings.Contains(out, strings.Split(strings.TrimSpace(one.newText), "\n")[0]) {
			t.Errorf("%s, taken out: %q, %v", name, out, err)
		}
	}
}

// SKL-25. One plain line may be a new name for the heading: nothing is written, and both calls are given. Each of them does what
// it says, and the one that adds nothing more the second time.
func TestHarnessEditAsksWhatAPlainLineIs(t *testing.T) {
	for name, one := range map[string]struct {
		file, content, oldText, newText string
		calls                           [2]string
		wants                           [2]string
	}{
		"a heading": {file: "/evs/shed/c.md", content: "## Boat\n\n- tar\n", oldText: "## Boat", newText: "Dock 9",
			calls: [2]string{`{"path":"/evs/shed/c.md","edits":[{"oldText":"## Boat","newText":"## Dock 9"}]}`, `{"path":"/evs/shed/c.md","edits":[{"after":"## Boat","newText":"Dock 9"}]}`},
			wants: [2]string{"## Dock 9\n\n- tar\n", "## Boat\n\nDock 9\n\n- tar\n"}},
		"a head row": {file: "a.csv", content: "boat,yard,berth\nPlum,north,3\n", oldText: "boat,yard,berth", newText: "Oak,south,",
			calls: [2]string{`{"path":"a.csv","edits":[{"oldText":"boat,yard,berth\nPlum,north,3","newText":"Oak,south,\nPlum,north,3"}]}`, `{"path":"a.csv","edits":[{"after":"boat,yard,berth","newText":"Oak,south,"}]}`},
			wants: [2]string{"Oak,south,\nPlum,north,3\n", "boat,yard,berth\nOak,south,\nPlum,north,3\n"}},
	} {
		_, _, err := testHeadingEdit(t, one.file, one.content, testHeadingCall(t, one.file, &harnessEditReplacement{OldText: one.oldText, NewText: one.newText}))
		if err == nil || !strings.HasPrefix(err.Error(), "Nothing was changed: oldText is the ") || !strings.HasSuffix(err.Error(), ":\n"+one.calls[0]+"\n"+one.calls[1]) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for i, call := range one.calls {
			if got, _, err := testHeadingEdit(t, one.file, one.content, call); err != nil || got != one.wants[i] {
				t.Errorf("%s, %s: %q, %v", name, call, got, err)
			} else if again, _, err := testHeadingEdit(t, one.file, got, call); err == nil {
				t.Errorf("%s, %s once more: %q", name, call, again)
			}
		}
		if outside := harnessEditErrorOutside(err).Error(); strings.Contains(outside, "Boat") || strings.Contains(outside, "Plum") || !strings.Contains(outside, "give after in place of oldText") {
			t.Errorf("%s, of a file that others wrote: %s", name, outside)
		}
	}
}

// SKL-25. The answer has the added line with the lines beside it, and says first that the heading stays. In a workspace and in
// the network, where a heading that this run wrote is replaced as asked.
func TestHarnessEditAnswersWhatItAdded(t *testing.T) {
	const boat = "# Boat\n\n- 2 June: tar\n- 9 May: oars\n"
	add := `{"path":"FILE","edits":[{"after":"- 2 June: tar","newText":"30 May: rope"}]}`
	keep := `{"path":"FILE","edits":[{"oldText":"# Boat","newText":"- 4 June: sail"}]}`
	added := "[sidecar] changed FILE: 1 line added\n  3   \"- 2 June: tar\"\n  4 + \"- 30 May: rope\"\n  5   \"- 9 May: oars\""
	kept := "[sidecar] changed FILE: 1 line added below its heading, which stays. Your oldText was the heading alone, and newText has none\n" +
		"  1   \"# Boat\"\n  3 + \"- 4 June: sail\"\n  4   \"- 2 June: tar\""
	out := "\n[sidecar] To take the heading out all the same: " + `{"path":"FILE","edits":[{"oldText":"# Boat\n\n- 4 June: sail","newText":"- 4 June: sail"}]}`
	world := newHarnessPlaceWriteTestWorld(t)
	own := world.network.identity.SidecarId
	world.workshop.put("boat.md", boat, own, &EvsPushProvenance{})
	world.choir.put("boat.md", boat, NewId(), nil)
	in := func(file string, text string) string { return strings.ReplaceAll(text, "FILE", file) }
	answers := world.calls(t, [3]string{"w", "write", `{"path":"boat.md","content":` + string(testJsonText(t, boat)) + `}`})
	for _, file := range []string{"boat.md", "/evs/workshop/boat.md"} {
		answers = world.calls(t, [3]string{"add" + file, "edit", in(file, add)}, [3]string{"keep" + file, "edit", in(file, keep)}, [3]string{"again" + file, "edit", in(file, keep)})
		if got := answers["add"+file]; !strings.HasPrefix(got, in(file, added)) {
			t.Errorf("%s, added:\n%s", file, got)
		}
		if got := answers["keep"+file]; !strings.HasPrefix(got, in(file, kept)) || strings.Count(got+"\n", in(file, out)+"\n") != 1 {
			t.Errorf("%s, kept:\n%s", file, got)
		}
		if got := answers["again"+file]; !strings.Contains(got, "Nothing was changed: line 3 says that already") {
			t.Errorf("%s, once more:\n%s", file, got)
		}
	}
	if got := string(world.workshop.files["boat.md"].content); got != "# Boat\n\n- 4 June: sail\n- 2 June: tar\n- 30 May: rope\n- 9 May: oars\n" {
		t.Errorf("the network's file holds %q", got)
	}
	// its own heading is the run's to replace
	answers = world.calls(t, [3]string{"n", "write", `{"path":"/evs/workshop/new.md","content":"# Boat\n\n- tar\n"}`}, [3]string{"o", "edit", `{"path":"/evs/workshop/new.md","edits":[{"oldText":"# Boat","newText":"- 4 June: sail"}]}`})
	if file := world.workshop.files["new.md"]; file == nil || string(file.content) != "- 4 June: sail\n\n- tar\n" {
		t.Errorf("a heading of the run's own: %s\n%+v", answers["o"], file)
	}
	// nothing of a file that others wrote stands outside its marks
	answers = world.calls(t, [3]string{"c", "edit", in("/evs/choir/boat.md", strings.Replace(keep, "4 June: sail", "5 June: mast", 1))})
	if got := answers["c"]; !strings.Contains(got, "its heading, which stays") || strings.Contains(got, "2 June: tar") || strings.Contains(got, `"oldText"`) || !strings.Contains(got, "have the line below it in oldText and in newText too") {
		t.Errorf("a file that others wrote:\n%s", got)
	}
}

// text as JSON.
func testJsonText(t *testing.T, text string) []byte {
	t.Helper()
	encoded, err := json.Marshal(text)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// SKL-25. A script that would put an entry in a heading's place saves nothing, and reads the call that adds it. One that changes
// something else, or a heading of the run's own, is saved.
func TestAScriptKeepsTheHeading(t *testing.T) {
	const boat = "# Boat\n\n- 2 June: tar\n"
	for name, one := range map[string]struct {
		content string
		isOwn   bool
		isHeld  bool
	}{
		"an entry":           {content: "- 4 June: rope\n\n- 2 June: tar\n", isHeld: true},
		"a plain line":       {content: "Dock 9\n\n- 2 June: tar\n", isHeld: true},
		"a new name":         {content: "# The boat\n\n- 2 June: tar\n"},
		"below it":           {content: "# Boat\n\n- 4 June: rope\n- 2 June: tar\n"},
		"taken out":          {content: "- 2 June: tar\n"},
		"more than the line": {content: "- 4 June: rope\n\n- 3 June: tar\n"},
		"its own":            {content: "- 4 June: rope\n\n- 2 June: tar\n", isOwn: true},
	} {
		world := newTestNoteWorldWith(t, harnessToolSpecs["edit"])
		world.repo.put("c.md", boat, world.network.identity.SidecarId, &EvsPushProvenance{})
		if one.isOwn {
			before := "tar\n"
			world.agent.runMemory(world.agent.run.Id()).changed([]*harnessChange{{path: "/evs/shed/c.md", stood: true, version: 2, before: &before}})
		}
		reply := (*ScriptSaveReply)(nil)
		text, _ := world.answer(t, "sed", func(script *testNoteScript) {
			_, base := script.read(world.repoId, "c.md")
			reply = testHeldSave(script, world.repoId, &ScriptChange{Path: "c.md", BaseVersion: base, Content: []byte(one.content)})
		})
		if isHeld := reply.Refusal != nil; isHeld != one.isHeld || (string(world.repo.files["c.md"].content) == boat) != one.isHeld {
			t.Errorf("%s: %+v, and the file holds %q", name, reply.Refusal, world.repo.files["c.md"].content)
			continue
		}
		if !one.isHeld {
			continue
		}
		first, _, _ := strings.Cut(one.content, "\n")
		for _, want := range []string{
			`[sidecar] /evs/shed/c.md wasn't changed: line 1, its heading "# Boat", would be gone, and "` + first + `" would stand in its place`,
			`[sidecar] To take the heading out all the same, call edit with {"path":"/evs/shed/c.md","edits":[{"oldText":"# Boat\n\n- 2 June: tar","newText":"` + first + `\n- 2 June: tar"}]}`,
			`[sidecar] To keep it and add below it, call edit with {"path":"/evs/shed/c.md","edits":[{"after":"# Boat","newText":"` + first + `"}]}`,
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %s\n%s", name, want, text)
			}
		}
	}
	// an agent without edit reads it in words
	world := newTestNoteWorld(t)
	world.repo.put("c.md", boat, world.network.identity.SidecarId, &EvsPushProvenance{})
	text, _ := world.answer(t, "sed", func(script *testNoteScript) {
		_, base := script.read(world.repoId, "c.md")
		testHeldSave(script, world.repoId, &ScriptChange{Path: "c.md", BaseVersion: base, Content: []byte("- 4 June: rope\n\n- 2 June: tar\n")})
	})
	if strings.Contains(text, "call edit") || !strings.Contains(text, "add in sed with a, and not with c or s") {
		t.Error(text)
	}
}

// SKL-25. The tools say what else of a file they take, and which of their fields adds.
func TestFileToolsSayWhatTheyTake(t *testing.T) {
	for _, one := range []struct {
		text  string
		wants []string
	}{
		{text: harnessFileDescription(harnessEditDescription, true), wants: []string{"a single file in your workspace or under /evs", "give after, before or atEnd in place of oldText"}},
		{text: harnessFileDescription(harnessReadDescription, true), wants: []string{"a file in your workspace or under /evs"}},
		{text: harnessFileDescription(harnessWriteDescription, true), wants: []string{"a file in your workspace or under /evs", "use edit"}},
		{text: harnessEditSchema, wants: []string{"What oldText has and newText hasn't is gone. Empty takes oldText out, whole lines with their line ends.", `"after":`, `"before":`, `"atEnd":`, `"required":["newText"]`}},
	} {
		for _, want := range one.wants {
			if !strings.Contains(one.text, want) {
				t.Errorf("no %q in %s", want, one.text)
			}
		}
	}
	if text := harnessFileDescription(harnessEditDescription, false); text != harnessEditDescription {
		t.Error(text)
	}
}
