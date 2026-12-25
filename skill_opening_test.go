//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The skills each recorded case opened. The records are of scripted runs of the releases themselves
// (sidecartest/conformance/harnessbench/openings/record.go), and every case asks about sidecar-git.
var recordedSkillOpenings = map[string][]string{
	"opened":        {"sidecar-git"},
	"opened-file":   {"sidecar-git"},
	"opened-tool":   {"sidecar-git"},
	"opened-json":   {"sidecar-git"},
	"opened-direct": {"sidecar-git"},
	// `cat` of one or two skills and a file that isn't there: the command failed and the texts were read
	"opened-failing-command": {"sidecar-git"},
	"failed":                 {},
	"part":                   {},
	"listed":                 {},
	"other":                  {"sidecar-sharing"},
	"none":                   {},
	"broken":                 {},
}

// The record's form by its folder's name, up to the first hyphen.
var recordedSkillForms = map[string]SkillTranscriptForm{
	"claude":  SkillTranscriptClaude,
	"codex":   SkillTranscriptCodex,
	"harness": SkillTranscriptHarness,
}

// One recorded release.
type recordedSkillRelease struct {
	name  string
	form  SkillTranscriptForm
	texts map[string]string
	// The session's own file of each case.
	cases map[string][]byte
}

// Reads testdata/skill_opening, but for the MCP messages.
func recordedSkillReleases(t *testing.T) []*recordedSkillRelease {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "skill_opening", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	var releases []*recordedSkillRelease
	for _, path := range paths {
		name := filepath.Base(filepath.Dir(path))
		if len(releases) == 0 || releases[len(releases)-1].name != name {
			form, _, _ := strings.Cut(name, "-")
			if recordedSkillForms[form] == "" {
				t.Fatalf("%s is no harness's folder", name)
			}
			releases = append(releases, &recordedSkillRelease{name: name, form: recordedSkillForms[form], texts: map[string]string{}, cases: map[string][]byte{}})
		}
		release := releases[len(releases)-1]
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		base := filepath.Base(path)
		switch filepath.Ext(base) {
		case ".md":
			release.texts[strings.TrimSuffix(base, ".md")] = string(data)
		case ".jsonl":
			if base != "messages.jsonl" {
				release.cases[strings.TrimSuffix(base, ".jsonl")] = data
			}
		}
	}
	return releases
}

// SKO-1: on the records of each release, only a completed read of the skill itself is an opening. A failed one, a part of
// it, a list with its path and another skill's are none, and a run that broke says nothing.
func TestSko1RecordedOpenings(t *testing.T) {
	releases := recordedSkillReleases(t)
	forms := map[SkillTranscriptForm]bool{}
	for _, release := range releases {
		forms[release.form] = true
		for _, name := range []string{"opened", "failed", "other", "none", "broken"} {
			if release.cases[name] == nil {
				t.Errorf("%s has no record of the case %s", release.name, name)
			}
		}
		for name, data := range release.cases {
			opened, known := recordedSkillOpenings[name]
			if !known {
				t.Fatalf("%s/%s says nothing of what it opened", release.name, name)
			}
			transcript := &SkillTranscript{Form: release.form, Files: [][]byte{data}, SkillTexts: release.texts}
			for _, skill := range []string{SkillName, "sidecar-git", "sidecar-sharing", "sidecar-search"} {
				want := SkillNotOpened
				switch {
				case slices.Contains(opened, skill), strings.HasPrefix(release.name, "claude") && name == "opened-failing-command" && skill == SkillName:
					want = SkillOpened
				case name == "broken":
					want = SkillOpeningNotKnown
				}
				if got := transcript.Opening(skill); got != want {
					t.Errorf("%s/%s: %s is %s, not %s", release.name, name, skill, got, want)
				}
			}
		}
	}
	if len(forms) != len(recordedSkillForms) {
		t.Errorf("there are records of %d harnesses, not %d", len(forms), len(recordedSkillForms))
	}
}

// SKO-1: a missing or cut record is never "not opened", wherever it was cut.
func TestSko1CutRecords(t *testing.T) {
	for _, release := range recordedSkillReleases(t) {
		for name, data := range release.cases {
			opened := false
			for cut := range len(data) - 1 {
				if data[cut] != '\n' && cut%97 != 0 {
					continue
				}
				transcript := &SkillTranscript{Form: release.form, Files: [][]byte{data[:cut]}, SkillTexts: release.texts}
				got := transcript.Opening("sidecar-git")
				if got == SkillNotOpened || opened && got != SkillOpened || got == SkillOpened && !slices.Contains(recordedSkillOpenings[name], "sidecar-git") {
					t.Fatalf("%s/%s cut after %d of %d bytes: %s", release.name, name, cut, len(data), got)
				}
				opened = got == SkillOpened
			}
		}
	}
	for _, files := range [][][]byte{nil, {}, {nil}, {[]byte("\n")}} {
		for _, form := range []SkillTranscriptForm{SkillTranscriptClaude, SkillTranscriptCodex, SkillTranscriptHarness, SkillTranscriptMcp, "other"} {
			if got := (&SkillTranscript{Form: form, Files: files, Stopped: true}).Opening("sidecar-git"); got != SkillOpeningNotKnown {
				t.Errorf("no record in the form %s: %s", form, got)
			}
		}
	}
}

// ur's MCP messages show an opening in any harness, and never that there was none.
func TestSko1McpMessages(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "skill_opening", "harness", "messages.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	transcript := &SkillTranscript{Form: SkillTranscriptMcp, Files: [][]byte{data}}
	for skill, want := range map[string]SkillOpening{
		"sidecar-git":         SkillOpened,
		"sidecar-sharing":     SkillOpened,
		"sidecar-git-missing": SkillOpeningNotKnown,
		SkillName:             SkillOpeningNotKnown,
	} {
		if got := transcript.Opening(skill); got != want {
			t.Errorf("%s: %s, not %s", skill, got, want)
		}
	}
}

// A line of a transcript.
func skillOpeningLine(t *testing.T, value map[string]any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

// One command and what it answered, in Codex's form, between a start and an end.
func skillOpeningCodexRun(t *testing.T, command string, output string) []byte {
	t.Helper()
	arguments, err := json.Marshal(map[string]any{"cmd": command})
	if err != nil {
		t.Fatal(err)
	}
	return []byte(skillOpeningLine(t, map[string]any{"type": "response_item", "payload": map[string]any{"type": "function_call", "name": "exec_command", "call_id": "1", "arguments": string(arguments)}}) +
		skillOpeningLine(t, map[string]any{"type": "response_item", "payload": map[string]any{"type": "function_call_output", "call_id": "1", "output": output}}) +
		skillOpeningLine(t, map[string]any{"type": "event_msg", "payload": map[string]any{"type": "task_complete"}}))
}

// What could make the detector lie: words around a path, and texts that arrive some other way.
func TestSko1Traps(t *testing.T) {
	text := "---\nname: sidecar-git\ndescription: >-\n  Share a repository.\n---\n\n# Git\n\nOne.\nTwo.\nThree.\nFour.\nFive.\nSix.\n"
	longer := strings.ReplaceAll(strings.ReplaceAll(text, "sidecar-git", "sidecar-git-more"), "e.\n", "e more.\n")
	texts := map[string]string{"sidecar-git": text, "sidecar-git-more": strings.ReplaceAll(longer, ".\n", "!\n"), SkillName: "---\nname: sidecar\n---\n\nAlways.\nRead sidecar-git.\n"}
	numbered := ""
	for i, line := range strings.Split(text, "\n") {
		numbered += string(rune('0'+(i+1)%10)) + "\t" + line + "\n"
	}
	inJson, err := json.Marshal(map[string]any{"stdout": text})
	if err != nil {
		t.Fatal(err)
	}
	deeper, err := json.Marshal([]any{map[string]any{"content": []any{map[string]any{"type": "text", "text": string(inJson)}}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		output string
		want   SkillOpening
	}{
		"whole":                {output: text, want: SkillOpened},
		"numbered":             {output: numbered, want: SkillOpened},
		"in JSON":              {output: string(inJson), want: SkillOpened},
		"in cut JSON":          {output: string(inJson[:len(inJson)-8]), want: SkillOpened},
		"in JSON in JSON":      {output: string(deeper), want: SkillOpened},
		"in JSON after words":  {output: "The notes: " + string(inJson), want: SkillOpened},
		"with Windows endings": {output: strings.ReplaceAll(text, "\n", "\r\n"), want: SkillOpened},
		"its path":             {output: "/home/sam/.agents/skills/sidecar-git/SKILL.md", want: SkillNotOpened},
		"a search's lines":     {output: "sidecar-git/SKILL.md:2:name: sidecar-git\nsidecar-git/SKILL.md:9:One.", want: SkillNotOpened},
		"its front matter":     {output: text[:strings.Index(text, "# Git")], want: SkillNotOpened},
		"cut before the text":  {output: "---\nname: sidecar-git\n[5 lines were left out]", want: SkillNotOpened},
		"no such file":         {output: "cat: sidecar-git/SKILL.md: No such file or directory", want: SkillNotOpened},
		"nothing":              {output: "", want: SkillNotOpened},
		"a longer name":        {output: texts["sidecar-git-more"], want: SkillNotOpened},
		"the core skill":       {output: texts[SkillName], want: SkillNotOpened},
	} {
		transcript := &SkillTranscript{Form: SkillTranscriptCodex, Files: [][]byte{skillOpeningCodexRun(t, "cat ~/.agents/skills/sidecar-git/SKILL.md", c.output)}, SkillTexts: texts}
		if got := transcript.Opening("sidecar-git"); got != c.want {
			t.Errorf("%s: %s, not %s", name, got, c.want)
		}
	}

	// a person's own message holds the text
	pasted := skillOpeningLine(t, map[string]any{"type": "user", "message": map[string]any{"role": "user", "content": text}}) +
		skillOpeningLine(t, map[string]any{"type": "assistant", "message": map[string]any{"role": "assistant", "stop_reason": "end_turn", "content": []any{map[string]any{"type": "text", "text": text}}}})
	if got := (&SkillTranscript{Form: SkillTranscriptClaude, Files: [][]byte{[]byte(pasted)}, SkillTexts: texts}).Opening("sidecar-git"); got != SkillNotOpened {
		t.Errorf("a pasted text: %s", got)
	}

	// a harness's own skill is named apart
	own := skillOpeningLine(t, map[string]any{"type": "assistant", "message": map[string]any{"content": []any{
		map[string]any{"type": "tool_use", "id": "1", "name": "Skill", "input": map[string]any{"skill": "verify"}},
		map[string]any{"type": "tool_use", "id": "2", "name": "Skill", "input": map[string]any{"skill": "missing"}}}}}) +
		skillOpeningLine(t, map[string]any{"type": "user", "message": map[string]any{"content": []any{
			map[string]any{"type": "tool_result", "tool_use_id": "1", "content": "Launching skill: verify"},
			map[string]any{"type": "tool_result", "tool_use_id": "2", "content": "Unknown skill: missing", "is_error": true}}}})
	if got := (&SkillTranscript{Form: SkillTranscriptClaude, Files: [][]byte{[]byte(own)}}).NamedOpenings(); !slices.Equal(got, []string{"verify"}) {
		t.Errorf("skills opened by name: %q", got)
	}

	// a text read in two pieces, by a subagent, after a session that has ended
	first, second := text[:len(text)/2], text[len(text)/2:]
	pieces := append(skillOpeningCodexRun(t, "head", first), bytes.ReplaceAll(skillOpeningCodexRun(t, "tail", second), []byte(`"1"`), []byte(`"2"`))...)
	files := [][]byte{skillOpeningCodexRun(t, "ls", "README.md"), pieces}
	if got := (&SkillTranscript{Form: SkillTranscriptCodex, Files: files, SkillTexts: texts}).Opening("sidecar-git"); got != SkillOpened {
		t.Errorf("a text in two pieces: %s", got)
	}

	// one call answered twice, by its script's note and by its end
	noted := bytes.Replace(skillOpeningCodexRun(t, "cat", text), []byte(`{"payload":{"type":"task_complete"}`),
		[]byte(skillOpeningLine(t, map[string]any{"type": "response_item", "payload": map[string]any{"type": "function_call_output", "call_id": "1", "output": "Done."}})+`{"payload":{"type":"task_complete"}`), 1)
	if got := (&SkillTranscript{Form: SkillTranscriptCodex, Files: [][]byte{noted}, SkillTexts: texts}).Opening("sidecar-git"); got != SkillOpened || !bytes.Contains(noted, []byte("Done.")) {
		t.Errorf("a call answered twice: %s", got)
	}

	// a call with no answer says nothing, unless the run was stopped on purpose there
	unanswered := []byte(skillOpeningLine(t, map[string]any{"type": "response_item", "payload": map[string]any{"type": "function_call", "name": "exec_command", "call_id": "1", "arguments": "{}"}}))
	for stopped, want := range map[bool]SkillOpening{false: SkillOpeningNotKnown, true: SkillNotOpened} {
		if got := (&SkillTranscript{Form: SkillTranscriptCodex, Files: [][]byte{unanswered}, SkillTexts: texts, Stopped: stopped}).Opening("sidecar-git"); got != want {
			t.Errorf("a call without an answer, stopped %v: %s", stopped, got)
		}
	}
}

// No skill of the release is held by the others' texts, even by all of them read together, and each holds itself.
func TestSkillTextsAreToldApart(t *testing.T) {
	settings := DefaultSidecarSettings()
	settings.Support.ServiceEnabled = true
	set := SkillSet(settings)
	for _, profile := range []SkillProfile{SkillProfileInstalled, SkillProfileLocal, SkillProfileEnclave} {
		texts := map[string]string{}
		for _, skill := range set {
			text, err := skill.Text(profile, set)
			if err != nil {
				t.Fatal(err)
			}
			texts[skill.Name] = text
		}
		for name, text := range texts {
			others := []string{}
			only := map[string]string{name: text}
			for other, otherText := range texts {
				if other != name {
					others = append(others, otherText)
				}
			}
			if len(SkillTextsHeld(text, only, DefaultSkillOpeningSettings())) != 1 || 0 < len(SkillTextsHeld(strings.Join(others, "\n"), only, DefaultSkillOpeningSettings())) {
				t.Errorf("%s, as %s has it, isn't told from the others", name, profile)
			}
		}
	}
}
