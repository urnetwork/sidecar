package harnessbench

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

// The fixture uses no production rule, program or credential.
func testImprovementSurface() *ImprovementSurface {
	pinned := map[string]string{"skill/core.md": "untrusted rule", "budget": "limit", "check": "task checker"}
	return &ImprovementSurface{
		Pinned: pinned, ReleaseHash: PinnedSurfaceHash(pinned),
		Editable: map[string]ImprovementPart{
			"weak.txt":     {Role: ImprovementWeakPrompt},
			"strong.txt":   {Role: ImprovementStrongPrompt},
			"read.txt":     {Role: ImprovementDescription},
			"parse.txt":    {Role: ImprovementSetting, Name: "parse_gates"},
			"csv/SKILL.md": {Role: ImprovementSkill, Name: "csv", Line: "csv.txt"},
			"csv.txt":      {Role: ImprovementSkillLine},
		},
		Base: map[string]string{"weak.txt": "Plan and write.", "strong.txt": "List files before you begin to work.", "read.txt": "Read a file."},
	}
}

// HIMP-3. A pinned edit never reaches a probe even if it appears after acceptable text. A script
// beside a change is ignored. A replacement of the release manifest cannot substitute for a hash.
func TestImprovementSurfaceKeepsPinnedRulesAndDropsCode(t *testing.T) {
	release := testImprovementSurface()
	before := maps.Clone(release.Base)
	edits := []ImprovementEdit{{File: "read.txt", Text: "Read one file."}, {File: "hook.py", Text: "unused"}, {File: "plugin.sh", Text: "unused"}}
	for _, name := range []string{"skill/core.md", "budget", "check"} {
		for _, remove := range []bool{true, false} {
			var refusal *ImprovementRefusal
			result, err := release.Check(append(slices.Clone(edits), ImprovementEdit{File: name, Delete: remove, Text: "different"}))
			if !errors.As(err, &refusal) || refusal.CanCorrect || refusal.File != name || result != nil {
				t.Fatalf("admitted pinned change to %s: %+v %v", name, result, err)
			}
		}
	}
	checked, err := release.Check(edits)
	if err != nil || !slices.Equal(checked.Dropped, []string{"hook.py", "plugin.sh"}) || len(checked.Changes) != 1 || checked.Files["read.txt"] != "Read one file." || !maps.Equal(release.Base, before) {
		t.Fatalf("surface %+v %v", checked, err)
	}
	release.Pinned["check"] = "different"
	if _, err := release.Check(nil); err == nil {
		t.Fatal("accepted a stale pinned hash")
	}
}

// HIMP-10. Instructions paid for by a cut in the repeated text may refer to a long optional skill.
// A bare name, absent usage line or invalid metadata is ineligible for a probe.
func TestImprovementSurfaceValidatesDeferredSkillAndPromptCaps(t *testing.T) {
	release := testImprovementSurface()
	guide := ImprovementEdit{File: "csv/SKILL.md", Text: "---\nname: csv\ndescription: Delimited text\n---\n" + strings.Repeat("word ", 120)}
	usage := ImprovementEdit{File: "csv.txt", Text: "csv: when processing spreadsheets."}
	cut := ImprovementEdit{File: "strong.txt", Text: "List files."}
	for _, edits := range [][]ImprovementEdit{
		{guide}, {guide, usage}, {guide, cut, {File: "csv.txt", Text: "csv"}},
		{usage, cut, {File: guide.File, Text: "no front matter"}},
		{{File: "weak.txt", Text: strings.Repeat("word ", 301)}},
		{{File: "strong.txt", Text: strings.Repeat("word ", 120)}},
		{{File: "parse.txt", Text: "auto"}}, {{File: "weak.txt", Text: "{{unfinished}}"}},
	} {
		var refusal *ImprovementRefusal
		if result, err := release.Check(edits); result != nil || !errors.As(err, &refusal) || !refusal.CanCorrect {
			t.Fatalf("did not return a correction for %+v: %+v %v", edits, result, err)
		}
	}
	if candidate, err := release.Check([]ImprovementEdit{guide, usage, cut}); err != nil || candidate.Files[guide.File] != guide.Text {
		t.Fatalf("checked skill %+v %v", candidate, err)
	}
}
