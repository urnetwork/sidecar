//go:build !ios_extension && !sidecar_http

// What a review says of names and licences (§43.19; IMP-15 to IMP-17): the credit a licence asks for, a refused skill
// name, each of two skills with one name, a featured name nobody else takes, and a variable no import sets.
package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A folder's file with one skill of that name.
func testImportNamedSkill(name string) importFile {
	return importFile{data: []byte("---\nname: " + name + "\n---\nA bird.")}
}

// The fixture host over these files alone, reviewed with options.
func testImportWords(t *testing.T, input string, files importTree, options ProgramImportOptions) (*ProgramPackReview, error) {
	t.Helper()
	host := testImportFixture(t)
	host.files = files
	return DefaultProgramSettings().DetectProgramImport(t.Context(), host, host, input, options)
}

// The review's row for the skill in folder.
func testImportRow(t *testing.T, review *ProgramPackReview, folder string) ProgramImportItem {
	t.Helper()
	index := slices.IndexFunc(review.Items, func(row ProgramImportItem) bool { return row.Folder == folder && row.Kind == "skill" })
	if index < 0 {
		t.Fatalf("no row for %s in %+v", folder, review.Items)
	}
	return review.Items[index]
}

// Each folder is shown under its own licence, with the credit where the licence asks for it, from its file's words or
// else its source's name.
func TestProgramImportLicenceTerms(t *testing.T) {
	files := importTree{"LICENSE": {data: []byte("MIT License\n\nCopyright (c) 2026 The fold authors\n")}}
	for folder, licence := range map[string]string{
		"inner":    "Internal use only\n\nNot for others.\n",
		"shared":   "SPDX-License-Identifier: CC-BY-SA-4.0\n\nBy the fold authors.\n",
		"credited": "SPDX-License-Identifier: CC-BY-4.0\n",
		"kept":     "SPDX-License-Identifier: MPL-2.0\n\nCopyright 2026 The fold authors\n",
	} {
		files["skills/"+folder+"/SKILL.md"] = testImportNamedSkill(folder)
		files["skills/"+folder+"/LICENSE"] = importFile{data: []byte(licence)}
	}
	files["skills/open/SKILL.md"] = testImportNamedSkill("open")
	review, err := testImportWords(t, "fixtures/folding", files, ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	licences := map[string]string{}
	for _, licence := range review.Reference.Fields.Licences {
		licences[licence.Path] = licence.Spdx
	}
	for folder, want := range map[string]string{
		"skills/inner": "other: Internal use only", "skills/shared": "CC-BY-SA-4.0", "skills/credited": "CC-BY-4.0", "skills/kept": "MPL-2.0", "skills/open": "MIT",
	} {
		if licences[folder] != want {
			t.Errorf("%s: got %q, want %q", folder, licences[folder], want)
		}
	}
	terms := []string{}
	for _, notice := range review.Notices {
		if strings.Contains(notice, "Credit: ") {
			terms = append(terms, notice)
		}
	}
	if want := []string{
		"skills/credited: CC-BY-4.0 asks for credit. Credit: fixtures/folding.",
		"skills/kept: MPL-2.0 asks for credit, and that its changed files stay under it. Credit: Copyright 2026 The fold authors.",
		"skills/shared: CC-BY-SA-4.0 asks for credit, and that changes stay under the same licence. Credit: By the fold authors.",
	}; !slices.Equal(terms, want) {
		t.Fatalf("got %q", terms)
	}
}

// A repository that keeps a licence's own text is under that licence, and credited by its source.
func TestProgramImportLicenceTexts(t *testing.T) {
	const apache = "                                 Apache License\n                           Version 2.0, January 2004\n                        http://www.apache.org/licenses/\n"
	const shareAlike = "Attribution-ShareAlike 4.0 International\n\n=======\n\nBy exercising the Licensed Rights (defined below), You accept and agree\nto be bound.\n"
	for text, want := range map[string]string{
		apache:     "Apache-2.0",
		shareAlike: "CC-BY-SA-4.0",
		"Attribution 4.0 International\n\n=======\n":                               "CC-BY-4.0",
		"Mozilla Public License Version 2.0\n==================================\n": "MPL-2.0",
		"BSD 3-Clause License\n\nCopyright (c) 2026, The fold authors\n":           "BSD-3-Clause",
		"BSD 2-Clause License\n":                                                   "other: BSD 2-Clause License",
		"Apache License\nVersion 1.1\n":                                            "other: Apache License",
		"Apache License\n":                                                         "other: Apache License",
		"Attribution-NonCommercial 4.0 International":                              "other: Attribution-NonCommercial 4.0 International",
	} {
		tree := importTree{"LICENSE": {data: []byte(text)}}
		if got := tree.licence("."); got != want {
			t.Errorf("%q is %q, want %q", text, got, want)
		}
	}
	tree := importTree{"LICENSE": {data: []byte(shareAlike)}}
	if terms := tree.licenceTerms(".", "fixtures/folding"); !strings.HasSuffix(terms, "Credit: fixtures/folding.") {
		t.Errorf("the licence's own text gives the terms %q", terms)
	}
}

// Every refused or colliding skill stays on the review with why, and a swap moves the name to the folder turned on.
func TestProgramImportSkillNames(t *testing.T) {
	files := importTree{
		"LICENSE":                  {data: []byte("MIT License\n")},
		"skills/a/SKILL.md":        testImportNamedSkill("folding"),
		"skills/b/SKILL.md":        testImportNamedSkill("folding"),
		"skills/deploy/SKILL.md":   testImportNamedSkill("sidecar-deploy"),
		"skills/image/SKILL.md":    testImportNamedSkill("writing"),
		"skills/look-out/SKILL.md": testImportNamedSkill("r\u0435view"),
	}
	const first, second = "skills/a/SKILL.md", "skills/b/SKILL.md"
	for _, swapped := range []bool{false, true} {
		options, on, off := ProgramImportOptions{}, "skills/a", "skills/b"
		if swapped {
			options.Items, on, off = map[string]bool{first: false, second: true}, off, on
		}
		review, err := testImportWords(t, "fixtures/folding", files, options)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(review.Reference.Fields.On, []string{on + "/SKILL.md"}) {
			t.Fatalf("on: %q", review.Reference.Fields.On)
		}
		for _, want := range []ProgramImportItem{
			{Folder: on, Name: "folding", Enabled: true},
			{Folder: off, Name: "folding", Reason: "2 skills are named folding: the one in " + on + " is on."},
			{Folder: "skills/deploy", Name: "sidecar-deploy", Blocked: true, Reason: "Never placed: it would shadow sidecar's own skills."},
			{Folder: "skills/image", Name: "writing", Blocked: true, Reason: "The image's own writing skill keeps this name."},
			{Folder: "skills/look-out", Name: `r\u0435view`, Blocked: true, Reason: "Refused: a skill's name holds only a to z, 0 to 9 and hyphens."},
		} {
			want.Kind, want.Path = "skill", want.Folder+"/SKILL.md"
			if got := testImportRow(t, review, want.Folder); got != want {
				t.Errorf("swapped %t: got %+v, want %+v", swapped, got, want)
			}
		}
	}
	for _, blocked := range []string{"skills/deploy/SKILL.md", "skills/image/SKILL.md", "skills/look-out/SKILL.md", second} {
		if _, err := testImportWords(t, "fixtures/folding", files, ProgramImportOptions{Items: map[string]bool{blocked: true}}); err == nil {
			t.Errorf("%s was turned on", blocked)
		}
	}
}

// A site's skill that names itself otherwise than the site's index is refused by name, and the site's others stay.
func TestProgramImportSiteNamesAnotherSkill(t *testing.T) {
	const origin = "https://source.example"
	host := testImportFixture(t)
	host.resources = map[string][]byte{}
	rows := []string{}
	for listed, own := range map[string]string{"folding": "folding", "gluing": "cutting"} {
		skill := testImportNamedSkill(own).data
		host.resources[origin+"/"+listed+"/SKILL.md"] = skill
		rows = append(rows, fmt.Sprintf(`{"name":"%s","url":"/%s/SKILL.md","sha256":"%x"}`, listed, listed, sha256.Sum256(skill)))
	}
	slices.Sort(rows)
	host.resources[origin+"/.well-known/agent-skills/index.json"] = []byte(`{"skills":[` + strings.Join(rows, ",") + `]}`)
	settings := DefaultProgramSettings()
	review, err := settings.DetectProgramImport(t.Context(), host, host, origin, ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	refused := testImportRow(t, review, "skills/gluing")
	if !slices.Equal(review.Reference.Fields.On, []string{"skills/folding/SKILL.md"}) || !refused.Blocked ||
		refused.Reason != "Refused: the site lists this skill as gluing, and its own file names it cutting." {
		t.Fatalf("got %+v", review.Items)
	}
	// the enclave's fetch reads the same review again
	if _, _, err := settings.verifyImport(t.Context(), host, host, review.Reference); err != nil {
		t.Fatal(err)
	}
}

// A link whose own name a featured skill has takes the next free one, says whose it isn't, and may not ask for it.
func TestProgramImportFeaturedNameIsNeverTaken(t *testing.T) {
	files := importTree{"LICENSE": {data: []byte("MIT License\n")}, "skills/a/SKILL.md": testImportNamedSkill("folding")}
	review, err := testImportWords(t, "superpowers-improved/superpowers", files, ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if review.Reference.Name != "superpowers-2" || review.Reference.Fields.Source != "https://github.com/superpowers-improved/superpowers" ||
		!slices.Contains(review.Notices, "This isn't the featured superpowers: it comes from superpowers-improved/superpowers.") {
		t.Fatalf("got %s with %q", review.Reference.Name, review.Notices)
	}
	if _, err := testImportWords(t, "superpowers-improved/superpowers", files, ProgramImportOptions{Name: "superpowers"}); !errors.Is(err, ErrProgramImportReserved) {
		t.Fatalf("got %v for a featured name", err)
	}
	settings := DefaultProgramImportSettings()
	settings.NameMaxByteCount = len("superpowers")
	if name := settings.freeImportName("superpowers"); name != "superpowe-2" {
		t.Fatalf("got %q within the name's bound", name)
	}
}

// A refused variable is named and its value never repeated, nor is a name that could be the value.
func TestProgramImportEnvRefusal(t *testing.T) {
	files := importTree{"LICENSE": {data: []byte("MIT License\n")}, "skills/a/SKILL.md": testImportNamedSkill("folding")}
	const canary = "made-up-value"
	for name, value := range map[string]string{
		"ANTHROPIC_BASE_URL": canary, "NODE_OPTIONS": canary, "LD_PRELOAD": canary, "GITHUB_TOKEN": canary, "HTTPS_PROXY": canary, "PATH": canary,
		"DISABLE_AUTOUPDATER": canary, "lowercase": canary, "DO_NOT_TRACK": canary, "COLOR": strings.Repeat("a", 257), canary: "x",
	} {
		_, err := testImportWords(t, "fixtures/folding", files, ProgramImportOptions{Env: map[string]string{name: value}})
		if !errors.Is(err, ErrProgramImportEnv) || strings.Contains(err.Error(), canary) || (name != canary) != strings.HasSuffix(err.Error(), ": "+name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := testImportWords(t, "fixtures/folding", files, ProgramImportOptions{Env: map[string]string{"COLOR": strings.Repeat("a", 256)}}); err != nil {
		t.Fatal(err)
	}
}
