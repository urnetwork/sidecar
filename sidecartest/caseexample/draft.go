package caseexample

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	draftStep   = regexp.MustCompile(`^\d+\. `)
	draftFamily = regexp.MustCompile(`-[0-9]+$`)
	notInAName  = regexp.MustCompile(`[^a-z0-9]+`)
	designLink  = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	// how the test design's titles name the test design itself
	draftedTitle = regexp.MustCompile("`([^`]*)`")
)

// Draft starts the example of a case from the test design's text of it: its title, what it gives, who is in it and its
// steps, each marked as the draft's until the author has written it anew for somebody who never heard of the case.
func (self *Generator) Draft(design string, caseId string) (*Example, error) {
	areas := []*Area{}
	if _, err := readCaseFile(filepath.Join(self.Folder, CasesFolder, areasName), &areas); err != nil {
		return nil, err
	}
	area := slices.IndexFunc(areas, func(area *Area) bool { return slices.Contains(area.Families, draftFamily.ReplaceAllString(caseId, "")) })
	if area < 0 {
		return nil, fmt.Errorf("%s: no area of %s has its family", caseId, areasName)
	}
	_, text, found := strings.Cut(design, "\n##### "+caseId+". ")
	if !found {
		return nil, fmt.Errorf("%s: the test design doesn't have it", caseId)
	}
	for _, next := range []string{"\n##### ", "\n#### ", "\n### ", "\n<a id="} {
		text, _, _ = strings.Cut(text, next)
	}
	title, text, _ := strings.Cut(text, "\n")
	title = draftedTitle.ReplaceAllString(strings.TrimSpace(title), "$1")
	slug := strings.Trim(notInAName.ReplaceAllString(strings.ToLower(strings.ReplaceAll(title, "'", "")), "-"), "-")
	example := &Example{Case: caseId, Test: self.Tests[caseId], Folder: areas[area].Folder + "/" + slug, Title: DraftMark + title, Needs: []string{}, Undo: DraftMark + "how one takes it back"}
	steps := false
	for _, part := range strings.Split(text, "\n\n") {
		part = designLink.ReplaceAllString(strings.TrimSpace(part), "$1")
		lines := strings.Split(part, "\n")
		switch {
		case part == "" || strings.HasPrefix(part, "*P"):
		case strings.HasPrefix(part, "**Who:**"):
			example.Needs = append(example.Needs, DraftMark+strings.Join(strings.Fields(strings.TrimPrefix(part, "**Who:**")), " "))
		case draftStep.MatchString(lines[0]) && !steps:
			steps = true
			for _, line := range lines {
				if draftStep.MatchString(line) {
					example.Steps = append(example.Steps, &ExampleStep{Do: DraftMark + draftStep.ReplaceAllString(line, "")})
				} else {
					last := example.Steps[len(example.Steps)-1]
					last.Do += " " + strings.TrimSpace(line)
				}
			}
		case !steps && example.Gives == "":
			example.Gives = DraftMark + strings.Join(strings.Fields(part), " ")
		}
	}
	return example, nil
}

// WriteDraft writes a new example's file, and never over one that is there.
func (self *Generator) WriteDraft(example *Example) (string, error) {
	path := filepath.Join(self.Folder, CasesFolder, example.Case+".json")
	encoded, err := encodeCaseFile(example)
	if err != nil {
		return "", err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	if _, err := file.WriteString(encoded); err != nil {
		file.Close()
		return "", err
	}
	return path, file.Close()
}
