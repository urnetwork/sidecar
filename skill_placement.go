//go:build !ios_extension && !sidecar_http

// A skill or a rule file put where a test's harness reads it (DESIGN-COMPUTE §41.19, §54.3), in a guest made for that one
// run. The model decides whether to open a skill, so its text goes into a folder and never into the prompt. A skill is
// placed whole, with the files beside its SKILL.md, and every other copy is taken out of reach first: the one the task's
// commit has, and any in the home.
package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
)

const (
	// The file a skill's folder is known by.
	skillFileName = "SKILL.md"
	// The folders under a checkout or a home where harnesses look for skills: Claude Code's, and the one Codex and the
	// others share. A skill that one of them reads is in reach of every agent that can read files.
	skillFolderClaude = ".claude/skills"
	skillFolderAgents = ".agents/skills"
	// The person's own tasks with their checks, which no agent under test may see.
	templateOwnTasksPath = ".ur/evals/tasks"
)

// Every folder of a checkout or a home that is searched for a copy.
var skillFolders = []string{skillFolderClaude, skillFolderAgents}

// The folder a harness reads skills from. sidecar's own Harness has no folder of its own and finds one as Codex does.
func skillFolderOf(form SkillTranscriptForm) string {
	if form == SkillTranscriptClaude {
		return skillFolderClaude
	}
	return skillFolderAgents
}

// What one arm puts before the agent: a rule file's wording or a whole skill, or neither for the arm without.
type templateEvalPlacement struct {
	// The rule file's path in the checkout, or the skill's SKILL.md.
	Path string
	// The skill's name, "" for a rule file.
	Skill string
	Form  SkillTranscriptForm
	// The rule file's text. "" leaves no rule file.
	Rule string
	// The skill's files by their paths in its folder, SKILL.md among them. None leaves no copy of the skill.
	Files map[string]string
}

// A skill's folder that the agent can read.
type templateSkillFolder struct {
	Name  string
	Files map[string]string
}

// What is within the agent's reach once an arm was placed, read back from the guest.
type templateEvalReach struct {
	// The rule file as it stands, "" for none.
	Rule    string
	Folders []templateSkillFolder
	// The guest's word that no commit the checkout keeps holds the rule or skill under test, in any version, nor one of
	// the person's own checks. It takes these paths out of the history for every arm alike.
	HistoryRemoved bool
}

// Refuses a run whose agent could read another copy, or whose skill isn't where its harness looks. wordings are the
// texts of the arms that have the skill.
func (self *templateEvalReach) check(placement *templateEvalPlacement, wordings []string) error {
	if self == nil || !self.HistoryRemoved {
		return ErrProgramEvalEvidence
	}
	if placement.Skill == "" {
		if self.Rule != placement.Rule {
			return ErrProgramEvalEvidence
		}
		return nil
	}
	placed := 0
	for _, folder := range self.Folders {
		if folder.Name == placement.Skill && len(placement.Files) != 0 && maps.Equal(folder.Files, placement.Files) {
			placed++
			continue
		}
		if folder.Name == placement.Skill {
			return ErrProgramEvalEvidence
		}
		// the same text under another name is a copy too
		for _, content := range folder.Files {
			for _, text := range wordings {
				if len(SkillTextsHeld(content, map[string]string{placement.Skill: text}, DefaultSkillOpeningSettings())) != 0 {
					return ErrProgramEvalEvidence
				}
			}
		}
	}
	if (placed == 1) != (len(placement.Files) != 0) {
		return ErrProgramEvalEvidence
	}
	return nil
}

// The checkout and the home of one run's agent, which hold nothing of a person's own device.
type skillPlace struct {
	checkout *os.Root
	home     *os.Root
	// The most bytes read back of one file.
	fileByteCount int64
}

// Takes every copy out and puts the arm in. The guest commits the checkout after it, so that nothing shows as changed.
func (self *skillPlace) put(placement *templateEvalPlacement) error {
	if err := self.checkout.RemoveAll(templateOwnTasksPath); err != nil {
		return err
	}
	if placement.Skill == "" {
		if !templatePath(placement.Path) {
			return ErrProgramEvalEvidence
		}
		if placement.Rule == "" {
			if err := self.checkout.Remove(placement.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return nil
		}
		return writePlaced(self.checkout, placement.Path, placement.Rule)
	}
	if !importSkillName(placement.Skill) || len(placement.Files) != 0 && placement.Files[skillFileName] == "" {
		return ErrProgramEvalEvidence
	}
	for _, root := range []*os.Root{self.checkout, self.home} {
		for _, folder := range skillFolders {
			names, err := skillFolderNames(root, folder, placement.Skill)
			if err != nil {
				return err
			}
			for _, name := range names {
				if err := root.RemoveAll(path.Join(folder, name)); err != nil {
					return err
				}
			}
		}
	}
	folder := path.Join(skillFolderOf(placement.Form), placement.Skill)
	for name, content := range placement.Files {
		if !templatePath(name) {
			return ErrProgramEvalEvidence
		}
		if err := writePlaced(self.checkout, path.Join(folder, name), content); err != nil {
			return err
		}
	}
	return nil
}

// Writes one file under root, with the folders above it.
func writePlaced(root *os.Root, name string, content string) error {
	if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
		return err
	}
	return root.WriteFile(name, []byte(content), 0o644)
}

// The folders inside one skills folder that hold the skill of this name, by their own name or by what their SKILL.md
// says.
func skillFolderNames(root *os.Root, folder string, skill string) ([]string, error) {
	entries, err := fs.ReadDir(root.FS(), folder)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if name != skill {
			data, err := root.ReadFile(path.Join(folder, name, skillFileName))
			if err != nil {
				// a plain file, or a folder that is no skill
				continue
			}
			if declared, err := importDeclaredSkill(data); err != nil || declared != skill {
				continue
			}
		}
		names = append(names, name)
	}
	return names, nil
}

// Reads back what the agent could open, all but the history, which the guest answers for. A link counts as what it leads
// to where that is inside, and is an error where it leads out, since nobody could say what is behind it.
func (self *skillPlace) reach(placement *templateEvalPlacement) (*templateEvalReach, error) {
	reach := &templateEvalReach{}
	if placement.Skill == "" {
		data, err := self.checkout.ReadFile(placement.Path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		reach.Rule = string(data)
		return reach, nil
	}
	var read []fs.FileInfo
	for _, root := range []*os.Root{self.checkout, self.home} {
		for _, folder := range skillFolders {
			info, err := root.Stat(folder)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(read, func(other fs.FileInfo) bool { return os.SameFile(other, info) }) {
				// one of the two is a link to the other, so that both harnesses find the same skills
				continue
			}
			read = append(read, info)
			entries, err := fs.ReadDir(root.FS(), folder)
			if err != nil {
				return nil, err
			}
			for _, entry := range entries {
				found := templateSkillFolder{Name: entry.Name(), Files: map[string]string{}}
				base := path.Join(folder, entry.Name())
				err := fs.WalkDir(root.FS(), base, func(name string, item fs.DirEntry, err error) error {
					if err != nil || item.IsDir() {
						return err
					}
					info, err := root.Stat(name)
					if err != nil {
						return err
					}
					if self.fileByteCount < info.Size() {
						return fmt.Errorf("%w: a skill's file is too large to compare", ErrProgramEvalEvidence)
					}
					if info.IsDir() {
						return fmt.Errorf("%w: a skill's folder leads elsewhere", ErrProgramEvalEvidence)
					}
					data, err := root.ReadFile(name)
					if err != nil {
						return err
					}
					found.Files[strings.TrimPrefix(name, base+"/")] = string(data)
					return nil
				})
				if err != nil {
					return nil, err
				}
				if data := found.Files[skillFileName]; data != "" {
					if declared, err := importDeclaredSkill([]byte(data)); err == nil {
						found.Name = declared
					}
				}
				reach.Folders = append(reach.Folders, found)
			}
		}
	}
	slices.SortFunc(reach.Folders, func(a templateSkillFolder, b templateSkillFolder) int { return strings.Compare(a.Name, b.Name) })
	return reach, nil
}
