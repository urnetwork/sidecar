// Validate an improvement diff without loading code or touching a checkout (§31.14.1). The release
// defines both the list of editable files and each file's role. A candidate can supply only text
// replacements. The runner receives a checked snapshot, never the proposal's original directory.

package harnessbench

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// A role is assigned by the bench release, never by a proposer.
type ImprovementRole string

const (
	ImprovementWeakPrompt   ImprovementRole = "weak_prompt"
	ImprovementStrongPrompt ImprovementRole = "strong_prompt"
	ImprovementParagraph    ImprovementRole = "paragraph"
	ImprovementDescription  ImprovementRole = "tool_description"
	ImprovementHint         ImprovementRole = "pitfall"
	ImprovementExample      ImprovementRole = "example"
	ImprovementSkill        ImprovementRole = "skill"
	ImprovementSkillLine    ImprovementRole = "skill_line"
	ImprovementSetting      ImprovementRole = "setting"
	ImprovementTemplate     ImprovementRole = "template"
)

// The named skill body belongs to its own directory. Its usage line and any files it refers to are
// part of the release manifest. A setting names the single measured switch whose value may change.
type ImprovementPart struct {
	Role  ImprovementRole
	Name  string
	Line  string
	Files []string
}

// Each pinned path participates in the hash, even when its contents are empty. Its name alone can
// be printed in the release's report. No proposal gets to supply the expected hash.
func PinnedSurfaceHash(pinned map[string]string) [sha256.Size]byte {
	data, _ := json.Marshal(pinned)
	return sha256.Sum256(data)
}

// Stored in the bench's release snapshot. Pinned and Editable must be disjoint.
type ImprovementSurface struct {
	Pinned      map[string]string
	ReleaseHash [sha256.Size]byte
	Editable    map[string]ImprovementPart
	Base        map[string]string
}

// A deletion is distinct from replacing a file with empty text. A rename is deletion plus addition.
type ImprovementEdit struct {
	File   string
	Text   string
	Delete bool
}

// The admitted files and every off-surface path left out. An edit can still be dropped at the
// attribution or paired comparison steps.
type CheckedImprovement struct {
	Files   map[string]string
	Dropped []string
	Changes []ImprovementEdit
}

// Only a content validation failure permits a correction. An attempt to change a pinned file is
// final and is reported by path, including deletion and replacement by another name.
type ImprovementRefusal struct {
	File       string
	Reason     string
	CanCorrect bool
}

// A short diagnostic suitable for returning to the bench session.
func (self *ImprovementRefusal) Error() string {
	return fmt.Sprintf("%q: %s", self.File, self.Reason)
}

// Ensure both the declared file roles and the release's protected inputs are intact.
func (self *ImprovementSurface) validate() error {
	if self == nil || len(self.Pinned) == 0 || len(self.Editable) == 0 || PinnedSurfaceHash(self.Pinned) != self.ReleaseHash {
		return errors.New("invalid release surface or pinned hash")
	}
	for file, text := range self.Pinned {
		if !evidencePath(file) || !utf8.ValidString(text) {
			return errors.New("invalid pinned release file")
		}
	}
	for file, part := range self.Editable {
		if _, pinned := self.Pinned[file]; pinned || !evidencePath(file) {
			return errors.New("pinned or invalid editable path")
		}
		switch path.Ext(file) {
		case ".md", ".txt":
		default:
			return errors.New("only text surface files can be edited")
		}
		switch part.Role {
		case ImprovementWeakPrompt, ImprovementStrongPrompt, ImprovementParagraph, ImprovementDescription, ImprovementHint, ImprovementExample, ImprovementSkillLine, ImprovementTemplate:
		case ImprovementSkill:
			if !hasPin(part.Name) || path.Base(path.Dir(file)) != part.Name || self.Editable[part.Line].Role != ImprovementSkillLine {
				return errors.New("skill needs a name and line in the release surface")
			}
		case ImprovementSetting:
			switch part.Name {
			case "no_progress_turns", "cost_stop_nano_usd", "question_cap":
				return errors.New("run limits are pinned")
			}
			if !optionalSetting(part.Name) {
				return errors.New("only a measured switch may be proposed")
			}
		default:
			return errors.New("unrecognized surface role")
		}
	}
	for file := range self.Base {
		if _, ok := self.Editable[file]; !ok {
			return errors.New("base includes a noneditable file")
		}
	}
	return nil
}

// The total count of text added to the model's repeated context. A skill's usage line counts,
// while its body is deferred until the agent requests it.
func (self *ImprovementSurface) repeatedWords(files map[string]string) int {
	words := 0
	for file, text := range files {
		switch self.Editable[file].Role {
		case ImprovementWeakPrompt, ImprovementStrongPrompt, ImprovementParagraph, ImprovementDescription, ImprovementSkillLine:
			words += len(strings.Fields(text))
		}
	}
	return words
}

// Fail closed on an absent body, invalid front matter or a line that names no situation.
func checkImprovementSkill(part ImprovementPart, files map[string]string, body string) string {
	line := strings.TrimSpace(files[part.Line])
	if strings.ContainsAny(line, "\r\n") || !strings.Contains(line, part.Name) ||
		strings.Trim(strings.ReplaceAll(line, part.Name, ""), " -:.,\t`") == "" {
		return "give this skill one line naming it and when to use it"
	}
	text, ok := strings.CutPrefix(strings.ReplaceAll(body, "\r\n", "\n"), "---\n")
	front, rest, end := strings.Cut(text, "\n---\n")
	var header struct {
		Name        string `yaml:"name"`
		Description string `yaml:"description"`
	}
	if !ok || !end || strings.TrimSpace(rest) == "" || yaml.Unmarshal([]byte(front), &header) != nil || header.Name != part.Name || strings.TrimSpace(header.Description) == "" {
		return "invalid skill front matter or empty body"
	}
	for _, name := range part.Files {
		if _, ok := files[name]; !fs.ValidPath(name) || !ok {
			return "missing skill file"
		}
	}
	return ""
}

// Apply once on a copy and check every file in stable order. An optional skill and its line can
// first appear in the same proposal. The pinned hash is rechecked before returning a candidate.
func (self *ImprovementSurface) Check(edits []ImprovementEdit) (*CheckedImprovement, error) {
	if err := self.validate(); err != nil {
		return nil, err
	}
	result := &CheckedImprovement{Files: maps.Clone(self.Base)}
	if result.Files == nil {
		result.Files = map[string]string{}
	}
	seen := map[string]bool{}
	for _, edit := range edits {
		if _, pinned := self.Pinned[edit.File]; pinned {
			return nil, &ImprovementRefusal{File: edit.File, Reason: "pinned by the release"}
		}
		if _, ok := self.Editable[edit.File]; !ok {
			result.Dropped = append(result.Dropped, edit.File)
			continue
		}
		if seen[edit.File] {
			return nil, &ImprovementRefusal{File: edit.File, Reason: "duplicate edit", CanCorrect: true}
		}
		seen[edit.File] = true
		if edit.Delete {
			if _, present := result.Files[edit.File]; !present {
				continue
			}
			delete(result.Files, edit.File)
		} else {
			if prior, present := result.Files[edit.File]; present && prior == edit.Text {
				continue
			}
			result.Files[edit.File] = edit.Text
		}
		result.Changes = append(result.Changes, edit)
	}
	settings := defaultScoreSettings()
	for _, file := range slices.Sorted(maps.Keys(self.Editable)) {
		part := self.Editable[file]
		text, present := result.Files[file]
		issue := ""
		switch {
		case !present:
			if _, existed := self.Base[file]; existed && (part.Role == ImprovementWeakPrompt || part.Role == ImprovementStrongPrompt) {
				issue = "required prompt missing"
			}
		case !utf8.ValidString(text) || strings.ContainsRune(text, 0) || strings.Contains(text, "{{") || strings.Contains(text, "}}"):
			issue = "invalid or unresolved text"
		case effortText.MatchString(strings.Join(strings.Fields(text), " ")):
			issue = "send effort as a parameter"
		case part.Role == ImprovementWeakPrompt && len(strings.Fields(text)) > settings.WeakPromptWordCount:
			issue = "weak prompt is over its word limit"
		case part.Role == ImprovementSetting && text != "true" && text != "false":
			issue = "a switch must be a boolean"
		case part.Role == ImprovementSkill:
			issue = checkImprovementSkill(part, result.Files, text)
		}
		if issue != "" {
			return nil, &ImprovementRefusal{File: file, Reason: issue, CanCorrect: true}
		}
	}
	if self.repeatedWords(result.Files) > self.repeatedWords(self.Base) {
		return nil, &ImprovementRefusal{File: "prompts", Reason: "cut as much repeated text as you add", CanCorrect: true}
	}
	if self.ReleaseHash != PinnedSurfaceHash(self.Pinned) {
		return nil, errors.New("release changed during validation")
	}
	return result, nil
}
