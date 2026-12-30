//go:build !ios_extension && !sidecar_http

// The template carried by an ordinary program, its vault body and .agentx file (§41.5).
// Release identity is evidence only after comparing against this device's release.

package sidecar

import (
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"unicode/utf8"
)

// The signed defaults, the person's selected scope and the install plan bound by kind 29.
type ProgramTemplate struct {
	Id           string                 `json:"id"`
	Version      string                 `json:"version"`
	Sha256       string                 `json:"sha256"`
	Goal         string                 `json:"goal"`
	Why          string                 `json:"why"`
	Done         string                 `json:"done"`
	Task         string                 `json:"task"`
	Trigger      string                 `json:"trigger"`
	Prefix       string                 `json:"prefix"`
	RunNanoUsd   uint64                 `json:"run_nano_usd"`
	MonthNanoUsd uint64                 `json:"month_nano_usd"`
	Checks       []ProgramTemplateCheck `json:"checks"`
	Install      []ProgramTemplateFile  `json:"install"`
	// The artifacts the version's cut pinned (§41.21), none for a version cut without them.
	Tools     []ProgramTemplateTool     `json:"tools,omitempty"`
	Evals     []ProgramTemplateEval     `json:"evals"`
	Selection *ProgramTemplateSelection `json:"selection,omitempty"`
}

// A check runs only on a matching language. Its reader chooses the verdict, including on exit zero.
type ProgramTemplateCheck struct {
	When     string   `json:"when,omitempty"`
	Language string   `json:"language"`
	Tool     string   `json:"tool"`
	Version  string   `json:"version"`
	Licence  string   `json:"licence"`
	Command  []string `json:"command"`
	Reader   string   `json:"reader"`
	Config   []string `json:"config"`
	Whole    bool     `json:"whole"`
	Seconds  int      `json:"seconds"`
	Holds    bool     `json:"holds"`
	// What has to run first in the same copy of the repository, in order, each command ending with 0: a session a tool
	// opens and fills before it can report. What they print is dropped.
	Setup [][]string `json:"setup,omitempty"`
	// The file in that copy the command writes its report to, for a tool that prints none.
	Report string `json:"report,omitempty"`
}

// The readers whose rows the runner starts itself, between a run's other checks: a fuzz row once for each target it
// finds, with a budget (§41.17), and an API row once on work that removes something public (§41.18). Neither has
// findings of its own on the repository as it stands, so an install's first run and its baseline leave them out.
const (
	templateFuzzReader = "fuzz"
	templateApiReader  = "semver-checks"
)

// Whether the runner starts the row itself.
func (self ProgramTemplateCheck) step() bool {
	return self.Reader == templateFuzzReader || self.Reader == templateApiReader
}

// Whether the row is a formatter's, which settles how code looks and nothing else.
func (self ProgramTemplateCheck) formats() bool {
	return self.Reader == "paths" || self.Reader == "format-diff" || self.When == "biome-format" || self.Tool == "SwiftFormat"
}

// The rows every read of a tree runs, in their order.
func templateReadChecks(checks []ProgramTemplateCheck) []ProgramTemplateCheck {
	return slices.DeleteFunc(slices.Clone(checks), ProgramTemplateCheck.step)
}

// A file supplied by the release. The archive carries its contents separately under install/.
type ProgramTemplateFile struct {
	When     string `json:"when,omitempty"`
	Path     string `json:"path"`
	Language string `json:"language"`
	Strategy string `json:"strategy"`
	Content  string `json:"content,omitempty"`
}

// A claim made only for a measured line and model.
type ProgramTemplateEval struct {
	Model  string `json:"model"`
	Line   string `json:"line"`
	Report string `json:"report"`
}

// The device resolves a repository and model before it creates the program. No host credential is retained.
type ProgramTemplateSelection struct {
	DraftChange bool   `json:"draft_change,omitempty"`
	DraftModel  string `json:"draft_model,omitempty"`
	// The library the eval suite writes a first skill for, "" where it measures the repository's own (§54.6).
	Library string `json:"library,omitempty"`
	// The skill of the repository's that the eval suite drafts practice tasks for and then measures, "" for none (§60.5).
	Practice      string   `json:"practice,omitempty"`
	ScheduleId    Id       `json:"schedule_id"`
	Original      string   `json:"original"`
	Repository    string   `json:"repository"`
	Base          string   `json:"base"`
	Zone          string   `json:"zone"`
	Schedule      string   `json:"schedule"`
	Model         string   `json:"model"`
	CodeOwner     string   `json:"code_owner,omitempty"`
	Files         []string `json:"files"`
	PreviewSha256 string   `json:"preview_sha256"`
	Update        bool     `json:"update"`
	// The program's version that an update is measured against.
	From *Id `json:"from,omitempty"`
	// The schedule entry of the first run that ended without its branch, which the person installs again after.
	After *Id `json:"after,omitempty"`
}

// Rejects archive traversal and aliases into a checkout's own control files.
func templatePath(name string) bool {
	if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\:") || !programPlainText(name, false) {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if strings.EqualFold(part, ".git") || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part {
			return false
		}
	}
	return true
}

// Enforces the kind, profile, path, inventory and canonical representation together.
func (self *Program) templateBytes(settings *ProgramSettings) ([]byte, error) {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	template := self.Template
	if template == nil {
		if self.Kind == ProgramKindTemplate {
			return nil, ErrProgramInvalid
		}
		return nil, nil
	}
	if self.Kind != ProgramKindTemplate || !templatePath(template.Id) || strings.Contains(template.Id, "/") ||
		template.Prefix != "ur/"+template.Id+"/" || template.RunNanoUsd == 0 || template.MonthNanoUsd < template.RunNanoUsd ||
		utf8.RuneCountInString(template.Goal) > settings.TemplateGoalMaxCharCount || utf8.RuneCountInString(template.Why) > settings.TemplateGoalMaxCharCount ||
		utf8.RuneCountInString(template.Done) > settings.TemplateDoneMaxCharCount || !slices.Contains([]string{"chat", "quick_fix", "hard_bug", "build", "files", "ops", "research"}, template.Task) ||
		len(template.Checks) == 0 || len(template.Install) == 0 || len(template.Install) > settings.EntryMaxCount {
		return nil, ErrProgramInvalid
	}
	for _, text := range []string{template.Version, template.Goal, template.Why, template.Done, template.Task} {
		if text == "" || !programPlainText(text, false) {
			return nil, ErrProgramInvalid
		}
	}
	if _, err := ParseProgramTrigger(template.Trigger, "UTC", settings); err != nil {
		return nil, ErrProgramInvalid
	}
	if template.Sha256 != "" {
		if _, ok := agentxSha256(template.Sha256); !ok {
			return nil, ErrProgramInvalid
		}
	}
	for _, agent := range self.Agents {
		if agent.Spec.Profile != HarnessProfileEnclave {
			return nil, ErrProgramInvalid
		}
	}
	for _, check := range template.Checks {
		if check.Language == "" || check.Tool == "" || check.Version == "" || check.Licence == "" || check.Reader == "" || len(check.Command) == 0 || check.Seconds <= 0 {
			return nil, ErrProgramInvalid
		}
		for _, name := range check.Config {
			if !templatePath(name) {
				return nil, ErrProgramInvalid
			}
		}
		if check.Report != "" && !templatePath(check.Report) || check.step() && check.Whole ||
			slices.ContainsFunc(check.Setup, func(command []string) bool { return len(command) == 0 || command[0] == "" }) {
			return nil, ErrProgramInvalid
		}
	}
	seen := map[string]bool{}
	for _, file := range template.Install {
		key := strings.ToLower(file.Path)
		if !templatePath(file.Path) || key == templateToolManifest || seen[key] || len("install/"+file.Path) > settings.NameMaxByteCount || !utf8.ValidString(file.Content) ||
			!slices.Contains([]string{"adopt", "merge", "beside"}, file.Strategy) {
			return nil, ErrProgramInvalid
		}
		seen[key] = true
	}
	if !template.toolsValid() {
		return nil, ErrProgramInvalid
	}
	if choice := template.Selection; choice != nil {
		if choice.DraftChange && template.Id != "evals" {
			return nil, ErrProgramInvalid
		}
		if choice.DraftModel != "" && (template.Id != "evals" || !programTemplateDraftChoice(choice.DraftModel, DefaultProgramActionSettings())) {
			return nil, ErrProgramInvalid
		}
		if !templateLibraryChoiceFits(template.Id, choice.Library, choice.DraftModel) || !templatePracticeChoiceFits(template.Id, choice.Practice, choice.Library, choice.DraftModel) {
			return nil, ErrProgramInvalid
		}
		if choice.CodeOwner != "" && (template.Id != "ci-gate" || !templateCodeOwnerName().MatchString(choice.CodeOwner)) {
			return nil, ErrProgramInvalid
		}
		if choice.ScheduleId == (Id{}) || !templatePath(choice.Repository) || template.Sha256 == "" || choice.Base == "" || !programPlainText(choice.Base, false) || choice.Model == "" || !programPlainText(choice.Model, false) ||
			len(choice.Files) == 0 || !slices.IsSorted(choice.Files) {
			return nil, ErrProgramInvalid
		}
		for i, file := range choice.Files {
			if !templatePath(file) || i > 0 && choice.Files[i-1] == file {
				return nil, ErrProgramInvalid
			}
		}
		if _, ok := agentxSha256(choice.PreviewSha256); !ok {
			return nil, ErrProgramInvalid
		}
		if _, err := ParseProgramTrigger(choice.Schedule, choice.Zone, settings); err != nil {
			return nil, ErrProgramInvalid
		}
	}
	raw, err := programCanonicalJson(template)
	if err != nil || len(raw) > settings.TemplateMaxByteCount {
		return nil, ErrProgramInvalid
	}
	return raw, nil
}

// Own each command of a check's setup.
func cloneTemplateSetup(setup [][]string) [][]string {
	copied := slices.Clone(setup)
	for i, command := range setup {
		copied[i] = slices.Clone(command)
	}
	return copied
}

// A template's slices and selected scope belong to one program version.
func (self *ProgramTemplate) clone() *ProgramTemplate {
	if self == nil {
		return nil
	}
	copyTemplate := *self
	copyTemplate.Checks = slices.Clone(self.Checks)
	for i, check := range self.Checks {
		copyTemplate.Checks[i].Config = slices.Clone(check.Config)
		copyTemplate.Checks[i].Command = slices.Clone(check.Command)
		copyTemplate.Checks[i].Setup = cloneTemplateSetup(check.Setup)
	}
	copyTemplate.Evals = slices.Clone(self.Evals)
	copyTemplate.Install = slices.Clone(self.Install)
	copyTemplate.Tools = cloneTemplateTools(self.Tools)
	if self.Selection != nil {
		choice := *self.Selection
		choice.Files = slices.Clone(choice.Files)
		copyTemplate.Selection = &choice
	}
	return &copyTemplate
}

// Reattaches every declared install member exactly once, with an aggregate cap before opening staged contents.
func readAgentxTemplate(raw []byte, members map[string]agentxMember, settings *ProgramSettings) (*ProgramTemplate, error) {
	var template *ProgramTemplate
	remaining := int64(settings.TemplateMaxByteCount) - int64(len(raw))
	if len(raw) != 0 {
		if remaining < 0 || json.Unmarshal(raw, &template) != nil || template == nil {
			return nil, agentxRefusal("archive template")
		}
		encoded, err := programCanonicalJson(template)
		if err != nil || string(raw) != string(encoded) {
			return nil, agentxRefusal("archive template definition")
		}
	}
	files := 0
	for _, member := range members {
		if member.kind == agentxInstallMember {
			files++
		}
	}
	if template == nil && files == 0 {
		return nil, nil
	}
	if template == nil || len(template.Tools) != 0 {
		return nil, agentxRefusal("archive install inventory")
	}
	// The pins of the version's cut stand beside the files it installs (§41.21).
	if member, pinned := members["install/"+templateToolManifest]; pinned && member.kind == agentxInstallMember {
		files--
		if remaining < member.size {
			return nil, agentxRefusal("archive tool manifest")
		}
		remaining -= member.size
		data, err := member.contents()
		if err != nil {
			return nil, err
		}
		if template.Tools, err = readTemplateToolManifest(data); err != nil {
			return nil, err
		}
	}
	if files != len(template.Install) {
		return nil, agentxRefusal("archive install inventory")
	}
	for i, file := range template.Install {
		member := members["install/"+file.Path]
		if strings.EqualFold(file.Path, templateToolManifest) || file.Content != "" || member.kind != agentxInstallMember || remaining < member.size {
			return nil, agentxRefusal("archive install file")
		}
		remaining -= member.size
		data, err := member.contents()
		if err != nil {
			return nil, err
		}
		template.Install[i].Content = string(data)
	}
	return template, nil
}

// Derives every card field from the exact vault version offered for standing approval.
func (self *Program) templateApproval() *ProgramTemplateApproval {
	template := self.Template
	if template == nil || template.Selection == nil {
		return nil
	}
	choice := template.Selection
	release, _ := agentxSha256(template.Sha256)
	preview, _ := agentxSha256(choice.PreviewSha256)
	approval := &ProgramTemplateApproval{Id: template.Id, Version: template.Version, Sha256: release, PreviewSha256: preview, Repository: choice.Repository, Prefix: template.Prefix, Files: slices.Clone(choice.Files), Update: choice.Update, Library: choice.Library, Practice: choice.Practice}
	if choice.DraftChange {
		approval.DraftChange = true
		approval.Update = false
		approval.Files = nil
	}
	return approval
}
