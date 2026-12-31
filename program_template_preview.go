//go:build !ios_extension && !sidecar_http

// Repository detection and install planning (§41.7). No check runs during a preview.
// Only a trusted repository reader supplies the base tree and host capabilities.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// The person's choices. Install repeats the read and compares the whole preview before filing.
type ProgramTemplateRequest struct {
	DraftChange   bool   `json:"draft_change,omitempty"`
	ProgramId     *Id    `json:"program_id,omitempty"`
	Pending       *Id    `json:"pending,omitempty"`
	ReviewerModel string `json:"reviewer_model,omitempty"`
	ReviewerQuote string `json:"reviewer_quote,omitempty"`
	DraftModel    string `json:"draft_model,omitempty"`
	// Has the eval suite write a first skill for this library, with the model that drafts. An update keeps the one it has.
	Library string `json:"library,omitempty"`
	// Has the eval suite draft practice tasks for this skill of the repository's, with the model that drafts, and measure
	// it once they are merged. An update keeps the one it has.
	Practice   string `json:"practice,omitempty"`
	EntryId    *Id    `json:"entry_id,omitempty"`
	Network    string `json:"network,omitempty"`
	Template   string `json:"template"`
	Repository string `json:"repository,omitempty"`
	Trigger    string `json:"trigger,omitempty"`
	Zone       string `json:"zone,omitempty"`
	// Whom the CI gate's CODEOWNERS lines name, such as @acme/build. Empty adds none, or keeps an update's.
	CodeOwner     string `json:"code_owner,omitempty"`
	Update        bool   `json:"update,omitempty"`
	PreviewSha256 string `json:"preview_sha256,omitempty"`
	// Installs again what stopped before its branch, under an approval of its own (program_template_again.go).
	Again bool `json:"again,omitempty"`
}

// The trusted base and runner at the time of preview. Only the text of known configuration
// files is needed. An empty string suffices for language markers.
type ProgramTemplateRepository struct {
	// Available to the admitted runner after the installation receipt and
	// current signed claim agree. The private checkout cannot deliver a branch.
	OpenChecks func(context.Context, ProgramTemplateRunScope) (ProgramTemplateRunWorkspace, error)
	// Reads the independently verified first delivery for this remote,
	// runner, program, schedule and release. Missing evidence is final.
	Installed func(ctx context.Context, program, schedule Id, releaseSha256 string) (*ProgramTemplateResult, error)
	// Resolves a verified private picker offer for these exact tasks and
	// this worker, including the maximum cost of all drafting arms.
	DraftQuote func(model string) (ProgramTemplateDraftQuote, error)
	// Resolves what the enclave's reader found of a library, at this
	// commit. Nil where nobody can look for it.
	TeachOffer func(library, model string) (ProgramTemplateTeachOffer, error)
	// The same for the practice of one of the repository's skills.
	PracticeOffer func(skill, model string) (ProgramTemplatePracticeOffer, error)
	// Looks up the verified release's platform-specific artifact. Never reads the repository.
	ReleaseTool        func(tool, version string) (ProgramSha256, bool)
	Base               string
	Files              map[string]string
	Model              string
	Zone               string
	RunnerId           Id
	Runner             string
	CreatePriceNanoUsd uint64
	// How Model is served here, as the bench names a measured pair (§41.20). Zero is
	// unmeasured, and the template and manifest are always the release's own.
	Cell ProgramTemplateCell
	// Host policy verified by the reader. False keeps all work in the member's repository.
	Hosted  bool
	Actions bool
	// The person's connection a delivered branch leaves by, zero where there is none.
	Connection Id
}

// An exact proposal. An adopted file is shown but absent from the write set.
type ProgramTemplateChange struct {
	Path   string `json:"path"`
	Action string `json:"action"`
	Before string `json:"before,omitempty"`
	After  string `json:"after"`
}

// The change as a person reads it: "- " before each line that goes, "+ " before each that comes, and "  " before the
// lines around them, with "..." where lines between two parts are left out.
func (self *ProgramTemplateChange) DiffLines() []string {
	settings := DefaultGitSettings()
	lines := []string{}
	for i, hunk := range gitDiffHunks([]byte(self.Before), []byte(self.After), settings.Diff.ContextLineCount, settings) {
		if 0 < i {
			lines = append(lines, "...")
		}
		for _, line := range hunk.Lines {
			lines = append(lines, line.Kind+" "+line.Text)
		}
	}
	return lines
}

// One immutable view returned to all surfaces. The hash excludes only itself.
type ProgramTemplatePreview struct {
	DraftChange     bool                               `json:"draft_change,omitempty"`
	ProgramId       *Id                                `json:"program_id,omitempty"`
	ScheduleId      *Id                                `json:"schedule_id,omitempty"`
	ScheduleEntryId *Id                                `json:"schedule_entry_id,omitempty"`
	PriorAction     string                             `json:"prior_action,omitempty"`
	Reviewers       map[string]ProgramStandingReviewer `json:"reviewers,omitempty"`
	Drafts          *ProgramTemplateDraftQuote         `json:"drafts,omitempty"`
	Teach           *ProgramTemplateTeachPreview       `json:"teach,omitempty"`
	Practice        *ProgramTemplatePracticePreview    `json:"practice,omitempty"`
	PreviousEntryId *Id                                `json:"previous_entry_id,omitempty"`
	Template        string                             `json:"template"`
	Name            string                             `json:"name"`
	Version         string                             `json:"version"`
	Sha256          string                             `json:"sha256"`
	Repository      string                             `json:"repository"`
	Base            string                             `json:"base"`
	CodeOwner       string                             `json:"code_owner,omitempty"`
	Languages       []string                           `json:"languages"`
	Unsupported     []string                           `json:"unsupported"`
	Checks          []ProgramTemplateCheck             `json:"checks"`
	Files           []ProgramTemplateChange            `json:"files"`
	Baseline        string                             `json:"baseline"`
	Lockfiles       map[string]ProgramSha256           `json:"lockfiles,omitempty"`
	ToolPins        map[string]ProgramSha256           `json:"tool_pins,omitempty"`
	MissingPins     []string                           `json:"missing_pins,omitempty"`
	// Private to the installation. Only the verified lock digests are part of the preview.
	baseLocks map[string]string
	// The checks by name that a recurring run adds for the repository's own tests (addSuite).
	suites map[string]bool
	// What Guardrails' job looks for on a pull request beside its own checks (addFinders).
	finders            []ProgramTemplateCheck
	Instructions       string                `json:"instructions"`
	Tests              *ProgramTemplateTests `json:"tests,omitempty"`
	Line               *ProgramTemplateLine  `json:"line,omitempty"`
	Prefix             string                `json:"prefix"`
	Trigger            string                `json:"trigger"`
	Zone               string                `json:"zone"`
	Model              string                `json:"model"`
	Task               string                `json:"task"`
	RunNanoUsd         uint64                `json:"run_nano_usd"`
	MonthNanoUsd       uint64                `json:"month_nano_usd"`
	RunnerId           Id                    `json:"runner_id"`
	Runner             string                `json:"runner"`
	CreatePriceNanoUsd uint64                `json:"create_price_nano_usd,omitempty"`
	Hosted             bool                  `json:"hosted"`
	Actions            bool                  `json:"actions"`
	// The person's connection the install's branch leaves by, so an approval names the one way out it was given for.
	Connection    Id                      `json:"connection,omitzero"`
	CanInstall    bool                    `json:"can_install"`
	Previous      string                  `json:"previous,omitempty"`
	Changes       []ProgramTemplateChange `json:"changes,omitempty"`
	Proposal      bool                    `json:"proposal,omitempty"`
	PreviewSha256 string                  `json:"preview_sha256"`
}

// Missing provider evidence must never turn into a local shell or a guessed host.
var ErrProgramTemplateUnavailable = errors.New("template repository or agents' enclave unavailable")

// The CI gate waits for the jobs of the repository's own workflow, which a phone app doesn't read (§15.3).
var ErrProgramTemplateComputer = errors.New("this repository has workflows of its own, which the CI gate goes into: set it up on a computer")

// The reader resolves the selected repository, its signed host policy and the task picker's model.
// The runner opens only the person's enclave. No method takes a model-supplied command.
type ProgramTemplateHost interface {
	// Reads the exact live approved action from an admitted agents' runner and
	// verifies the sponsor's vault, runner identity, grants and entry. A caller
	// can ask for an entry but cannot submit the decision or any credential.
	TemplateDecision(ctx context.Context, runner, entry, approval Id) ([]byte, error)
	TemplateRepository(ctx context.Context, repository, task string) (*ProgramTemplateRepository, error)
	TemplateWorkspace(ctx context.Context, runner Id, repository, base string, entry Id) (ProgramTemplateWorkspace, error)
}

// The parts of a template program a person reviews: its files, its agents' instructions and its checks.
func (self *Program) templateFiles() map[string]string {
	values := map[string]string{}
	for _, file := range self.Template.Install {
		values[file.Path] = file.Content
	}
	for _, agent := range self.Agents {
		values["agents/"+agent.Spec.Name+".md"] = agent.Spec.Instructions
	}
	// a line a field, so a moved pin reads as one changed line and merges beside a person's own change
	data, _ := json.MarshalIndent(self.Template.Checks, "", "  ")
	values["checks.json"] = string(data) + "\n"
	// the update's diff shows each moved pin (§41.22)
	if len(self.Template.Tools) != 0 {
		data, _ = json.MarshalIndent(self.Template.Tools, "", "  ")
		values["tools.json"] = string(data) + "\n"
	}
	return values
}

// The version of a changed program its person installed, still in the vault behind their edits, or nil.
func (self *programStandingView) installedTemplate(changed *ProgramVersion) *Program {
	version := changed
	for range len(self.versions) {
		if version == nil || version.Program == nil || version.Program.Template == nil || version.Program.Template.Version != changed.Program.Template.Version {
			return nil
		}
		if version.Program.matchesTemplateOrigin() {
			return version.Program
		}
		if version.Replaces == nil {
			return nil
		}
		version = self.versions[*version.Replaces]
	}
	return nil
}

// The release's update of a program its person changed (§41.22). What only the release changed is an update, what only
// the person changed stays out of the diff, and what both changed is merged line by line, or where it can't be, the
// release's text stands beside theirs. installed is the version they started from, nil where the vault holds none.
func templateProposal(installed, changed, latest *Program) []ProgramTemplateChange {
	base := map[string]string{}
	if installed != nil {
		base = installed.templateFiles()
	}
	mine := changed.templateFiles()
	var proposal []ProgramTemplateChange
	for _, change := range templateChanges(changed, latest) {
		original, known := base[change.Path]
		switch {
		case known && original == change.After:
			continue
		case known && original == change.Before:
		default:
			merged := gitMergeText(&gitMergeTextArgs{Base: []byte(original), Ours: []byte(mine[change.Path]), Theirs: []byte(change.After), Settings: DefaultGitSettings()})
			change.Action = "beside"
			if known && len(merged.Regions) == 0 && (change.Path != "checks.json" && change.Path != "tools.json" || json.Valid(merged.Content)) {
				change.Action, change.After = "merge", string(merged.Content)
			}
		}
		proposal = append(proposal, change)
	}
	return proposal
}

// Describes a reviewed update without clobbering a person's modifications.
func templateChanges(before, after *Program) []ProgramTemplateChange {
	oldFiles, newFiles := before.templateFiles(), after.templateFiles()
	paths := maps.Clone(oldFiles)
	maps.Copy(paths, newFiles)
	var changes []ProgramTemplateChange
	for _, name := range slices.Sorted(maps.Keys(paths)) {
		if oldFiles[name] != newFiles[name] {
			changes = append(changes, ProgramTemplateChange{Path: name, Action: "update", Before: oldFiles[name], After: newFiles[name]})
		}
	}
	return changes
}

// Parses both mappings. Preserve existing scalars and comments, add missing keys and extend
// string sets. An incompatible existing shape is a proposal beside the original.
func templateMergeConfig(before, after string) (string, bool) {
	var oldConfig, newConfig yaml.Node
	read := func(input string, config *yaml.Node) bool {
		parser := yaml.NewDecoder(strings.NewReader(input))
		return parser.Decode(config) == nil && len(config.Content) == 1 && config.Content[0].Kind == yaml.MappingNode && parser.Decode(&yaml.Node{}) == io.EOF
	}
	if !read(before, &oldConfig) || !read(after, &newConfig) {
		return "", false
	}
	// whether two nodes say the same, whatever their comments and style
	var same func(*yaml.Node, *yaml.Node) bool
	same = func(a, b *yaml.Node) bool {
		return a.Kind == b.Kind && a.Tag == b.Tag && a.Value == b.Value && slices.EqualFunc(a.Content, b.Content, same)
	}
	var merge func(*yaml.Node, *yaml.Node) bool
	merge = func(dst, src *yaml.Node) bool {
		if src.Kind != dst.Kind || src.Tag != dst.Tag {
			return false
		}
		switch src.Kind {
		case yaml.MappingNode:
			fields := map[string]*yaml.Node{}
			for i := 0; i < len(dst.Content); i += 2 {
				key := dst.Content[i]
				if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || fields[key.Value] != nil {
					return false
				}
				fields[key.Value] = dst.Content[i+1]
			}
			for i := 0; i < len(src.Content); i += 2 {
				key, value := src.Content[i], src.Content[i+1]
				if existing := fields[key.Value]; existing == nil {
					dst.Content = append(dst.Content, key, value)
				} else if !merge(existing, value) {
					return false
				}
			}
		case yaml.SequenceNode:
			if same(dst, src) {
				return true
			}
			for _, value := range src.Content {
				if value.Kind != yaml.ScalarNode || value.Tag != "!!str" {
					return false
				}
				if !slices.ContainsFunc(dst.Content, func(existing *yaml.Node) bool {
					return existing.Kind == value.Kind && existing.Tag == value.Tag && existing.Value == value.Value
				}) {
					dst.Content = append(dst.Content, value)
				}
			}
		case yaml.ScalarNode:
			return src.Value == dst.Value
		default:
			return false
		}
		return true
	}
	if !merge(oldConfig.Content[0], newConfig.Content[0]) {
		return "", false
	}
	var merged strings.Builder
	encoder := yaml.NewEncoder(&merged)
	encoder.SetIndent(templateYamlIndent(before))
	if encoder.Encode(&oldConfig) != nil || encoder.Close() != nil {
		return "", false
	}
	return merged.String(), true
}

// The spaces a person's file indents by, so a merge moves none of the lines it keeps. A file with none gets two.
func templateYamlIndent(text string) int {
	for line := range strings.Lines(text) {
		rest := strings.TrimLeft(line, " ")
		if count := len(line) - len(rest); 1 < count && strings.TrimSpace(rest) != "" && rest[0] != '#' {
			return min(count, 8)
		}
	}
	return 2
}

// File names and markers are evidence. No repository content is executed or sent to a model.
func templateLanguages(files map[string]string) []string {
	markers := map[string]string{"go.mod": "Go", "go.work": "Go", "package.json": "TypeScript and JavaScript", "tsconfig.json": "TypeScript and JavaScript", "pyproject.toml": "Python", "requirements.txt": "Python", "Cargo.toml": "Rust", "Package.swift": "Swift", "build.gradle.kts": "Kotlin", "mix.exs": "Elixir", "Gemfile": "Ruby", "pom.xml": "Java"}
	extensions := map[string]string{".go": "Go", ".ts": "TypeScript and JavaScript", ".tsx": "TypeScript and JavaScript", ".js": "TypeScript and JavaScript", ".jsx": "TypeScript and JavaScript", ".py": "Python", ".rs": "Rust", ".swift": "Swift", ".kt": "Kotlin", ".ex": "Elixir", ".java": "Java", ".rb": "Ruby"}
	found := map[string]bool{}
	for name := range files {
		if !templatePath(name) {
			continue
		}
		directory := "/" + path.Dir(name) + "/"
		if strings.Contains(directory, "/vendor/") || strings.Contains(directory, "/node_modules/") || strings.Contains(directory, "/target/") || strings.Contains(directory, "/.venv/") {
			continue
		}
		if language := cmp.Or(markers[path.Base(name)], extensions[path.Ext(name)]); language != "" {
			found[language] = true
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// Resolve mutually exclusive release options from existing configuration only.
// The detector never loads JavaScript, Python or any project extension.
func templateOptions(files map[string]string) map[string]bool {
	selected := map[string]bool{"": true}
	for name := range files {
		if path.Dir(name) != "." {
			continue
		}
		switch {
		case strings.HasPrefix(name, "eslint.config.") || strings.HasPrefix(name, ".eslintrc"):
			selected["eslint"] = true
		case strings.HasPrefix(name, "prettier.config.") || strings.HasPrefix(name, ".prettierrc"):
			selected["prettier"] = true
		case name == "mypy.ini" || name == ".mypy.ini":
			selected["mypy"] = true
		}
	}
	var metadata struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
		EslintConfig    json.RawMessage   `json:"eslintConfig"`
		Prettier        json.RawMessage   `json:"prettier"`
	}
	if json.Unmarshal([]byte(files["package.json"]), &metadata) == nil {
		for _, tool := range []string{"eslint", "prettier"} {
			selected[tool] = selected[tool] || metadata.Dependencies[tool] != "" || metadata.DevDependencies[tool] != ""
		}
		selected["eslint"] = selected["eslint"] || len(metadata.EslintConfig) > 0
		selected["prettier"] = selected["prettier"] || len(metadata.Prettier) > 0
	}
	for line := range strings.Lines(files["pyproject.toml"]) {
		switch strings.TrimSpace(line) {
		case "[tool.black]":
			selected["black"] = true
		case "[tool.mypy]":
			selected["mypy"] = true
		}
	}
	selected["cargo-package"] = templateCargoLints(files["Cargo.toml"])
	selected["biome"] = !selected["eslint"] || !selected["prettier"]
	selected["biome-check"] = !selected["eslint"] && !selected["prettier"]
	selected["biome-format"] = selected["eslint"] && !selected["prettier"]
	selected["biome-lint"] = !selected["eslint"] && selected["prettier"]
	selected["ruff-format"] = !selected["black"]
	selected["basedpyright"] = !selected["mypy"]
	return selected
}

// The measured line at the end of the repository's AGENTS.md, a new file where it has none. The reader gives the text of
// every file it knows an install may change, so one that exists with no text was not read, and gets no line.
func templateLineChange(files map[string]string, line string) *ProgramTemplateChange {
	change := &ProgramTemplateChange{Path: "AGENTS.md", Action: "new", After: line + "\n"}
	for name, before := range files {
		if !strings.EqualFold(name, change.Path) {
			continue
		}
		if before == "" {
			return nil
		}
		change.Path, change.Before = name, before
		if slices.Contains(strings.Split(strings.ReplaceAll(before, "\r\n", "\n"), "\n"), line) {
			change.Action, change.After = "adopt", before
			break
		}
		change.Action = "merge"
		change.After = before
		if !strings.HasSuffix(before, "\n") {
			change.After += "\n"
		}
		change.After += line + "\n"
		break
	}
	return change
}

// Whether a manifest can have lints of its own: cargo refuses them in a workspace's virtual manifest, and beside the
// ones a package takes from its workspace.
func templateCargoLints(manifest string) bool {
	table, isPackage := "", false
	for line := range strings.Lines(manifest) {
		if header := templateTomlTable.FindStringSubmatch(strings.TrimRight(line, "\r\n")); header != nil {
			table = header[1]
			isPackage = isPackage || table == "package"
			continue
		}
		key, value, _ := strings.Cut(strings.ReplaceAll(line, " ", ""), "=")
		if table == "lints" && key == "workspace" && strings.HasPrefix(value, "true") || table == "" && key == "lints.workspace" {
			return false
		}
	}
	return isPackage
}

// A first install over what an earlier one of the same template left: another member's, or one whose program was removed.
// Nothing here says who reviewed that file, so it is named and stays.
func templateStanding(file, template, name string) error {
	return templateRefusal(ErrProgramInvalid, "%s is already in the repository, from an earlier install of %s. Update the program that wrote it, or delete the folder .ur/%s, then install again.",
		templateDeliveryLine(file, 200), name, template)
}

// Two names that a checkout on many computers holds as one file.
func templateAlias(one, other string) error {
	return templateRefusal(ErrProgramInvalid, "%s and %s are one file on a computer that doesn't tell capitals from small letters. Rename the first, then install again.",
		templateDeliveryLine(one, 200), templateDeliveryLine(other, 200))
}

// Plans a release install from the member's read-only snapshot. A missing runner still allows a preview.
func (self *ProgramStanding) PreviewTemplate(ctx context.Context, request *ProgramTemplateRequest) (*ProgramTemplatePreview, error) {
	// an app that was closed while its request waited takes it up again on the way to the templates
	self.filings.follow()
	if request != nil && request.DraftChange {
		change, err := self.reviewTemplateDrafts(ctx, request)
		if err != nil {
			return nil, err
		}
		return change.preview, nil
	}
	preview, _, _, err := self.planTemplate(ctx, request, nil)
	return preview, err
}

// Returns the exact selected program and its predecessor only to the installer.
func (self *ProgramStanding) planTemplate(ctx context.Context, request *ProgramTemplateRequest, start *ProgramStandingStart) (*ProgramTemplatePreview, *Program, *ProgramVersion, error) {
	if request == nil || request.DraftChange || request.ProgramId != nil || request.Pending != nil {
		return nil, nil, nil, ErrProgramInvalid
	}
	program := releaseTemplate(request.Template)
	if program == nil {
		return nil, nil, nil, ErrProgramInvalid
	}
	// an id in its one text from here on, since an approval, a room and an update compare the name
	named := ToolIdTextOf(request.Repository)
	repository := named
	var previous *ProgramVersion
	var installed *Program
	if request.Update {
		record, store, err := self.open()
		if err != nil {
			return nil, nil, nil, err
		}
		if start != nil {
			// the approved enclave reads the same history as in templateActivation, which it is no member's device for
			store.scheduleReader = record.writer.sidecarId
		}
		versions, err := store.List(ctx)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, version := range versions {
			template := version.Program.Template
			if template != nil && template.Id == request.Template && template.Selection != nil && (named == "" || template.Selection.Repository == named) {
				if previous != nil {
					return nil, nil, nil, fmt.Errorf("%w: choose a single repository", ErrProgramInvalid)
				}
				previous = version
				repository = template.Selection.Repository
			}
		}
		if previous == nil {
			return nil, nil, nil, ErrProgramNotFound
		}
		// An approval can survive a restart. Rebuild its diff against the same
		// predecessor after the selected draft has already reached the vault.
		if previous, err = self.templateUpdated(ctx, store, previous, request); err != nil {
			return nil, nil, nil, err
		}
		if !previous.Program.matchesTemplateOrigin() {
			view, err := store.standingView(ctx, previous.Program.Id)
			if err != nil {
				return nil, nil, nil, err
			}
			installed = view.installedTemplate(previous)
		}
	}
	if request.EntryId != nil && (previous == nil || previous.EntryId != *request.EntryId) {
		return nil, nil, nil, ErrProgramVersionConflict
	}
	if !templatePath(repository) {
		return nil, nil, nil, ErrProgramInvalid
	}
	if self.program.TemplateHost == nil {
		return nil, nil, nil, ErrProgramTemplateUnavailable
	}
	snapshot, err := self.program.TemplateHost.TemplateRepository(ctx, repository, program.Template.Task)
	if err != nil {
		return nil, nil, nil, err
	}
	if snapshot == nil || snapshot.Base == "" || !programPlainText(snapshot.Base, false) {
		return nil, nil, nil, ErrProgramTemplateUnavailable
	}
	preview, err := self.detectTemplate(request, program, snapshot, repository, previous)
	if err != nil {
		return nil, nil, nil, err
	}
	if preview.Model == "" {
		// no model is chosen for a person, and the program's own refusal of a nameless one is no words for them
		return nil, nil, nil, templateRefusal(ErrInferPickRequired, "Pick a model first. This template's agent works with it.")
	}
	if preview.Proposal && !previous.Program.matchesTemplateOrigin() {
		kept := slices.DeleteFunc(preview.Changes, func(change ProgramTemplateChange) bool { return change.Action == "update" })
		preview.Changes = append(templateProposal(installed, previous.Program, program), kept...)
	}
	if err := self.templateReviewers(ctx, request, preview, program, previous, start); err != nil {
		return nil, nil, nil, err
	}
	if err := self.hashTemplatePreview(preview); err != nil {
		return nil, nil, nil, err
	}
	return preview, program, previous, nil
}

// Only the bounded and round-trippable public preview enters the review digest.
func (self *ProgramStanding) hashTemplatePreview(preview *ProgramTemplatePreview) error {
	// Verify the JSON round trip on exactly the returned preview.
	// What only the runner and the workflow read is no part of it.
	view := *preview
	view.baseLocks, view.suites, view.finders = nil, nil, nil
	raw, err := programCanonicalJson(&view)
	if err != nil || len(raw) > self.program.TemplateMaxByteCount {
		return ErrProgramInvalid
	}
	preview.PreviewSha256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	return nil
}

// Both setup and recurring checks use the same language detector and
// release pins. Only setup proposes files for the person's approval.
func (preview *ProgramTemplatePreview) detectChecks(template *ProgramTemplate, snapshot *ProgramTemplateRepository) map[string]bool {
	for _, language := range templateLanguages(snapshot.Files) {
		if slices.ContainsFunc(template.Checks, func(check ProgramTemplateCheck) bool { return check.Language == language || check.Language == "Any" }) {
			preview.Languages = append(preview.Languages, language)
		} else {
			preview.Unsupported = append(preview.Unsupported, language)
		}
	}
	options := templateOptions(snapshot.Files)
	for _, check := range template.Checks {
		if options[check.When] && (check.Language == "Any" || slices.Contains(preview.Languages, check.Language)) {
			preview.Checks = append(preview.Checks, check)
		}
	}
	for _, check := range preview.Checks {
		key := check.Tool + "@" + check.Version
		if _, known := preview.ToolPins[key]; known || slices.Contains(preview.MissingPins, key) {
			continue
		}
		var digest ProgramSha256
		var found bool
		if snapshot.ReleaseTool != nil {
			digest, found = snapshot.ReleaseTool(check.Tool, check.Version)
		}
		if !found || digest == (ProgramSha256{}) {
			preview.MissingPins = append(preview.MissingPins, key)
			continue
		}
		if preview.ToolPins == nil {
			preview.ToolPins = map[string]ProgramSha256{}
		}
		preview.ToolPins[key] = digest
	}
	return options
}

// Every file template writes for the checks the preview detected: its own, the verified pins and the CI job.
func (preview *ProgramTemplatePreview) writtenFiles(template *ProgramTemplate, files map[string]string, options map[string]bool) ([]ProgramTemplateFile, error) {
	written := slices.DeleteFunc(slices.Clone(template.Install), func(file ProgramTemplateFile) bool {
		return !options[file.When] || file.Language != "Any" && !slices.Contains(preview.Languages, file.Language)
	})
	for i, file := range written {
		if file.Path == "pytest.toml" {
			written[i] = templatePytestFile(file, files)
		}
	}
	if len(preview.MissingPins) == 0 {
		manifest, err := programCanonicalJson(preview.ToolPins)
		if err != nil {
			return nil, err
		}
		written = append(written, ProgramTemplateFile{Path: ".ur/" + template.Id + "/manifest.json", Language: "Any", Strategy: "beside", Content: string(manifest) + "\n"})
	}
	if preview.Actions {
		if err := templateGateReadable(preview, files, templateReadsWorkflows); err != nil {
			return nil, err
		}
		written = append(written, templateWorkflowFile(preview, files))
	}
	return written, nil
}

// Determines the exact install output and the budget the standing gate will accept.
func (self *ProgramStanding) detectTemplate(request *ProgramTemplateRequest, program *Program, snapshot *ProgramTemplateRepository, repository string, previous *ProgramVersion) (*ProgramTemplatePreview, error) {
	template := program.Template
	ceilings := ProgramStandingCeilingsFor(&self.budgets, len(program.Agents))
	preview := &ProgramTemplatePreview{
		Template: template.Id, Name: program.Name, Version: template.Version, Sha256: template.Sha256, Task: template.Task, Repository: repository, Base: snapshot.Base,
		Trigger: cmp.Or(request.Trigger, template.Trigger), Zone: cmp.Or(request.Zone, snapshot.Zone), Model: snapshot.Model, RunnerId: snapshot.RunnerId, Runner: snapshot.Runner,
		RunNanoUsd: min(template.RunNanoUsd, ceilings.RunNanoUsd), MonthNanoUsd: min(template.MonthNanoUsd, ceilings.MonthNanoUsd),
		CodeOwner: request.CodeOwner, CreatePriceNanoUsd: snapshot.CreatePriceNanoUsd, Hosted: snapshot.Hosted, Actions: snapshot.Hosted && snapshot.Actions, Connection: snapshot.Connection, Prefix: template.Prefix,
		Instructions: "Goal\n" + template.Goal + "\nWhy\n" + template.Why + "\nDone\n" + template.Done + "\n", Baseline: ".ur/" + template.Id + "/baseline.json",
	}
	codeOwner := ""
	if previous != nil {
		prior := previous.Program.Template
		codeOwner = prior.Selection.CodeOwner
		preview.CodeOwner = cmp.Or(request.CodeOwner, codeOwner)
		preview.Previous = prior.Version
		preview.PreviousEntryId = &previous.EntryId
		preview.Trigger = cmp.Or(request.Trigger, prior.Selection.Schedule)
		preview.Zone = cmp.Or(request.Zone, prior.Selection.Zone)
		preview.Model = prior.Selection.Model
		preview.Changes = templateChanges(previous.Program, program)
		preview.Proposal = !previous.Program.Trusted || previous.Program.Source != "" || !templateNewer(template.Version, prior.Version) || !previous.Program.matchesTemplateOrigin()
	}
	if _, err := ParseProgramTrigger(preview.Trigger, preview.Zone, &self.program); err != nil {
		return nil, err
	}
	// The rest of the instructions, and a line for the repository, go only to a model the bench measured them helping.
	cell := snapshot.Cell
	cell.Template, cell.Manifest = template.Id, template.Sha256
	var measured *ProgramTemplateMeasurement
	if cell.Model == preview.Model {
		measured = cell.Measurement()
	}
	if measured != nil {
		preview.Tests = measured.tests()
		if measured.InstructionsAllowed() {
			preview.Instructions = program.Agents[0].Spec.Instructions
		}
	}
	options := preview.detectChecks(template, snapshot)
	if len(preview.Checks) != 0 {
		preview.addFinders(snapshot)
		files, err := preview.writtenFiles(template, snapshot.Files, options)
		if err != nil {
			return nil, err
		}
		// what the version it updates wrote, which this one replaces where nobody changed it since
		written := map[string]string{}
		if previous != nil {
			prior := &ProgramTemplatePreview{Template: template.Id, Name: previous.Program.Name, Actions: preview.Actions, Baseline: preview.Baseline}
			// its own pins are in its signed definition, where this release no longer carries the tools it moved
			priorOptions := prior.detectChecks(previous.Program.Template, snapshot.withInstalledPins(previous.Program.Template, self.program.TemplateToolPlatform))
			prior.addFinders(snapshot)
			priorFiles, err := prior.writtenFiles(previous.Program.Template, snapshot.Files, priorOptions)
			if err != nil {
				return nil, err
			}
			for _, file := range priorFiles {
				written[file.Path] = file.Content
			}
		}
		for _, file := range files {
			change := ProgramTemplateChange{Path: file.Path, After: file.Content, Action: "new"}
			original, known := written[file.Path]
			if before, ok := snapshot.Files[file.Path]; ok {
				change.Before = before
				if known && before == original && before != file.Content {
					change.Action = "update"
				} else if before == file.Content || file.Strategy == "adopt" {
					change.Action = "adopt"
					change.After = before
				} else {
					change.Action = "beside"
					if file.Strategy == "merge" {
						mergeConfig := templateMergeConfig
						switch path.Ext(file.Path) {
						case ".toml":
							mergeConfig = templateMergeToml
						case ".ini", ".cfg":
							mergeConfig = templateMergeIni
						}
						if merged, ok := mergeConfig(before, file.Content); ok {
							change.Action = "merge"
							change.After = merged
						}
					}
					if change.Action == "beside" {
						change.Path = ".ur/" + template.Id + "/proposals/" + file.Path
						if proposed, exists := snapshot.Files[change.Path]; exists {
							if !known {
								return nil, templateStanding(change.Path, template.Id, program.Name)
							}
							// the proposal the installed version left, or what its person made of it
							change.Before = proposed
							if proposed == original && proposed != file.Content {
								change.Action = "update"
							} else {
								change.Action, change.After = "adopt", proposed
							}
						}
					}
				}
			}
			preview.Files = append(preview.Files, change)
		}
		if err := preview.addOwner(snapshot.Files, codeOwner, self.program.TemplateMaxByteCount); err != nil {
			return nil, err
		}
		if measured != nil {
			if change := templateLineChange(snapshot.Files, measured.Line); change != nil && measured.LineAllowed() {
				preview.Line = measured.line(change.Path)
				preview.Files = append(preview.Files, *change)
			}
		}
	}
	// Never overwrite an unreviewed baseline or an alias on a case-insensitive checkout.
	// An update needs a separate pull request and shows the old baseline hash.
	paths := map[string]string{}
	for name := range snapshot.Files {
		key := strings.ToLower(name)
		if paths[key] != "" {
			return nil, templateAlias(min(name, paths[key]), max(name, paths[key]))
		}
		paths[key] = name
	}
	for _, file := range preview.Files {
		if existing := paths[strings.ToLower(file.Path)]; existing != "" && existing != file.Path {
			return nil, templateAlias(existing, file.Path)
		}
	}
	if existing := paths[strings.ToLower(preview.Baseline)]; existing != "" {
		if existing != preview.Baseline {
			return nil, templateAlias(existing, preview.Baseline)
		}
		if previous == nil {
			return nil, templateStanding(existing, template.Id, program.Name)
		}
		before := snapshot.Files[existing]
		if len(before) > self.program.TemplateMaxByteCount {
			return nil, ErrProgramInvalid
		}
		preview.Changes = append(preview.Changes, ProgramTemplateChange{Path: existing, Action: "baseline", Before: fmt.Sprintf("%x", sha256.Sum256([]byte(before))), After: "Regenerate from reviewed checks"})
	}
	locks := map[string]string{}
	for _, name := range []string{"go.sum", "package-lock.json"} {
		if text, ok := snapshot.Files[name]; ok && text != "" && len(text) <= self.program.TemplateMaxByteCount {
			if preview.Lockfiles == nil {
				preview.Lockfiles = map[string]ProgramSha256{}
			}
			preview.Lockfiles[name] = sha256.Sum256([]byte(text))
			locks[name] = text
		}
	}
	draftModel, library, skill := request.DraftModel, request.Library, request.Practice
	if previous != nil && (previous.Program.Template.Selection.Library != "" || previous.Program.Template.Selection.Practice != "") {
		// it goes on with the same library or skill, with the same model where none is named
		prior := previous.Program.Template.Selection
		if library != "" && library != prior.Library || skill != "" && skill != prior.Practice {
			return nil, ErrProgramInvalid
		}
		draftModel, library, skill = cmp.Or(draftModel, prior.DraftModel), prior.Library, prior.Practice
	}
	if !templateLibraryChoiceFits(template.Id, library, draftModel) || !templatePracticeChoiceFits(template.Id, skill, library, draftModel) {
		return nil, ErrProgramInvalid
	}
	quote, err := self.quoteDrafts(snapshot, template.Id, draftModel, library, skill)
	if err != nil {
		return nil, err
	}
	if err := preview.includeDrafts(quote, ceilings.RunNanoUsd); err != nil {
		return nil, err
	}
	preview.Teach, err = self.previewTeach(snapshot, library, draftModel, preview.RunNanoUsd)
	if err != nil {
		return nil, err
	}
	preview.Practice, err = self.previewPractice(snapshot, skill, draftModel, preview.RunNanoUsd)
	if err != nil {
		return nil, err
	}
	// a program that is there goes on: where the repository has the skill by now, it measures that one
	preview.CanInstall = (previous != nil || (preview.Teach == nil || preview.Teach.Reason == "") && (preview.Practice == nil || preview.Practice.Reason == "")) && preview.RunnerId != (Id{}) && preview.Runner != "" && preview.Model != "" && len(preview.Checks) > 0 && len(preview.MissingPins) == 0 && !preview.Proposal
	preview.baseLocks = locks
	return preview, nil
}
