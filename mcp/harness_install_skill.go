//go:build !js && !ios && !android && !sdk_mobile_bind

// The skills ur install writes beside the MCP entry (DESIGN-COMPUTE §20.9, §28.4, R-SKILL-1, R-MCP-2;
// SKILL-M11-06): each selected release skill as a SKILL.md in the skills directory the harness reads, a person's
// or a project's (§16.7). The separate plain install record names the files this instance wrote (QD-1643).
//
//	claude       ~/.claude/skills/<skill>/SKILL.md, a project's <project>/.claude/skills/<skill>/SKILL.md: Claude Code
//	             reads nothing under .agents/
//	codex, grok  ~/.agents/skills/<skill>/SKILL.md, a project's <project>/.agents/skills/<skill>/SKILL.md: the Agent
//	             Skills directory Codex and Grok Build read. Earlier development installs' personal files are left
//	             where they are.
//	agy          ~/.agents/skills/<skill>/SKILL.md, and the same file under ~/.gemini/config/skills/<skill>/ for
//	             Antigravity's IDE, which may not read .agents/ (D-SKILL-16; harnessSkillMirror)
//
//	shared     ~/.agents is other tools' too: an install makes only the directories its own skills' paths need, each
//	           missing one with a new directory's mode (harnessWriteFile), and changes no existing directory's mode
//	           and no other tool's file
//	profile    the installed profile, which manages no Harness, and for a harness installed in an enclave the
//	           installed-enclave one, with the being-managed lines (HarnessInstallArgs.Enclave)
//	support    support's SKILL.md only where the release's support switch is on (HarnessInstallArgs.SupportSkill,
//	           SupportSettings.ServiceEnabled, off until G-SUP-service passes, §28.21), a template input too
//	selection  SkillSet applies release, tier and Support service switches to the same inventory the core lists
//	whole      the install writes the rendering's bytes as a plain file. Edits to the file do not affect the harness's
//	           config hash or taint (QD-1643)
//
// Nothing is written to the team directory (Q-SKILL-5, QD-1355).

package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// A skill's file name in its directory, as the Agent Skills format names it.
const harnessSkillFileName = "SKILL.md"

// The skills directory's name under the directory a harness takes its skills from (skillDirectory).
const harnessSkillsDirectoryName = "skills"

// The Agent Skills directory's name under a person's home or a project, the one every harness here but Claude Code
// reads its skills from (§16.7; DESIGN-COMPUTE §20.9).
const harnessAgentsDirectoryName = ".agents"

// <home>/.agents, or a project's <project>/.agents: the directory whose skills/ a harness reading Agent Skills there
// takes its skills from.
func harnessAgentsSkillDirectory(home string, projectDirectory string) string {
	if projectDirectory != "" {
		return filepath.Join(projectDirectory, harnessAgentsDirectoryName)
	}
	return filepath.Join(home, harnessAgentsDirectoryName)
}

// An install whose harness also reads its skills from other directories writes the same plain files there too
// (D-SKILL-16): Antigravity's IDE's ~/.gemini/config, beside ~/.agents.
type harnessSkillMirror interface {
	// The directories beside skillDirectory whose skills/ a user install under home, or a project install under
	// directory, writes as well.
	mirrorSkillDirectories(home string, projectDirectory string) []string
}

// The directories whose skills/ an install of the harness writes, each one copy of the same files: its skillDirectory,
// then each mirror's. `ur status` describes each copy apart (InspectHarnessSkills).
func harnessSkillDirectories(adapter harnessInstallAdapter, home string, projectDirectory string) []string {
	directories := []string{adapter.skillDirectory(home, projectDirectory)}
	if mirror, ok := adapter.(harnessSkillMirror); ok {
		directories = append(directories, mirror.mirrorSkillDirectories(home, projectDirectory)...)
	}
	return directories
}

// Claude keeps its own skills with its relocated settings. Agent Skills stay shared at home.
func (self HarnessInstallLocations) skillDirectories(adapter harnessInstallAdapter, home, project string) []string {
	if _, claude := adapter.(*claudeInstallAdapter); claude && project == "" && self.ConfigDirectory != "" {
		return []string{self.ConfigDirectory}
	}
	return harnessSkillDirectories(adapter, home, project)
}

// The skill files an install writes: those of the harness's skills directory, then each mirror's.
func harnessInstallSkillFiles(adapter harnessInstallAdapter, home string, projectDirectory string, template *harnessTemplate) []*harnessFile {
	files := []*harnessFile{}
	for index, directory := range template.locations.skillDirectories(adapter, home, projectDirectory) {
		for _, file := range harnessSkillFiles(directory, projectDirectory, template) {
			file.kind.(*harnessSkillFile).mirror = 0 < index
			files = append(files, file)
		}
	}
	return files
}

// One skill file, ur's whole.
type harnessSkillFile struct {
	skill string
	// A mirror's copy (harnessSkillMirror). The skill record names each skill once, for the copy in the harness's
	// own skills directory, so a mirror's copy is written as a plain file and never claimed or retired by it.
	mirror bool
}

// Release order, or the exact old Core and optional Support layout for a historical template.
func harnessSkillFiles(directory string, projectDirectory string, template *harnessTemplate) []*harnessFile {
	mode := harnessFileMode(projectDirectory)
	skills := []string{sidecar.SkillName}
	if template.skills != nil {
		skills = harnessSkillNames(template.skills)
	} else if template.supportSkill {
		skills = append(skills, sidecar.SupportSkillName)
	}
	files := []*harnessFile{}
	for _, skill := range skills {
		files = append(files, &harnessFile{
			path: filepath.Join(directory, harnessSkillsDirectoryName, skill, harnessSkillFileName),
			mode: mode,
			kind: &harnessSkillFile{skill: skill},
		})
	}
	return files
}

// The bytes the template puts in the file: its profile's rendering of the sidecar skill, or support's text.
func (self *harnessSkillFile) render(template *harnessTemplate) ([]byte, error) {
	if template.skills != nil {
		profile := sidecar.SkillProfileInstalled
		if template.skillEnclave {
			profile = sidecar.SkillProfileInstalledEnclave
		}
		for _, skill := range template.skills {
			if skill.Name == self.skill {
				text, err := skill.Text(profile, template.skills)
				return []byte(text), err
			}
		}
		return nil, harnessConfigError("no installed skill %q", self.skill)
	}
	switch self.skill {
	case sidecar.SkillName:
		profile := sidecar.SkillProfileInstalled
		if template.skillEnclave {
			profile = sidecar.SkillProfileInstalledEnclave
		}
		text, err := sidecar.SkillText(profile)
		if err != nil {
			return nil, err
		}
		return []byte(text), nil
	case sidecar.SupportSkillName:
		return []byte(sidecar.SupportSkillText()), nil
	}
	return nil, harnessConfigError("no skill %q", self.skill)
}

// The former seal's representation of a skill's bytes, retained for historical status and fixtures.
func harnessSkillEntries(content []byte) any {
	digest := sha256.Sum256(content)
	return map[string]any{"sha256": hex.EncodeToString(digest[:])}
}

func (self *harnessSkillFile) template(template *harnessTemplate) (any, error) {
	rendering, err := self.render(template)
	if err != nil {
		return nil, err
	}
	return harnessSkillEntries(rendering), nil
}

func (self *harnessSkillFile) nextEdit(content []byte, template *harnessTemplate, maxDepth int) (*harnessEdit, error) {
	rendering, err := self.render(template)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(content, rendering) {
		return nil, nil
	}
	return &harnessEdit{start: 0, end: len(content), text: string(rendering)}, nil
}

func (self *harnessSkillFile) extract(content []byte, template *harnessTemplate, maxDepth int) (any, error) {
	return harnessSkillEntries(content), nil
}

func (self *harnessSkillFile) competing(content []byte, template *harnessTemplate, maxDepth int) (int, error) {
	// a skill file answers for no ur tool
	return 0, nil
}

// Snapshots the release selector, including a withheld or empty selection. Only embedded rows provide paths
// and rendering instructions. The caller can inspect the ordered names but cannot supply a path or body.
func (self *HarnessInstallArgs) SetSkills(settings *sidecar.SidecarSettings) {
	self.selectedSkills = append([]*sidecar.SidecarSkill{}, sidecar.SkillSet(settings)...)
	self.Skills = harnessSkillNames(self.selectedSkills)
}

// The selector's names in release order, preserving a deliberately empty selection.
func harnessSkillNames(skills []*sidecar.SidecarSkill) []string {
	names := make([]string, len(skills))
	for i, skill := range skills {
		names[i] = skill.Name
	}
	return names
}

// Only the embedded selector's rows may take part in planning.
func (self *HarnessInstallArgs) installSkills(template *harnessTemplate) error {
	if self.Skills == nil && self.selectedSkills == nil {
		return nil
	}
	if !filepath.IsAbs(self.StateDirectory) || (self.ProjectDirectory == "" && !filepath.IsAbs(self.Home)) {
		return harnessConfigError("skill installation requires absolute state and destination directories")
	}
	if self.SupportSkill || self.Skills == nil || self.selectedSkills == nil || !slices.Equal(self.Skills, harnessSkillNames(self.selectedSkills)) {
		return harnessConfigError("the selected skills changed: select the release's skills again")
	}
	template.skills = append([]*sidecar.SidecarSkill{}, self.selectedSkills...)
	return nil
}

// The plain, local record for this install. Its only purpose is to identify the files to keep or remove on a later
// install or uninstall. Neither the daemon's config check nor its run hash reads this record.
type harnessSkillRecord struct {
	Harness          string              `json:"harness"`
	Home             string              `json:"home,omitempty"`
	ProjectDirectory string              `json:"project_directory,omitempty"`
	UrPath           string              `json:"ur_path"`
	Enclave          bool                `json:"skill_enclave,omitempty"`
	Skills           []harnessSkillEntry `json:"skills"`
	Pending          *harnessSkillStage  `json:"pending,omitempty"`
	// Recovery observation only, never serialized or accepted as a path from the record.
	unconsumed string
}

// The one file whose replacement was confirmed and staged, but whose final rename is not yet acknowledged.
type harnessSkillStage struct {
	Entry harnessSkillEntry `json:"entry"`
	Base  string            `json:"base"`
}

// An installed name and a comparison value only for a file this instance wrote.
type harnessSkillEntry struct {
	Name string `json:"name"`
	// Empty for an identical file present before any install here wrote it. Never claim that file for removal.
	WrittenSha256 string `json:"written_sha256,omitempty"`
}

// An earlier installation of this name in this scope.
func (self *harnessSkillRecord) find(name string) (harnessSkillEntry, bool) {
	for _, entry := range self.Skills {
		if entry.Name == name {
			return entry, true
		}
	}
	return harnessSkillEntry{}, false
}

// The exact private metadata before and after the preview, with its in-progress claims.
type harnessSkillRecordPlan struct {
	current       *harnessSkillRecord
	staged        bool
	path          string
	before, after []byte
}

// Scoped like the config seal, under a separate directory the daemon ignores.
func harnessSkillRecordPath(seal *HarnessSeal, state string) string {
	return filepath.Join(state, harnessSealDirectoryName, "skills", filepath.Base(seal.path(state)))
}

// Check each component from the harness directory to SKILL.md before reading and again before writing.
// A link would move an edit outside the directory shown in the preview.
func harnessCheckSkillPath(path string) error {
	return harnessCheckSkillComponents(path, os.Lstat)
}

// Check each skill component relative to the pinned root or the user's home.
func harnessCheckSkillComponents(path string, lstat func(string) (os.FileInfo, error)) error {
	dir := filepath.Dir(path)
	parent := filepath.Dir(dir)
	for _, part := range []string{filepath.Dir(parent), parent, dir, path} {
		info, err := lstat(part)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if part == path && !info.Mode().IsRegular() || part != path && !info.IsDir() {
			return harnessConfigError("refusing a link or unexpected file at %s", part)
		}
	}
	return nil
}

// A project skill uses the same pinned ancestors as config files. Skill paths also reject
// links at every component below the project root, including a pending stage's name.
func (self *HarnessInstallPlan) checkSkillPath(path string) error {
	if self.project == nil {
		if self.args.ProjectDirectory != "" {
			return harnessConfigError("the project scope is unavailable")
		}
		return harnessCheckSkillPath(path)
	}
	if err := self.project.checkDirectories(); err != nil {
		return err
	}
	relative, err := self.project.relative(path)
	if err != nil {
		return err
	}
	return harnessCheckSkillComponents(relative, self.project.root.Lstat)
}

// Both preview and recovery read the same rooted files that the person will confirm.
func (self *HarnessInstallPlan) readSkillFile(path string) ([]byte, os.FileMode, bool, error) {
	if err := self.checkSkillPath(path); err != nil {
		return nil, 0, false, err
	}
	if self.project == nil {
		return harnessReadFile(path, self.args.Ingest)
	}
	content, mode, exists, err := self.project.readFile(path, self.args.Ingest)
	if err == nil {
		err = self.checkSkillPath(path)
	}
	return content, mode, exists, err
}

// A project edit uses only its confirmed parent handle. Removing a skill or cancelled
// stage never creates a directory. A user install retains its absolute skill path.
func (self *HarnessInstallPlan) skillDestination(path string, create bool) (*os.Root, string, error) {
	if err := self.checkSkillPath(path); err != nil {
		return nil, "", err
	}
	project := self.project
	if project == nil {
		return nil, path, nil
	}
	relative, err := project.relative(path)
	if err != nil {
		return nil, "", err
	}
	if _, known := project.files[relative]; !known || project.files[relative] != nil {
		return nil, "", harnessConfigError("unconfirmed project skill destination")
	}
	if err := project.check(); err != nil {
		return nil, "", err
	}
	directory := filepath.Dir(relative)
	var parent *os.Root
	if create {
		parent, err = project.directoryForWrite(directory)
		if err != nil {
			return nil, "", err
		}
	} else if pinned := project.directories[directory]; pinned != nil {
		parent = pinned.root
	}
	if parent == nil {
		return nil, "", harnessConfigError("no pinned directory for project skill")
	}
	if err := project.check(); err != nil {
		return nil, "", err
	}
	return parent, filepath.Base(relative), nil
}

// Remove a retired skill or a cancelled stage through its pinned parent.
func (self *HarnessInstallPlan) removeSkillFile(path string) error {
	parent, name, err := self.skillDestination(path, false)
	if err != nil {
		return err
	}
	if parent != nil {
		return parent.Remove(name)
	}
	return os.Remove(name)
}

// A private record must be one exact writer output. Reject repeated or unknown keys and malformed checksums.
func readHarnessSkillRecord(args *HarnessInstallArgs, seal *HarnessSeal) (*harnessSkillRecord, []byte, error) {
	path := harnessSkillRecordPath(seal, args.StateDirectory)
	if err := harnessCheckSkillPath(path); err != nil {
		return nil, nil, err
	}
	content, _, exists, err := harnessReadFile(path, args.Ingest)
	if err != nil || !exists {
		return nil, nil, err
	}
	record, err := parseHarnessSkillRecord(content, seal, path)
	if err != nil {
		return nil, nil, err
	}
	return record, content, nil
}

// The record in content, which must be the exact bytes the writer gives for seal's scope. `ur status` reads the same
// bytes through its own bounded reader (harness_install_refresh.go).
func parseHarnessSkillRecord(content []byte, seal *HarnessSeal, path string) (*harnessSkillRecord, error) {
	var record harnessSkillRecord
	if json.Unmarshal(content, &record) != nil || record.Harness != seal.Harness || record.Home != seal.Home ||
		record.ProjectDirectory != seal.ProjectDirectory || record.UrPath != seal.UrPath || record.Skills == nil {
		return nil, harnessConfigError("unreadable or mismatched skill install record at %s", path)
	}
	canonical, err := json.MarshalIndent(&record, "", "  ")
	if err != nil || !bytes.Equal(content, append(canonical, '\n')) {
		return nil, harnessConfigError("noncanonical skill install record at %s", path)
	}
	// Records only ever name a skill. Reconstruct every path locally from the adapter, never from the record.
	limits := sidecar.DefaultSkillSettings().WordCounts
	seen := map[string]bool{}
	for _, entry := range record.Skills {
		if _, ok := limits[entry.Name]; !ok || seen[entry.Name] || entry.WrittenSha256 != "" && !harnessValidSkillDigest(entry.WrittenSha256) {
			return nil, harnessConfigError("unknown or repeated skill in %s", path)
		}
		seen[entry.Name] = true
	}
	if stage := record.Pending; stage != nil {
		suffix, ok := strings.CutPrefix(stage.Base, "."+harnessSkillFileName+".ur-install-")
		raw, err := hex.DecodeString(suffix)
		if _, known := limits[stage.Entry.Name]; !known || !ok || err != nil || len(raw) != harnessInstallSuffixByteCount || hex.EncodeToString(raw) != suffix || !harnessValidSkillDigest(stage.Entry.WrittenSha256) {
			return nil, harnessConfigError("invalid pending skill in %s", path)
		}
	}
	return &record, nil
}

// The lowercase SHA-256 representation of a written file.
func harnessValidSkillDigest(text string) bool {
	decoded, err := hex.DecodeString(text)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == text
}

// Only an unchanged file last written by this instance may be retired.
func harnessWrittenSkill(content []byte) string {
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:])
}

// Another install at the same directory may still need the file (QD-1595). Old installations had no record, so
// retain the historical Core and optional Support paths in that case. Unreadable state never authorizes removal.
func (self *HarnessInstallPlan) otherSkillRecords() ([]*harnessSkillRecord, error) {
	args := self.args
	// An unrelated unreadable, linked or nonregular peer cannot grant ownership. In particular, never open a pipe.
	root := filepath.Join(args.StateDirectory, harnessSealDirectoryName)
	peers, err := os.ReadDir(root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	seals := map[string]*HarnessSeal{}
	for _, peer := range peers {
		if peer.IsDir() || !strings.HasSuffix(peer.Name(), ".json") || peer.Name() == harnessTelemetryFileName || peer.Name() == filepath.Base(self.Seal.path(args.StateDirectory)) {
			continue
		}
		info, err := peer.Info()
		if err != nil || !info.Mode().IsRegular() {
			return nil, harnessConfigError("cannot establish shared skill ownership: invalid peer file")
		}
		seal, err := readHarnessSeal(filepath.Join(root, peer.Name()), args.Ingest.HarnessConfigByteCount)
		if err != nil || filepath.Base(seal.path(args.StateDirectory)) != peer.Name() {
			return nil, harnessConfigError("cannot establish shared skill ownership: unreadable peer seal")
		}
		seals[peer.Name()] = seal
	}
	directory := args.Locations.skillDirectories(harnessInstallAdapters[args.Harness], args.Home, args.ProjectDirectory)[0]
	var records []*harnessSkillRecord
	for _, seal := range seals {
		adapter, known := harnessInstallAdapters[seal.Harness]
		if !known {
			return nil, harnessConfigError("unknown harness in installed state")
		}
		other := seal.Locations.skillDirectories(adapter, seal.Home, seal.ProjectDirectory)[0]
		if !harnessSameSkillDirectory(directory, other) {
			continue
		}
		record, _, err := readHarnessSkillRecord(args, seal)
		if err != nil {
			return nil, err
		}
		if record == nil || record.Pending != nil {
			return nil, harnessConfigError("cannot establish shared skill ownership: missing or unfinished inventory")
		}
		records = append(records, record)
	}
	// A newly installed skill can precede publication of the install's config seal.
	entries, err := os.ReadDir(filepath.Dir(harnessSkillRecordPath(self.Seal, args.StateDirectory)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") || entry.Name() == filepath.Base(self.Seal.path(args.StateDirectory)) {
			continue
		}
		if seals[entry.Name()] == nil {
			return nil, harnessConfigError("cannot establish shared skill ownership: unfinished install")
		}
	}
	return records, nil
}

// Distinct spellings on a case-insensitive volume may point at the same directory.
func harnessSameSkillDirectory(left, right string) bool {
	if harnessSameFile(left, right) {
		return true
	}
	a, errA := os.Stat(left)
	b, errB := os.Stat(right)
	return errA == nil && errB == nil && os.SameFile(a, b)
}

// Compute the next inventory. Missing provenance never authorizes adoption of a matching file.
func (self *HarnessInstallPlan) planSkillRecord(adapter harnessInstallAdapter) error {
	args, seal := self.args, self.Seal
	old, before, err := readHarnessSkillRecord(args, seal)
	if err != nil {
		return err
	}
	next := &harnessSkillRecord{Harness: seal.Harness, Home: seal.Home, ProjectDirectory: seal.ProjectDirectory,
		UrPath: seal.UrPath, Enclave: args.Enclave, Skills: []harnessSkillEntry{}}
	others, ownershipErr := self.otherSkillRecords()
	if old == nil {
		old = &harnessSkillRecord{Harness: seal.Harness, Home: seal.Home, ProjectDirectory: seal.ProjectDirectory, UrPath: seal.UrPath, Enclave: args.Enclave, Skills: []harnessSkillEntry{}}
	}
	if err := self.recoverSkill(old); err != nil {
		return err
	}
	for _, file := range self.Files {
		if file.file == nil {
			continue
		}
		skill, ok := file.file.kind.(*harnessSkillFile)
		if !ok || skill.mirror {
			continue
		}
		entry := harnessSkillEntry{Name: skill.skill}
		digest := harnessWrittenSkill(file.After)
		prior, _ := old.find(entry.Name)
		if file.Changed() || prior.WrittenSha256 == digest {
			entry.WrittenSha256 = digest
		} else {
			for _, other := range others {
				if shared, ok := other.find(entry.Name); ok && shared.WrittenSha256 == digest {
					entry.WrittenSha256 = digest
					break
				}
			}
		}
		next.Skills = append(next.Skills, entry)
	}
	directories := args.Locations.skillDirectories(adapter, args.Home, args.ProjectDirectory)
	directory, mirrors := directories[0], directories[1:]
	for _, entry := range old.Skills {
		if _, remains := next.find(entry.Name); remains || entry.WrittenSha256 == "" {
			continue
		}
		// A mirror's copy of a retired skill has no record of its own to prove ur wrote it: it stays, named.
		for _, mirror := range mirrors {
			path := filepath.Join(mirror, harnessSkillsDirectoryName, entry.Name, harnessSkillFileName)
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				self.KeptSkills = append(self.KeptSkills, path)
			}
		}
		path := filepath.Join(directory, harnessSkillsDirectoryName, entry.Name, harnessSkillFileName)
		content, mode, exists, err := self.readSkillFile(path)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if harnessWrittenSkill(content) != entry.WrittenSha256 || harnessSkillShared(others, entry.Name) {
			self.KeptSkills = append(self.KeptSkills, path)
			continue
		}
		if ownershipErr != nil {
			return ownershipErr
		}
		self.Files = append(self.Files, &HarnessFilePlan{Path: path, Existed: true, Before: content, Mode: mode, Remove: true,
			file: &harnessFile{path: path, kind: &harnessSkillFile{skill: entry.Name}}})
	}
	after, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	self.skillRecord = &harnessSkillRecordPlan{current: old, path: harnessSkillRecordPath(seal, args.StateDirectory), before: before, after: append(after, '\n')}
	return nil
}

// Whether another installation in the same physical directory still lists this skill.
func harnessSkillShared(others []*harnessSkillRecord, name string) bool {
	for _, other := range others {
		if _, ok := other.find(name); ok {
			return true
		}
	}
	return false
}

// A skill is replaced as a whole. Never silently replan a different edit under a prior confirmation.
func (self *HarnessInstallPlan) checkSkillFile(file *HarnessFilePlan) error {
	now, mode, exists, err := self.readSkillFile(file.Path)
	if err != nil {
		return err
	}
	if exists != file.Existed || exists && mode != file.Mode || !bytes.Equal(now, file.Before) {
		return fmt.Errorf("%s changed since the preview: run ur install again", file.Path)
	}
	if file.Remove {
		others, err := self.otherSkillRecords()
		if err != nil {
			return err
		}
		if harnessSkillShared(others, file.file.kind.(*harnessSkillFile).skill) {
			return fmt.Errorf("%s is now shared: run ur install again", file.Path)
		}
	}
	return nil
}

// Verify the confirmed inventory and the bytes, modes and sharing of every file before the first edit.
func (self *HarnessInstallPlan) checkSkillPreview() error {
	record, before, err := readHarnessSkillRecord(self.args, self.Seal)
	if err != nil {
		return err
	}
	if !bytes.Equal(before, self.skillRecord.before) {
		return errors.New("the skill inventory changed since the preview: run ur install again")
	}
	for _, file := range self.Files {
		if file.file == nil {
			continue
		}
		if _, skill := file.file.kind.(*harnessSkillFile); skill {
			if err := self.checkSkillFile(file); err != nil {
				return err
			}
		}
	}
	if record != nil {
		if err := self.recoverSkill(record); err != nil {
			return err
		}
		// The earlier process can finish the rename and stop with identical pending metadata. Compare the
		// observed stage and recovered ownership too, even for a name the new selection no longer includes.
		current := self.skillRecord.current
		if record.unconsumed != current.unconsumed || !slices.Equal(record.Skills, current.Skills) {
			return errors.New("skill recovery changed since the preview: run ur install again")
		}
		if record.unconsumed != "" {
			// Cancel before clearing. Losing the staged name must not imply that a rename took place.
			if err := record.publish(self.skillRecord.path); err != nil {
				return err
			}
			return self.removeSkillFile(record.unconsumed)
		}
	}
	return nil
}

// Serialize the final ownership check, confirmed file edits and record publication per instance. The platform
// releases this advisory lock when the writer exits, including on an abrupt stop. Planning creates no state.
func (self *HarnessInstallPlan) lockSkillInstall() (io.Closer, error) {
	if err := harnessCheckSkillPath(self.skillRecord.path); err != nil {
		return nil, err
	}
	store, err := sidecar.NewStorageOsFs(filepath.Join(self.args.StateDirectory, harnessSealDirectoryName))
	if err != nil {
		return nil, err
	}
	root, err := store.OpenStorageRoot("skills")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Lock("install.lock")
}

// Preserve previous claims until each confirmed replacement has reached its destination.
func (self *harnessSkillRecord) installed(entry harnessSkillEntry) {
	for i, old := range self.Skills {
		if old.Name == entry.Name {
			self.Skills[i] = entry
			return
		}
	}
	self.Skills = append(self.Skills, entry)
}

// Internal write-ahead state stays outside the config seal even on interruption.
func (self *harnessSkillRecord) publish(path string) error {
	content, err := json.MarshalIndent(self, "", "  ")
	if err != nil {
		return err
	}
	return harnessWriteFile(path, append(content, '\n'), 0o600, true)
}

// Ordered as in restore_journal.go. Record the synced stage before the atomic rename. The next write records
// the previous rename's success, and the final inventory replaces this in-progress record at completion.
func (self *HarnessInstallPlan) writeSkill(file *HarnessFilePlan) error {
	plan := self.skillRecord
	entry := harnessSkillEntry{Name: file.file.kind.(*harnessSkillFile).skill, WrittenSha256: harnessWrittenSkill(file.After)}
	parent, name, err := self.skillDestination(file.Path, true)
	if err != nil {
		return err
	}
	var check func() error
	if self.project != nil {
		check = self.project.check
	}
	err = harnessWriteStagedFileIn(parent, name, file.After, file.Mode, parent == nil, check, func(base string) (bool, error) {
		if err := self.checkSkillFile(file); err != nil {
			return false, err
		}
		plan.current.Pending = &harnessSkillStage{Entry: entry, Base: base}
		if err := plan.current.publish(plan.path); err != nil {
			return false, err
		}
		plan.staged = true
		return true, self.checkSkillFile(file)
	})
	if err != nil {
		return err
	}
	plan.current.Pending = nil
	plan.current.installed(entry)
	return nil
}

// A still-present stage means the rename did not happen. Only a consumed, confirmed stage and its exact bytes
// at the destination prove installation. Merely finding an identical existing SKILL.md grants no ownership.
func (self *HarnessInstallPlan) recoverSkill(record *harnessSkillRecord) error {
	stage := record.Pending
	if stage == nil {
		return nil
	}
	record.Pending = nil
	args := self.args
	dir := args.Locations.skillDirectories(harnessInstallAdapters[args.Harness], args.Home, args.ProjectDirectory)[0]
	path := filepath.Join(dir, harnessSkillsDirectoryName, stage.Entry.Name, harnessSkillFileName)
	staged := filepath.Join(filepath.Dir(path), stage.Base)
	content, _, exists, err := self.readSkillFile(staged)
	if err != nil {
		return err
	}
	if exists {
		if harnessWrittenSkill(content) != stage.Entry.WrittenSha256 {
			return harnessConfigError("unexpected staged skill at %s", staged)
		}
		record.unconsumed = staged
		return nil
	}
	now, _, exists, err := self.readSkillFile(path)
	if err != nil {
		return err
	}
	if exists && harnessWrittenSkill(now) == stage.Entry.WrittenSha256 {
		record.installed(stage.Entry)
	}
	return nil
}
