//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Status for installed Harness skill files, and the daemon's refresh of them (DESIGN §16.7: "`ur` rewrites the set ...
// when it updates and when a feature turns on or off"; DESIGN-COMPUTE §20.9; T23, QD-1643).
//
// The refresh (RefreshHarnessSkills) takes each user install this ur wrote under the daemon's person's home, and the
// release's set now (sidecar.SkillSet) against the install's plain skill record (harness_install_skill.go). Skills are
// plain files (QD-1643), so it never touches a seal or config_sha256.
//
//	rewritten  a file whose bytes are the ones the record says ur last wrote, where the set now renders it otherwise
//	written    a skill the set holds now and the record does not, where nothing is at its path
//	removed    a skill the set no longer holds, where its bytes are still ur's and no other install of the directory
//	           names it (otherSkillRecords)
//	left       a file edited or removed since ur wrote it, and one ur did not write: never written over, so an edit is
//	           never overwritten, and its record entry is carried as it was, so it still reads as changed; ur install
//	           shows it in its diff and replaces it once the person confirms. A mirror's copy of a retired skill stays,
//	           as ur install leaves it
//	project    a project's install is committed files: never rewritten here (harness-plan-skill-rewrite-project); ur
//	           status names what the project's record lacks until ur install --project runs again
//	refused    an install by another ur or under another home, one with no skill record (an install before the
//	           release's set), a path that is a link or not a regular file, a record that does not read: nothing
//	           written for that harness, and the reason returned for the caller to log once
//	held       ur install writing at the same time (the skill lock): nothing written, ErrStorageHeld returned, and the
//	           next refresh tries again
//
// The files are written first and the record after them, under ur install's skill lock, each new file staged as ur
// install stages it (writeSkill), so a refresh stopped between a file and the record settles at the next one
// (recoverSkill).

package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The skill files observed at an adapter's skill location, by what the release and its install record say of each.
type HarnessSkillStatus struct {
	// Empty when the adapter directory is shared and there is no install metadata to attribute it.
	Harness string
	// The project's path relative to home. Empty for a user installation.
	Project string
	// For a harness that keeps a copy of its skills in more than one directory (D-SKILL-16: Antigravity's
	// ~/.agents/skills, and ~/.gemini/config/skills for its IDE), the skills directory this row describes, relative to
	// home, or to the project for a project's row. Empty for a harness with one copy and for a shared row.
	Copy string
	// Readable skills that match the release rendering or have a historical install entry.
	Installed []string
	// Historical entries whose files are unavailable or differ from the former seal or current rendering.
	Changed []string
	// Readable plain files that differ from the release rendering.
	Different []string
	// Expected files that are unavailable and have no historical entry.
	Missing []string
}

// Observes adapter-owned paths under home. Canonical seal files identify project scopes and can supply a historical
// hash. Home locations can also be checked directly for recognized plain skill files. A harness whose install writes
// the same skills into more than one directory (harnessSkillDirectories) has a row per copy, each naming its
// directory, so a copy edited or removed apart from the other is reported as such.
func InspectHarnessSkills(ctx context.Context, home string, executable string, stateDirectory string, ingest *sidecar.SidecarIngestSettings) []HarnessSkillStatus {
	if ctx.Err() != nil || ingest == nil || ingest.HarnessConfigByteCount <= 0 || !filepath.IsAbs(home) {
		return nil
	}
	home = filepath.Clean(home)
	root, err := openHarnessSkillStatusRoot(home)
	if err != nil {
		return nil
	}
	defer root.Close()

	// A copy's skills directory relative to base, the row's home or project, where it lies under base.
	copyIn := func(base string, directory string) (string, bool) {
		relative, err := filepath.Rel(base, filepath.Join(directory, harnessSkillsDirectoryName))
		return relative, err == nil && filepath.IsLocal(relative)
	}

	var result []HarnessSkillStatus
	knownHome := map[string]bool{}
	for _, seal := range readHarnessSkillStatusSeals(ctx, stateDirectory, ingest.HarnessConfigByteCount) {
		if ctx.Err() != nil {
			return result
		}
		if !filepath.IsAbs(executable) || filepath.Clean(executable) != filepath.Clean(seal.UrPath) {
			continue
		}
		adapter, ok := harnessInstallAdapters[seal.Harness]
		if !ok {
			continue
		}
		status := HarnessSkillStatus{Harness: seal.Harness}
		if seal.ProjectDirectory == "" {
			if filepath.Clean(seal.Home) != home {
				continue
			}
		} else {
			if seal.Home != "" || !filepath.IsAbs(seal.ProjectDirectory) {
				continue
			}
			relative, err := filepath.Rel(home, seal.ProjectDirectory)
			if err != nil || !filepath.IsLocal(relative) {
				continue
			}
			if project := harnessSkillStatusFile(root, relative); project == nil || !project.IsDir() {
				continue
			}
			status.Project = relative
		}
		record := readHarnessSkillStatusRecord(stateDirectory, seal, ingest.HarnessConfigByteCount)
		directories := seal.Locations.skillDirectories(adapter, home, seal.ProjectDirectory)
		for _, directory := range directories {
			row := status
			if 1 < len(directories) {
				copyDirectory, local := copyIn(filepath.Join(home, status.Project), directory)
				if !local {
					// a copy outside the row's home or project is not the row's to read
					continue
				}
				row.Copy = copyDirectory
			}
			if status.Project == "" {
				knownHome[directory] = true
			}
			result = append(result, inspectHarnessSkillDirectory(root, home, directory, row, seal, record, ingest.HarnessConfigByteCount))
		}
	}

	// Two adapters can share a skill directory. With no existing install metadata, list the shared files once. A
	// directory one harness alone reads names that harness, and its copy where the harness keeps several.
	plain := map[string]string{}
	for harness, adapter := range harnessInstallAdapters {
		for _, directory := range harnessSkillDirectories(adapter, home, "") {
			if knownHome[directory] {
				continue
			}
			if _, shared := plain[directory]; shared {
				plain[directory] = ""
			} else {
				plain[directory] = harness
			}
		}
	}
	for _, directory := range slices.Sorted(maps.Keys(plain)) {
		if ctx.Err() != nil {
			return result
		}
		status := HarnessSkillStatus{Harness: plain[directory]}
		if adapter, ok := harnessInstallAdapters[status.Harness]; ok && 1 < len(harnessSkillDirectories(adapter, home, "")) {
			copyDirectory, local := copyIn(home, directory)
			if !local {
				continue
			}
			status.Copy = copyDirectory
		}
		status = inspectHarnessSkillDirectory(root, home, directory, status, nil, nil, ingest.HarnessConfigByteCount)
		if len(status.Installed)+len(status.Different) != 0 {
			result = append(result, status)
		}
	}
	return result
}

// The plain skill record ur install wrote beside seal (harness_install_skill.go), read as the seals are, through the
// state directory without following a link and bounded: nil where there is none or it is not exactly the writer's, and
// the row then reads as an install of the former sidecar and support layout.
func readHarnessSkillStatusRecord(stateDirectory string, seal *HarnessSeal, maxByteCount int64) *harnessSkillRecord {
	if !filepath.IsAbs(stateDirectory) {
		return nil
	}
	stateDirectory = filepath.Clean(stateDirectory)
	stateRoot, err := openHarnessSkillStatusRoot(stateDirectory)
	if err != nil {
		return nil
	}
	defer stateRoot.Close()
	path := harnessSkillRecordPath(seal, stateDirectory)
	relative, err := filepath.Rel(stateDirectory, path)
	if err != nil || !filepath.IsLocal(relative) {
		return nil
	}
	content, readable := harnessSkillStatusRead(stateRoot, relative, maxByteCount)
	if !readable {
		return nil
	}
	record, err := parseHarnessSkillRecord(content, seal, path)
	if err != nil {
		return nil
	}
	return record
}

// Only canonical names can supply scope metadata for skill status or fail-closed warnings.
func readHarnessSkillStatusSeals(ctx context.Context, stateDirectory string, maxByteCount int64) []*HarnessSeal {
	if ctx.Err() != nil || !filepath.IsAbs(stateDirectory) {
		return nil
	}
	stateRoot, err := openHarnessSkillStatusRoot(filepath.Clean(stateDirectory))
	if err != nil {
		return nil
	}
	defer stateRoot.Close()
	directory := harnessSkillStatusFile(stateRoot, harnessSealDirectoryName)
	if directory == nil || !directory.IsDir() {
		return nil
	}
	// Traversing into "." requires the harness component to still be a directory on Unix.
	sealRoot, err := stateRoot.OpenRoot(harnessSealDirectoryName + string(filepath.Separator) + ".")
	if err != nil {
		return nil
	}
	defer sealRoot.Close()
	opened, err := sealRoot.Stat(".")
	if err != nil || !os.SameFile(directory, opened) {
		return nil
	}
	entries, err := fs.ReadDir(sealRoot.FS(), ".")
	if err != nil {
		return nil
	}

	var seals []*HarnessSeal
	for _, entry := range entries {
		if ctx.Err() != nil {
			return seals
		}
		name := entry.Name()
		harness, suffix, _ := strings.Cut(name, ".")
		if _, known := harnessInstallAdapters[harness]; !known || !entry.Type().IsRegular() {
			continue
		}
		if suffix != "json" && !(strings.HasPrefix(suffix, "project.") && strings.HasSuffix(suffix, ".json")) {
			continue
		}
		content, readable := harnessSkillStatusRead(sealRoot, name, maxByteCount)
		if !readable {
			continue
		}
		seal := &HarnessSeal{}
		decoder := json.NewDecoder(bytes.NewReader(content))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(seal); err != nil || seal.Version != harnessSealVersion || seal.Harness != harness {
			continue
		}
		if name != filepath.Base(seal.path(stateDirectory)) || decoder.Decode(new(any)) != io.EOF {
			continue
		}
		seals = append(seals, seal)
	}
	return seals
}

func inspectHarnessSkillDirectory(root *os.Root, home string, directory string, status HarnessSkillStatus, seal *HarnessSeal, record *harnessSkillRecord, maxByteCount int64) HarnessSkillStatus {
	template := &harnessTemplate{supportSkill: true}
	if seal != nil {
		template.skillEnclave = seal.SkillEnclave
	}
	if record != nil {
		// an install of the release's set (HarnessInstallArgs.SetSkills): the skills its record names, each rendered
		// as that set renders it, the core listing the others
		names := []string{}
		for _, entry := range record.Skills {
			names = append(names, entry.Name)
		}
		template = &harnessTemplate{skills: append([]*sidecar.SidecarSkill{}, sidecar.SkillsNamed(names)...), skillEnclave: record.Enclave}
	}
	legacy := harnessSkillStatusLegacyHashes(seal)
	for _, file := range harnessSkillFiles(directory, status.Project, template) {
		relative, err := filepath.Rel(home, file.path)
		if err != nil || !filepath.IsLocal(relative) {
			continue
		}
		skill := file.kind.(*harnessSkillFile)
		content, readable := harnessSkillStatusRead(root, relative, maxByteCount)
		matchesRelease := false
		if readable {
			rendering, err := skill.render(template)
			matchesRelease = err == nil && bytes.Equal(content, rendering)
			if !matchesRelease && seal == nil && skill.skill == sidecar.SkillName {
				// Without a scope record either shipped installed profile can be recognized by its exact bytes.
				rendering, err := skill.render(&harnessTemplate{skillEnclave: true})
				matchesRelease = err == nil && bytes.Equal(content, rendering)
			}
		}
		if historical, ok := legacy[file.path]; ok {
			if readable {
				status.Installed = append(status.Installed, skill.skill)
			}
			changed := !matchesRelease
			if matchesRelease {
				found, err := harnessEntriesSha256(harnessSkillEntries(content))
				changed = err != nil || found != historical
			}
			if changed {
				status.Changed = append(status.Changed, skill.skill)
			}
			continue
		}
		switch {
		case matchesRelease:
			status.Installed = append(status.Installed, skill.skill)
		case readable:
			status.Different = append(status.Different, skill.skill)
		case seal != nil && (record != nil || skill.skill == sidecar.SkillName || seal.SupportSkill):
			status.Missing = append(status.Missing, skill.skill)
		}
	}
	return status
}

// Existing hashes can report drift at an exact adapter path. Invalid entries confer no historical baseline.
func harnessSkillStatusLegacyHashes(seal *HarnessSeal) map[string][sha256.Size]byte {
	if seal == nil {
		return nil
	}
	hashes := make(map[string][sha256.Size]byte, len(seal.Files))
	ordered := make([][sha256.Size]byte, 0, len(seal.Files))
	for _, entry := range seal.Files {
		if entry == nil || len(entry.Sha256) != 2*sha256.Size {
			return nil
		}
		if _, duplicate := hashes[entry.Path]; duplicate {
			return nil
		}
		var hash [sha256.Size]byte
		if _, err := hex.Decode(hash[:], []byte(entry.Sha256)); err != nil {
			return nil
		}
		hashes[entry.Path] = hash
		ordered = append(ordered, hash)
	}
	aggregate := harnessConfigSha256(ordered)
	if hex.EncodeToString(aggregate[:]) != seal.ConfigSha256 {
		return nil
	}
	return hashes
}

func openHarnessSkillStatusRoot(directory string) (*os.Root, error) {
	if !os.IsPathSeparator(directory[len(directory)-1]) {
		directory += string(filepath.Separator)
	}
	return os.OpenRoot(directory)
}

// Checks each component without following a symlink. The root also enforces containment during later opens.
func harnessSkillStatusFile(root *os.Root, relative string) os.FileInfo {
	parts := strings.Split(relative, string(filepath.Separator))
	var info os.FileInfo
	var path string
	for i, part := range parts {
		path = filepath.Join(path, part)
		component, err := root.Lstat(path)
		if err != nil || component.Mode()&os.ModeSymlink != 0 || i < len(parts)-1 && !component.IsDir() {
			return nil
		}
		info = component
	}
	return info
}

func harnessSkillStatusRead(root *os.Root, relative string, maxByteCount int64) ([]byte, bool) {
	before := harnessSkillStatusFile(root, relative)
	if before == nil || !before.Mode().IsRegular() || before.Size() > maxByteCount {
		return nil, false
	}
	return readCheckedHarnessSkillFile(root, relative, before, maxByteCount)
}

// Reads a bounded regular handle and requires the original directory entry to still identify it.
func readCheckedHarnessSkillFile(root *os.Root, relative string, before os.FileInfo, maxByteCount int64) ([]byte, bool) {
	file, err := openHarnessSkillStatusFile(root, relative)
	if err != nil {
		return nil, false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() > maxByteCount {
		return nil, false
	}
	limit := io.LimitedReader{R: file, N: maxByteCount}
	content, err := io.ReadAll(&limit)
	if err != nil {
		return nil, false
	}
	if limit.N == 0 {
		var extra [1]byte
		if count, err := file.Read(extra[:]); count != 0 || err != io.EOF {
			return nil, false
		}
	}
	after := harnessSkillStatusFile(root, relative)
	if after == nil || !os.SameFile(info, after) || after.Size() != int64(len(content)) || !after.ModTime().Equal(info.ModTime()) {
		return nil, false
	}
	return content, true
}

// What RefreshHarnessSkills runs on.
type HarnessSkillRefreshArgs struct {
	// The instance's <state>, where the seals and the skill records are.
	StateDirectory string
	// The daemon's person's home, absolute: an install under another home is left as it is.
	Home string
	// ur's absolute path: an install another ur wrote is left as it is.
	UrPath string
	// The release's set now (sidecar.SkillSet), in its order, read by the caller before the refresh. Nil or empty is a
	// set of none, so every skill ur wrote leaves.
	Skills []*sidecar.SidecarSkill
	Ingest *sidecar.SidecarIngestSettings
}

// What a refresh did to one harness's user install.
type HarnessSkillRefresh struct {
	Harness string
	// The skills written new or rewritten to the set's rendering, in the set's order.
	Written []string
	// The skills the set no longer holds whose files were removed, in the record's order.
	Removed []string
	// The skills whose files stand as they are, though the set renders them otherwise or no longer holds them: edited or
	// removed since ur wrote them, never written by ur, or still named by another install of the same directory.
	Left []string
	// Why nothing was written for the harness, nil where the refresh ran. sidecar.ErrStorageHeld while ur install
	// writes.
	Refused error
}

// Whether the refresh wrote or removed a file.
func (self *HarnessSkillRefresh) Wrote() bool {
	return 0 < len(self.Written)+len(self.Removed)
}

// Brings the skills of each user install this ur wrote under args.Home to args.Skills, a row per such install, and a
// row naming the reason for each install it leaves (see the file header). Project installs have no row.
func RefreshHarnessSkills(ctx context.Context, args *HarnessSkillRefreshArgs) []*HarnessSkillRefresh {
	if ctx.Err() != nil || args.Ingest == nil || args.Ingest.HarnessConfigByteCount <= 0 ||
		!filepath.IsAbs(args.StateDirectory) || !filepath.IsAbs(args.Home) || !filepath.IsAbs(args.UrPath) {
		return nil
	}
	refreshes := []*HarnessSkillRefresh{}
	for _, seal := range readHarnessSkillStatusSeals(ctx, args.StateDirectory, args.Ingest.HarnessConfigByteCount) {
		if ctx.Err() != nil {
			break
		}
		if seal.ProjectDirectory != "" {
			// committed files, never rewritten by the daemon (harness-plan-skill-rewrite-project)
			continue
		}
		refresh := &HarnessSkillRefresh{Harness: seal.Harness}
		switch {
		case !filepath.IsAbs(seal.UrPath) || filepath.Clean(seal.UrPath) != filepath.Clean(args.UrPath):
			refresh.Refused = errors.New("installed by another ur")
		case !filepath.IsAbs(seal.Home) || filepath.Clean(seal.Home) != filepath.Clean(args.Home):
			refresh.Refused = errors.New("installed under another home")
		default:
			refresh.Refused = refreshHarnessSkillsOf(args, seal, refresh)
		}
		if refresh.Refused != nil {
			// nothing written for a refused install, whatever was planned before the reason was found
			refresh.Written, refresh.Removed, refresh.Left = nil, nil, nil
		}
		refreshes = append(refreshes, refresh)
	}
	return refreshes
}

// One user install's refresh under the skill lock: its files planned against its record, then written, then the
// record. Returns why nothing was written, nil where the refresh ran.
func refreshHarnessSkillsOf(args *HarnessSkillRefreshArgs, seal *HarnessSeal, refresh *HarnessSkillRefresh) error {
	adapter, ok := harnessInstallAdapters[seal.Harness]
	if !ok {
		return fmt.Errorf("%w: %q", ErrHarnessUnknown, seal.Harness)
	}
	if err := HarnessReleased(seal.Harness, args.Ingest); err != nil {
		return err
	}
	installArgs := &HarnessInstallArgs{
		Locations:      seal.Locations,
		Harness:        seal.Harness,
		Home:           seal.Home,
		UrPath:         seal.UrPath,
		StateDirectory: args.StateDirectory,
		Ingest:         args.Ingest,
	}
	recordPath := harnessSkillRecordPath(seal, args.StateDirectory)
	plan := &HarnessInstallPlan{args: installArgs, Seal: seal, skillRecord: &harnessSkillRecordPlan{path: recordPath}}
	lock, err := plan.lockSkillInstall()
	if err != nil {
		return err
	}
	defer lock.Close()
	if stopped, err := harnessInstallStopped(args.StateDirectory, seal.Harness, "", args.Ingest); err != nil {
		return err
	} else if stopped {
		return fmt.Errorf("an install stopped before its end: ur uninstall %s puts back what it changed", seal.Harness)
	}

	record, before, err := readHarnessSkillRecord(installArgs, seal)
	if err != nil {
		return err
	}
	if record == nil {
		return errors.New("its skills were installed before the release's set, with no record of them: ur install writes one")
	}
	installArgs.Enclave = record.Enclave
	if err := plan.recoverSkill(record); err != nil {
		return err
	}
	skills := append([]*sidecar.SidecarSkill{}, args.Skills...)
	installArgs.Skills, installArgs.selectedSkills = harnessSkillNames(skills), skills
	plan.template = &harnessTemplate{locations: seal.Locations, harness: seal.Harness, urPath: seal.UrPath, skills: skills, skillEnclave: record.Enclave}
	others, ownershipErr := plan.otherSkillRecords()

	next := &harnessSkillRecord{Harness: seal.Harness, Home: seal.Home, UrPath: seal.UrPath, Enclave: record.Enclave,
		Skills: []harnessSkillEntry{}}
	note := func(names *[]string, name string) {
		if !slices.Contains(*names, name) {
			*names = append(*names, name)
		}
	}
	for _, file := range harnessInstallSkillFiles(adapter, seal.Home, "", plan.template) {
		skill := file.kind.(*harnessSkillFile)
		if err := plan.checkSkillPath(file.path); err != nil {
			return err
		}
		filePlan, err := planHarnessFileWithRead(file, plan.template, args.Ingest, harnessReadFile)
		if err != nil {
			return err
		}
		prior, recorded := record.find(skill.skill)
		// the bytes ur last wrote, which a mirror's copy holds too where nobody edited it
		ours := recorded && prior.WrittenSha256 != "" && filePlan.Existed && harnessWrittenSkill(filePlan.Before) == prior.WrittenSha256
		written := filePlan.Changed() && (ours || !recorded && !filePlan.Existed)
		switch {
		case written:
			plan.Files = append(plan.Files, filePlan)
			note(&refresh.Written, skill.skill)
		case filePlan.Changed():
			note(&refresh.Left, skill.skill)
		}
		if skill.mirror {
			continue
		}
		digest := harnessWrittenSkill(filePlan.After)
		entry := harnessSkillEntry{Name: skill.skill}
		switch {
		case written:
			entry.WrittenSha256 = digest
		case filePlan.Changed():
			if !recorded {
				// a file ur did not write where the set now puts a skill: neither installed nor claimed
				continue
			}
			// carried as it was, so an edit still reads as changed and is never blessed
			entry = prior
		case prior.WrittenSha256 == digest:
			entry.WrittenSha256 = digest
		default:
			// the rendering's bytes already there: claimed only where another install of the directory wrote them
			for _, other := range others {
				if shared, ok := other.find(entry.Name); ok && shared.WrittenSha256 == digest {
					entry.WrittenSha256 = digest
					break
				}
			}
		}
		next.Skills = append(next.Skills, entry)
	}

	// the skills the set no longer holds, as ur install retires them (planSkillRecord)
	directories := seal.Locations.skillDirectories(adapter, seal.Home, "")
	directory, mirrors := directories[0], directories[1:]
	for _, entry := range record.Skills {
		if _, remains := next.find(entry.Name); remains || entry.WrittenSha256 == "" {
			continue
		}
		for _, mirror := range mirrors {
			path := filepath.Join(mirror, harnessSkillsDirectoryName, entry.Name, harnessSkillFileName)
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				note(&refresh.Left, entry.Name)
			}
		}
		path := filepath.Join(directory, harnessSkillsDirectoryName, entry.Name, harnessSkillFileName)
		content, mode, exists, err := plan.readSkillFile(path)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if harnessWrittenSkill(content) != entry.WrittenSha256 || harnessSkillShared(others, entry.Name) {
			note(&refresh.Left, entry.Name)
			continue
		}
		if ownershipErr != nil {
			return ownershipErr
		}
		plan.Files = append(plan.Files, &HarnessFilePlan{Path: path, Existed: true, Before: content, Mode: mode, Remove: true,
			file: &harnessFile{path: path, kind: &harnessSkillFile{skill: entry.Name}}})
		note(&refresh.Removed, entry.Name)
	}

	after, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	plan.skillRecord = &harnessSkillRecordPlan{current: record, path: recordPath, before: before, after: append(after, '\n')}
	if len(plan.Files) == 0 && bytes.Equal(before, plan.skillRecord.after) && record.unconsumed == "" {
		return nil
	}
	// the record and every file as planned, an unconsumed stage cancelled, then the files and the record after them
	if err := plan.checkSkillPreview(); err != nil {
		return err
	}
	for _, file := range plan.Files {
		if err := plan.writeFile(file); err != nil {
			return err
		}
	}
	if plan.skillRecord.staged || !bytes.Equal(before, plan.skillRecord.after) {
		return harnessWriteFileIn(nil, recordPath, plan.skillRecord.after, 0o600, true, nil)
	}
	return nil
}
