//go:build !js && !ios && !android && !sdk_mobile_bind

// Read-only status for installed Harness skill files (DESIGN §16.7, T23, QD-1643).

package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
		directories := harnessSkillDirectories(adapter, home, seal.ProjectDirectory)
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

// Only canonical names can supply scope metadata for skill status. The old warning reader accepts other names.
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
