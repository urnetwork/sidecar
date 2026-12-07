//go:build !js && !ios && !android && !sdk_mobile_bind

// Read-only status for the skill files from a harness installation seal (DESIGN §16.7, T23).

package mcp

import (
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar"
)

// HarnessSkillStatus describes the skill files that an install is expected to have.
type HarnessSkillStatus struct {
	// The project's path relative to the person's home. Empty for a user install.
	Project string
	// A sealed skill file that can be read here, even if its contents changed.
	Installed []string
	// Sealed files that changed, cannot be read, or differ from this release's rendering.
	Changed []string
	// The skills for this install template whose files have no matching seal entry.
	Unsealed []string
}

// InspectHarnessSkills checks the skills on a seal for this executable and home. It returns nil if the seal cannot
// be checked here. The adapter chooses the paths to read, and project paths are relative to home in the result.
func InspectHarnessSkills(seal *HarnessSeal, home string, executable string, ingest *sidecar.SidecarIngestSettings) *HarnessSkillStatus {
	if seal == nil || ingest == nil || ingest.HarnessConfigByteCount <= 0 || !filepath.IsAbs(home) ||
		!filepath.IsAbs(executable) || !filepath.IsAbs(seal.UrPath) || filepath.Clean(executable) != filepath.Clean(seal.UrPath) {
		return nil
	}
	adapter, ok := harnessInstallAdapters[seal.Harness]
	if !ok {
		return nil
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil
	}
	defer root.Close()

	status := &HarnessSkillStatus{}
	if seal.ProjectDirectory == "" {
		if !filepath.IsAbs(seal.Home) || filepath.Clean(home) != filepath.Clean(seal.Home) {
			return nil
		}
	} else {
		if seal.Home != "" || !filepath.IsAbs(seal.ProjectDirectory) {
			return nil
		}
		relative, err := filepath.Rel(home, seal.ProjectDirectory)
		if err != nil || !filepath.IsLocal(relative) {
			return nil
		}
		if project := harnessSkillStatusFile(root, relative); project == nil || !project.IsDir() {
			return nil
		}
		status.Project = relative
	}

	template := &harnessTemplate{skillEnclave: seal.SkillEnclave, supportSkill: seal.SupportSkill}
	files := harnessSkillFiles(adapter.skillDirectory(home, seal.ProjectDirectory), seal.ProjectDirectory, template)
	current, err := harnessTemplateHashes(files, template)
	if err != nil {
		return nil
	}
	sealed := make(map[string]string, len(seal.Files))
	for _, entry := range seal.Files {
		if entry == nil {
			return nil
		}
		if _, duplicate := sealed[entry.Path]; duplicate {
			return nil
		}
		sealed[entry.Path] = entry.Sha256
	}
	for i, file := range files {
		name := file.kind.(*harnessSkillFile).skill
		sealedHash, ok := sealed[file.path]
		if !ok {
			status.Unsealed = append(status.Unsealed, name)
			continue
		}
		relative, err := filepath.Rel(home, file.path)
		if err != nil || !filepath.IsLocal(relative) {
			return nil
		}
		foundHash, readable := harnessSkillStatusHash(root, relative, ingest.HarnessConfigByteCount)
		if readable {
			status.Installed = append(status.Installed, name)
		}
		if !readable || foundHash != sealedHash || sealedHash != hex.EncodeToString(current[i][:]) {
			status.Changed = append(status.Changed, name)
		}
	}
	return status
}

// Checks each path component without following a symlink. The root also enforces containment during later opens.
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

// Reads the bounded regular file the root check saw and hashes it in the install seal's format.
func harnessSkillStatusHash(root *os.Root, relative string, maxByteCount int64) (string, bool) {
	before := harnessSkillStatusFile(root, relative)
	if before == nil || !before.Mode().IsRegular() || before.Size() > maxByteCount {
		return "", false
	}
	file, err := root.Open(relative)
	if err != nil {
		return "", false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() > maxByteCount {
		return "", false
	}
	localLimit := io.LimitedReader{R: file, N: maxByteCount}
	content, err := io.ReadAll(&localLimit)
	if err != nil {
		return "", false
	}
	if localLimit.N == 0 {
		var extra [1]byte
		if count, err := file.Read(extra[:]); count != 0 || err != io.EOF {
			return "", false
		}
	}
	hash, err := harnessEntriesSha256(harnessSkillEntries(content))
	return hex.EncodeToString(hash[:]), err == nil
}
