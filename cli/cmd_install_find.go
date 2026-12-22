// File-only harness discovery. The release list gates even the probes for each row.
package main

import (
	"cmp"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Per invocation so fixtures can supply a system prefix without searching the host.
type urInstallSettings struct {
	// Whose places are looked at, by runtime.GOOS's names, so a fixture home of another system can be read.
	system string
	// Fixed program and app roots outside the home. Empty disables system probes.
	programDirs, appDirs []string
	// Bounds package metadata and npm config reads in bytes. Nonpositive disables them.
	metadataByteCount int64
	// Allows a split arrow sequence to arrive after escape. Nonpositive decides immediately.
	escapeDelay time.Duration
	// Enabled by the release after Grok's native surface passes conformance.
	grokTui bool
}

// No recursive search or subprocesses, even to learn npm's prefix.
func defaultUrInstallSettings() *urInstallSettings {
	settings := &urInstallSettings{system: runtime.GOOS, metadataByteCount: 1024 * 1024, escapeDelay: 50 * time.Millisecond}
	if settings.system != "windows" {
		settings.programDirs = []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"}
	}
	if settings.system == "darwin" {
		settings.appDirs = []string{"/Applications"}
	}
	return settings
}

// The table follows the order used for both questions and writes.
type urHarnessLocation struct {
	binary, config, variable, app string
	markers                       []string
}

// A fresh table keeps each release's discovery independent.
func urHarnessLocations() []urHarnessLocation {
	return []urHarnessLocation{
		{binary: "claude", config: ".claude", variable: "CLAUDE_CONFIG_DIR"},
		{binary: "codex", config: ".codex", variable: "CODEX_HOME", app: "ChatGPT"},
		{binary: "grok", config: ".cursor", variable: "CURSOR_CONFIG_DIR", app: "Cursor"},
		{binary: "agy", config: ".gemini", app: "Antigravity", markers: []string{"antigravity-cli", "antigravity", "antigravity-ide"}},
		{binary: "gemini", config: ".gemini", variable: "GEMINI_CLI_HOME", markers: []string{"settings.json"}},
		{binary: "copilot", config: ".copilot", variable: "COPILOT_HOME"},
	}
}

// The folder of Grok Build's TUI: grokHome, GROK_HOME's value, or the default under home.
func urGrokDirectory(grokHome string, home string) string {
	if grokHome != "" {
		return grokHome
	}
	return filepath.Join(home, ".grok")
}

// Only explicit environment overrides and conformance-gated entries alter the default layout.
func (self *urCli) installLocations(harness, home string) mcp.HarnessInstallLocations {
	locations := mcp.HarnessInstallLocations{}
	for _, row := range urHarnessLocations() {
		if row.binary == harness && row.variable != "" {
			if dir := self.getenv(row.variable); dir != "" {
				if harness == "gemini" {
					dir = filepath.Join(dir, ".gemini")
				}
				locations.ConfigDirectory = filepath.Clean(dir)
			}
		}
	}
	if harness == "grok" && self.installSettings.grokTui {
		locations.GrokDirectory = urGrokDirectory(self.getenv("GROK_HOME"), home)
	}
	return locations
}

// Reject pipes, large files and read failures. No contents enter the display other than the version.
func (self *urInstallSettings) metadata(path string) []byte {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > self.metadataByteCount {
		return nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, self.metadataByteCount+1))
	if err != nil || int64(len(data)) > self.metadataByteCount {
		return nil
	}
	return data
}

// A variable of the environment's in npm's config file, which npm reads in braces alone.
var urNpmVariable = regexp.MustCompile(`\$\{[^}]+\}`)

// PATH wins where several installers own the same binary name. Also probe locations GUI launches omit.
func (self *urCli) installProgramDirs(home string) []string {
	windows := self.installSettings.system == "windows"
	dirs := filepath.SplitList(self.getenv("PATH"))
	for _, suffix := range []string{".local/bin", ".volta/bin", ".asdf/shims", ".nodenv/shims", ".local/share/mise/shims", ".npm-global/bin"} {
		dirs = append(dirs, filepath.Join(home, suffix))
	}
	dirs = append(dirs, self.installSettings.programDirs...)
	for _, line := range strings.Split(string(self.installSettings.metadata(filepath.Join(home, ".npmrc"))), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(key) == "prefix" {
			prefix := strings.Trim(strings.TrimSpace(value), "'\"")
			prefix = urNpmVariable.ReplaceAllStringFunc(prefix, func(name string) string {
				value := self.getenv(name[2 : len(name)-1])
				if name == "${HOME}" {
					value = home
				}
				// npm keeps the name of one that is not set
				return cmp.Or(value, name)
			})
			if strings.HasPrefix(prefix, "~/") {
				prefix = filepath.Join(home, prefix[2:])
			}
			if filepath.IsAbs(prefix) {
				// npm links its programs in the prefix's bin, and on Windows writes their shims in the prefix itself
				if !windows {
					prefix = filepath.Join(prefix, "bin")
				}
				dirs = append(dirs, prefix)
			}
		}
	}
	if windows {
		dirs = append(dirs, filepath.Join(self.getenv("APPDATA"), "npm"), filepath.Join(self.getenv("LOCALAPPDATA"), "Microsoft", "WinGet", "Links"))
	}
	return dirs
}

// One path per distinct program, following links for status and version only, and the first link whose target is gone.
func (self *urCli) installPrograms(home string, dirs []string, binary string) (programs []string, gone string) {
	names := []string{binary}
	dirs = slices.Clone(dirs)
	switch binary {
	case "claude":
		dirs = append(dirs, filepath.Join(home, ".claude/local"))
	case "codex":
		dirs = append(dirs, self.getenv("CODEX_INSTALL_DIR"), filepath.Join(self.getenv("LOCALAPPDATA"), "Programs/OpenAI/Codex/bin"))
	case "grok":
		names = append(names, "cursor-agent")
		dirs = append(dirs, filepath.Join(urGrokDirectory(self.getenv("GROK_HOME"), home), "bin"))
	case "agy":
		dirs = append(dirs, filepath.Join(self.getenv("LOCALAPPDATA"), "agy/bin"))
	}
	extensions, windows := []string{""}, self.installSettings.system == "windows"
	if windows {
		extensions = []string{".exe", ".cmd", ".bat", ".com"}
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			continue
		}
		for _, name := range names {
			for _, extension := range extensions {
				path := filepath.Join(dir, name+extension)
				info, err := os.Stat(path)
				if gone == "" && errors.Is(err, os.ErrNotExist) {
					if link, err := os.Lstat(path); err == nil && link.Mode()&os.ModeSymlink != 0 {
						gone = path
					}
				}
				if err != nil || !info.Mode().IsRegular() || !windows && info.Mode()&0o111 == 0 {
					continue
				}
				target, err := filepath.EvalSymlinks(path)
				if err != nil || seen[target] {
					continue
				}
				seen[target] = true
				programs = append(programs, path)
			}
		}
	}
	return programs, gone
}

// A numeric version in the native installer link or a package's own metadata.
func (self *urInstallSettings) version(path string) string {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	for part := target; filepath.Dir(part) != part; part = filepath.Dir(part) {
		if filepath.Base(filepath.Dir(part)) == "versions" {
			value := filepath.Base(part)
			if value != "" && '0' <= value[0] && value[0] <= '9' {
				return value
			}
		}
	}
	for _, dir := range []string{filepath.Dir(target), filepath.Dir(filepath.Dir(target))} {
		var manifest struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(self.metadata(filepath.Join(dir, "package.json")), &manifest) == nil && manifest.Version != "" {
			return manifest.Version
		}
	}
	return ""
}

// Only version strings explicitly associated with the bundle version key count.
func (self *urInstallSettings) bundleVersion(path string) string {
	reader := xml.NewDecoder(strings.NewReader(string(self.metadata(filepath.Join(path, "Contents/Info.plist")))))
	version := false
	for {
		token, err := reader.Token()
		if err != nil {
			return ""
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "key" || version && start.Name.Local == "string" {
			var value string
			if reader.DecodeElement(&value, &start) != nil {
				return ""
			}
			if version && start.Name.Local == "string" {
				return value
			}
			version = value == "CFBundleShortVersionString"
		}
	}
}

// Collapse the home prefix only on a component boundary.
func urInstallPath(home, path string) string {
	if rel, err := filepath.Rel(home, path); err == nil && filepath.IsLocal(rel) {
		return filepath.Join("~", rel)
	}
	return path
}

// The strong evidence checks a row. A marker or shared configuration alone never opts a person in.
func (self *urCli) findHarnesses(home string) ([]urHarnessChoice, string) {
	dirs := self.installProgramDirs(home)
	var rows []urHarnessChoice
	for _, location := range urHarnessLocations() {
		binary := location.binary
		if mcp.HarnessReleased(binary, self.ingest) != nil {
			continue
		}
		paths, gone := self.installPrograms(home, dirs, binary)
		evidence, version := "", ""
		if len(paths) > 0 {
			evidence = urInstallPath(home, paths[0])
			version = self.installSettings.version(paths[0])
			for _, path := range paths[1:] {
				evidence += ", also at " + urInstallPath(home, path)
			}
		} else if location.app != "" {
			for _, dir := range append(slices.Clone(self.installSettings.appDirs), filepath.Join(home, "Applications")) {
				path := filepath.Join(dir, location.app+".app")
				if info, err := os.Stat(path); err == nil && info.IsDir() {
					evidence = urInstallPath(home, path)
					version = self.installSettings.bundleVersion(path)
					break
				}
			}
		}
		strong := evidence != ""
		if !strong {
			dir := self.installLocations(binary, home).ConfigDirectory
			if dir == "" {
				dir = filepath.Join(home, location.config)
			}
			markers := []string{dir}
			if len(location.markers) > 0 {
				markers = nil
				for _, name := range location.markers {
					markers = append(markers, filepath.Join(dir, name))
				}
			}
			if binary == "claude" {
				markers = append(markers, dir+".json", filepath.Join(dir, ".claude.json"))
			}
			if binary == "grok" {
				markers = append(markers, urGrokDirectory(self.getenv("GROK_HOME"), home))
			}
			if !slices.ContainsFunc(markers, func(path string) bool {
				if !filepath.IsAbs(path) {
					return false
				}
				_, err := os.Stat(path)
				return err == nil
			}) {
				continue
			}
			evidence = "config only: no " + binary + " found"
			if gone != "" {
				evidence = "config only: " + urInstallPath(home, gone) + " links to a file that is gone"
			}
		}
		if version != "" {
			evidence += " · " + version
		}
		name, _ := mcp.HarnessOwnModels(binary)
		rows = append(rows, urHarnessChoice{binary: binary, label: sidecar.HarnessSanitizeLine(fmt.Sprintf("%-8s %s · %s", binary, name, evidence)), checked: strong})
	}
	var others, commands []string
	for _, binary := range []string{"opencode", "goose", "aider", "zed", "continue", "cline", "roo", "pi"} {
		if paths, _ := self.installPrograms(home, dirs, binary); len(paths) == 0 {
			continue
		}
		others = append(others, binary)
		command := "ur gateway config " + binary
		if binary == "aider" || binary == "pi" {
			command = "ur gateway run " + binary + " -- " + binary
		}
		commands = append(commands, command)
	}
	if len(others) == 0 {
		return rows, ""
	}
	return rows, "Also found: " + strings.Join(others, ", ") + ". ur install doesn't set them up. To use ur's models in them:\n" + strings.Join(commands, ", ") + "\n"
}
