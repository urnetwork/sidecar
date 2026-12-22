//go:build !ios_extension && !sidecar_http

// Data-only detection for local marketplace entries, plugins, setup and skills (§43.6).
// A selected item is always identified by its source path, even when names collide.

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

var (
	// Nothing recognized in the pinned tree.
	ErrProgramImportUnrecognized = errors.New("No skills, plugins or agent files found at this commit.")
	// A declared name outside the skill alphabet, which refuses its skill and not the pack.
	errImportSkillName = errors.New("the skill's name")
)

// A review row. Blocked entries have a reason and cannot be enabled by an override.
type ProgramImportItem struct {
	Path    string `json:"path"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Folder  string `json:"folder"`
	Enabled bool   `json:"enabled"`
	Blocked bool   `json:"blocked"`
	Reason  string `json:"reason,omitempty"`
}

// The allowed skill alphabet, including the names reserved by the image.
func importSkillName(name string) bool {
	if name == "" {
		return false
	}
	for _, ch := range name {
		if ch != '-' && (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') {
			return false
		}
	}
	return true
}

// The front matter declares the name used by both harnesses. A name no skill may have comes back with its error, so the
// review can say which skill it refuses (§43.19).
func importDeclaredSkill(data []byte) (string, error) {
	if !utf8.Valid(data) {
		return "", ErrProgramImportTree
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	rest, found := strings.CutPrefix(text, "---\n")
	if !found {
		return "", ErrProgramImportTree
	}
	header, _, found := strings.Cut(rest+"\n", "\n---\n")
	var item struct {
		Name string `yaml:"name"`
	}
	if !found || yaml.Unmarshal([]byte(header), &item) != nil || item.Name == "" {
		return "", ErrProgramImportTree
	}
	if !importSkillName(item.Name) {
		return item.Name, errImportSkillName
	}
	return item.Name, nil
}

// A refused name as the review shows it: every letter that could pass for another one escaped.
func importRefusedName(name string) string {
	quoted := strconv.QuoteToASCII(name)
	shown := quoted[1 : len(quoted)-1]
	return shown[:min(len(shown), DefaultProgramImportSettings().CommandNameMaxByteCount)]
}

// The checkout order is the manifest's order, then each folder in path order.
type importDetection struct {
	formats []string
	harness string
	items   []ProgramImportItem
	folders []string
	names   map[string]bool
	image   []string
}

// A valid display label never contributes a path separator or hidden control to a card.
func importItemName(value string) bool {
	return value != "" && value != "." && value != ".." && !strings.ContainsAny(value, "\\/:@") && strings.IndexFunc(value, unicode.IsControl) < 0
}

// Each manifest is data only. Duplicate JSON keys are ambiguous and refused.
func importMetadata(data []byte, value any) error {
	canonical, err := CanonicalJson(data)
	if err != nil || json.Unmarshal(canonical, value) != nil {
		return ErrProgramImportTree
	}
	return nil
}

// Reports local plugin sources and foreign entries separately. No foreign URL is fetched.
func (self *importDetection) marketplace(data []byte, tree importTree) error {
	var doc struct {
		Name    string `json:"name"`
		Plugins []struct {
			Name   string          `json:"name"`
			Source json.RawMessage `json:"source"`
		} `json:"plugins"`
	}
	if importMetadata(data, &doc) != nil || !importItemName(doc.Name) || len(doc.Plugins) == 0 {
		return ErrProgramImportTree
	}
	self.formats = append(self.formats, "Claude Code marketplace")
	self.harness = "claude"
	for _, plugin := range doc.Plugins {
		if !importItemName(plugin.Name) {
			return ErrProgramImportTree
		}
		row := ProgramImportItem{Path: "plugin:" + plugin.Name, Name: plugin.Name + "@" + doc.Name, Kind: "plugin", Folder: "."}
		var location string
		if json.Unmarshal(plugin.Source, &location) == nil && strings.HasPrefix(location, "./") {
			dir := strings.TrimSuffix(strings.TrimPrefix(location, "./"), "/")
			if !fs.ValidPath(dir) || dir == "." || !slices.ContainsFunc(slices.Collect(maps.Keys(tree)), func(file string) bool { return strings.HasPrefix(file, dir+"/") }) {
				return ErrProgramImportTree
			}
			row.Folder = dir
			row.Enabled = true
			self.folders = append(self.folders, dir)
		} else {
			var external struct {
				Repo string `json:"repo"`
			}
			_ = json.Unmarshal(plugin.Source, &external)
			row.Blocked = true
			row.Reason = "From another repository."
			if importRepository(external.Repo) {
				row.Reason = "From another repository: import " + external.Repo + " to use it."
			}
		}
		self.items = append(self.items, row)
	}
	return nil
}

// A skill at the root or one level under a supported discovery directory.
func importSkillPath(relative string) bool {
	if relative == "SKILL.md" {
		return true
	}
	if path.Base(relative) != "SKILL.md" {
		return false
	}
	return slices.Contains([]string{"skills", ".claude/skills", ".agents/skills"}, path.Dir(path.Dir(relative)))
}

// A duplicate may be swapped. A built-in skill may never be shadowed.
func (self *importDetection) skill(file string, data []byte) error {
	name, err := importDeclaredSkill(data)
	if err != nil && !errors.Is(err, errImportSkillName) {
		return err
	}
	dir := path.Dir(file)
	row := ProgramImportItem{Path: file, Name: name, Kind: "skill", Folder: dir, Enabled: true}
	switch {
	case err != nil:
		row.Name = importRefusedName(name)
		row.refuse("Refused: a skill's name holds only a to z, 0 to 9 and hyphens.")
	case name == SkillName || strings.HasPrefix(name, SkillName+"-"):
		row.refuse("Never placed: it would shadow sidecar's own skills.")
	case slices.Contains(self.image, name):
		row.refuse("The image's own " + name + " skill keeps this name.")
	}
	self.names[row.Name] = true
	self.items = append(self.items, row)
	return nil
}

// Off for good, with why.
func (self *ProgramImportItem) refuse(reason string) {
	self.Enabled, self.Blocked, self.Reason = false, true, reason
}

// Of the skills with one name the first in the pack's order is on, until the person swaps them.
func (self *importDetection) firstOfEachName() {
	names := map[string]bool{}
	for i := range self.items {
		if row := &self.items[i]; row.Kind == "skill" && !row.Blocked {
			row.Enabled = !names[row.Name]
			names[row.Name] = true
		}
	}
	self.explainNames()
}

// Says on each skill that is off for its name which one has it, as the choices stand.
func (self *importDetection) explainNames() {
	counts, on := map[string]int{}, map[string]string{}
	for _, row := range self.items {
		if row.Kind == "skill" && !row.Blocked {
			counts[row.Name]++
			if row.Enabled {
				on[row.Name] = row.Folder
			}
		}
	}
	for i := range self.items {
		row := &self.items[i]
		if row.Kind != "skill" || row.Blocked || counts[row.Name] < 2 {
			continue
		}
		row.Reason = ""
		if folder, ok := on[row.Name]; ok && !row.Enabled {
			row.Reason = fmt.Sprintf("%d skills are named %s: the one in %s is on.", counts[row.Name], row.Name, folder)
		}
	}
}

// What the pack holds, less the skills its site named otherwise.
func (self *importCheckout) detect(image []string) (*importDetection, error) {
	result, err := self.tree.detect(image)
	if err != nil {
		return nil, err
	}
	for i := range result.items {
		if row := &result.items[i]; !row.Blocked && self.refused[row.Path] != "" {
			row.refuse(self.refused[row.Path])
		}
	}
	result.firstOfEachName()
	return result, nil
}

// The default harness follows the first format. The caller can narrow the enabled
// items before any side effect, including for a plugin that contains optional hooks.
func (tree importTree) detect(image []string) (*importDetection, error) {
	result := &importDetection{names: map[string]bool{}, image: image}
	if file, ok := tree[".claude-plugin/marketplace.json"]; ok {
		if err := result.marketplace(file.data, tree); err != nil {
			return nil, err
		}
	}
	if file, ok := tree[".claude-plugin/plugin.json"]; ok {
		var plugin struct {
			Name string `json:"name"`
		}
		if importMetadata(file.data, &plugin) != nil || !importItemName(plugin.Name) {
			return nil, ErrProgramImportTree
		}
		result.formats = append(result.formats, "Claude Code plugin")
		result.harness = "claude"
		result.items = append(result.items, ProgramImportItem{Path: ".claude-plugin/plugin.json", Name: plugin.Name, Kind: "plugin", Enabled: true, Folder: "."})
	}
	for _, script := range []string{"setup", "setup.sh", "install.sh"} {
		if file, ok := tree[script]; ok && file.executable {
			result.formats = append(result.formats, "A pack with its own setup")
			if result.harness == "" {
				result.harness = "claude"
				if bytes.Contains(file.data, []byte("codex")) && !bytes.Contains(file.data, []byte("claude")) {
					result.harness = "codex"
				}
			}
			result.items = append(result.items, ProgramImportItem{Path: script, Name: "setup", Kind: "setup", Folder: "."})
			break
		}
	}
	keys := slices.Sorted(maps.Keys(tree))
	seen := map[string]bool{}
	for _, folder := range append(slices.Clone(result.folders), ".") {
		for _, name := range keys {
			relative := name
			if folder != "." {
				var found bool
				relative, found = strings.CutPrefix(name, folder+"/")
				if !found {
					continue
				}
			}
			if seen[name] {
				continue
			}
			file := tree[name]
			switch {
			case importSkillPath(relative):
				if err := result.skill(name, file.data); err != nil {
					return nil, err
				}
			case relative == "hooks/hooks.json" || relative == "hooks.json":
				result.items = append(result.items, ProgramImportItem{Path: name, Name: "hooks", Kind: "hooks", Folder: folder})
			case relative == "mcp.json" || relative == ".mcp.json":
				var doc struct {
					Servers map[string]json.RawMessage `json:"mcpServers"`
				}
				if importMetadata(file.data, &doc) != nil {
					return nil, ErrProgramImportTree
				}
				for _, server := range slices.Sorted(maps.Keys(doc.Servers)) {
					if !importItemName(server) {
						return nil, ErrProgramImportTree
					}
					row := ProgramImportItem{Path: name + ":" + server, Name: server, Kind: "server", Folder: folder}
					if importRequiresAccount(doc.Servers[server]) {
						row.Blocked = true
						row.Reason = "This server requires a key, sign-in or paid account."
					}
					result.items = append(result.items, row)
				}
			case strings.HasPrefix(relative, "commands/") || strings.HasPrefix(relative, "agents/") || strings.HasPrefix(relative, "output-styles/") || strings.HasPrefix(relative, "bin/") || relative == ".lsp.json" || relative == "monitors.json":
				kind, _, _ := strings.Cut(relative, "/")
				if kind == "commands" && bytes.Contains(file.data, []byte("$ARGUMENTS")) {
					kind = "argument command"
				}
				row := ProgramImportItem{Path: name, Name: path.Base(name), Kind: kind, Folder: folder, Enabled: true}
				result.items = append(result.items, row)
			default:
				continue
			}
			seen[name] = true
		}
	}
	if len(result.names) > 0 {
		result.formats = append(result.formats, "Agent Skills")
		if result.harness == "" {
			result.harness = "codex"
		}
	}
	if len(result.formats) == 0 {
		return nil, ErrProgramImportUnrecognized
	}
	return result, nil
}

// Applies overrides only to declared items and checks the final namespace after all swaps.
func (self *importDetection) selectItems(harness string, changes map[string]bool) error {
	choices := maps.Clone(changes)
	names := map[string]bool{}
	paths := map[string]bool{}
	for i := range self.items {
		row := &self.items[i]
		if paths[row.Path] {
			return ErrProgramImportTree
		}
		paths[row.Path] = true
		if harness == "codex" && slices.Contains([]string{"agents", "argument command", "output-styles", "bin", ".lsp.json", "monitors.json"}, row.Kind) {
			row.Enabled = false
			row.Blocked = true
			row.Reason = "Codex drops this item."
		} else if harness == "codex" && row.Kind == "commands" {
			row.Reason = "Codex imports the command as a skill."
		}
		key := row.Path
		if row.Kind == "setup" {
			if _, ok := choices["setup"]; ok {
				key = "setup"
			}
		}
		if on, ok := choices[key]; ok {
			if on && row.Blocked {
				return ErrProgramImportTree
			}
			row.Enabled = on
			delete(choices, key)
		}
		if row.Enabled && row.Kind == "skill" {
			if names[row.Name] {
				return ErrProgramImportTree
			}
			names[row.Name] = true
		}
	}
	if len(choices) > 0 {
		return ErrProgramImportTree
	}
	self.explainNames()
	return nil
}

// The nearest licence file's text, or no file.
func (tree importTree) licenceText(folder string) (string, bool) {
	for {
		for _, base := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING"} {
			if entry, ok := tree[path.Join(folder, base)]; ok {
				return strings.TrimSpace(string(entry.data)), true
			}
		}
		if folder == "." {
			return "", false
		}
		folder = path.Dir(folder)
	}
}

// A folder inherits its nearest licence. Unknown text remains visibly unidentified.
func (tree importTree) licence(folder string) string {
	text, ok := tree.licenceText(folder)
	if !ok {
		return "none"
	}
	line, _, _ := strings.Cut(text, "\n")
	line = strings.TrimSpace(line)
	switch line {
	case "MIT License", "SPDX-License-Identifier: MIT":
		return "MIT"
	case "SPDX-License-Identifier: Apache-2.0":
		return "Apache-2.0"
	case "SPDX-License-Identifier: CC-BY-4.0":
		return "CC-BY-4.0"
	case "SPDX-License-Identifier: CC-BY-SA-4.0":
		return "CC-BY-SA-4.0"
	case "SPDX-License-Identifier: MPL-2.0":
		return "MPL-2.0"
	case "SPDX-License-Identifier: BSD-3-Clause":
		return "BSD-3-Clause"
	}
	if line == "" || strings.IndexFunc(line, unicode.IsControl) >= 0 || !utf8.ValidString(line) {
		return "other"
	}
	return fmt.Sprintf("other: %s", line)
}

// What a licence asks of whoever uses the folder, with the credit its file names, or its source's name where the file
// names nobody. Empty for a licence that asks for neither.
func (tree importTree) licenceTerms(folder string, source string) string {
	asks := map[string]string{
		"CC-BY-4.0":    "asks for credit",
		"CC-BY-SA-4.0": "asks for credit, and that changes stay under the same licence",
		"MPL-2.0":      "asks for credit, and that its changed files stay under it",
	}
	licence := tree.licence(folder)
	if asks[licence] == "" {
		return ""
	}
	credit := source
	text, _ := tree.licenceText(folder)
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		if (strings.HasPrefix(lower, "copyright ") || strings.HasPrefix(lower, "by ") || strings.HasPrefix(line, "\u00a9")) &&
			len(line) <= DefaultProgramImportSettings().CommandDescriptionMaxByteCount && utf8.ValidString(line) && strings.IndexFunc(line, unicode.IsControl) < 0 {
			credit = strings.TrimSuffix(line, ".")
			break
		}
	}
	return folder + ": " + licence + " " + asks[licence] + ". Credit: " + credit + "."
}

// A declared authentication or account dependency is never supplied by a link import.
// Undeclared credentials cannot be inherited from the host or inserted into the environment.
func importRequiresAccount(raw json.RawMessage) bool {
	normalized := strings.ToLower(string(raw))
	for _, marker := range []string{"_api_key", "_token", "_secret", "authorization", "oauth", "requireslogin", "paidaccount", "requiresauth"} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}
