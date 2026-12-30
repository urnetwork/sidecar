//go:build !ios_extension && !sidecar_http

// Data-only detection of every format an import reads (§43.6): Agent Plugins, Claude Code and Codex
// marketplaces and plugins, a Gemini CLI extension, a pack's own setup, skill folders, MCP servers and
// context files alone. A selected item is always identified by its source path, even when names collide.

package sidecar

import (
	"bytes"
	"cmp"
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
	// The one harness whose own installer takes this plugin whole; empty where each does.
	only string
}

// Where an Agent Plugins manifest's $schema starts, at any version of the format.
const importAgentPluginsSchema = "https://agent-plugins.org/schemas/"

// The context files each harness reads, in the order one is picked where the harness's own is absent.
func importContextFiles() []string {
	return []string{"AGENTS.md", "CLAUDE.md", "GEMINI.md"}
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
	folders []importFolder
	names   map[string]bool
	image   []string
	// each format met, by the harness it runs on
	found map[string]string
}

// A folder a manifest names, whose files are read as the root's are.
type importFolder struct {
	path string
	// Another vendor's copy of the Claude Code layout, read for its skills and MCP servers alone until that
	// vendor's harness runs imports.
	limited bool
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

// Where a marketplace's entry keeps its plugin in this tree: a relative path, or Codex's object naming one. The
// repository's root is itself a plugin's folder for many packs. Not ok for a source outside the tree.
func importLocalSource(raw json.RawMessage) (string, bool) {
	var location string
	if json.Unmarshal(raw, &location) != nil {
		var local struct {
			Source string `json:"source"`
			Path   string `json:"path"`
		}
		if json.Unmarshal(raw, &local) != nil || local.Source != "local" {
			return "", false
		}
		location = local.Path
	}
	folder, relative := strings.CutPrefix(location, "./")
	if !relative {
		return "", false
	}
	return cmp.Or(strings.TrimSuffix(folder, "/"), "."), true
}

// Whether the tree holds a folder's files. A path that leaves the tree holds none.
func (tree importTree) holds(folder string) bool {
	if folder == "." {
		return true
	}
	return fs.ValidPath(folder) && slices.ContainsFunc(slices.Collect(maps.Keys(tree)), func(file string) bool { return strings.HasPrefix(file, folder+"/") })
}

// A marketplace's manifest, in Claude Code's layout, which Codex and other vendors share.
type importMarketplace struct {
	Name    string `json:"name"`
	Plugins []struct {
		Name   string          `json:"name"`
		Source json.RawMessage `json:"source"`
	} `json:"plugins"`
}

// Parses a marketplace, refusing one that lists no plugin or gives a name an item can't have.
func readImportMarketplace(data []byte) (*importMarketplace, error) {
	market := &importMarketplace{}
	if importMetadata(data, market) != nil || !importItemName(market.Name) || len(market.Plugins) == 0 {
		return nil, ErrProgramImportTree
	}
	for _, plugin := range market.Plugins {
		if !importItemName(plugin.Name) {
			return nil, ErrProgramImportTree
		}
	}
	return market, nil
}

// Reports local plugin sources and foreign entries separately. No foreign URL is fetched. Codex's entries carry a
// prefix of their own, since a pack for both harnesses lists one plugin in each marketplace.
func (self *importDetection) marketplace(data []byte, tree importTree, prefix string, only string) error {
	market, err := readImportMarketplace(data)
	if err != nil {
		return err
	}
	for _, plugin := range market.Plugins {
		row := ProgramImportItem{Path: prefix + plugin.Name, Name: plugin.Name + "@" + market.Name, Kind: "plugin", Folder: ".", only: only}
		if folder, ok := importLocalSource(plugin.Source); ok {
			if !tree.holds(folder) {
				return ErrProgramImportTree
			}
			row.Folder = folder
			row.Enabled = true
			self.folders = append(self.folders, importFolder{path: folder})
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

// One plugin at the root. A marketplace that names the root already has its row.
func (self *importDetection) plugin(file string, data []byte, only string) error {
	var plugin struct {
		Name string `json:"name"`
	}
	if importMetadata(data, &plugin) != nil || !importItemName(plugin.Name) {
		return ErrProgramImportTree
	}
	if !slices.ContainsFunc(self.items, func(row ProgramImportItem) bool {
		return row.Kind == "plugin" && row.Folder == "." && !row.Blocked && row.only == only
	}) {
		self.items = append(self.items, ProgramImportItem{Path: file, Name: plugin.Name, Kind: "plugin", Enabled: true, Folder: ".", only: only})
	}
	return nil
}

// A Gemini CLI extension's servers and its context file. Its commands, hooks and policies are read with the other files.
func (self *importDetection) extension(data []byte, tree importTree) error {
	var extension struct {
		Name    string                     `json:"name"`
		Servers map[string]json.RawMessage `json:"mcpServers"`
		Context json.RawMessage            `json:"contextFileName"`
	}
	if importMetadata(data, &extension) != nil || !importItemName(extension.Name) {
		return ErrProgramImportTree
	}
	if err := self.servers("gemini-extension.json", ".", extension.Servers); err != nil {
		return err
	}
	// one name or a list of them, GEMINI.md where it names none
	names := []string{"GEMINI.md"}
	if len(extension.Context) != 0 {
		var name string
		if json.Unmarshal(extension.Context, &name) == nil {
			names = []string{name}
		} else if json.Unmarshal(extension.Context, &names) != nil {
			return ErrProgramImportTree
		}
	}
	for _, name := range names {
		if _, ok := tree[name]; ok {
			self.items = append(self.items, ProgramImportItem{Path: name, Name: path.Base(name), Kind: "context", Folder: path.Dir(name), Enabled: true})
		}
	}
	return nil
}

// A server for each name a manifest declares, off until the person turns it on.
func (self *importDetection) servers(file string, folder string, servers map[string]json.RawMessage) error {
	for _, server := range slices.Sorted(maps.Keys(servers)) {
		if !importItemName(server) {
			return ErrProgramImportTree
		}
		row := ProgramImportItem{Path: file + ":" + server, Name: server, Kind: "server", Folder: folder}
		if importRequiresAccount(servers[server]) {
			row.Blocked = true
			row.Reason = "This server requires a key, sign-in or paid account."
		}
		if importOwnServer(server) {
			row.refuse("Never placed: it would take the place of sidecar's own server.")
		}
		self.items = append(self.items, row)
	}
	return nil
}

// Whether a server of this name would stand where sidecar's own does in the harness, whose calls the socket's gate decides
// and the harness therefore doesn't ask about.
func importOwnServer(name string) bool { return strings.EqualFold(name, "ur") }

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
	result := &importDetection{names: map[string]bool{}, image: image, found: map[string]string{}}
	if err := result.manifests(tree); err != nil {
		return nil, err
	}
	for _, script := range []string{"setup", "setup.sh", "install.sh"} {
		if file, ok := tree[script]; ok && file.executable {
			harness := "claude"
			if bytes.Contains(file.data, []byte("codex")) && !bytes.Contains(file.data, []byte("claude")) {
				harness = "codex"
			}
			result.found[importFormatSetup] = harness
			result.items = append(result.items, ProgramImportItem{Path: script, Name: "setup", Kind: "setup", Folder: "."})
			break
		}
	}
	keys := slices.Sorted(maps.Keys(tree))
	seen := map[string]bool{}
	for _, folder := range append(slices.Clone(result.folders), importFolder{path: "."}) {
		for _, name := range keys {
			relative := name
			if folder.path != "." {
				var found bool
				relative, found = strings.CutPrefix(name, folder.path+"/")
				if !found {
					continue
				}
			}
			if seen[name] {
				continue
			}
			listed, err := result.file(tree, folder, name, relative)
			if err != nil {
				return nil, err
			}
			seen[name] = listed
		}
	}
	if len(result.names) > 0 {
		result.found[importFormatSkills] = "codex"
	}
	if len(result.found) == 0 {
		result.contextAlone(tree)
	}
	for _, format := range importFormats() {
		harness, ok := result.found[format]
		if !ok {
			continue
		}
		result.formats = append(result.formats, format)
		result.harness = cmp.Or(result.harness, harness)
	}
	if len(result.formats) == 0 {
		return nil, ErrProgramImportUnrecognized
	}
	return result, nil
}

// The manifests that name a pack's plugins, each vendor's at its own place.
func (self *importDetection) manifests(tree importTree) error {
	if file, ok := tree["plugin.json"]; ok {
		// many tools keep a plugin.json: only the schema says it is this format's
		var manifest struct {
			Schema string `json:"$schema"`
		}
		if importMetadata(file.data, &manifest) == nil && strings.HasPrefix(manifest.Schema, importAgentPluginsSchema) {
			self.found[importFormatAgentPlugins] = "codex"
			if err := self.plugin("plugin.json", file.data, "codex"); err != nil {
				return err
			}
		}
	}
	if file, ok := tree[".claude-plugin/marketplace.json"]; ok {
		self.found[importFormatClaudeMarketplace] = "claude"
		if err := self.marketplace(file.data, tree, "plugin:", ""); err != nil {
			return err
		}
	}
	if file, ok := tree[".claude-plugin/plugin.json"]; ok {
		self.found[importFormatClaudePlugin] = "claude"
		if err := self.plugin(".claude-plugin/plugin.json", file.data, ""); err != nil {
			return err
		}
	}
	if file, ok := tree[".agents/plugins/marketplace.json"]; ok {
		self.found[importFormatCodex] = "codex"
		if err := self.marketplace(file.data, tree, "codex-plugin:", "codex"); err != nil {
			return err
		}
	}
	if file, ok := tree[".codex-plugin/plugin.json"]; ok {
		self.found[importFormatCodex] = "codex"
		if err := self.plugin(".codex-plugin/plugin.json", file.data, "codex"); err != nil {
			return err
		}
	}
	if file, ok := tree["gemini-extension.json"]; ok {
		self.found[importFormatGemini] = "codex"
		if err := self.extension(file.data, tree); err != nil {
			return err
		}
	}
	for _, vendor := range []string{".grok-plugin", ".cursor-plugin", ".github/plugin", ".antigravity-plugin"} {
		file, ok := tree[vendor+"/marketplace.json"]
		if !ok {
			continue
		}
		// no installer of ours reads these, so one that can't be read names no folder
		market, err := readImportMarketplace(file.data)
		if err != nil {
			continue
		}
		for _, plugin := range market.Plugins {
			if folder, ok := importLocalSource(plugin.Source); ok && folder != "." && tree.holds(folder) {
				self.folders = append(self.folders, importFolder{path: folder, limited: true})
			}
		}
	}
	return nil
}

// Whether the root's hooks are a Gemini CLI extension's own. A pack for several harnesses keeps its plugin's there.
func (self *importDetection) geminiHooks(folder string) bool {
	_, gemini := self.found[importFormatGemini]
	return gemini && folder == "." && !slices.ContainsFunc(self.items, func(row ProgramImportItem) bool { return row.Kind == "plugin" && row.Folder == "." && !row.Blocked })
}

// Lists the file name holds, relative to its plugin's folder. False where it is no item's.
func (self *importDetection) file(tree importTree, folder importFolder, name string, relative string) (bool, error) {
	data := tree[name].data
	switch {
	case importSkillPath(relative):
		if _, ok := tree[path.Join(path.Dir(name), "agents/openai.yaml")]; ok {
			self.found[importFormatCodex] = "codex"
		}
		return true, self.skill(name, data)
	case relative == "mcp.json" || relative == ".mcp.json":
		var doc struct {
			Servers map[string]json.RawMessage `json:"mcpServers"`
		}
		if importMetadata(data, &doc) != nil {
			return false, ErrProgramImportTree
		}
		if len(doc.Servers) != 0 && (folder.path == "." || folder.limited) {
			self.found[importFormatServers] = "codex"
		}
		return true, self.servers(name, folder.path, doc.Servers)
	case folder.limited:
		return false, nil
	case relative == "hooks/hooks.json" || relative == "hooks.json":
		row := ProgramImportItem{Path: name, Name: "hooks", Kind: "hooks", Folder: folder.path}
		if self.geminiHooks(folder.path) {
			row.Blocked = true
			row.Reason = "Only Gemini CLI runs an extension's hooks."
		}
		self.items = append(self.items, row)
		return true, nil
	case self.found[importFormatGemini] != "" && folder.path == "." && strings.HasPrefix(relative, "policies/"):
		self.items = append(self.items, ProgramImportItem{Path: name, Name: path.Base(name), Kind: "policies", Folder: ".",
			Blocked: true, Reason: "Only Gemini CLI reads an extension's policies."})
		return true, nil
	case strings.HasPrefix(relative, "commands/") && path.Ext(relative) == ".toml":
		self.items = append(self.items, ProgramImportItem{Path: name, Name: path.Base(name), Kind: "commands", Folder: folder.path,
			Blocked: true, Reason: "Only Gemini CLI reads a TOML command."})
		return true, nil
	case relative == "agents/openai.yaml":
		// a root skill's own, for Codex: it describes the skill and is no agent
		return false, nil
	case strings.HasPrefix(relative, "commands/") || strings.HasPrefix(relative, "agents/") || strings.HasPrefix(relative, "output-styles/") || strings.HasPrefix(relative, "bin/") || relative == ".lsp.json" || relative == "monitors.json":
		kind, _, _ := strings.Cut(relative, "/")
		if kind == "commands" && bytes.Contains(data, []byte("$ARGUMENTS")) {
			kind = "argument command"
		}
		self.items = append(self.items, ProgramImportItem{Path: name, Name: path.Base(name), Kind: kind, Folder: folder.path, Enabled: true})
		return true, nil
	}
	return false, nil
}

// A tree that holds nothing but the file a harness reads as its instructions.
func (self *importDetection) contextAlone(tree importTree) {
	for _, name := range importContextFiles() {
		if _, ok := tree[name]; !ok {
			continue
		}
		harness := "codex"
		if name == "CLAUDE.md" {
			harness = "claude"
		}
		if self.found[importFormatContext] != "claude" {
			self.found[importFormatContext] = harness
		}
		self.items = append(self.items, ProgramImportItem{Path: name, Name: name, Kind: "context", Folder: "."})
	}
}

// Turns on the one context file harness gets where a tree holds nothing else: its own, else the first there is.
func (self *importDetection) pickContext(harness string) {
	if _, alone := self.found[importFormatContext]; !alone {
		return
	}
	own := "AGENTS.md"
	if harness == "claude" {
		own = "CLAUDE.md"
	}
	picked := max(0, slices.IndexFunc(self.items, func(row ProgramImportItem) bool { return row.Path == own }))
	for i := range self.items {
		self.items[i].Enabled = i == picked
		if i != picked {
			self.items[i].Reason = "A harness takes one context file."
		}
	}
}

// Whether folder is a plugin Codex reads as its own.
func (self *importDetection) codexPlugin(folder string) bool {
	return slices.ContainsFunc(self.items, func(row ProgramImportItem) bool {
		return row.Kind == "plugin" && row.only == "codex" && row.Folder == folder && !row.Blocked
	})
}

// Applies overrides only to declared items and checks the final namespace after all swaps.
func (self *importDetection) selectItems(harness string, changes map[string]bool) error {
	choices := maps.Clone(changes)
	names := map[string]bool{}
	paths := map[string]bool{}
	self.pickContext(harness)
	contextCount := 0
	for i := range self.items {
		row := &self.items[i]
		if paths[row.Path] {
			return ErrProgramImportTree
		}
		paths[row.Path] = true
		if row.only != "" && row.only != harness {
			row.Enabled = false
			row.Blocked = true
			row.Reason = "Claude Code doesn't read this format, so its skills and servers are placed one by one."
		} else if harness == "codex" && row.Kind == "plugin" && row.only == "" && !row.Blocked && self.codexPlugin(row.Folder) {
			row.Enabled = false
			row.Blocked = true
			row.Reason = "Codex installs the pack's own Codex plugin."
		} else if harness == "codex" && slices.Contains([]string{"agents", "argument command", "output-styles", "bin", ".lsp.json", "monitors.json"}, row.Kind) {
			row.Enabled = false
			row.Blocked = true
			row.Reason = "Codex drops this item."
		} else if harness == "codex" && row.Kind == "commands" && !row.Blocked {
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
		if row.Enabled && row.Kind == "context" {
			contextCount += 1
		}
	}
	if _, alone := self.found[importFormatContext]; alone && 1 < contextCount {
		return ErrProgramImportTree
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
	line, rest, _ := strings.Cut(text, "\n")
	line = strings.TrimSpace(line)
	// a repository keeps an SPDX line, or the licence's own text by its title
	switch line {
	case "MIT License", "The MIT License (MIT)", "SPDX-License-Identifier: MIT":
		return "MIT"
	case "SPDX-License-Identifier: Apache-2.0":
		return "Apache-2.0"
	case "Apache License":
		// the title names no version, and the line under it does
		if version, _, _ := strings.Cut(strings.TrimSpace(rest), "\n"); strings.HasPrefix(version, "Version 2.0,") {
			return "Apache-2.0"
		}
	case "Attribution 4.0 International", "SPDX-License-Identifier: CC-BY-4.0":
		return "CC-BY-4.0"
	case "Attribution-ShareAlike 4.0 International", "SPDX-License-Identifier: CC-BY-SA-4.0":
		return "CC-BY-SA-4.0"
	case "Mozilla Public License Version 2.0", "Mozilla Public License, version 2.0", "SPDX-License-Identifier: MPL-2.0":
		return "MPL-2.0"
	case "BSD 3-Clause License", "SPDX-License-Identifier: BSD-3-Clause":
		return "BSD-3-Clause"
	}
	if programMitText(text) {
		return "MIT"
	}
	if line == "" || strings.IndexFunc(line, unicode.IsControl) >= 0 || !utf8.ValidString(line) {
		return "other"
	}
	return fmt.Sprintf("other: %s", line)
}

// The MIT licence's own words, from its grant to its end.
const programMitWords = `Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to
whom the Software is furnished to do so, subject to the following conditions: The above copyright notice and this
permission notice shall be included in all copies or substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS
IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR
ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.`

// Whether a licence file with another title, or none, is the MIT licence word for word: before the grant only a title
// and copyright lines, and after it nothing.
func programMitText(text string) bool {
	head, _, found := strings.Cut(text, "Permission is hereby granted")
	if !found {
		return false
	}
	for line := range strings.Lines(head) {
		switch line = strings.TrimSpace(line); {
		case line == "", line == "MIT", line == "The MIT License", line == "# MIT License", line == "All rights reserved.":
		case (strings.HasPrefix(line, "Copyright ") || strings.HasPrefix(line, "\u00a9")) && len(line) <= 200:
		default:
			return false
		}
	}
	return strings.Join(strings.Fields(text[len(head):]), " ") == strings.Join(strings.Fields(programMitWords), " ")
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
	if !strings.HasPrefix(text, "SPDX-License-Identifier: ") {
		// the licence's own text credits nobody, though some of its lines begin as a credit does
		text = ""
	}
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
