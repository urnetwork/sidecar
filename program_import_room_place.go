//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// How an installed pack's items reach its harness (§43.6's table), in the container and as the harness's own user. A
// plugin goes in through the harness's own installer, from a copy of the pack without the items that are off; whatever
// is on outside one is placed as the person's own would be: a skill as one copy in ~/.agents/skills, a server in the
// harness's list, a command as a command or, for Codex, as a skill. Hooks are the trust's (43.9), and a script stays in
// the pack.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// Where the copy a harness's installer reads stays, since the harness keeps the marketplace's address.
const programImportPlacedFolder = programImportHomeFolder + "/.local/share/ur-import"

// The marketplace a plugin with none of its own is installed from.
const programImportMarketplace = "ur-import"

// One placement.
type programImportPlacing struct {
	files   *programImportRoomFiles
	request *ProgramImportInstall
	harness string
	pack    string
	// Runs one of the harness's own commands as the harness's user.
	run func(ctx context.Context, argv ...string) error
}

// Places every item that is on, and nothing else of the pack.
func (self *programImportPlacing) place(ctx context.Context) error {
	plugins := []ProgramImportItem{}
	for _, item := range self.request.Items {
		if item.Kind == "plugin" {
			plugins = append(plugins, item)
		}
	}
	if err := self.placePlugins(ctx, plugins); err != nil {
		return err
	}
	for _, item := range self.request.Items {
		if item.Kind == "plugin" || slices.ContainsFunc(plugins, func(plugin ProgramImportItem) bool { return programImportPluginBrings(plugin, item) }) {
			continue
		}
		if err := self.placeItem(ctx, item); err != nil {
			return err
		}
	}
	return nil
}

// Whether a plugin that is on brings item too, all but what its copy left out: what lies in its own folder, and each
// skill of its skills folder. A skill elsewhere under it, such as the pack's own .claude/skills, no harness loads as the
// plugin's.
func programImportPluginBrings(plugin, item ProgramImportItem) bool {
	return item.Folder == plugin.Folder || item.Kind == "skill" && path.Dir(item.Folder) == path.Join(plugin.Folder, "skills")
}

// Copies the pack without what is off and has the harness install each plugin from the copy.
func (self *programImportPlacing) placePlugins(ctx context.Context, plugins []ProgramImportItem) error {
	if len(plugins) == 0 {
		return nil
	}
	placed := path.Join(programImportPlacedFolder, programImportPackFolder)
	if err := self.files.copy(ctx, self.pack, placed); err != nil {
		return err
	}
	for _, item := range self.request.Off {
		if err := self.leaveOut(placed, item); err != nil {
			return err
		}
	}
	market := "/" + placed
	installs := []string{}
	for _, plugin := range plugins {
		if strings.Contains(plugin.Name, "@") {
			installs = append(installs, plugin.Name)
			continue
		}
		// one plugin with no marketplace gets one of its own, beside the copy
		listing, err := json.Marshal(map[string]any{
			"name": programImportMarketplace, "owner": map[string]string{"name": programImportMarketplace},
			"plugins": []map[string]string{{"name": plugin.Name, "source": "./" + programImportPackFolder}},
		})
		if err != nil {
			return err
		}
		folder := ".claude-plugin/marketplace.json"
		if self.harness == "codex" {
			folder = ".agents/plugins/marketplace.json"
		}
		if err := self.files.write(path.Join(programImportPlacedFolder, folder), listing, 0o644, true); err != nil {
			return err
		}
		market = "/" + programImportPlacedFolder
		installs = append(installs, plugin.Name+"@"+programImportMarketplace)
	}
	if err := self.run(ctx, self.harness, "plugin", "marketplace", "add", market); err != nil {
		return err
	}
	for _, name := range installs {
		argv := []string{self.harness, "plugin", "install", "--scope", "user", name}
		if self.harness == "codex" {
			argv = []string{self.harness, "plugin", "add", name}
		}
		if err := self.run(ctx, argv...); err != nil {
			return err
		}
	}
	return nil
}

// Takes an item that is off out of the copy a plugin is installed from.
func (self *programImportPlacing) leaveOut(placed string, item ProgramImportItem) error {
	switch item.Kind {
	case "plugin", "setup":
		// not installed, or not run: its files alone do nothing
		return nil
	case "skill":
		if folder := path.Dir(item.Path); folder != "." {
			return self.files.root.RemoveAll(path.Join(placed, folder))
		}
	case "server":
		return self.editServers(path.Join(placed, strings.TrimSuffix(item.Path, ":"+item.Name)), func(servers map[string]json.RawMessage) {
			delete(servers, item.Name)
		})
	}
	if !fs.ValidPath(item.Path) {
		return ErrProgramImportTree
	}
	if err := self.files.root.Remove(path.Join(placed, item.Path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Places one item that no plugin brings.
func (self *programImportPlacing) placeItem(ctx context.Context, item ProgramImportItem) error {
	claude := path.Join(programImportHomeFolder, ".claude")
	switch item.Kind {
	case "skill":
		return self.placeSkill(ctx, item)
	case "server":
		return self.placeServer(item)
	case "hooks":
		// placeHooks, once sidecar's own are there
		return nil
	case "bin":
		return nil
	case "commands", "argument command", "agents", "output-styles":
		data, err := self.packFile(item.Path)
		if err != nil {
			return err
		}
		if self.harness == "codex" {
			if item.Kind != "commands" {
				return ErrProgramImportInstallFailed
			}
			name := strings.TrimSuffix(item.Name, path.Ext(item.Name))
			return self.files.write(path.Join(programImportHomeFolder, ".agents/skills", name, "SKILL.md"), programImportCommandSkill(name, data), 0o644, true)
		}
		folder := map[string]string{"commands": "commands", "argument command": "commands", "agents": "agents", "output-styles": "output-styles"}[item.Kind]
		return self.files.write(path.Join(claude, folder, item.Name), data, 0o644, true)
	case "context":
		data, err := self.packFile(item.Path)
		if err != nil {
			return err
		}
		name := "AGENTS.md"
		if self.harness == "claude" {
			name = "CLAUDE.md"
		}
		return self.files.write(path.Join(strings.TrimPrefix(self.request.Workspace, "/"), name), data, 0o644, true)
	}
	return fmt.Errorf("%w: nothing places a %s", ErrProgramImportInstallFailed, item.Kind)
}

// One copy, which Codex reads where it is and Claude Code through a link.
func (self *programImportPlacing) placeSkill(ctx context.Context, item ProgramImportItem) error {
	if !importSkillName(item.Name) {
		return ErrProgramImportTree
	}
	target := path.Join(programImportHomeFolder, ".agents/skills", item.Name)
	if err := self.files.copy(ctx, path.Join(self.pack, path.Dir(item.Path)), target); err != nil {
		return err
	}
	if self.harness != "claude" {
		return nil
	}
	skills := path.Join(programImportHomeFolder, ".claude/skills")
	if err := self.files.folder(skills, true); err != nil {
		return err
	}
	link := path.Join(skills, item.Name)
	if err := self.files.root.Symlink(path.Join("../../.agents/skills", item.Name), link); err != nil {
		return err
	}
	return self.files.own(link, true)
}

// A file of the sealed pack, which must be there.
func (self *programImportPlacing) packFile(name string) ([]byte, error) {
	data, err := self.files.read(path.Join(self.pack, name), self.files.settings.TrustFileMaxByteCount)
	if err == nil && data == nil {
		err = ErrProgramImportTree
	}
	return data, err
}

// Changes the servers of a file that lists them as Claude Code's does.
func (self *programImportPlacing) editServers(name string, edit func(servers map[string]json.RawMessage)) error {
	data, err := self.files.read(name, self.files.settings.StateFileMaxByteCount)
	if err != nil {
		return err
	}
	document, servers := map[string]json.RawMessage{}, map[string]json.RawMessage{}
	if data != nil && json.Unmarshal(data, &document) != nil {
		return ErrProgramImportTree
	}
	if listed := document["mcpServers"]; listed != nil && json.Unmarshal(listed, &servers) != nil {
		return ErrProgramImportTree
	}
	edit(servers)
	if document["mcpServers"], err = json.Marshal(servers); err != nil {
		return err
	}
	if data, err = json.Marshal(document); err != nil {
		return err
	}
	return self.files.write(name, data, 0o600, true)
}

// Adds a server to the harness's own list, started from the pack in the container.
func (self *programImportPlacing) placeServer(item ProgramImportItem) error {
	if importOwnServer(item.Name) {
		return ErrProgramImportTree
	}
	data, err := self.packFile(strings.TrimSuffix(item.Path, ":"+item.Name))
	if err != nil {
		return err
	}
	var listed struct {
		Servers map[string]json.RawMessage `json:"mcpServers"`
	}
	if json.Unmarshal(data, &listed) != nil || listed.Servers[item.Name] == nil {
		return ErrProgramImportTree
	}
	folder, err := json.Marshal("/" + path.Join(self.pack, item.Folder))
	if err != nil {
		return err
	}
	definition := listed.Servers[item.Name]
	for _, name := range []string{"${CLAUDE_PLUGIN_ROOT}", "${PLUGIN_ROOT}"} {
		definition = bytes.ReplaceAll(definition, []byte(name), folder[1:len(folder)-1])
	}
	if self.harness == "claude" {
		return self.editServers(path.Join(programImportHomeFolder, programImportClaudeState), func(servers map[string]json.RawMessage) {
			servers[item.Name] = definition
		})
	}
	table, err := programImportCodexServer(item.Name, definition)
	if err != nil {
		return err
	}
	name := path.Join(programImportHomeFolder, ".codex/config.toml")
	config, err := self.files.read(name, self.files.settings.TrustFileMaxByteCount)
	if err != nil {
		return err
	}
	return self.files.write(name, append(config, table...), 0o600, true)
}

// A server's table in Codex's config. A header is a value the review showed, as an address or a variable's name is.
func programImportCodexServer(name string, definition json.RawMessage) ([]byte, error) {
	var server struct {
		Command string            `json:"command"`
		Args    []string          `json:"args"`
		Cwd     string            `json:"cwd"`
		Url     string            `json:"url"`
		Env     map[string]string `json:"env"`
		Headers map[string]string `json:"headers"`
	}
	if json.Unmarshal(definition, &server) != nil || (server.Command == "") == (server.Url == "") {
		return nil, ErrProgramImportTree
	}
	table := &strings.Builder{}
	fmt.Fprintf(table, "\n[mcp_servers.%s]\n", programImportTomlString(name))
	for _, field := range []struct{ key, value string }{{key: "command", value: server.Command}, {key: "cwd", value: server.Cwd}, {key: "url", value: server.Url}} {
		if field.value != "" {
			fmt.Fprintf(table, "%s = %s\n", field.key, programImportTomlString(field.value))
		}
	}
	if len(server.Args) != 0 {
		args := []string{}
		for _, arg := range server.Args {
			args = append(args, programImportTomlString(arg))
		}
		fmt.Fprintf(table, "args = [%s]\n", strings.Join(args, ", "))
	}
	for _, field := range []struct {
		key    string
		values map[string]string
	}{{key: "env", values: server.Env}, {key: "http_headers", values: server.Headers}} {
		if len(field.values) == 0 {
			continue
		}
		pairs := []string{}
		for key, value := range field.values {
			pairs = append(pairs, programImportTomlString(key)+" = "+programImportTomlString(value))
		}
		slices.Sort(pairs)
		fmt.Fprintf(table, "%s = { %s }\n", field.key, strings.Join(pairs, ", "))
	}
	return []byte(table.String()), nil
}

// A TOML basic string, whose escapes are JSON's but for the ones JSON writes for a browser.
func programImportTomlString(value string) string {
	out := &bytes.Buffer{}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return `""`
	}
	return strings.ReplaceAll(strings.TrimSuffix(out.String(), "\n"), "\x7f", `\u007F`)
}

// Places the hooks, which `ur install` must have run before.
func (self *programImportPlacing) placeHooks() error {
	target := func(name string) string {
		if name == programImportManagedFile {
			return path.Join(programImportManagedFolder, name)
		}
		return path.Join(programImportHomeFolder, name)
	}
	placing := &ProgramImportHookPlacing{
		Harness: self.harness, Home: "/" + programImportHomeFolder, Workspace: self.request.Workspace, Items: self.request.Items, Pack: self.packFile,
		Read: func(name string) ([]byte, error) {
			return self.files.read(target(name), self.files.settings.TrustFileMaxByteCount)
		},
		Write: func(name string, data []byte) error {
			if name == programImportManagedFile {
				// the administrator's file, which the harness's user reads and cannot change
				return self.files.write(target(name), data, 0o644, false)
			}
			return self.files.write(target(name), data, 0o600, true)
		},
	}
	return placing.Place()
}

// A command file as the skill Codex imports it as: its own front matter's line, or its first, says what it is for.
func programImportCommandSkill(name string, data []byte) []byte {
	body, description := string(data), ""
	if front, rest, ok := strings.Cut(strings.TrimPrefix(body, "---\n"), "\n---"); ok && strings.HasPrefix(body, "---\n") {
		for _, line := range strings.Split(front, "\n") {
			if value, ok := strings.CutPrefix(line, "description:"); ok {
				description = strings.Trim(strings.TrimSpace(value), `"'`)
			}
		}
		body = strings.TrimPrefix(rest, "\n")
	}
	if description == "" {
		description, _, _ = strings.Cut(strings.TrimLeft(strings.TrimSpace(body), "# "), "\n")
	}
	return []byte("---\nname: " + name + "\ndescription: " + programImportTomlString(description) + "\n---\n\n" + body)
}
