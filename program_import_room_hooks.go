//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The hooks an import's harness runs, and its trust of them (§43.9's table): sidecar's own, as `ur install` wrote them
// into the harness's files, and after them the pack's that are on. A harness that runs headless skips a hook it was not
// told to trust, sidecar's too, and an import without sidecar's hooks has no gate and no record. So the import's room
// places them last, once `ur install` has run:
//
//	claude   the managed settings, whose allowManagedHooksOnly turns off every other file's hooks, the user's own
//	         settings.json among them: ur's entries of that file are copied there, before the pack's
//	codex    the user's hooks.json, where ur's entries are, with the pack's after them; and one entry each under
//	         [hooks.state] in config.toml, by the hook's place and hash. A hook of any other hand there has none, so
//	         Codex skips it
package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode"
)

// Where the hooks of one import go.
type ProgramImportHookPlacing struct {
	Harness string
	// The harness user's home and the workspace, as the container names them.
	Home      string
	Workspace string
	// The pack's items that are on.
	Items []ProgramImportItem
	// A file of the approved pack.
	Pack func(name string) ([]byte, error)
	// The harness's files, named from its user's home, and programImportManagedFile for the administrator's. Read
	// answers nil for one that is not there.
	Read  func(name string) ([]byte, error)
	Write func(name string, data []byte) error
}

// Puts the hooks where the harness runs them from, sidecar's first. It fails where `ur install` left none.
func (self *ProgramImportHookPlacing) Place() error {
	switch self.Harness {
	case "claude":
		return self.placeClaude()
	case "codex":
		return self.placeCodex()
	}
	return fmt.Errorf("%w: nothing places the hooks of %s", ErrProgramImportInstallFailed, self.Harness)
}

// The hooks of one of the harness's files, and the whole of it to write back.
func (self *ProgramImportHookPlacing) read(name string) (document map[string]json.RawMessage, hooks map[string][]json.RawMessage, err error) {
	data, err := self.Read(name)
	if err != nil {
		return nil, nil, err
	}
	if data == nil || json.Unmarshal(data, &document) != nil || document == nil {
		return nil, nil, fmt.Errorf("%w: %s is missing or not readable whole", ErrProgramImportInstallFailed, name)
	}
	if raw := document["hooks"]; raw != nil && json.Unmarshal(raw, &hooks) != nil {
		return nil, nil, fmt.Errorf("%w: the hooks of %s are not readable whole", ErrProgramImportInstallFailed, name)
	}
	if hooks == nil {
		hooks = map[string][]json.RawMessage{}
	}
	return document, hooks, nil
}

// Writes document at name with hooks as its hooks.
func (self *ProgramImportHookPlacing) write(name string, document map[string]json.RawMessage, hooks map[string][]json.RawMessage) error {
	raw, err := json.Marshal(hooks)
	if err != nil {
		return err
	}
	document["hooks"] = raw
	data, err := json.Marshal(document)
	if err != nil {
		return err
	}
	return self.Write(name, data)
}

// Whether every hook of group is ur's own. The installer leaves its entries in groups of their own.
func importUrHookGroup(group json.RawMessage) bool {
	var entries struct {
		Hooks []struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if json.Unmarshal(group, &entries) != nil || len(entries.Hooks) == 0 {
		return false
	}
	for _, hook := range entries.Hooks {
		if !HarnessUrCommand(hook.Command) {
			return false
		}
	}
	return true
}

// Whatever else the user's settings.json holds, a setup's own hooks among it, stays off.
func (self *ProgramImportHookPlacing) placeClaude() error {
	_, installed, err := self.read(".claude/settings.json")
	if err != nil {
		return err
	}
	document, managed, err := self.read(programImportManagedFile)
	if err != nil {
		return err
	}
	placed := false
	for event, groups := range installed {
		own := []json.RawMessage{}
		for _, group := range groups {
			if importUrHookGroup(group) {
				own = append(own, group)
			}
		}
		if len(own) != 0 {
			placed, managed[event] = true, append(own, managed[event]...)
		}
	}
	if !placed {
		return fmt.Errorf("%w: ur install left no hook in Claude Code's settings", ErrProgramImportInstallFailed)
	}
	return self.write(programImportManagedFile, document, managed)
}

// Codex's hooks file with the pack's hooks after sidecar's, and in its config the hash each is trusted by.
func (self *ProgramImportHookPlacing) placeCodex() error {
	const hooksFile, configFile = ".codex/hooks.json", ".codex/config.toml"
	document, hooks, err := self.read(hooksFile)
	if err != nil {
		return err
	}
	trusted := map[string]string{}
	trust := func(event string, group int, raw json.RawMessage) {
		for hook, hash := range codexHookHashes(event, raw) {
			trusted[fmt.Sprintf("%s:%s:%d:%d", path.Join(self.Home, hooksFile), codexHookEvent(event), group, hook)] = hash
		}
	}
	for event, groups := range hooks {
		for index, group := range groups {
			if importUrHookGroup(group) {
				trust(event, index, group)
			}
		}
	}
	if len(trusted) == 0 {
		return fmt.Errorf("%w: ur install left no hook in Codex's hooks", ErrProgramImportInstallFailed)
	}
	for _, item := range self.Items {
		if item.Kind != "hooks" {
			continue
		}
		data, err := self.Pack(item.Path)
		if err != nil {
			return err
		}
		var file struct {
			Hooks map[string][]json.RawMessage `json:"hooks"`
		}
		if json.Unmarshal(data, &file) != nil {
			return ErrProgramImportTree
		}
		// a plugin's own copy of them has no trust, so each runs from here alone and is told its plugin's folder
		folder := importShellQuote(path.Join(self.Workspace, programImportPackFolder, item.Folder))
		for event, groups := range file.Hooks {
			for _, group := range groups {
				placed, err := importPackHook(group, func(hook map[string]any, command string) {
					hook["command"] = "export PLUGIN_ROOT=" + folder + " CLAUDE_PLUGIN_ROOT=" + folder + "; " + command
				})
				if err != nil {
					return err
				}
				if placed == nil {
					continue
				}
				trust(event, len(hooks[event]), placed)
				hooks[event] = append(hooks[event], placed)
			}
		}
	}
	config, err := self.Read(configFile)
	if err != nil {
		return err
	}
	text := strings.Builder{}
	text.Write(config)
	if len(config) != 0 && config[len(config)-1] != '\n' {
		text.WriteByte('\n')
	}
	for _, key := range slices.Sorted(maps.Keys(trusted)) {
		fmt.Fprintf(&text, "\n[hooks.state.%s]\ntrusted_hash = %q\n", programImportTomlString(key), trusted[key])
	}
	if err := self.write(hooksFile, document, hooks); err != nil {
		return err
	}
	return self.Write(configFile, []byte(text.String()))
}

// The label Codex's keys and hashes name an event by: PreToolUse is pre_tool_use.
func codexHookEvent(event string) string {
	label := strings.Builder{}
	for index, r := range event {
		if unicode.IsUpper(r) && index != 0 {
			label.WriteByte('_')
		}
		label.WriteRune(unicode.ToLower(r))
	}
	return label.String()
}

// What Codex hashes of one hook, with its own defaults filled in.
type codexHookIdentity struct {
	Event   string              `json:"event_name"`
	Matcher *string             `json:"matcher,omitempty"`
	Hooks   []*codexHookHandler `json:"hooks"`
}

// One handler as Codex hashes it, its fields in Codex's order.
type codexHookHandler struct {
	Type                   string  `json:"type"`
	Command                string  `json:"command"`
	Timeout                *uint64 `json:"timeout"`
	Async                  bool    `json:"async"`
	StatusMessage          *string `json:"statusMessage,omitempty"`
	AdditionalContextLimit *uint64 `json:"additionalContextLimit,omitempty"`
	OnFailure              *string `json:"onFailure,omitempty"`
}

// The hashes by which Codex's user trusts the hooks of group, by their place in it, as Codex 0.179.0 computes them (its
// app server's hooks/list): SHA-256 of the canonical JSON of the event, the matcher where the event has one, and the
// hook, its timeout in the bounds Codex holds it to. A hook that is no command has none here, so it stays off.
func codexHookHashes(event string, group json.RawMessage) map[int]string {
	var listed struct {
		Matcher *string           `json:"matcher"`
		Hooks   []json.RawMessage `json:"hooks"`
	}
	if json.Unmarshal(group, &listed) != nil {
		return nil
	}
	hashes := map[int]string{}
	least, most, unset := uint64(1), ^uint64(0), uint64(600)
	switch event {
	case "SessionEnd", "Interrupt":
		most, unset = 3, 1
	}
	switch event {
	case "UserPromptSubmit", "Stop", "Interrupt", "PreModelRequest", "PostModelRequest":
		// Codex reads no matcher on these
		listed.Matcher = nil
	}
	for index, raw := range listed.Hooks {
		handler := &codexHookHandler{}
		if json.Unmarshal(raw, handler) != nil || handler.Type != "command" {
			continue
		}
		timeout := unset
		if handler.Timeout != nil {
			timeout = min(max(*handler.Timeout, least), most)
		}
		handler.Timeout = &timeout
		identity, err := json.Marshal(&codexHookIdentity{Event: codexHookEvent(event), Matcher: listed.Matcher, Hooks: []*codexHookHandler{handler}})
		if err == nil {
			identity, err = CanonicalJson(identity)
		}
		if err != nil {
			continue
		}
		digest := sha256.Sum256(identity)
		hashes[index] = "sha256:" + hex.EncodeToString(digest[:])
	}
	return hashes
}
