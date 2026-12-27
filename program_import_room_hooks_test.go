//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Sidecar's own hooks in an import's harness settings (program_import_room_hooks.go).

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The files of an import's harness in memory, as `ur install` left them.
func testImportHookPlacing(harness string, files map[string]string, pack string) *ProgramImportHookPlacing {
	return &ProgramImportHookPlacing{
		Harness: harness, Home: "/home/agent", Workspace: "/work",
		Items: []ProgramImportItem{{Path: "tools/hooks/hooks.json", Name: "hooks", Kind: "hooks", Folder: "tools", Enabled: true}},
		Pack: func(name string) ([]byte, error) {
			if name != "tools/hooks/hooks.json" {
				return nil, ErrProgramImportTree
			}
			return []byte(pack), nil
		},
		Read: func(name string) ([]byte, error) {
			if text, ok := files[name]; ok {
				return []byte(text), nil
			}
			return nil, nil
		},
		Write: func(name string, data []byte) error {
			files[name] = string(data)
			return nil
		},
	}
}

// Each command under event, with its group's matcher and what else decides how it runs.
func testImportHooks(t *testing.T, text string, event string) []string {
	t.Helper()
	var file struct {
		Hooks map[string][]struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Command   string `json:"command"`
				Timeout   int    `json:"timeout"`
				OnFailure string `json:"onFailure"`
			} `json:"hooks"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal([]byte(text), &file); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	commands := []string{}
	for _, group := range file.Hooks[event] {
		for _, hook := range group.Hooks {
			line := group.Matcher + "|" + hook.Command + "|" + hook.OnFailure
			if hook.Timeout != 0 {
				line += "|timed"
			}
			commands = append(commands, line)
		}
	}
	return commands
}

// Claude Code runs an import's managed hooks alone, so sidecar's are there too: each once, before the pack's, required
// where `ur install` made them so. What a setup left in the user's own settings stays off, whatever it says there.
func TestProgramImportManagedSettingsHoldSidecarsHooks(t *testing.T) {
	const pack = `{"disableAllHooks":true,"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"bin/before"},` +
		`{"type":"command","command":"/usr/local/bin/ur hook claude"}]},{"hooks":[{"type":"command","command":"ur","args":["hook","claude"]}]}],` +
		`"Stop":[{"hooks":[{"type":"command","command":"bin/stop"}]}]}}`
	checkout := &importCheckout{tree: importTree{"tools/hooks/hooks.json": {data: []byte(pack)}}}
	items := []ProgramImportItem{{Path: "tools/hooks/hooks.json", Name: "hooks", Kind: "hooks", Folder: "tools", Enabled: true}}
	trust, err := checkout.trust("claude", &ProgramImportInstall{Workspace: "/work", Items: items})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		programImportManagedFile: trust[programImportManagedFile],
		".claude/settings.json": `{"disableAllHooks":true,"hooks":{` +
			`"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"setup-left"}]},` +
			`{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/ur hook claude --required","onFailure":"block"}]}],` +
			`"PermissionRequest":[{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/ur hook claude --required","timeout":120,"onFailure":"block"}]}],` +
			`"Notification":[{"hooks":[{"type":"command","command":"setup-left"}]}]}}`,
	}
	settings := files[".claude/settings.json"]
	if err := testImportHookPlacing("claude", files, pack).Place(); err != nil {
		t.Fatal(err)
	}
	managed := files[programImportManagedFile]
	for event, want := range map[string][]string{
		"PreToolUse":        {"*|/usr/local/bin/ur hook claude --required|block", `Bash|export CLAUDE_PLUGIN_ROOT="$CLAUDE_PROJECT_DIR"/'pack/tools'; bin/before|`},
		"PermissionRequest": {"*|/usr/local/bin/ur hook claude --required|block|timed"},
		"Stop":              {`|export CLAUDE_PLUGIN_ROOT="$CLAUDE_PROJECT_DIR"/'pack/tools'; bin/stop|`},
		"Notification":      {},
	} {
		if got := testImportHooks(t, managed, event); !slices.Equal(got, want) {
			t.Errorf("%s runs %q, want %q", event, got, want)
		}
	}
	if !strings.Contains(managed, `"allowManagedHooksOnly":true`) || strings.Contains(managed, "disableAllHooks") || files[".claude/settings.json"] != settings {
		t.Errorf("the managed settings are %s", managed)
	}

	// an install that left no hook of sidecar's is no import
	files[".claude/settings.json"] = `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"setup-left"}]}]}}`
	for _, settings := range []string{files[".claude/settings.json"], `{}`, `{"hooks":[]}`, `// a note
{}`} {
		files[".claude/settings.json"] = settings
		if err := testImportHookPlacing("claude", files, pack).Place(); !errors.Is(err, ErrProgramImportInstallFailed) {
			t.Errorf("an import with the settings %s was installed: %v", settings, err)
		}
	}
}

// Codex skips each hook its user did not trust by its place and hash, sidecar's as well as a pack's. The hashes are the
// ones Codex 0.179.0 answers for the same hooks.
func TestProgramImportCodexTrustsSidecarsHooks(t *testing.T) {
	for _, test := range []struct{ event, group, hash string }{
		{event: "PreToolUse", group: `{"matcher":"Bash","hooks":[{"type":"command","command":"bin/before"}]}`, hash: "f7b1505b92671961150e77974aff297b3b324568df5f9bc8a3812f8ba8931389"},
		{event: "PreToolUse", group: `{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/ur hook codex"}]}`, hash: "9a2580a63e48281301f5fc4d0688a759c0ba0db05cfda18fa349c3c04263af40"},
		{event: "PermissionRequest", group: `{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/ur hook codex","timeout":120}]}`, hash: "26b4c8dc9b2b673ce2927504a0e8b195481a29a0aa733b7c4f5873d63c00df1c"},
		{event: "SessionStart", group: `{"hooks":[{"type":"command","command":"/usr/local/bin/ur hook codex"}]}`, hash: "7c1e4950c16684964caf67580c5d2c5f6c80c0798ed7e5b9267aedfe387e5037"},
		{event: "SessionEnd", group: `{"hooks":[{"type":"command","command":"/usr/local/bin/ur hook codex"}]}`, hash: "ba654d42278b96ccddfd6b74139e2f18134871adcf334c06cbc5826b565ba59d"},
	} {
		if hashes := codexHookHashes(test.event, json.RawMessage(test.group)); len(hashes) != 1 || hashes[0] != "sha256:"+test.hash {
			t.Errorf("%s %s has the hashes %v", test.event, test.group, hashes)
		}
	}

	const pack = `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"prompt","prompt":"no"},{"type":"command","command":"bin/before"}]},` +
		`{"hooks":[{"type":"command","command":"ur hook codex"}]}]}}`
	files := map[string]string{
		".codex/config.toml": "[hooks.state]\n",
		".codex/hooks.json": `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"setup-left"}]},` +
			`{"matcher":"*","hooks":[{"type":"command","command":"/usr/local/bin/ur hook codex"}]}],` +
			`"SessionEnd":[{"hooks":[{"type":"command","command":"/usr/local/bin/ur hook codex"}]}]}}`,
	}
	if err := testImportHookPlacing("codex", files, pack).Place(); err != nil {
		t.Fatal(err)
	}
	const placed = `export PLUGIN_ROOT='/work/pack/tools' CLAUDE_PLUGIN_ROOT='/work/pack/tools'; bin/before`
	if got := testImportHooks(t, files[".codex/hooks.json"], "PreToolUse"); !slices.Equal(got, []string{"*|setup-left|", "*|/usr/local/bin/ur hook codex|", "Bash||", "Bash|" + placed + "|"}) {
		t.Errorf("Codex's hooks are %q", got)
	}
	own := codexHookHashes("PreToolUse", json.RawMessage(`{"matcher":"Bash","hooks":[{"type":"command","command":"`+placed+`"}]}`))[0]
	want := "[hooks.state]\n"
	for _, entry := range [][2]string{
		{"pre_tool_use:1:0", "sha256:9a2580a63e48281301f5fc4d0688a759c0ba0db05cfda18fa349c3c04263af40"},
		{"pre_tool_use:2:1", own},
		{"session_end:0:0", "sha256:ba654d42278b96ccddfd6b74139e2f18134871adcf334c06cbc5826b565ba59d"},
	} {
		want += "\n[hooks.state.\"/home/agent/.codex/hooks.json:" + entry[0] + "\"]\ntrusted_hash = \"" + entry[1] + "\"\n"
	}
	if files[".codex/config.toml"] != want {
		t.Errorf("Codex trusts\n%s\nwant\n%s", files[".codex/config.toml"], want)
	}

	files[".codex/hooks.json"] = `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"setup-left"}]}]}}`
	if err := testImportHookPlacing("codex", files, pack).Place(); !errors.Is(err, ErrProgramImportInstallFailed) {
		t.Errorf("an import with no hook of sidecar's was installed: %v", err)
	}
}
