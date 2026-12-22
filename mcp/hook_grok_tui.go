//go:build !js && !ios && !android && !sdk_mobile_bind

// Grok Build's TUI runs the hooks of its own ~/.grok/hooks/ur.json and beside them those it loads from Claude Code's and
// Cursor's files (DESIGN-COMPUTE §38.6), so one event of its session would reach the daemon up to three times, once as
// Claude Code's. The command in its own file carries --tui, and while that file runs it the daemon takes the events of a
// TUI's process from it alone: the others are acked and dropped, so a TUI session is one run, grok's (D-INST-19). A file
// removed or edited since the install runs nothing, so then every event is taken as it comes and none is lost.

package mcp

import (
	"encoding/json"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// What the hook command of the TUI's own file adds to ur hook grok.
const GrokHookTuiFlag = "--tui"

// The TUI's program. The Agents Window and the legacy CLI run under other names.
const grokTuiProgram = "grok"

// Whether the TUI runs its own entries: the instance's install of grok wrote them, and the file still holds them now. A
// seal or a file that does not read holds none, so every event is then taken as it comes.
func GrokTuiInstalled(stateDirectory string, ingest *sidecar.SidecarIngestSettings) bool {
	seal, err := readHarnessSeal(filepath.Join(stateDirectory, harnessSealDirectoryName, grokHookHarness+".json"), ingest.HarnessConfigByteCount)
	if err != nil || seal.Locations.GrokDirectory == "" {
		return false
	}
	content, _, exists, err := harnessReadFile(seal.Locations.grokTuiHooksPath(), ingest)
	return err == nil && exists && grokTuiHooksRun(content)
}

// Whether the TUI's hooks file runs ur's hook as the TUI's own at every event ur hooks: one left out would be taken from
// nowhere.
func grokTuiHooksRun(content []byte) bool {
	file := struct {
		Hooks map[string][]grokHookEntry `json:"hooks"`
	}{}
	if json.Unmarshal(content, &file) != nil {
		return false
	}
	return !slices.ContainsFunc(grokHookEvents, func(event harnessHookEvent) bool {
		return !slices.ContainsFunc(file.Hooks[event.name], func(entry grokHookEntry) bool {
			return harnessUrishCommand(entry.Command) && slices.Contains(harnessShellWords(entry.Command), GrokHookTuiFlag)
		})
	})
}

// Sets how the daemon learns whether the TUI's own entries are installed. Nil is never.
func (self *McpServer) SetGrokTuiInstalled(installed func() bool) {
	self.hooks.stateLock.Lock()
	defer self.hooks.stateLock.Unlock()
	self.hooks.grokTuiInstalled = installed
}

// Whether an event is one the TUI also gives its own entries, come through another harness's.
func (self *McpServer) grokTuiRepeats(caller mcpCallerProcess, params *HookEventParams) bool {
	if params.Tui || caller.program != grokTuiProgram {
		return false
	}
	installed := func() func() bool {
		self.hooks.stateLock.Lock()
		defer self.hooks.stateLock.Unlock()
		return self.hooks.grokTuiInstalled
	}()
	return installed != nil && installed()
}

// A process name as its program: no folder, no .exe, in small letters.
func hookProgramName(name string) string {
	return strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(name, `\`, "/"))), ".exe")
}
