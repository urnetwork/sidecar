//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Grok Build's TUI runs the hooks of its own ~/.grok/hooks/ur.json and beside them those it loads from Claude Code's and
// Cursor's files (DESIGN-COMPUTE §38.6), so one event of its session would reach the daemon up to three times, once as
// Claude Code's. The command in its own file carries --tui, and while that file runs it the daemon takes the events of a
// TUI's process from it alone: the others are acked and dropped, so a TUI session is one run, grok's (D-INST-19). A file
// removed or edited since the install runs nothing, and a TUI with another GROK_HOME than the install's does not read it,
// so then every event is taken as it comes and none is lost.

package mcp

import (
	"encoding/json"
	"os"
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

// Whether a TUI whose folder is grokDirectory runs its own entries: the instance's install of grok wrote them there, and
// the file still holds them now. A seal or a file that does not read holds none, so every event is then taken as it
// comes.
func GrokTuiInstalled(stateDirectory string, grokDirectory string, ingest *sidecar.SidecarIngestSettings) bool {
	seal, err := readHarnessSeal(filepath.Join(stateDirectory, harnessSealDirectoryName, grokHookHarness+".json"), ingest.HarnessConfigByteCount)
	if err != nil || seal.Locations.GrokDirectory == "" || !grokSameDirectory(seal.Locations.GrokDirectory, grokDirectory) {
		return false
	}
	content, _, exists, err := harnessReadFile(seal.Locations.grokTuiHooksPath(), ingest)
	return err == nil && exists && grokTuiHooksRun(content)
}

// Whether two names are one folder, whatever links or letter case they are written with. One that does not read is none.
func grokSameDirectory(a string, b string) bool {
	aInfo, err := os.Stat(a)
	if err != nil {
		return false
	}
	bInfo, err := os.Stat(b)
	return err == nil && os.SameFile(aInfo, bInfo)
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

// Sets how the daemon learns whether the TUI's own entries are installed where a TUI with grokHome as its GROK_HOME, ""
// for none, reads them. Nil is never.
func (self *McpServer) SetGrokTuiInstalled(installed func(grokHome string) bool) {
	self.hooks.stateLock.Lock()
	defer self.hooks.stateLock.Unlock()
	self.hooks.grokTuiInstalled = installed
}

// Whether an event is one the TUI also gives its own entries, come through another harness's.
func (self *McpServer) grokTuiRepeats(caller mcpCallerProcess, params *HookEventParams) bool {
	if params.Tui || caller.program != grokTuiProgram {
		return false
	}
	installed := func() func(grokHome string) bool {
		self.hooks.stateLock.Lock()
		defer self.hooks.stateLock.Unlock()
		return self.hooks.grokTuiInstalled
	}()
	return installed != nil && installed(params.GrokHome)
}

// A process name as its program: no folder, no .exe, in small letters.
func hookProgramName(name string) string {
	return strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(name, `\`, "/"))), ".exe")
}
