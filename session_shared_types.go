//go:build !ios_extension && !sidecar_http

package sidecar

import "strings"

// The most of the hooks' own state of a run that is read for a copy: what they write at most by default
// (SidecarIngestSettings.IngestStateByteCount).
const SharedSessionStateByteCount = 1024 * 1024

// Whether the caller is in the agents' container, whose paths aren't this device's.
func (self *DaemonHello) FromContainer() bool {
	return self.fromContainer
}

// The harness that the team reads of a shared session whose own has no name that the directory takes.
const SharedSessionHarnessOther = "other"

// The other makers' harnesses as people know them, by the name that each gives itself.
var sharedSessionHarnessNames = map[string]string{
	"agy": "Antigravity", "claude": "Claude Code", "codex": "Codex", "copilot": "Copilot CLI", "cursor": "Cursor", "gemini": "Gemini CLI",
	"grok": "Grok Build", "hermes": "Hermes", "opencode": "OpenCode", "qwen": "Qwen Code",
}

// Another maker's harness as people know it: one that isn't known here keeps the name it gave itself, and "" is for one
// without a name.
func SharedSessionHarnessName(harness string) string {
	first, _, _ := strings.Cut(strings.ToLower(harness), " ")
	if first == SharedSessionHarnessOther {
		return ""
	}
	if name := sharedSessionHarnessNames[first]; name != "" {
		return name
	}
	return harness
}

// Which session of another maker's harness calls this device (session_shared.go).
type SharedSession struct {
	// its run here. Unbound where no hook of its harness opened that one: then nothing but its calls is known of it
	RunId   Id
	Unbound bool
	// the folder it works in, "" where it isn't known. One in the agents' container has no folder that is read here
	Folder    string
	Contained bool
}

// The copy of another maker's session that is worked on for the team in its place, as this device keeps it.
type sharedSessionCopy struct {
	Version int `json:"version"`
	// the session's agent, its name and its harness, as the team reads them
	Of      Id     `json:"of"`
	Name    string `json:"name"`
	Harness string `json:"harness"`
	// the copy's agent, in this device's Harness
	Agent    Id    `json:"agent"`
	AtMillis int64 `json:"at_millis"`
	// the files it got, and those that were too large
	FileCount    int `json:"file_count"`
	LeftOutCount int `json:"left_out_count"`
}
