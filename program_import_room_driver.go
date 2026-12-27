//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The one harness agent of an import's room (§43.11), as the room starts and watches it. The room starts it once the
// import is installed and sealed, or restored and found to match its seal; the driver runs the harness headless in the
// container, renders its events as the enclave's Harness's own and answers its permission prompts by asking the person.
package sidecar

import (
	"context"
)

// Runs an import's harness. The enclave's daemon has one, or none in a release that cannot run an import.
type ProgramImportDriver interface {
	// Registers the import's agent, idle until the person's first message. The context ends with the room.
	StartImport(ctx context.Context, start *ProgramImportDriverStart) (ProgramImportDriven, error)
}

// What the room gives the driver. Nothing here is a secret: the harness finds its hour-long gateway token at the
// container's own loopback, as `ur install <harness> --gateway` configured it.
type ProgramImportDriverStart struct {
	// The import's name, which its agent has too, its harness ("claude" or "codex") and its gateway model.
	Name    string
	Harness string
	Model   string
	// Where the harness runs, as which user, and that user's home and workspace.
	Container   HarnessContainer
	User        string
	Home        string
	Workspace   string
	Environment map[string]string
	// Asks the import's owner whether a turn, or a paid operation, may start now: the import's month and its unchanged
	// install. The driver asks before each one, and starts none without a nil answer.
	Check func(ctx context.Context) error
}

// A started import's agent.
type ProgramImportDriven interface {
	// The agent as the Harness lists it: its id, its run, its model and whether it is idle.
	Agent() HarnessManageAgent
	// The pack's commands, each with its one line.
	Commands() map[string]string
	// Whether one of its person's devices has its session open now, which keeps it from an idle stop (§43.7).
	Attached() bool
	// Closes when the harness is gone for good.
	Done() <-chan struct{}
	Close()
}

// What an import's agent is started from, kept by the owner beside the snapshot and named again at each start.
type programImportRoomStart struct {
	Name        string            `json:"name"`
	Harness     string            `json:"harness"`
	Model       string            `json:"model"`
	Workspace   string            `json:"workspace"`
	Environment map[string]string `json:"environment,omitempty"`
}

// Whether every field names something a room can start.
func (self *programImportRoomStart) valid() bool {
	return self != nil && isDnsLowerLdhLabel(self.Name) && (self.Harness == "claude" || self.Harness == "codex") && self.Model != "" && self.Workspace == programImportWorkspace
}
