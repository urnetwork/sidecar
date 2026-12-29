//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// What the copy of another maker's session needs of its hooks and of its MCP session (the root's session_shared.go): which
// run the agent's session has, the folder it works in, and what was said, from the harness's own record of it.
//
//	run       the one its hooks opened, whose file says what it read. A session with none has its placeholder
//	          (hook_bind.go), of which nothing but its calls is known
//	folder    where its hooks said that it works, as its run's file has it, else where the harness ran ur, as ur read it.
//	          None for one in the agents' container: its paths aren't this device's
//	record    the file that its hooks named (ingest_transcript.go), its newest whole lines. A web_search result in it is
//	          replaced by its stub line, as in the run's own record (DESIGN-COMPUTE 24.9)

package mcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"

	"github.com/urnetwork/sidecar"
)

func init() {
	sidecar.RegisterSharedSessionReader(readSharedSession)
}

// Which session calls, for its person's later act of showing it.
func (self *McpCall) sharedSession() *sidecar.SharedSession {
	if self.Session == nil || self.RunId == (sidecar.Id{}) {
		return nil
	}
	hello := self.Session.Hello()
	binding := self.Session.bindingFor(self.NetworkId)
	self.Session.stateLock.Lock()
	defer self.Session.stateLock.Unlock()
	return &sidecar.SharedSession{RunId: self.RunId, Unbound: !binding.bound, Folder: hello.Cwd, Contained: hello.FromContainer()}
}

// Notes which run the session of a hook's agent has. It fails nothing: a session that isn't noted can't be shown.
func noteHookSession(network McpNetwork, hello *sidecar.DaemonHello, agent string, runId sidecar.Id) {
	agentsNetwork, ok := network.(mcpAgentsNetwork)
	if !ok || runId == (sidecar.Id{}) {
		return
	}
	tools, err := agentsNetwork.AgentsTools()
	if err != nil || tools == nil {
		return
	}
	tools.NoteSession(agent, &sidecar.SharedSession{RunId: runId, Contained: hello != nil && hello.FromContainer()})
}

// The newest whole lines, at most byteCount, of what the harness wrote of run's session; nil where no hook named a file or
// it is gone.
func readSharedSession(ctx context.Context, core *sidecar.Sidecar, run *sidecar.RunFile, byteCount int64) ([]byte, error) {
	store, err := core.LocalStore().Directory(ingestDirectoryName, ingestClass)
	if err != nil {
		return nil, err
	}
	return readSharedSessionOf(ctx, store, core.SessionServedHashes, run.RunId, byteCount)
}

func readSharedSessionOf(ctx context.Context, store sidecar.SidecarStore, servedOf func() (*sidecar.SessionServedHashes, error), runId sidecar.Id, byteCount int64) ([]byte, error) {
	state := &ingestRunState{}
	found, err := readRestoreJson(store, runId.String(), state, sidecar.SharedSessionStateByteCount)
	if err != nil {
		return nil, err
	}
	if !found || state.TranscriptPath == "" {
		return nil, nil
	}
	content, err := readSharedSessionTail(state.TranscriptPath, byteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	served, err := servedOf()
	if err != nil {
		return nil, err
	}
	stubber := sidecar.NewSessionStubber(served, runId)
	lines := make([]byte, 0, len(content))
	for line := range bytes.Lines(content) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		stubbed, _, err := stubber.StubLine(line)
		if err != nil {
			return nil, err
		}
		lines = append(lines, stubbed...)
	}
	return lines, nil
}

// The end of a plain file, from the start of a line. A link is followed, as the harness that wrote the file does.
func readSharedSessionTail(name string, byteCount int64) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fs.ErrNotExist
	}
	file, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	from := max(info.Size()-byteCount, 0)
	content := make([]byte, info.Size()-from)
	read, err := file.ReadAt(content, from)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	content = content[:read]
	if 0 < from {
		_, content, _ = bytes.Cut(content, []byte{'\n'})
	}
	return content, nil
}
