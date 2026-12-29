//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The two attached-session tools of §16.5. No caller-selected run, folder or authority, and no Finish
// or Drop. A placeholder session has no recorded folder and cannot see an unrelated run's threads.
package mcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/urnetwork/sidecar"
)

type mcpThreadList struct {
	Where string `json:"where,omitempty"`
}
type mcpThreadWhere struct {
	Repository  string   `json:"repository,omitempty"`
	Branch      string   `json:"branch,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	PullRequest string   `json:"pull_request,omitempty"`
	Message     string   `json:"message,omitempty"`
}
type mcpThreadFiling struct {
	Kind    string          `json:"kind"`
	Title   string          `json:"title"`
	Why     string          `json:"why"`
	Next    string          `json:"next"`
	Where   *mcpThreadWhere `json:"where,omitempty"`
	Default string          `json:"default,omitempty"`
}
type mcpThreadFile struct {
	Threads []mcpThreadFiling `json:"threads"`
}
type mcpThreadResult struct {
	Threads []string `json:"threads"`
}

// Why no thread is listed or filed: what of the session or the device is missing, and what to do.
var (
	errMcpThreadsSession = NewMcpError(McpCodeFailedPrecondition,
		"open threads are kept for a harness's session that ur follows, and this connection is none", false)
	errMcpThreadsFolder = NewMcpError(McpCodeFailedPrecondition,
		"this session's folder is not recorded, and threads are kept by it: send the same call again after your person's next prompt", true)
	errMcpThreadsFolderRefused = NewMcpError(McpCodeFailedPrecondition,
		"this session's folder keeps no threads: it is a home folder or a disk's root, or it is gone", false)
	errMcpThreadsStore = NewMcpError(McpCodeUnavailable, "this device keeps no open threads now: send the same call again later", true)
)

// A thread tool's error in constant words. One that is not the tools' own is told as any tool's is (mcpWireError).
func mcpThreadError(err error) error {
	switch {
	case errors.Is(err, sidecar.ErrHarnessThreadsUnavailable):
		return errMcpThreadsStore
	case errors.Is(err, sidecar.ErrThreadInvalid):
		return mcpRefusalSaid(err, errMcpInvalidArguments)
	case errors.Is(err, sidecar.ErrThreadFolderRefused):
		if refusal := mcpRefusalSaid(err, errMcpInvalidArguments); refusal != errMcpInvalidArguments {
			return refusal
		}
		return errMcpThreadsFolderRefused
	}
	return err
}

// Read only already captured state. Neither a tool's cwd nor the relay hello can replace the recorded folder.
func (self *Ingest) threadSource(networkId sidecar.Id, runId sidecar.Id) (sidecar.ThreadSource, bool) {
	source, _, ok := self.threadSession(networkId, runId)
	return source, ok
}

// The same with when the session began, Unix milliseconds.
func (self *Ingest) threadSession(networkId sidecar.Id, runId sidecar.Id) (sidecar.ThreadSource, int64, bool) {
	self.stateLock.Lock()
	run := self.runs[restorePointKey{networkId: networkId, runId: runId}]
	self.stateLock.Unlock()
	if run == nil {
		return sidecar.ThreadSource{}, 0, false
	}
	run.runLock.Lock()
	defer run.runLock.Unlock()
	if run.state == nil || run.state.EndedMillis != 0 || run.networkId != networkId || run.runId != runId {
		return sidecar.ThreadSource{}, 0, false
	}
	session, ok := run.threadSessionWithLock(HookEventUserPrompt, "")
	return session.Source, run.state.StartedMillis, ok
}

// The daemon's Harness, with the calling session's folder and when that session began.
func (self *McpServer) threadHost(call *McpCall) (*sidecar.Harness, sidecar.ThreadSource, int64, error) {
	empty := sidecar.ThreadSource{}
	if call == nil || call.Session == nil || call.Session.server != self || call.RunId == (sidecar.Id{}) {
		return nil, empty, 0, errMcpThreadsSession
	}
	self.stateLock.Lock()
	resolve := self.threadSession
	self.stateLock.Unlock()
	host, ok := call.Network.(ingestThreadHost)
	if !ok || resolve == nil {
		return nil, empty, 0, errMcpThreadsStore
	}
	source, startedMillis, ok := resolve(call.NetworkId, call.RunId)
	if !ok {
		return nil, empty, 0, errMcpThreadsFolder
	}
	h, err := host.Harness()
	if err != nil {
		return nil, empty, 0, err
	}
	if h == nil {
		return nil, empty, 0, errMcpHarnessUnavailable
	}
	return h, source, startedMillis, nil
}

func init() {
	registerMcpTools(func(catalog *McpCatalog, server *McpServer) {
		AddTool(catalog, &McpToolSpec[mcpThreadList]{
			Name: sidecar.HarnessToolThreadsList, Tier: McpTierRead,
			Access:      func(call *McpCall, in *mcpThreadList) ([]McpAccess, error) { return nil, nil },
			Description: "List open threads and recently dropped work in this session's folder. An optional where narrows the folder.",
		}, func(ctx context.Context, call *McpCall, in *mcpThreadList, result *McpResult) (*mcpThreadResult, error) {
			h, source, _, err := server.threadHost(call)
			if err != nil {
				return nil, err
			}
			result.SetSource("open threads")
			if err := result.Untrusted(ctx); err != nil {
				return nil, err
			}
			rows, err := h.SessionThreads(ctx, source, in.Where)
			if err != nil {
				return nil, mcpThreadError(err)
			}
			return &mcpThreadResult{Threads: rows}, nil
		})
		AddTool(catalog, &McpToolSpec[mcpThreadFile]{
			Name: sidecar.HarnessToolThreadFile, Tier: McpTierWrite,
			Description: "File up to 20 open questions or pieces of work from this session. Only the person may finish or drop them.",
			Access:      func(call *McpCall, in *mcpThreadFile) ([]McpAccess, error) { return nil, nil },
		}, func(ctx context.Context, call *McpCall, in *mcpThreadFile, result *McpResult) (*mcpThreadResult, error) {
			h, source, startedMillis, err := server.threadHost(call)
			if err != nil {
				return nil, err
			}
			raw, err := json.Marshal(in)
			if err != nil {
				return nil, errMcpInvalidArguments
			}
			result.SetSource("open threads")
			ids, err := h.FileSessionThreads(ctx, source, startedMillis, raw)
			if err != nil {
				return nil, mcpThreadError(err)
			}
			return &mcpThreadResult{Threads: ids}, nil
		})
	})
}
