//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.7's tool calls, hook events and permissions (RECORD.md sections 4.4 and 6.4):
//
//	tool_call    a PostToolUse-family event, source hook, with the harness's tool_use_id as the action's id; the
//	             daemon's own MCP calls, source observed, through RecordMcpCall, which MCP-M3-12's McpCallSink fills.
//	             The hook of a call the daemon recorded so writes no second entry: one call is one tool_call (RECORD.md
//	             section 6.3).
//	             A harness event with no tool_use_id takes 32 random bytes for its action_id and counts no_tool_id.
//	             input and output are the payload's tool_input and tool_response (Cursor: its own fields), redacted,
//	             at most PayloadByteCount together, the rest cut with truncated set and a truncation gap. A call that
//	             failed (HookEvent.Failed) has its error for output and exit_code 1, as one of the daemon's own does
//	hook_event   every other event, the payload redacted whole, within PayloadByteCount
//	permission   a PermissionRequest: asked, by nobody yet, under its mode, with the tool's class, name and the
//	             arguments hash §16.6 checks

package mcp

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// PermissionBody's and ToolCallBody's tool_class numbers.
const (
	ingestToolClassShell = 1
	ingestToolClassEdit  = 2
	ingestToolClassMcp   = 3
	ingestToolClassWeb   = 4
	ingestToolClassOther = 5
)

// PermissionBody's decision and decided_by for a PermissionRequest as the hook sees it: asked, by nobody yet.
const (
	ingestPermissionAsked     = 1
	ingestPermissionUndecided = 0
)

// A tool's class number.
func ingestToolClass(kind HookToolKind) uint32 {
	switch kind {
	case HookToolShell:
		return ingestToolClassShell
	case HookToolEdit:
		return ingestToolClassEdit
	case HookToolMcp:
		return ingestToolClassMcp
	case HookToolWeb:
		return ingestToolClassWeb
	}
	return ingestToolClassOther
}

// The tool's action_id: RECORD.md section 4.4's, or 32 random bytes with a no_tool_id gap when the event names none.
func (self *Ingest) toolActionIdWithLock(ctx context.Context, run *ingestRun, toolUseId string, countGap bool) []byte {
	if toolUseId != "" {
		if actionId, err := sidecar.RecordToolActionId(run.runId, toolUseId); err == nil {
			return actionId[:]
		}
	}
	if countGap {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapNoToolId)
	}
	actionId := make([]byte, 32)
	rand.Read(actionId)
	return actionId
}

// input and output, redacted, cut to PayloadByteCount together, output first: a truncation gap where cut.
func (self *Ingest) cutToolBodyWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, input []byte, output []byte) ([]byte, []byte, bool) {
	cap := self.settings.PayloadByteCount
	if int64(len(input)+len(output)) <= cap {
		return input, output, false
	}
	truncated := false
	if int64(len(input)) < cap {
		output, _ = ingestCutRedacted(redactor, output, cap-int64(len(input)))
		truncated = true
	} else {
		input, _ = ingestCutRedacted(redactor, input, cap)
		output = nil
		truncated = true
	}
	self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapTruncation)
	return input, output, truncated
}

// A call of ur's own that the run's record holds and no hook has reported yet.
type ingestObservedCall struct {
	toolName        string
	argumentsSha256 []byte
}

// Keeps a call the daemon recorded until its harness's hook reports it, the newest ObservedCallCount of them.
func (self *Ingest) noteObservedCallWithLock(run *ingestRun, toolName string, arguments []byte) {
	run.observedCalls = append(run.observedCalls, &ingestObservedCall{toolName: toolName, argumentsSha256: hookToolInputSha256(arguments)})
	if count := max(self.settings.ObservedCallCount, 0); count < len(run.observedCalls) {
		run.observedCalls = slices.Clone(run.observedCalls[len(run.observedCalls)-count:])
	}
}

// Whether event reports a call the daemon recorded itself, by its tool and its arguments' hash, or by the tool alone
// where the harness gives no arguments. Each recorded call answers one report.
func (self *Ingest) takeObservedCallWithLock(run *ingestRun, event *HookEvent) bool {
	if event.ToolServer != urMcpServerName {
		return false
	}
	at := slices.IndexFunc(run.observedCalls, func(call *ingestObservedCall) bool {
		return call.toolName == event.ToolName && (len(event.ToolInputSha256) == 0 || slices.Equal(call.argumentsSha256, event.ToolInputSha256))
	})
	if at < 0 {
		return false
	}
	run.observedCalls = slices.Delete(run.observedCalls, at, at+1)
	return true
}

// A PostToolUse-family event as a tool_call entry, source hook, unless the daemon's own entry of the call is there.
func (self *Ingest) captureToolCallWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, event *HookEvent, payload []byte) {
	if self.takeObservedCallWithLock(run, event) {
		return
	}
	state := run.state
	name := event.ToolName
	if event.ToolServer != "" {
		name = event.ToolServer + "/" + event.ToolName
	}
	// the name and paths a card reads, redacted before they are counted, kept or sealed (ingest_runcard.go)
	name = self.redactFieldWithLock(ctx, run, redactor, name, self.settings.ToolNameByteCount)
	if name != "" {
		state.ToolCounts[name] += 1
	}
	paths := []string{}
	for _, path := range event.Paths {
		path = self.cardPathWithLock(ctx, run, redactor, path)
		self.touchWithLock(run, path)
		paths = append(paths, path)
	}
	input, output := ingestToolInputOutput(event, payload)
	if event.ToolServer == "" && event.ToolName == "Read" && len(paths) == 0 {
		if file := hookObjectString(input, "file_path"); file != "" && filepath.Clean(file) == file {
			held := self.cardPathWithLock(ctx, run, redactor, file)
			if len(held) <= sidecar.DefaultRecordBodySettings().FileLinkPathByteCount && filepath.IsLocal(filepath.FromSlash(held)) {
				paths = append(paths, held)
				self.touchWithLock(run, held)
			}
		}
	}
	input = self.redact(ctx, run, redactor, input)
	output = self.redact(ctx, run, redactor, output)
	input, output, truncated := self.cutToolBodyWithLock(ctx, run, redactor, input, output)
	if pathCount := max(self.settings.ToolPathCount, 0); pathCount < len(paths) {
		paths = paths[:pathCount]
		if !truncated {
			self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapTruncation)
		}
		truncated = true
	}
	now := self.clock.Now().UnixMilli()
	exitCode := int32(0)
	if event.Failed {
		exitCode = 1
	}
	entry := &ingestEntry{
		kind:     sidecar.RecordKindToolCall,
		source:   sidecar.RecordSourceHook,
		actionId: self.toolActionIdWithLock(ctx, run, event.ToolUseId, true),
		body: &protocol.ToolCallBody{
			ToolName:      name,
			ToolUseId:     event.ToolUseId,
			ToolClass:     ingestToolClass(event.ToolKind),
			Input:         input,
			Output:        output,
			StartedMillis: now,
			EndedMillis:   now,
			ExitCode:      exitCode,
			Paths:         paths,
			Truncated:     truncated,
		},
		byteCount:      int64(len(input) + len(output)),
		coverageSource: sidecar.RecordCoverageSourceHooks,
	}
	sealed, _ := self.appendEntryWithLock(ctx, run, entry)
	if sealed != nil && !truncated {
		self.noteFileAccessWithLock(run, event, entry.body.(*protocol.ToolCallBody))
	}
}

// The payload's input and output of a tool event, as its harness's descriptor reads them (toolInputOutput):
// Antigravity's toolInput and toolResponse (hook_agy.go), Copilot CLI's toolArgs and toolResult (hook_copilot.go),
// Cursor's tool_input, command and output (hook_grok.go); otherwise, as Claude Code's, Codex's and Gemini CLI's,
// tool_input and tool_response, each as JSON or text.
func ingestToolInputOutput(event *HookEvent, payload []byte) ([]byte, []byte) {
	if read := mcpHarnesses[event.Harness].toolInputOutput; read != nil {
		return read(payload)
	}
	raw := json.RawMessage(payload)
	if event.Failed {
		return hookObjectRaw(raw, "tool_input"), hookObjectRaw(raw, "error")
	}
	return hookObjectRaw(raw, "tool_input"), hookObjectRaw(raw, "tool_response")
}

// Any other event as a hook_event entry: the payload redacted whole. Answers the sealed entry's leaf and the recorded reply, if any.
func (self *Ingest) captureHookEventWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, event *HookEvent, payload []byte) ([]byte, string) {
	if event.Kind == HookEventPreToolUse {
		for _, path := range event.Paths {
			self.touchWithLock(run, self.cardPathWithLock(ctx, run, redactor, path))
		}
	}
	redacted := self.redact(ctx, run, redactor, payload)
	redacted, cut := ingestCutRedacted(redactor, redacted, self.settings.PayloadByteCount)
	if cut {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapTruncation)
	}
	sealed, _ := self.appendEntryWithLock(ctx, run, &ingestEntry{
		kind:   sidecar.RecordKindHookEvent,
		source: sidecar.RecordSourceHook,
		body: &protocol.HookEventBody{
			Event:           event.HarnessEvent,
			Payload:         redacted,
			ArgumentsSha256: event.ToolInputSha256,
		},
		byteCount:      int64(len(redacted)),
		coverageSource: sidecar.RecordCoverageSourceHooks,
	})
	if sealed == nil {
		return nil, ""
	}
	var reply string
	if event.Kind == HookEventUserPrompt && !cut {
		reply = ingestPayloadString(redacted, "prompt")
	}
	return append([]byte(nil), sealed.Leaf[:]...), reply
}

// A PermissionRequest as a permission entry: a harness's own step, never an I-8 decision. The tool's name is redacted
// as a tool_call's is.
func (self *Ingest) capturePermissionWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, event *HookEvent) {
	toolName := self.redactFieldWithLock(ctx, run, redactor, event.ToolName, self.settings.ToolNameByteCount)
	mode, _ := ingestCut([]byte(event.PermissionMode), self.settings.ContextPermissionModeByteCount)
	self.appendWithLock(ctx, run, &ingestEntry{
		kind:   sidecar.RecordKindPermission,
		source: sidecar.RecordSourceHook,
		body: &protocol.PermissionBody{
			Decision:        ingestPermissionAsked,
			DecidedBy:       ingestPermissionUndecided,
			PermissionMode:  string(mode),
			ToolClass:       ingestToolClass(event.ToolKind),
			ToolName:        toolName,
			ArgumentsSha256: event.ToolInputSha256,
		},
		coverageSource: sidecar.RecordCoverageSourceHooks,
	})
}

// One of the daemon's own MCP calls, source observed: what MCP-M3-12's tool wrapper reports for every W call through
// McpCallSink. The arguments and result are redacted here, and the call's action_id links nothing a hook could name,
// so it takes random bytes and no gap. A session no hook has bound is recorded in its placeholder's run, tainted
// before the call ran (hook_coverage.go): the relay's hello alone names its harness, and idling ends it, as no hook
// will, so ur doctor finds the harness whose hooks nobody trusts (DESIGN-COMPUTE §38.16).
func (self *Ingest) RecordMcpCall(ctx context.Context, call *McpCall, toolName string, arguments []byte, result []byte, startedMillis int64, endedMillis int64, callErr error) {
	if call == nil || call.RunId == (sidecar.Id{}) {
		return
	}
	runs, err := call.Network.Runs()
	if err != nil {
		return
	}
	if _, err := runs.Get(call.RunId); err != nil {
		// no run holds the call
		return
	}
	run, err := self.runFor(ctx, call.Network, call.NetworkId, call.RunId)
	if err != nil {
		return
	}
	// once the lock below is released: the tool_call entry moves the run's card (ingest_runcard.go)
	defer self.deliverCardDues(ctx, run)
	run.runLock.Lock()
	defer run.runLock.Unlock()
	defer self.saveRunWithLock(run)
	redactor, err := self.redactor(call.Network)
	if err != nil {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		return
	}
	// counted as the entry names it, the catalog's own constant name, so the capture holds what the card folds
	name, _ := ingestCut([]byte(urMcpServerName+"/"+toolName), self.settings.ToolNameByteCount)
	run.state.ToolCounts[string(name)] += 1
	run.state.LastActivityMillis = self.clock.Now().UnixMilli()
	run.dirty = true
	if !slices.Contains(run.state.Sources, sidecar.RecordCoverageSourceHooks) {
		if run.state.Harness == "" && call.Session != nil {
			// a name ur hooks alone: any other is the relay's own word
			if adapter, known := HookAdapterFor(call.Session.hello.Harness); known {
				run.state.Harness = adapter.Harness()
			}
		}
		// a call after its idle coverage opens it again, and its next coverage supersedes
		self.reopenWithLock(run)
		defer self.armIdleWithLock(run)
	}
	input := self.redact(ctx, run, redactor, arguments)
	output := self.redact(ctx, run, redactor, result)
	input, output, truncated := self.cutToolBodyWithLock(ctx, run, redactor, input, output)
	exitCode := int32(0)
	if callErr != nil {
		exitCode = 1
	}
	recorded := self.appendWithLock(ctx, run, &ingestEntry{
		kind:     sidecar.RecordKindToolCall,
		source:   sidecar.RecordSourceObserved,
		actionId: self.toolActionIdWithLock(ctx, run, "", false),
		body: &protocol.ToolCallBody{
			ToolName:      string(name),
			ToolClass:     ingestToolClassMcp,
			Input:         input,
			Output:        output,
			StartedMillis: startedMillis,
			EndedMillis:   endedMillis,
			ExitCode:      exitCode,
			Truncated:     truncated,
		},
		byteCount:      int64(len(input) + len(output)),
		coverageSource: sidecar.RecordCoverageSourceMcp,
	})
	if recorded {
		self.noteObservedCallWithLock(run, toolName, arguments)
	}
}

// Notes a touched path for the run card, as cardPathWithLock gives it, up to RunCardPathCount.
func (self *Ingest) touchWithLock(run *ingestRun, path string) {
	if path == "" || slices.Contains(run.state.TouchedPaths, path) {
		return
	}
	if self.settings.RunCardPathCount <= len(run.state.TouchedPaths) {
		return
	}
	run.state.TouchedPaths = append(run.state.TouchedPaths, path)
	run.dirty = true
}

// A path relative to the run's cwd with / between segments, or as given when outside it.
func (self *Ingest) relativeToCwd(cwd string, path string) string {
	if cwd == "" || !filepath.IsAbs(path) {
		return filepath.ToSlash(path)
	}
	relative, err := filepath.Rel(cwd, path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(relative)
}
