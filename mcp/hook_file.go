//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// One optional, content-free confirmation on the next prompt of an
// already bound session. The event itself never authenticates its caller.
package mcp

import (
	"context"
	"encoding/json"
	"maps"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An empty result preserves the ordinary hook acknowledgment.
type HookFileReply struct {
	Saves []sidecar.FilePromptSave `json:"saves,omitempty"`
	// Has the session's next prompt tell Saves again, on the daemon's side alone. A function, since the daemon walks
	// every other value it answers with.
	again func()
}

// Tells the saves again at the next prompt where nobody is left to read this answer: a hook leaves after
// HookExitTimeout, answered or not, and its session then never read them.
func (self *HookFileReply) settle(ctx context.Context, left <-chan struct{}) {
	select {
	case <-left:
		self.takeBack()
	case <-ctx.Done():
		self.takeBack()
	default:
	}
}

// Counts the saves as not told.
func (self *HookFileReply) takeBack() {
	if self.again != nil {
		self.again()
	}
}

// Bound both the complete reply and the escaped text emitted locally.
// A malformed line invalidates the reply, including a forged extra line.
func (self *HookFileReply) Lines() string {
	limit := sidecar.DefaultFileEditorSettings().NoticeByteCount
	if len(self.Saves) == 0 || len(self.Saves) > limit {
		return ""
	}
	var out strings.Builder
	for _, save := range self.Saves {
		line := save.Line()
		if line == "" || out.Len()+len(line)+1 > limit {
			return ""
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if data, err := json.Marshal(self); err != nil || len(data) > limit {
		return ""
	}
	return out.String()
}

// These two adapters admit text from stdout at the next prompt only.
func HookAcceptsFileSaves(event *HookEvent) bool {
	return event != nil && event.Kind == HookEventUserPrompt && event.HarnessEvent == "UserPromptSubmit" &&
		(event.Harness == claudeHookHarness || event.Harness == codexHookHarness) && event.SessionId != "" && !event.Unknown && !event.Drifted
}

// The kernel supplied the peer used for this ancestry lookup. Require
// the same executable, process and creation time as the previous binding.
func hookFileCaller(table sidecar.ProcessTable, event *HookEvent, previous, caller sidecar.ProcessIdentity) bool {
	if table == nil || !previous.Known() || caller != previous || caller.StartMillis <= 0 || event == nil || event.Unknown || event.Drifted {
		return false
	}
	if event.Harness != claudeHookHarness && event.Harness != codexHookHarness || event.Kind != HookEventPostToolUse && !HookAcceptsFileSaves(event) {
		return false
	}
	info, err := table.Process(caller.Pid)
	return err == nil && info != nil && info.Identity == caller && strings.TrimSuffix(strings.ToLower(info.Name), ".exe") == event.Harness
}

// A different network cannot supply versions for an existing run.
type ingestPromptHost interface {
	FilePromptSequence() uint64
	FilePromptSaves(folder string, seen map[sidecar.Id]uint64) []sidecar.FilePromptSave
}

// Remember successful, sealed read or write links only. Neither a
// transcript mention nor arbitrary tool output creates a subscription.
func (self *Ingest) noteFileAccessWithLock(run *ingestRun, event *HookEvent, body *protocol.ToolCallBody) {
	if event.Kind != HookEventPostToolUse || event.Failed || !event.fileCaller.Known() || event.ToolServer != "" || event.Unknown || event.Drifted ||
		run.state.Harness != event.Harness || !run.state.Started || body.Truncated || self.restore == nil {
		return
	}
	point, ok := self.restore.Point(run.networkId, run.runId)
	if !ok || !filepath.IsAbs(point.cwd) || point.cwd != filepath.Clean(event.Cwd) {
		return
	}
	host, ok := run.network.(ingestPromptHost)
	if !ok {
		return
	}
	if run.fileCaller != event.fileCaller || run.fileReads == nil {
		run.fileCaller = event.fileCaller
		run.fileReads = map[sidecar.Id]uint64{}
	}
	sequence := host.FilePromptSequence()
	for _, link := range body.Links {
		if link == nil || link.Who != 3 || link.Where != 3 || link.Kind < 2 || link.Kind > 4 || len(link.FileId) != len(sidecar.Id{}) {
			continue
		}
		id := sidecar.Id(link.FileId)
		if id == (sidecar.Id{}) || run.fileIds[link.Path] != id {
			continue
		}
		if _, known := run.fileReads[id]; known || len(run.fileReads) < self.settings.ChangePathCount {
			run.fileReads[id] = sequence
		}
	}
}

// The prompt must match the current restore point. No payload controls
// which folder is inspected, and no unverified field is echoed.
func (self *Ingest) filePromptWithLock(run *ingestRun, event *HookEvent, redactor *sidecar.Redactor) {
	if !HookAcceptsFileSaves(event) || event.fileReply == nil || len(run.fileReads) == 0 || run.fileCaller != event.fileCaller ||
		!event.fileCaller.Known() || run.state.Harness != event.Harness || !run.state.Started || self.restore == nil || redactor == nil {
		return
	}
	point, ok := self.restore.Point(run.networkId, run.runId)
	if !ok || !filepath.IsAbs(point.cwd) || filepath.Clean(event.Cwd) != point.cwd {
		return
	}
	host, ok := run.network.(ingestPromptHost)
	if !ok {
		return
	}
	before := maps.Clone(run.fileReads)
	event.fileReply.again = func() {
		run.runLock.Lock()
		defer run.runLock.Unlock()
		for _, save := range event.fileReply.Saves {
			// a read or a new session since then stands
			if run.fileReads[save.FileId] == save.Sequence {
				run.fileReads[save.FileId] = before[save.FileId]
			}
		}
	}
	for _, save := range host.FilePromptSaves(point.cwd, run.fileReads) {
		previous, known := run.fileReads[save.FileId]
		if !known || save.Sequence <= previous || run.fileIds[save.Path] != save.FileId || save.Line() == "" {
			continue
		}
		if _, matches := redactor.RedactField([]byte(save.Path)); len(matches) != 0 {
			continue
		}
		reply := &HookFileReply{Saves: append(event.fileReply.Saves, save)}
		if reply.Lines() == "" {
			if len(event.fileReply.Saves) > 0 {
				break
			}
			continue
		}
		event.fileReply.Saves = reply.Saves
		run.fileReads[save.FileId] = save.Sequence
	}
}
