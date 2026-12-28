//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Talk attaches to one enrolled, already running agent. Neither discovery
// nor opening starts a harness, sends a prompt or authorizes a wake.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sync/atomic"
)

// Only the local and confirmed daemon SDKs may submit these private fields.
type ProgramImportTalk struct {
	Input   string        `json:"input"`
	Session string        `json:"session"`
	Review  ProgramSha256 `json:"review"`
}

// Both control messages have a closed set of named fields. Check spelling
// and duplicates before a typed decoder can merge two decisions.
func importRequestFields(body json.RawMessage, control bool) bool {
	var fields map[string]json.RawMessage
	if !harnessRemoteBody(body, &fields) || fields["input"] == nil || fields["review"] == nil {
		return false
	}
	if !control {
		return len(fields) == 3 && fields["session"] != nil
	}
	delete(fields, "network")
	var action string
	if json.Unmarshal(fields["action"], &action) != nil {
		return false
	}
	if action == "raise" {
		var amount uint64
		return len(fields) == 4 && json.Unmarshal(fields["amount_nano_usd"], &amount) == nil && amount > 0 && amount <= math.MaxInt64
	}
	return len(fields) == 3 && (action == "stop" || action == "wake" || action == "retry" || action == "setup" || action == "pull")
}

// One current process and writer, pinned before any SSH call.
type programImportAttachment struct {
	core   *Sidecar
	source *RemoteHarnessHost
	target RemoteHarnessTarget
	// what its links are opened by, nil for an app's own over its member replica
	permit  *harnessLinkPermit
	binding programImportBinding
	request ProgramImportTalk
	session Id
	model   string
	// Whether the log has why it ended.
	told atomic.Bool
	// ended, but for a test.
	look func(ctx context.Context) error
}

// Derive the actual enclave name from the verified id. A name collision
// during setup may have added a suffix to the requested import name.
func importEnclaveTarget(rows []RemoteHarnessEnclave, b programImportBinding) (RemoteHarnessEnclave, error) {
	var result RemoteHarnessEnclave
	for _, row := range rows {
		if row.EnclaveId != b.EnclaveId {
			continue
		}
		if row.Name == "" || row.SidecarId == (Id{}) || row.Incarnation != b.Incarnation || result.EnclaveId != (Id{}) {
			return RemoteHarnessEnclave{}, ErrHarnessRpcRefused
		}
		result = row
	}
	if b.EnclaveId == (Id{}) || b.Incarnation == 0 || result.EnclaveId != b.EnclaveId {
		return RemoteHarnessEnclave{}, ErrHarnessRpcRefused
	}
	for _, row := range rows {
		if row.EnclaveId != b.EnclaveId && (row.Name == result.Name || row.SidecarId == result.SidecarId) {
			return RemoteHarnessEnclave{}, ErrHarnessRpcRefused
		}
	}
	return result, nil
}

// Enforce scope and uniqueness even when another agent has acquired a
// previous name or run. Count aliases of both identifiers.
func (self *programImportAttachment) matches(row HarnessManageAgent) bool {
	return row.Id == self.binding.AgentId && row.Name == self.request.Input && row.Run == self.session &&
		row.Model == self.model && row.Parent == nil
}

// Whether a roster row is the import's agent. The roster reads the agent's signed card, whose id is the card's own and
// not the running agent's (AgentsHarnessSkill.rememberCard), so the run its signed status names ties it to the import.
// The opened session's own row, which has the running agent's id, is held to matches.
func (self *programImportAttachment) listed(row HarnessManageAgent) bool {
	return row.Id != (Id{}) && row.Name == self.request.Input && row.Run == self.session &&
		row.Model == self.model && row.Parent == nil
}

// A signed roster can identify only one current import agent.
func (self *programImportAttachment) observed(list *RemoteHarnessList) bool {
	if list == nil {
		return false
	}
	found, selected := false, false
	for _, row := range list.Harnesses {
		if row == nil || row.Id != self.target.Name {
			continue
		}
		if selected || !row.available() || row.Kind != "enclave" {
			return false
		}
		selected = true
		for _, agent := range row.Agents {
			if agent.Id != self.binding.AgentId && agent.Name != self.request.Input && agent.Run != self.session {
				continue
			}
			if found || !self.listed(agent) {
				return false
			}
			found = true
		}
	}
	return found
}

// Reopen the actual member vault, the saved seal and the current enrollment
// before accepting an existing session. A review is never a credential.
func (self *Sidecar) importTalkState(ctx context.Context, request ProgramImportTalk) (*programImportState, string, error) {
	settings, err := self.ProgramPacks()
	if err != nil {
		return nil, "", err
	}
	return settings.reviewedImportTalk(ctx, request)
}

// A digest and session from a previous card do not follow a replacement
// writer. Resolve the current personal installation for each use.
func (self *ProgramSettings) reviewedImportTalk(ctx context.Context, request ProgramImportTalk) (*programImportState, string, error) {
	item, state, err := self.importTalk(ctx, request)
	if err != nil || !item.Live.Talk || item.Live.TalkReview == nil || item.Live.TalkSession != request.Session || *item.Live.TalkReview != request.Review {
		return nil, "", ErrHarnessRpcRefused
	}
	return state, item.Reference.Fields.Model, ctx.Err()
}

// The installation a conversation that request opened is still with. The card it was opened from changes with every turn
// of the conversation itself, so its review says nothing any more, and one that moves under the read is read again.
func (self *ProgramSettings) openedImportTalk(ctx context.Context, request ProgramImportTalk) (state *programImportState, model string, err error) {
	host, ok := self.ImportHost.(programImportLiveHost)
	if !ok {
		return nil, "", ErrHarnessRpcRefused
	}
	err = self.readImport(ctx, host.importClock(), func() error {
		item, read, err := self.importTalk(ctx, request)
		if err != nil {
			return err
		}
		state, model = read, item.Reference.Fields.Model
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return state, model, ctx.Err()
}

// The installation of request's name, which has to run request's session now. A session asks this at every step
// of every message, so one look reads the person's record from the store once (§43.11).
func (self *ProgramSettings) importTalk(ctx context.Context, request ProgramImportTalk) (*ProgramImportProgress, *programImportState, error) {
	session, ok := harnessWatchId(request.Session)
	if !ok || session.String() != request.Session || request.Input == "" || request.Review == (ProgramSha256{}) || ctx.Err() != nil {
		return nil, nil, ErrHarnessRpcRefused
	}
	look, end := withRecordSyncOnce(ctx)
	defer end()
	item, state, _, err := self.currentImport(look, request.Input)
	if err != nil {
		return nil, nil, err
	}
	if state == nil || item == nil || item.Reference == nil || item.Reference.Name != request.Input ||
		item.Reference.Fields == nil || item.Reference.Fields.Model == "" || item.Live == nil || state.session != session ||
		!state.talks {
		return nil, nil, ErrHarnessRpcRefused
	}
	return item, state, nil
}

// The person cannot select the target by a guessed enclave name. By permit, nil for an app's own over its member replica.
func (self *Sidecar) importTalkTarget(ctx context.Context, permit *harnessLinkPermit, request ProgramImportTalk) (*programImportAttachment, error) {
	capture := memberTeamScopeCapture(self.CaptureMemberTeamScope)
	if permit != nil {
		if !permit.ownEnclaves || !permit.current() {
			return nil, ErrHarnessRpcRefused
		}
		capture = permit.capture
	}
	state, model, err := self.importTalkState(ctx, request)
	if err != nil {
		return nil, err
	}
	b := state.binding
	enclaves, err := self.sshEnclaveRoster(ctx, b.MemberId)
	if err != nil {
		return nil, err
	}
	row, err := importEnclaveTarget(enclaves, b)
	if err != nil {
		return nil, err
	}
	name := "enclave:" + row.Name
	list, targets, source, err := self.remoteHarnessListFor(ctx, capture, name, b.MemberId)
	if err != nil {
		return nil, err
	}
	target, ok := targets[name]
	if !ok || source == nil || source.Manage == nil || source.Open == nil || !target.currentScope() || !importTalkWriter(target, b, row) {
		return nil, ErrHarnessRpcRefused
	}
	target.personOnly = permit != nil
	proof := &programImportAttachment{core: self, target: target, source: source, permit: permit, request: request, binding: b, session: state.session, model: model}
	if !proof.observed(list) || proof.current(ctx) != nil {
		return nil, ErrHarnessRpcRefused
	}
	return proof, nil
}

// Bind the signed agents admission and current writer to one exact enclave.
// The name alone cannot identify the process across a restart or rename.
func importTalkWriter(target RemoteHarnessTarget, binding programImportBinding, row RemoteHarnessEnclave) bool {
	return target.NetworkId != (Id{}) && target.CallerId != (Id{}) && target.MemberId == binding.MemberId &&
		target.Name == "enclave:"+row.Name && target.writer == row.SidecarId && target.DeviceId == (Id{}) &&
		target.EnclaveId == binding.EnclaveId && target.Incarnation == binding.Incarnation
}

// Whether other is the same start of the same installation: its phase and its revision alone may differ, which every turn
// of it changes.
func (self programImportBinding) sameStart(other programImportBinding) bool {
	self.Phase, self.Revision = other.Phase, other.Revision
	return self == other
}

// Revalidate the personal lease on each use, including a watched reply. It
// holds for one start of the installation, through the turns it takes. The
// caller learns only that it ended; the log has why, once.
func (self *programImportAttachment) current(ctx context.Context) error {
	look := self.look
	if look == nil {
		look = self.ended
	}
	err := look(ctx)
	if err == nil {
		return ctx.Err()
	}
	if ctx.Err() == nil && self.told.CompareAndSwap(false, true) && self.core.log != nil {
		self.core.log.Infof("[import] the conversation with the import of enclave %s ended: %v", self.binding.EnclaveId, err)
	}
	return ErrHarnessRpcRefused
}

// What each frame of the conversation's links asks beside the target's own rights. A look asks the store and the
// enclave, and one act takes many frames: it begins with a look, and nothing of the conversation is shown without one
// (harnessRemoteControlView.call).
func (self *programImportAttachment) standing(ctx context.Context) error {
	if ctx.Err() != nil || !self.target.currentScope() {
		return ErrHarnessRpcRefused
	}
	return nil
}

// Opens the management link, or session's own, after one look.
func (self *programImportAttachment) open(ctx context.Context, session Id) (*HarnessRemoteSession, error) {
	if self.current(ctx) != nil || self.permit != nil && !self.permit.current() {
		return nil, ErrHarnessRpcRefused
	}
	opened, err := self.core.openRemoteHarnessChecked(ctx, self.source, self.target, session, self.standing)
	if err != nil || self.permit == nil {
		return opened, err
	}
	if err := self.permit.opened(opened); err != nil {
		opened.Close()
		return nil, err
	}
	return opened, nil
}

// Why the lease ended, nil while it holds.
func (self *programImportAttachment) ended(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !self.target.currentScope() {
		return errors.New("this device's scope changed")
	}
	settings, err := self.core.ProgramPacks()
	if err != nil {
		return err
	}
	state, model, err := settings.openedImportTalk(ctx, self.request)
	if err != nil {
		return err
	}
	if !self.binding.sameStart(state.binding) || state.session != self.session || model != self.model {
		return errors.New("another start of it runs")
	}
	rows, err := self.core.sshEnclaveRoster(ctx, self.binding.MemberId)
	if err != nil {
		return err
	}
	row, err := importEnclaveTarget(rows, self.binding)
	if err != nil {
		return err
	}
	if !importTalkWriter(self.target, self.binding, row) || !self.target.currentScope() {
		return errors.New("its enclave is not the one it was opened on")
	}
	return nil
}

// Use the shared grant checks but never share a route with an unscoped
// management handle, not even on retry. A new incarnation requires review.
func (self *programImportAttachment) acquire(ctx context.Context) (*HarnessManagement, error) {
	host := &harnessManagementHost{core: self.core, name: self.target.Name, owners: map[*HarnessManagement]bool{}}
	host.open = func(ctx context.Context, name string) (*HarnessRemoteSession, error) {
		if name != self.target.Name {
			return nil, ErrHarnessRpcRefused
		}
		return self.open(ctx, Id{})
	}
	return host.acquire(ctx)
}

// A watch must still refer to the authorized run when its events emerge.
// SessionAgent reads the signed session and does not start another turn.
func (self *harnessRemoteControlView) currentPackSession(ctx context.Context) bool {
	if self.session == nil || self.attached != self.pack.binding.AgentId || self.session.sessionId != self.pack.session {
		return false
	}
	row, err := self.session.SessionAgent(ctx)
	if err != nil || row == nil || !self.pack.matches(*row) {
		if ctx.Err() == nil && self.pack.told.CompareAndSwap(false, true) && self.pack.core.log != nil {
			self.pack.core.log.Infof("[import] the conversation with the import of enclave %s ended: its session answers for another agent, or not: %v", self.pack.binding.EnclaveId, err)
		}
		return false
	}
	return self.pack.current(ctx) == nil
}
