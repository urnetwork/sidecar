//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Talk attaches to one enrolled, already running agent. Neither discovery
// nor opening starts a harness, sends a prompt or authorizes a wake.
package sidecar

import "context"

// Only the local and confirmed daemon SDKs may submit these private fields.
type ProgramImportTalk struct {
	Input   string        `json:"input"`
	Session string        `json:"session"`
	Review  ProgramSha256 `json:"review"`
}

// One current process and writer, pinned before any SSH call.
type programImportAttachment struct {
	core    *Sidecar
	source  *RemoteHarnessHost
	target  RemoteHarnessTarget
	binding programImportBinding
	request ProgramImportTalk
	session Id
	model   string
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
	return result, nil
}

// Enforce scope and uniqueness even when another agent has acquired a
// previous name or run. Count aliases of both identifiers.
func (self *programImportAttachment) matches(row HarnessManageAgent) bool {
	return row.Id == self.binding.AgentId && row.Name == self.request.Input && row.Run == self.session &&
		row.Model == self.model && row.Parent == nil
}

// A signed roster can identify only one current import agent.
func (self *programImportAttachment) observed(list *RemoteHarnessList) bool {
	if list == nil {
		return false
	}
	found := false
	for _, row := range list.Harnesses {
		if row == nil || row.Id != self.target.Name {
			continue
		}
		if found || !row.available() || row.Kind != "enclave" {
			return false
		}
		for _, agent := range row.Agents {
			if agent.Id != self.binding.AgentId && agent.Name != self.request.Input && agent.Run != self.session {
				continue
			}
			if found || !self.matches(agent) {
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
	session, ok := harnessWatchId(request.Session)
	if !ok || session.String() != request.Session || request.Input == "" || request.Review == (ProgramSha256{}) {
		return nil, "", ErrHarnessRpcRefused
	}
	settings, err := self.ProgramPacks()
	if err != nil {
		return nil, "", err
	}
	item, state, _, err := settings.currentImport(ctx, request.Input)
	if err != nil || item.Live == nil || !item.Live.Talk || item.Live.TalkReview == nil ||
		*item.Live.TalkReview != request.Review || item.Live.TalkSession != request.Session || state.session != session {
		return nil, "", ErrHarnessRpcRefused
	}
	return state, item.Reference.Fields.Model, nil
}

// The person cannot select the target by a guessed enclave name.
func (self *Sidecar) importTalkTarget(ctx context.Context, request ProgramImportTalk) (*programImportAttachment, error) {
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
	list, targets, source, err := self.remoteHarnessListFor(ctx, name, b.MemberId)
	if err != nil {
		return nil, err
	}
	target, ok := targets[name]
	if !ok || source == nil || source.Manage == nil || source.Open == nil || !target.currentScope() ||
		target.MemberId != b.MemberId || target.CallerId == (Id{}) || target.writer != row.SidecarId || target.DeviceId != (Id{}) ||
		target.EnclaveId != b.EnclaveId || target.Incarnation != b.Incarnation {
		return nil, ErrHarnessRpcRefused
	}
	proof := &programImportAttachment{core: self, target: target, source: source, request: request, binding: b, session: state.session, model: model}
	if !proof.observed(list) {
		return nil, ErrHarnessRpcRefused
	}
	return proof, nil
}

// Revalidate the personal lease on each use, including a watched reply.
func (self *programImportAttachment) current(ctx context.Context) error {
	state, model, err := self.core.importTalkState(ctx, self.request)
	if err != nil || state.binding != self.binding || model != self.model || !self.target.currentScope() {
		return ErrHarnessRpcRefused
	}
	return ctx.Err()
}

// Use the shared grant checks but never share a route with an unscoped
// management handle, not even on retry. A new incarnation requires review.
func (self *programImportAttachment) acquire(ctx context.Context) (*HarnessManagement, error) {
	host := &harnessManagementHost{core: self.core, name: self.target.Name, owners: map[*HarnessManagement]bool{}}
	host.open = func(ctx context.Context, name string) (*HarnessRemoteSession, error) {
		if name != self.target.Name {
			return nil, ErrHarnessRpcRefused
		}
		return self.core.openRemoteHarnessChecked(ctx, self.source, self.target, Id{}, self.current)
	}
	return host.acquire(ctx)
}
