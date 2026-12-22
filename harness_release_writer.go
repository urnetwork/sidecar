//go:build !ios_extension && !sidecar_http

// QD-2071. Only the signed result of the native write, an evs_write or
// an agent_summary, identifies its run. Neither the agent certificate alone, an input command,
// a nearby timestamp nor a resumed conversation is that proof.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Only the opaque identity of an EVS push indexes attribution.
type harnessWriterKey struct {
	repo Id
	push Id
}

// A candidate writer on this sponsor device. The local run independently
// supplies its native origin and every reason for its durable taint.
type harnessWritingRun struct {
	owner  Id
	writer Id
	run    *RunFile
}

// The body is read only after the session reader has verified its
// commitment and parent chain and the record reader its subkey.
func (self *harnessWritingRun) candidate(node *SessionReadNode, record *RecordReadEntry) (*HarnessHoldWriter, bool) {
	if self == nil || self.run == nil || !self.run.NativeHarness || !self.run.Tainted || len(self.run.TaintReasons) == 0 ||
		self.run.RunId == (Id{}) || self.writer == (Id{}) || self.owner == (Id{}) ||
		node == nil || node.Body == nil || node.State != RecordEntryLive || node.Source != RecordSourceObserved || !node.Flagged ||
		node.Invalid != nil || node.untrustedAccounting || node.WriterSidecarId != self.writer ||
		len(node.Body.GetSameAs()) != 0 || len(node.Body.GetParts()) != 0 || node.Body.GetStubs() != 0 || node.Body.GetRedactions() != 0 ||
		record == nil || record.Header == nil || record.Header.Header == nil || record.EntryId != node.EntryId ||
		record.State != RecordEntryLive || record.BodyInvalid || record.BodyGeneric || record.AgentProvenance != RecordAgentProvenanceVerified {
		return nil, false
	}
	header := record.Header.Header
	agent, err := IdFromBytes(header.GetAgentId())
	if err != nil || agent == (Id{}) || node.EntryId == (Id{}) || !bytes.Equal(header.GetEntryId(), node.EntryId.Bytes()) ||
		!bytes.Equal(header.GetWriterSidecarId(), self.writer.Bytes()) ||
		!bytes.Equal(header.GetRunId(), self.run.RunId.Bytes()) || !header.GetTainted() ||
		RecordKind(header.GetKind()) != RecordKindSessionEntry || RecordSource(header.GetSource()) != RecordSourceObserved {
		return nil, false
	}
	entry := &HarnessPiEntry{}
	if json.Unmarshal(node.Body.GetItem(), entry) != nil {
		return nil, false
	}
	message := entry.Message()
	if message == nil || message.Role() != HarnessPiRoleToolResult || message.ToolCallId() == "" || message.IsError() {
		return nil, false
	}
	var proof *HarnessHoldWriter
	switch message.ToolName() {
	case HarnessToolEvsWrite:
		proof = harnessFileWrite(node, message, agent)
	case AgentToolSummary:
		proof = harnessSummaryWrite(message)
	}
	if proof == nil {
		return nil, false
	}
	proof.AgentId, proof.WriterId, proof.RunId, proof.SponsorId = agent, self.writer, self.run.RunId, self.owner
	proof.TaintReasons = slices.Clone(self.run.TaintReasons)
	proof.Private = node.Body.GetMarks()&uint32(HarnessMarkPrivate) != 0
	return proof, true
}

// The version an evs_write says it wrote, nil where its result and its link do not agree.
func harnessFileWrite(node *SessionReadNode, message *HarnessPiMessage, agent Id) *HarnessHoldWriter {
	envelope := &harnessDesignEnvelope{}
	result := &harnessEvsWriteOut{}
	details := &harnessEvsWriteOut{}
	if json.Unmarshal([]byte(message.Text()), envelope) != nil || json.Unmarshal(envelope.Data, result) != nil ||
		json.Unmarshal(message.Details(), details) != nil || *result != *details || result.Version == 0 || result.Status != "written" {
		return nil
	}
	push, err := ParseId(result.PushId)
	if err != nil || push == (Id{}) {
		return nil
	}
	// A path is only a lookup hint and must be tied to this same write.
	// Nothing from the session supplies a byte of the approval card.
	var path HarnessHoldPath
	for _, link := range node.Body.GetLinks() {
		if link.GetWho() != 2 || link.GetWhere() != 1 || link.GetKind() != 3 && link.GetKind() != 4 || link.GetVersion() != result.Version ||
			!bytes.Equal(link.GetAgentId(), agent.Bytes()) {
			continue
		}
		repo, err := IdFromBytes(link.GetRepoId())
		if err != nil || envelope.Source != "evs:"+repo.String() {
			continue
		}
		candidate := HarnessHoldPath{RepoId: repo, Path: link.GetPath()}
		if !candidate.valid() || path.Path != "" && path != candidate {
			return nil
		}
		path = candidate
	}
	if !path.valid() {
		return nil
	}
	return &HarnessHoldWriter{Path: path.Path, Version: result.Version, RepoId: path.RepoId, PushId: push}
}

// The version an agent_summary says it wrote, which only names the path of its own agent's summary. The path, version,
// push and card are held to the push's verified history as an evs_write's are.
func harnessSummaryWrite(message *HarnessPiMessage) *HarnessHoldWriter {
	written := &agentSummaryRecord{}
	if message.Text() != agentSummaryWrittenText || json.Unmarshal(message.Details(), written) != nil || written.Version == 0 {
		return nil
	}
	name, err := ParseAgentName(written.Name, DefaultSkillSettings())
	if err != nil {
		return nil
	}
	ids := [3]Id{}
	for i, text := range []string{written.RepoId, written.PushId, written.CardId} {
		if ids[i], err = ParseId(text); err != nil || ids[i] == (Id{}) {
			return nil
		}
	}
	return &HarnessHoldWriter{Path: AgentSummaryPath(name), Version: written.Version, RepoId: ids[0], PushId: ids[1], CardId: ids[2]}
}

// Whether a session entry may hold a write's result, before its proofs are read.
func harnessWriteNode(node *SessionReadNode) bool {
	return node.Body != nil && node.Flagged && (len(node.Body.GetLinks()) != 0 || bytes.Contains(node.Body.GetItem(), []byte(AgentToolSummary)))
}

// Multiple results claiming one successful push are ambiguous. Do
// not restore the first answer when an additional copy is encountered.
func harnessWriterRemember(proofs map[harnessWriterKey]*HarnessHoldWriter, proof *HarnessHoldWriter) {
	key := harnessWriterKey{repo: proof.RepoId, push: proof.PushId}
	if _, exists := proofs[key]; exists {
		proofs[key] = nil
		return
	}
	proofs[key] = proof
}

// Read only this device's retained, native tainted runs in this
// member's own vault. Never search team logs, hooks or raw histories.
// Missing local reasons cannot authorize a release from another device.
func (self *Sidecar) harnessReleaseWrites(ctx context.Context, place *enclaveSettingsPlace) (map[harnessWriterKey]*HarnessHoldWriter, []HarnessHoldPath, error) {
	record, err := self.Record()
	if err != nil || record == nil {
		return nil, nil, ErrHarnessHoldUnavailable
	}
	reader := record.SessionReader()
	vault, err := reader.VaultId()
	if err != nil || vault != place.vaultId {
		return nil, nil, ErrHarnessHoldUnavailable
	}
	runs, err := self.Runs()
	if err != nil || runs == nil {
		return nil, nil, ErrHarnessHoldUnavailable
	}
	files, err := runs.readableRuns(ctx)
	if err != nil {
		return nil, nil, err
	}
	return record.harnessReleaseWrites(ctx, vault, place, files)
}

// What the vault's record proves files' runs wrote. The record leaves this device in batches, so it is sent first: a
// version held since a moment ago is shown too. A run with nothing recorded after that, whose session was erased
// among them, proves no write and hides no other run's.
func (self *SidecarRecord) harnessReleaseWrites(ctx context.Context, vault Id, place *enclaveSettingsPlace, files []*RunFile) (map[harnessWriterKey]*HarnessHoldWriter, []HarnessHoldPath, error) {
	sent := self.Flush(ctx)
	reader := self.SessionReader()
	proofs := map[harnessWriterKey]*HarnessHoldWriter{}
	seen := map[HarnessHoldPath]bool{}
	paths := []HarnessHoldPath{}
	for _, run := range files {
		if !run.NativeHarness || !run.Tainted || len(run.TaintReasons) == 0 {
			continue
		}
		view, err := reader.Open(ctx, vault, run.RunId)
		if errors.Is(err, ErrSessionRunUnknown) && sent == nil {
			continue
		}
		if err != nil {
			return nil, nil, errors.Join(err, sent)
		}
		writing := &harnessWritingRun{owner: place.memberId, writer: place.sidecarId, run: run}
		for _, node := range view.Nodes {
			if !harnessWriteNode(node) {
				continue
			}
			entry, ok := self.reader.Entry(vault, node.EntryId)
			if !ok {
				continue
			}
			proof, ok := writing.candidate(node, entry)
			if !ok {
				continue
			}
			path := HarnessHoldPath{RepoId: proof.RepoId, Path: proof.Path}
			if !seen[path] {
				seen[path] = true
				paths = append(paths, path)
			}
			harnessWriterRemember(proofs, proof)
		}
	}
	return proofs, paths, ctx.Err()
}

// All dependencies are local to the sponsor. No guest can supply
// paths, claims of ownership, an approval or a settings write.
type harnessDeviceRelease struct {
	owner *Sidecar
	store *EnclaveSettingsStore
}

// Build the inventory against a current authenticated sponsor and a
// running, admitted guest. Access to the same repo remains necessary.
func (self *harnessDeviceRelease) ReleaseSource(ctx context.Context, id Id) (*HarnessReleaseSource, error) {
	place, err := self.store.place()
	if err != nil {
		return nil, err
	}
	written, paths, err := self.owner.harnessReleaseWrites(ctx, place)
	if err != nil {
		return nil, err
	}
	network := &harnessSidecarNetwork{sidecar: self.owner}
	hold := &HarnessHold{
		Observe: func(ctx context.Context) (*HarnessHoldView, error) {
			read, err := self.store.readAt(ctx, place, id)
			if err != nil || read == nil || read.File == nil || len(read.File.Incarnations) == 0 {
				return nil, ErrHarnessHoldUnavailable
			}
			last := read.File.Incarnations[len(read.File.Incarnations)-1]
			state, err := self.owner.verifiedConfigState()
			if err != nil || state == nil || last == nil || last.SidecarId == nil {
				return nil, ErrHarnessHoldUnavailable
			}
			acl, err := state.Acl()
			if err != nil || acl == nil {
				return nil, ErrHarnessHoldUnavailable
			}
			return &HarnessHoldView{SponsorId: place.memberId, EnclaveId: id, DeviceId: *last.SidecarId, Incarnation: last.Incarnation,
				Egress: read.File.Egress, DialsServices: acl.enclaveDials(AclSidecarSubject(*last.SidecarId), self.owner.clock.Now()), Settings: read}, nil
		},
		Repo: func(repoId Id) HarnessHoldRepo {
			client := self.owner.EvsClient()
			allowed, installed := network.Allow(protocol.AclAction_ACL_ACTION_READ, AclResource{Kind: AclResourceRepo, RepoId: repoId}, self.owner.clock.Now())
			if client == nil || !installed || !allowed.Allowed {
				return nil
			}
			switch network.RepoKind(repoId) {
			case protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_AGENTS:
			default:
				return nil
			}
			return client.Repo(repoId)
		},
		Writer: func(ctx context.Context, repoId Id, push Id) (*HarnessHoldWriter, error) {
			proof := written[harnessWriterKey{repo: repoId, push: push}]
			if proof == nil {
				return nil, ErrHarnessHoldUnavailable
			}
			return proof, ctx.Err()
		},
	}
	return &HarnessReleaseSource{Hold: hold, Paths: paths}, nil
}
