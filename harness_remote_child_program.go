//go:build !ios_extension && !sidecar_http && !js

// QD-2074. Program identity may be inherited as ordinary prompt
// grouping only. The wire carries no program selector or grant.
package sidecar

import (
	"context"
	"crypto/sha256"
	"fmt"
)

// Reject imports, new versions, standing work and selected entries.
func childPromptVersion(version *ProgramVersion, program, peer Id, name AgentName) bool {
	if version == nil || version.Program == nil || version.EntryId == (Id{}) || version.WriterSidecarId != peer ||
		version.Seq == 0 || version.Source != RecordSourceObserved || version.Replaces != nil {
		return false
	}
	p := version.Program
	return p.Kind == ProgramKindPrompt && p.Trusted && p.Id == program && p.Parent == nil && p.Source == "" &&
		len(p.Inputs) == 0 && len(p.Edges) == 0 && len(p.Agents) == 1 && p.Entry == string(name) &&
		p.Agents[0].Spec.Name == p.Entry && p.startingPrompt != ""
}

// The same records as an agents' enclave reads them. It is no device of its
// sponsor's, whom the personal view asks for, and reads their vault by its
// admission, as its schedules do (programEnclaveBinding.store).
func (self *ProgramStore) admittedReads() *ProgramStore {
	reads := *self
	reads.scheduleReader = self.record.writer.sidecarId
	return &reads
}

// Authenticate the original root and every selected session entry
// against that writer's sealed history. The definition must follow
// this run's own native system root, excluding subsequent invocations.
func (self *ProgramStore) childPromptRoot(ctx context.Context, version *ProgramVersion, peer Id, origin *HarnessOrigin) error {
	vault, err := self.readableVault()
	if err != nil {
		return err
	}
	run := *origin.RunId
	verify := func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry, fetch map[[sha256.Size]byte]bool) error {
		if root.State == RecordEntryDeferred {
			fetch[root.Leaf] = true
			for _, entry := range entries {
				if entry.State == RecordEntryDeferred {
					fetch[entry.Leaf] = true
				}
			}
			return nil
		}
		if root.State != RecordEntryLive || root.Header.Header.GetSeq() >= version.Seq {
			return ErrProgramRunUnavailable
		}
		if root.AgentProvenance != RecordAgentProvenanceVerified {
			// Agents sign their entries only where AgentSubkeys.SignRecordEntries is set, so a signature that fails its
			// check is told apart from none.
			why := "is not signed by its agent"
			if root.AgentProvenance == RecordAgentProvenanceInvalid {
				why = "has a signature of its agent that does not verify"
			}
			return fmt.Errorf("%w: its first entry %s", ErrProgramRunUnavailable, why)
		}
		body, err := programRootBody(run, root)
		if err != nil || len(body.GetParentRunId()) != 0 || SessionNodeType(body.GetType()) != SessionNodeMessage {
			return ErrProgramRunUnavailable
		}
		binding, err := checkedProgramRun(ctx, log, run, root.Leaf, root, entries, fetch)
		if err != nil {
			return err
		}
		if len(fetch) > 0 {
			return nil
		}
		if binding == nil || binding.agentId != *origin.AgentId || binding.programId != version.Program.Id {
			return ErrProgramRunUnavailable
		}
		return nil
	}
	if err := self.viewFetched(ctx, vault, func(fetch map[[sha256.Size]byte]bool) error {
		return self.viewProgramWriter(ctx, vault, peer, run, func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error {
			return verify(log, root, entries, fetch)
		})
	}); err != nil {
		return err
	}
	current, err := self.Get(ctx, version.Program.Id)
	if err != nil || current == nil || current.EntryId != version.EntryId {
		return ErrProgramRunUnavailable
	}
	return self.checkReadVault(ctx, vault)
}

// Re-derive identity on each side from the authenticated card and
// signed first definition, never from an id supplied on the link.
func (self *Harness) childProgram(ctx context.Context, offer *harnessChildOffer, origin *HarnessOrigin, peer Id) (*Id, error) {
	skill, ok := self.skill.(*AgentsHarnessSkill)
	if !ok || skill == nil || skill.client == nil || !sshLaunchRun(origin) {
		return nil, ErrHarnessRpcRefused
	}
	client, err := skill.client()
	if err != nil || client == nil {
		return nil, ErrHarnessRpcRefused
	}
	view, err := client.Card(ctx, offer.ParentName)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessRpcRefused, err)
	}
	if view == nil || view.AgentCardRead == nil || view.Card == nil ||
		view.Card.AgentId != offer.Card || view.Card.Name != offer.ParentName || view.Card.IsRetired() ||
		view.Card.SidecarId != peer || view.WriterSidecarId != peer || view.Version == 0 || view.Version != view.Newest || len(view.PassedOver) != 0 {
		return nil, ErrHarnessRpcRefused
	}
	id := view.Card.Program
	if id == (Id{}) {
		return nil, ctx.Err()
	}
	session, ok := self.programs.(*ProgramSession)
	if !ok || session == nil || session.store == nil || view.Card.Parent != "" || offer.Depth != 2 {
		return nil, ErrHarnessRpcRefused
	}
	store, err := session.store()
	if err != nil || store == nil {
		return nil, ErrHarnessRpcRefused
	}
	if self.profile() == HarnessProfileEnclave {
		store = store.admittedReads()
	}
	version, err := store.Get(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessRpcRefused, err)
	}
	if !childPromptVersion(version, id, peer, offer.ParentName) {
		return nil, fmt.Errorf("%w: it is not the record of the parent's first prompt alone", ErrHarnessRpcRefused)
	}
	if err := store.childPromptRoot(ctx, version, peer, origin); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHarnessRpcRefused, err)
	}
	return &id, ctx.Err()
}

// A change of group or proof loss terminates this operation.
func (self *Harness) childGroupCurrent(ctx context.Context, offer *harnessChildOffer, origin *HarnessOrigin, peer Id, group *Id) bool {
	return self.childGroupRefusal(ctx, offer, origin, peer, group) == nil
}

// Why the parent is not in group now, for this device's own log.
func (self *Harness) childGroupRefusal(ctx context.Context, offer *harnessChildOffer, origin *HarnessOrigin, peer Id, group *Id) error {
	current, err := self.childProgram(ctx, offer, origin, peer)
	if err != nil {
		return err
	}
	if (group == nil) != (current == nil) || group != nil && *current != *group {
		return fmt.Errorf("%w: the parent is in another program", ErrHarnessRpcRefused)
	}
	return nil
}
