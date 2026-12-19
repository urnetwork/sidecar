//go:build !ios_extension && !sidecar_http

// Rebuild the tool declarations of a projected weak turn from its verified session path.
// Reject stale proposals before activation or on recovery.
// Publication still needs the turn owner's settled execution and an atomic branch decision.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

var errHarnessToolLoadRender = errors.New("the weak tool catalog does not match the recorded turn")

// The static tool role must still agree at recovery. Per-call dynamic tiers and approval
// decisions continue through the ordinary dispatcher.
type harnessLoadRole struct {
	mode, tier string
	builtIn    bool
}

// The static role of tool under its registration.
func harnessLoadRoleOf(tool HarnessTool, spec *HarnessToolSpec) harnessLoadRole {
	return harnessLoadRole{mode: tool.Mode(), tier: tool.Tier(), builtIn: spec.BuiltIn}
}

// The projection expected by the turn owner. Identity and the accepted ceiling come from
// outside the session history. Neither a Pi key nor a rendered tool name conveys authority.
type harnessToolLoadProjection struct {
	vault, writer, run, agent Id
	input, system             Id
	chain                     [sha256.Size]byte
	saltLine, instructions    string
	// The person's standing instructions the run started with (§33.7), empty for none.
	personInstructions string
	budget             Id
	maxOutput          int
}

// Read one inline, same-writer path from a verified SessionReader view. Require both
// the native chain and the Pi parent links, including the last system node actually in
// force. A partial chain, continuation, replacement or detached item needs its own proof.
func (self *harnessToolLoadProjection) render(view *SessionRunView, call *protocol.CallContext, patch *harnessToolLoadPatch) (*InferRequest, error) {
	if self == nil || view == nil || view.unheld || self.saltLine == "" || self.vault == (Id{}) || self.writer == (Id{}) || self.run == (Id{}) || self.agent == (Id{}) ||
		self.input == (Id{}) || self.system == (Id{}) || self.chain == ([sha256.Size]byte{}) ||
		view.LogId != self.vault || view.RunId != self.run || !call.GetExact() ||
		(call.GetRenderer() != SessionRendererHarness3 && call.GetRenderer() != SessionRendererHarness2) ||
		!bytes.Equal(call.GetInputNodeId(), self.input[:]) || !bytes.Equal(call.GetSystemNodeId(), self.system[:]) {
		return nil, errHarnessToolLoadRender
	}
	tip, ok := view.Node(self.input)
	if !ok || tip == nil || !slices.Contains(view.Nodes, tip) || len(view.Nodes) != len(view.nodeIds) {
		return nil, errHarnessToolLoadRender
	}
	// Do not silently select a complete older branch after a later partial write.
	seenRows := map[Id]bool{}
	for _, row := range view.Nodes {
		if row == nil || row.WriterSidecarId != self.writer || row.Invalid != nil || row.Body == nil ||
			len(row.Body.GetNodeId()) != recordIdByteCount || view.nodeIds[Id(row.Body.GetNodeId())] != row ||
			seenRows[row.EntryId] || (row != tip && row.Seq >= tip.Seq) {
			return nil, errHarnessToolLoadRender
		}
		seenRows[row.EntryId] = true
	}
	var path []*SessionRenderNode
	var modelChecked bool
	var child *SessionReadNode
	var parentKey string
	var system Id
	seen := map[string]bool{}
	for id := self.input; ; {
		node, ok := view.Node(id)
		if !ok || node == nil || node.Body == nil || node.WriterSidecarId != self.writer || node.Seq == 0 ||
			node.Source != RecordSourceObserved || node.EntryId == (Id{}) || node.Invalid != nil || node.untrustedAccounting || node.Untrusted || node.Flagged {
			return nil, errHarnessToolLoadRender
		}
		body := node.Body
		if !bytes.Equal(body.GetNodeId(), id[:]) || len(body.GetParentRunId()) != 0 || len(body.GetSameAs()) != 0 ||
			len(body.GetParts()) != 0 || body.GetRedactions() != 0 || body.GetStubs() != 0 || len(body.GetChainSha256()) != sha256.Size {
			return nil, errHarnessToolLoadRender
		}
		entry, err := sessionHarnessEntryOf(body.GetItem())
		if err != nil || entry.Id() == "" || seen[entry.Id()] || SessionNodeTypeOfPi(entry.Type()) != SessionNodeType(body.GetType()) {
			return nil, errHarnessToolLoadRender
		}
		seen[entry.Id()] = true
		if child == nil {
			if !bytes.Equal(body.GetChainSha256(), self.chain[:]) {
				return nil, errHarnessToolLoadRender
			}
		} else if node.Seq >= child.Seq || entry.Id() != parentKey ||
			SessionNodeCheck(child.Body, &SessionNodeCheckArgs{ParentChainSha256: body.GetChainSha256()}) != nil {
			return nil, errHarnessToolLoadRender
		}
		if _, transition := harnessStrengthTransitionTail(entry); transition {
			return nil, errHarnessToolLoadRender
		}
		if entry.Type() == HarnessPiEntryModelChange && !modelChecked {
			if harnessModelChangeStrength(entry) != HarnessStrengthWeak || entry.object.str("modelId") != patch.selection.Name ||
				entry.object.str("provider") != patch.selection.Entry.Provider {
				return nil, errHarnessToolLoadRender
			}
			modelChecked = true
		}
		if sessionHarnessIsSystem(entry) {
			untrusted, _ := sessionHarnessEntryTrust(entry)
			if untrusted {
				return nil, errHarnessToolLoadRender
			}
			if system == (Id{}) {
				system = id
			}
		}
		path = append(path, &SessionRenderNode{NodeId: id, Type: SessionNodeType(body.GetType()), Item: body.GetItem()})
		key, parented := entry.ParentId()
		if len(body.GetParentNodeId()) == 0 {
			if parented || !modelChecked || SessionNodeCheck(body, nil) != nil || system != self.system {
				return nil, errHarnessToolLoadRender
			}
			break
		}
		if !parented || key == "" || len(body.GetParentNodeId()) != recordIdByteCount {
			return nil, errHarnessToolLoadRender
		}
		id, child, parentKey = Id(body.GetParentNodeId()), node, key
	}
	slices.Reverse(path)
	// the call rendered by this release's renderer, or by harness-2 where it was recorded before the meter's share
	var renderer SessionRenderer = sessionHarnessRenderer{}
	if call.GetRenderer() == SessionRendererHarness2 {
		renderer = sessionHarness2Renderer{}
	}
	input, err := renderer.Context(path, &system, nil)
	if err != nil {
		return nil, err
	}
	if !self.matchesSections(input.System, patch.next) {
		return nil, errHarnessToolLoadRender
	}
	// Reconstruct the expected billing and output scope outside the archived call.
	args := &HarnessRenderArgs{RunId: self.run, AgentId: &self.agent, Model: patch.selection.Name, MaxOutput: self.maxOutput}
	if self.budget != (Id{}) {
		args.Budget = &InferBudgetRef{Kind: InferBudgetHarness, Id: self.budget}
	}
	input.Params, err = harnessRenderParams(args, nil)
	if err != nil || !bytes.Equal(input.Params, call.GetParams()) {
		return nil, errHarnessToolLoadRender
	}
	request, err := SessionRenderRequest(renderer, input)
	if err != nil {
		return nil, err
	}
	hash, err := SessionRequestSha256Of(request)
	if err != nil || !bytes.Equal(hash[:], call.GetRequestSha256()) ||
		request.RunId == nil || *request.RunId != self.run || request.AgentId == nil || *request.AgentId != self.agent {
		return nil, errHarnessToolLoadRender
	}
	return request, nil
}

// Re-select from the accepted proposal, never from names in the record. A fresh capture,
// with no retained prefix, also rechecks a previously declared tool's price and schema.
// The returned catalog is detached. No journal, live agent or dispatch authority changes here.
func (self *harnessToolLoadPatch) rebind(ctx context.Context, settings *HarnessSettings, registry *HarnessToolRegistry,
	profile HarnessProfile, ceiling []string, selection *InferCatalogResolution, projection *harnessToolLoadProjection,
	view *SessionRunView, call *protocol.CallContext) (*harnessToolSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if self == nil || self.next == nil || self.next.declarations == nil || projection == nil || registry == nil ||
		settings == nil || self.profile != profile || !slices.Equal(self.ceiling, ceiling) ||
		selection == nil || selection.Entry == nil || selection.Name == "" || selection.Entry.Unavailable != "" || !selection.Entry.Tools ||
		selection.Entry.HarnessStrength != HarnessStrengthWeak || self.selection.Alias != selection.Alias ||
		(selection.Entry.Kind == InferCatalogKindLocal && (selection.Entry.Local == nil || len(selection.Entry.Local.Files) == 0 || slices.Contains(selection.Entry.Local.Files, nil))) ||
		!inferModelSelectionMatches(&self.selection, selection) {
		return nil, errHarnessToolLoadSnapshot
	}
	// Compare the editable catalog fields, including prices, separately from the signed selection.
	original, currentModel := self.selection.Entry.clone(), selection.Entry.clone()
	original.policyModel, currentModel.policyModel = nil, nil
	if !reflect.DeepEqual(original, currentModel) {
		return nil, errHarnessToolLoadSnapshot
	}
	request, err := projection.render(view, call, self)
	if err != nil {
		return nil, err
	}
	next := self.next
	current, err := (&harnessToolSet{}).prepareLoad(ctx, settings, registry, profile, self.ceiling, next.names, next.coreSkill,
		harnessToolBudget(settings, selection.Entry))
	if err != nil {
		return nil, err
	}
	if request.Model != selection.Name || !slices.Equal(current.names, next.names) || len(self.roles) != len(current.tools) ||
		len(current.declarations) != len(next.declarations) || len(current.declarations) != len(request.Tools) ||
		!slices.EqualFunc(current.skills, next.skills, func(a, b *HarnessToolSkill) bool {
			return a != nil && b != nil && *a == *b
		}) {
		return nil, errHarnessToolLoadRender
	}
	for i, tool := range current.declarations {
		old, wire := next.declarations[i], request.Tools[i]
		if self.roles[i] != harnessLoadRoleOf(current.tools[i], current.specs[i]) || wire == nil || old.Name != tool.Name || old.Description != tool.Description || !bytes.Equal(old.Parameters, tool.Parameters) ||
			wire.Name != tool.Name || wire.Description != tool.Description || !bytes.Equal(wire.Schema, tool.Parameters) {
			return nil, errHarnessToolLoadRender
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return current, nil
}

// Require the named skill sections as well as their text. Equal joined text could
// hide different budget accounting. For this additive path each tool and section
// appears only once, including when the journal splits the system over many items.
func (self *harnessToolLoadProjection) matchesSections(items []*SessionRenderNode, set *harnessToolSet) bool {
	remaining := map[string]string{sessionHarnessSectionFirst: inferCacheSaltText(self.saltLine, set.coreSkill)}
	for _, skill := range set.skills {
		if skill == nil {
			return false
		}
		remaining[skill.Name] = skill.Text
	}
	if self.personInstructions != "" {
		remaining[harnessPersonInstructionsSection] = self.personInstructions
	}
	if self.instructions != "" {
		remaining[sessionHarnessSectionLast] = self.instructions
	}
	count := 0
	for _, item := range items {
		entry, err := sessionHarnessEntryOf(item.Item)
		if err != nil {
			return false
		}
		message := entry.Message()
		sections, ok := harnessPiSystemSections(message)
		var added []*HarnessPiTool
		if !ok || !message.object.decode("toolsAdded", &added) || added == nil {
			return false
		}
		for _, section := range sections {
			if text, expected := remaining[section.Name]; !expected || text != section.Text {
				return false
			}
			delete(remaining, section.Name)
		}
		for _, tool := range added {
			if tool == nil || count >= len(set.names) || tool.Name != set.names[count] {
				return false
			}
			count++
		}
	}
	return len(remaining) == 0 && count == len(set.names)
}
