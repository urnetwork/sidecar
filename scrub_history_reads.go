// Reconstructs §37.10's model caveat from the recorded call's input path
// (§24.5). A sibling message, an output and a copied item's former ancestry
// are outside that path. Runs can join across pages and on another device,
// so keep only identifiers, edges and masked destination metadata until the
// local scan ends. No model or harness takes a request from this reader.
package sidecar

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A parent may belong to another run. A copy belongs to the same run.
type scrubHistoryNode struct {
	run  Id
	node Id
}

// Only the recorded inputs can attribute a read. Exact is false for
// a rendering with omissions or substitutions.
type scrubHistoryCall struct {
	input  scrubHistoryNode
	system scrubHistoryNode
	sent   RedactionSentTo
	params bool
	exact  bool
}

// Edges point to the items that use a matching item, then to children
// that inherit its history. Pages may arrive in either order.
type scrubHistoryReads struct {
	items    map[scrubHistoryNode]bool
	copies   map[scrubHistoryNode][]scrubHistoryNode
	children map[scrubHistoryNode][]scrubHistoryNode
	parts    map[Id][]scrubHistoryNode
	blobs    []Id
	calls    []scrubHistoryCall
}

// Each preview owns its evidence, separate from the person's list.
func newScrubHistoryReads() *scrubHistoryReads {
	return &scrubHistoryReads{
		items:    map[scrubHistoryNode]bool{},
		copies:   map[scrubHistoryNode][]scrubHistoryNode{},
		children: map[scrubHistoryNode][]scrubHistoryNode{},
		parts:    map[Id][]scrubHistoryNode{},
	}
}

// A model or provider name can itself contain the person's query.
func (self scrubHistory) historyName(name string) string {
	masked, _, err := self.projectHistory([]byte(name))
	if err != nil {
		return ""
	}
	return string(masked)
}

// Collects the original identifiers before a projection can change them.
// A match on a hash or a renderer's name is not a match on the input.
func (self *scrubHistoryReads) collect(entry *RecordReadEntry, projection scrubHistory, matched bool) {
	header := entry.Header.Header
	run, err := IdFromBytes(header.GetRunId())
	if err != nil {
		return
	}
	switch entry.Kind() {
	case RecordKindSessionBlob:
		if !matched {
			return
		}
		body := &protocol.SessionBlobBody{}
		if proto.Unmarshal(entry.Body, body) == nil {
			if _, n, err := projection.projectHistory(body.GetContent()); err == nil && n != 0 {
				self.blobs = append(self.blobs, entry.EntryId)
			}
		}
	case RecordKindSessionEntry:
		body := &protocol.SessionEntryBody{}
		if proto.Unmarshal(entry.Body, body) != nil {
			return
		}
		node, err := IdFromBytes(body.GetNodeId())
		if err != nil {
			return
		}
		key := scrubHistoryNode{run: run, node: node}
		if matched && len(body.GetItem()) > 0 {
			if _, n, err := projection.projectHistoryJson(body.GetItem()); err == nil && n != 0 {
				self.items[key] = true
			}
		}
		for _, part := range body.GetParts() {
			if part.GetOmitted() {
				continue
			}
			for _, raw := range part.GetBlobEntryIds() {
				if id, err := IdFromBytes(raw); err == nil {
					self.parts[id] = append(self.parts[id], key)
				}
			}
		}
		if same, err := IdFromBytes(body.GetSameAs()); err == nil {
			original := scrubHistoryNode{run: run, node: same}
			self.copies[original] = append(self.copies[original], key)
		}
		if parent, err := IdFromBytes(body.GetParentNodeId()); err == nil {
			parentRun := run
			if len(body.GetParentRunId()) != 0 {
				parentRun, err = IdFromBytes(body.GetParentRunId())
				if err != nil {
					return
				}
			}
			previous := scrubHistoryNode{run: parentRun, node: parent}
			self.children[previous] = append(self.children[previous], key)
		}
	case RecordKindModelCall:
		body := &protocol.ModelCallBody{}
		if proto.Unmarshal(entry.Body, body) != nil || body.GetContext() == nil || body.GetRoute() == "local" {
			return
		}
		label := "none"
		if body.GetRoute() == "tee" {
			label = body.GetAttestation().GetLabel()
			if label == "A1" || label == "A2" {
				return
			}
			if label != "AP" {
				label = "none"
			}
		}
		call := body.GetContext()
		at := body.GetStartedMillis()
		if at == 0 {
			at = header.GetTimeMillis()
		}
		read := scrubHistoryCall{exact: call.GetExact(), sent: RedactionSentTo{
			RunId: &run, Kind: "model", Label: label, AtMs: at,
			Provider: projection.historyName(body.GetProvider()), Model: projection.historyName(body.GetModel()),
		}}
		if input, err := IdFromBytes(call.GetInputNodeId()); err == nil {
			read.input = scrubHistoryNode{run: run, node: input}
		}
		if system, err := IdFromBytes(call.GetSystemNodeId()); err == nil {
			read.system = scrubHistoryNode{run: run, node: system}
		}
		if matched && len(call.GetParams()) > 0 {
			_, n, err := projection.projectHistoryJson(call.GetParams())
			read.params = err == nil && n != 0
		}
		self.calls = append(self.calls, read)
	}
}

// Marks each reachable node once, including on a damaged cyclic branch.
// The queue avoids recursion and a full ancestry walk per model call.
func scrubHistoryReach(ctx context.Context, start map[scrubHistoryNode]bool, edges map[scrubHistoryNode][]scrubHistoryNode) (map[scrubHistoryNode]bool, error) {
	found := map[scrubHistoryNode]bool{}
	pending := make([]scrubHistoryNode, 0, len(start))
	for key := range start {
		found[key] = true
		pending = append(pending, key)
	}
	for i := 0; i < len(pending); i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, next := range edges[pending[i]] {
			if !found[next] {
				found[next] = true
				pending = append(pending, next)
			}
		}
	}
	return found, nil
}

// The live check and the scan may cover the same call. Compare run
// values, not the addresses in their independent snapshots.
type scrubHistoryDestination struct {
	run      Id
	provider string
	model    string
	label    string
	atMs     int64
}

// A model call without a run has no identity across the two readers.
func scrubHistoryDestinationOf(sent RedactionSentTo) scrubHistoryDestination {
	return scrubHistoryDestination{run: *sent.RunId, provider: sent.Provider, model: sent.Model, label: sent.Label, atMs: sent.AtMs}
}

// A copied item contributes its own content alone. An input inherits its
// parents, while the separate system message contributes just itself.
func (self *scrubHistoryReads) appendCaveats(ctx context.Context, preview *RedactionPreview, value []byte, settings *ScrubSettings) error {
	if len(self.calls) == 0 {
		return nil
	}
	for _, blob := range self.blobs {
		for _, key := range self.parts[blob] {
			self.items[key] = true
		}
	}
	items, err := scrubHistoryReach(ctx, self.items, self.copies)
	if err != nil {
		return err
	}
	inputs, err := scrubHistoryReach(ctx, items, self.children)
	if err != nil {
		return err
	}
	entry := &RedactionEntry{}
	for _, candidate := range scrubFindCandidates(value, false, settings, nil) {
		if candidate.class == ScrubClassVendor || candidate.class == ScrubClassAlways {
			entry.Class = candidate.class
			break
		}
	}
	live := map[scrubHistoryDestination]bool{}
	for _, caveat := range preview.Caveats {
		if caveat.Sent.Kind == "model" && caveat.Sent.RunId != nil {
			live[scrubHistoryDestinationOf(caveat.Sent)] = true
		}
	}
	for _, call := range self.calls {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !call.params && !items[call.system] && !inputs[call.input] {
			continue
		}
		if live[scrubHistoryDestinationOf(call.sent)] {
			continue
		}
		entry.SentTo = []RedactionSentTo{call.sent}
		for _, caveat := range entry.Caveats() {
			caveat.Possible = !call.exact
			preview.Caveats = append(preview.Caveats, caveat)
		}
	}
	return nil
}
