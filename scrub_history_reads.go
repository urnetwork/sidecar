// Reconstructs §37.10's model caveat from the recorded call's input path
// (§24.5). A sibling message, an output and a copied item's former ancestry
// are outside that path. Runs can join across pages and on another device,
// so keep only identifiers, edges and masked destination metadata until the
// local scan ends. No model or harness takes a request from this reader.
//
// An attached harness's own model read whatever its hooks and transcript
// hold (§37.13). A match whose record cannot say that the text stayed on
// the person's devices leaves that unsettled, never denied.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"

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
	// Each run's harness, when the entries a capture writes, and ur's own Harness beside its session, first held a match,
	// and the runs whose model calls name their own model, as the gateway's do.
	harnesses map[Id]string
	captured  map[Id]int64
	called    map[Id]bool
	// Runs the record may lack a call of: one to a model that is not local has no context, or their coverage names a gap
	// other than a value kept back, whose marker stands where the value was.
	unread map[Id]bool
	// Runs with a match, and whether a match stands where the text may have left with nothing naming where to.
	matched  map[Id]bool
	mayLeave bool
}

// Each preview owns its evidence, separate from the person's list.
func newScrubHistoryReads() *scrubHistoryReads {
	return &scrubHistoryReads{
		items:    map[scrubHistoryNode]bool{},
		copies:   map[scrubHistoryNode][]scrubHistoryNode{},
		children: map[scrubHistoryNode][]scrubHistoryNode{},
		parts:    map[Id][]scrubHistoryNode{},

		harnesses: map[Id]string{},
		captured:  map[Id]int64{},
		called:    map[Id]bool{},
		unread:    map[Id]bool{},
		matched:   map[Id]bool{},
	}
}

// Whether a recorded message only received its text: the person's line, a
// tool's result, or what the Harness asks a model of its own beside the run
// and is answered, a summary, a consult or a grade, whose call names where it
// went. A tool call may have carried its arguments anywhere.
func scrubHistoryStays(item []byte) bool {
	var entry struct {
		Type       string `json:"type"`
		CustomType string `json:"customType"`
		Message    struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"message"`
	}
	if json.Unmarshal(item, &entry) != nil {
		return false
	}
	switch entry.Type {
	case "compaction", "branch_summary":
		return true
	case "custom_message":
		return entry.CustomType == "ur-harness-compaction"
	}
	switch entry.Message.Role {
	case "user", "toolResult":
		return true
	case "assistant":
		var blocks []struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(entry.Message.Content, &blocks) != nil {
			return false
		}
		for _, block := range blocks {
			if block.Type != "text" && block.Type != "thinking" {
				return false
			}
		}
		return true
	}
	return false
}

// Notes a match in a run's captured entries at its earliest.
func (self *scrubHistoryReads) capture(run Id, atMs int64) {
	if at, ok := self.captured[run]; !ok || atMs < at {
		self.captured[run] = atMs
	}
}

// The runs whose captured entries hold a match and that ur's own Harness did not run: its session and its calls say the
// same of a run of its own.
func (self *scrubHistoryReads) attached() []Id {
	runs := []Id{}
	for run := range self.captured {
		if !IsNativeHarnessRunName(self.harnesses[run]) {
			runs = append(runs, run)
		}
	}
	slices.SortFunc(runs, Id.Cmp)
	return runs
}

// Whether some match may have left without a record that names where to.
func (self *scrubHistoryReads) unsettled() bool {
	if self.mayLeave {
		return true
	}
	for run := range self.matched {
		if self.unread[run] {
			return true
		}
	}
	return slices.ContainsFunc(self.attached(), func(run Id) bool { return self.harnesses[run] == "" })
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
		self.mayLeave = self.mayLeave || matched
		return
	}
	if matched {
		self.matched[run] = true
		switch entry.Kind() {
		case RecordKindContext, RecordKindTranscript, RecordKindToolCall, RecordKindHookEvent:
			self.capture(run, header.GetTimeMillis())
		case RecordKindSessionEntry:
			body := &protocol.SessionEntryBody{}
			self.mayLeave = self.mayLeave || proto.Unmarshal(entry.Body, body) != nil || !scrubHistoryStays(body.GetItem())
		case RecordKindModelCall:
			// its own destination says where it went
		default:
			self.mayLeave = true
		}
	}
	switch entry.Kind() {
	case RecordKindCoverage:
		body := &protocol.Coverage{}
		if proto.Unmarshal(entry.Body, body) != nil || slices.ContainsFunc(body.GetGaps(), func(gap string) bool {
			code, _, known := RecordCoverageGapParse(gap)
			return !known || code != RecordCoverageGapRedaction
		}) {
			self.unread[run] = true
		}
	case RecordKindContext:
		body := &protocol.ContextBody{}
		if proto.Unmarshal(entry.Body, body) == nil && body.GetHarness() != "" {
			self.harnesses[run] = body.GetHarness()
		}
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
		if proto.Unmarshal(entry.Body, body) != nil || body.GetRoute() == "local" {
			return
		}
		if body.GetContext() == nil {
			self.unread[run] = true
			return
		}
		self.called[run] = true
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
	if len(self.calls) == 0 && len(self.captured) == 0 {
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
	noted := map[Id]bool{}
	for _, caveat := range preview.Caveats {
		if caveat.Sent.Kind == RedactionSentToHarness && caveat.Sent.RunId != nil {
			// the capture noted this session as it happened
			noted[*caveat.Sent.RunId] = true
		}
	}
	for _, run := range self.attached() {
		if self.harnesses[run] == "" || self.called[run] || noted[run] {
			continue
		}
		entry.SentTo = []RedactionSentTo{*RedactionSentToOwnModel(self.harnesses[run], run, self.captured[run])}
		preview.Caveats = append(preview.Caveats, entry.Caveats()...)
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

// An attached harness's name as a person reads it, and the company whose service answers it.
type scrubHarnessReader struct {
	name    string
	company string
}

// The harnesses ur hooks, by the name their runs keep. mcp's install says the same words, held equal by its test.
var scrubHarnessReaders = map[string]scrubHarnessReader{
	"claude":  {name: "Claude Code", company: "Anthropic"},
	"codex":   {name: "Codex", company: "OpenAI"},
	"gemini":  {name: "Gemini CLI", company: "Google"},
	"grok":    {name: "Grok Build", company: "SpaceXSI"},
	"agy":     {name: "Antigravity", company: "Google"},
	"copilot": {name: "Copilot CLI", company: "GitHub"},
}

// The destination a session of harness's sent its text to by itself, in run: the harness's own model, neither local nor
// in a TEE. A harness this build has no company for is named alone.
func RedactionSentToOwnModel(harness string, run Id, atMs int64) *RedactionSentTo {
	reader, ok := scrubHarnessReaders[harness]
	if !ok {
		reader.name = harness
	}
	return &RedactionSentTo{Kind: RedactionSentToHarness, Provider: reader.company, Model: reader.name, Label: "none", RunId: &run, AtMs: atMs}
}

// What a session of harness's sent to its vendor in run, kept there in the person's account (RedactionSentToSync) or
// with their feedback (RedactionSentToFeedback). possible says that it may not have gone.
func RedactionSentToVendor(kind string, harness string, run Id, atMs int64, possible bool) *RedactionSentTo {
	reader := scrubHarnessReaders[harness]
	return &RedactionSentTo{Kind: kind, Provider: reader.company, Model: cmp.Or(reader.name, harness), RunId: &run, AtMs: atMs, Possible: possible}
}
