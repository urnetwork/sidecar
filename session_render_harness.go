//go:build !ios_extension && !sidecar_http

// harness-3 renders a request from its journaled Pi v3 entries, their trust and
// the call's params (DESIGN-COMPUTE §24.6). It adds the meter to the tool
// result that holds it (§7.4), its cached input with its share of all input
// (DESIGN-SECOND-PASS.md entry 25 §50.5, Q-CACHE-1). Contexts without a meter
// render as before. harness-2 renders the same with the meter as it was before
// the share, `(cached %s)`, for calls recorded before it, and harness-1 replays
// calls recorded before the meter.
//
//	context   the path from the input node to its root; the newest compaction on it, its summary first, then the
//	          messages from its firstKeptEntryId on, the rest staying in the tree; system messages on the path up to
//	          the call's system node, the first whole and each later one a patch
//	system    one system message: the sections' texts joined by a blank line, skill first, instructions last and any
//	          other between in name order, since a recorded item's members are in RFC 8785's order and the Harness's
//	          are in its own; then the tools, each later system message replacing a tool of its name or adding it
//	messages  user text and images; assistant text, its thinking as the reasoning sent back, and its tool calls, their
//	          arguments in RFC 8785 form; a tool result's text and images and its Harness meter, naming its call; a custom message, a bash
//	          execution, a compaction's and a branch's summary as user text; a model or effort change, usage, a custom
//	          entry and a link render nothing, a link keeping a sub-agent's context apart from its parent's (§24.4)
//	trust     an untrusted node's text goes between the untrusted-data markers naming its sender (harness_untrusted.go)
//	params    the call's model, effort, maxima, sampling, schema, run, agent and budget: CallContext.params, InferRequest's
//	          JSON with no messages and no tools; a field the renderer does not know refuses, since a field INFER adds is
//	          a new renderer
//
// A node's trust is the Pi entry's own member untrusted, {"sender": ...}, which SessionNodeOfHarness writes from the
// Harness's journal node, so a rebuild places the markers where the call did.
//
// Safe for concurrent use: a value.

package sidecar

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

const (
	// The id found on calls recorded before the meter.
	SessionRendererHarness1 = "harness-1"
	// The id found on calls recorded before the meter showed the run's cached share.
	SessionRendererHarness2 = "harness-2"
	// This release's Harness renderer.
	SessionRendererHarness3 = "harness-3"
)

// A verified call carries the origin decision it used for these tool results.
// It is renderer metadata and never becomes a provider request parameter.
const sessionHarnessUntrustedToolResultsParam = "untrusted_tool_results"

// The saved request parameters and the tool origin decisions needed during replay.
type sessionHarnessCallParams struct {
	InferRequest
	UntrustedToolResults []Id `json:"untrusted_tool_results,omitempty"`
}

// The same logical request shape with support for the packed work entry envelope.
const sessionRendererHarnessWorkParts = SessionRendererHarness3

// The Pi entry member a node's trust rides in, and its sender's.
const (
	sessionHarnessUntrustedMember = "untrusted"
	sessionHarnessSenderMember    = "sender"
)

// The system sections the renderer places first and last.
const (
	sessionHarnessSectionFirst = "skill"
	sessionHarnessSectionLast  = "instructions"
)

// The words a compaction's and a branch's summary open with, which harness-1's goldens pin.
const (
	sessionHarnessCompactionLead = "The conversation before this point was compacted into this summary:\n\n"
	sessionHarnessBranchLead     = "This conversation came back from a branch, summarized:\n\n"
)

// InferRequest's JSON names the renderer accepts. Adding or removing a name
// requires a new renderer id.
var sessionHarnessRequestFields = []string{
	"model", "messages", "tools", "tool_choice", "schema", "reasoning", "max_output", "sampling", "run_id", "agent_id",
	"binding", "budget",
}

// Registers this release's renderer of the Harness's calls, and those that replay calls recorded before it.
func init() {
	RegisterSessionRenderer(sessionHarnessRenderer{})
	RegisterSessionRenderer(sessionHarness2Renderer{})
	RegisterSessionRenderer(sessionHarness1Renderer{})
}

// The current request renderer for journaled Pi entries.
type sessionHarnessRenderer struct{}

// Returns the renderer id recorded with a newly rendered Harness call.
func (sessionHarnessRenderer) Id() string {
	return SessionRendererHarness3
}

// Replays calls recorded before the meter showed its cached share: the current renderer's rows, the meter without it.
type sessionHarness2Renderer struct{}

// Returns the identifier those calls were recorded with.
func (sessionHarness2Renderer) Id() string {
	return SessionRendererHarness2
}

// See sessionHarnessRenderer.Context.
func (sessionHarness2Renderer) Context(path []*SessionRenderNode, systemNodeId *Id, _ func(nodeId Id) (*SessionRenderNode, bool)) (*SessionRenderInput, error) {
	return sessionHarnessContext(path, systemNodeId, true)
}

// See sessionHarnessRenderer.Render, the meter without its share.
func (sessionHarness2Renderer) Render(context *SessionRenderContext) (*InferRequest, error) {
	return sessionHarnessRender(context, SessionRendererHarness2, false)
}

// Stamps a Harness journal node's trust on its entry (the file header's trust row): an untrusted node's entry gains
// the member untrusted, {"sender": sender}, which the renderer reads to place the markers. A trusted node's entry is
// returned as it is.
func SessionHarnessEntryWithTrust(entry *HarnessPiEntry, untrusted bool, sender string) *HarnessPiEntry {
	if !untrusted {
		return entry
	}
	stamped := entry.Clone()
	stamped.object.set(sessionHarnessUntrustedMember, map[string]string{sessionHarnessSenderMember: sender})
	return stamped
}

// A Pi entry's trust: whether it carries the member untrusted, and the sender it names.
func sessionHarnessEntryTrust(entry *HarnessPiEntry) (bool, string) {
	return sessionHarnessTrustOf(entry.Field(sessionHarnessUntrustedMember))
}

// sessionHarnessEntryTrust of an item that need not be a Pi entry, reading its trust alone.
func sessionHarnessItemTrust(item []byte) (bool, string) {
	members := map[string]json.RawMessage{}
	if json.Unmarshal(item, &members) != nil {
		return false, ""
	}
	return sessionHarnessTrustOf(members[sessionHarnessUntrustedMember])
}

// What the member untrusted says, nil where there is none.
func sessionHarnessTrustOf(raw json.RawMessage) (bool, string) {
	if raw == nil {
		return false, ""
	}
	trust := map[string]string{}
	if json.Unmarshal(raw, &trust) != nil {
		// a member that does not read: untrusted, its sender unknown
		return true, ""
	}
	return true, trust[sessionHarnessSenderMember]
}

// An item as a Pi entry, refused where it is none.
func sessionHarnessEntryOf(item []byte) (*HarnessPiEntry, error) {
	entry := &HarnessPiEntry{}
	if err := json.Unmarshal(item, entry); err != nil {
		return nil, fmt.Errorf("%w: an item that is no Pi entry: %v", ErrSessionRenderRefused, err)
	}
	return entry, nil
}

// Whether entry is a system message.
func sessionHarnessIsSystem(entry *HarnessPiEntry) bool {
	message := entry.Message()
	return message != nil && message.Role() == HarnessPiRoleSystem
}

// The context of a Harness call (the file header's context row): path is the input node's path, its root first.
func (sessionHarnessRenderer) Context(path []*SessionRenderNode, systemNodeId *Id, _ func(nodeId Id) (*SessionRenderNode, bool)) (*SessionRenderInput, error) {
	return sessionHarnessContext(path, systemNodeId, true)
}

// The request (the file header's rows).
func (sessionHarnessRenderer) Render(context *SessionRenderContext) (*InferRequest, error) {
	return sessionHarnessRender(context, SessionRendererHarness3, true)
}

// The request as the renderer of id renders it, its meters with their cached share where meterShare.
func sessionHarnessRender(context *SessionRenderContext, id string, meterShare bool) (*InferRequest, error) {
	request, untrusted, err := sessionHarnessRequestOf(context.Params, id)
	if err != nil {
		return nil, err
	}
	system, tools, skillSectionByteCounts, err := sessionHarnessSystem(context.System)
	if err != nil {
		return nil, err
	}
	if system != "" {
		request.Messages = append(request.Messages, &InferMessage{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: system}}})
	}
	request.Tools = tools
	request.harnessSkillSectionByteCounts = skillSectionByteCounts
	untrustedResults := make(map[Id]bool, len(untrusted))
	for _, id := range untrusted {
		untrustedResults[id] = true
	}
	for _, node := range context.Nodes {
		message, err := sessionHarnessMessage(node, untrustedResults[node.NodeId], meterShare)
		if err != nil {
			return nil, err
		}
		if message != nil {
			request.Messages = append(request.Messages, message)
		} else if entry, err := sessionHarnessEntryOf(node.Item); err == nil && entry.Type() == HarnessPiEntryModelChange {
			request.noteCacheEffort(entry.object.str("previousModelId"), entry.object.str("modelId"))
		}
	}
	return request, nil
}

// The request a call's params hold, with no messages and no tools, and the tool results whose writer was not verified.
// id is the renderer that takes them.
func sessionHarnessRequestOf(encoded []byte, id string) (*InferRequest, []Id, error) {
	params := &sessionHarnessCallParams{}
	request := &params.InferRequest
	if len(encoded) != 0 {
		decoder := json.NewDecoder(bytes.NewReader(encoded))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(params); err != nil {
			return nil, nil, fmt.Errorf("%w: params %s does not take: %v", ErrSessionRenderRefused, id, err)
		}
		if request.Messages != nil || request.Tools != nil {
			return nil, nil, fmt.Errorf("%w: params that hold messages or tools", ErrSessionRenderRefused)
		}
	}
	return request, params.UntrustedToolResults, nil
}

// The system text, tools and skill section sizes of the system messages in force: the first whole, each later one a patch.
func sessionHarnessSystem(items []*SessionRenderItem) (string, []*InferTool, []int, error) {
	sectionTexts := map[string]string{}
	toolNames := []string{}
	toolsByName := map[string]*InferTool{}
	for _, item := range items {
		entry, err := sessionHarnessEntryOf(item.Item)
		if err != nil {
			return "", nil, nil, err
		}
		message := entry.Message()
		if message == nil || message.Role() != HarnessPiRoleSystem {
			return "", nil, nil, fmt.Errorf("%w: a system node that is no system message", ErrSessionRenderRefused)
		}
		if raw := message.Field("sections"); raw != nil {
			sections := map[string]string{}
			if err := json.Unmarshal(raw, &sections); err != nil {
				return "", nil, nil, fmt.Errorf("%w: a system message's sections: %v", ErrSessionRenderRefused, err)
			}
			for name, text := range sections {
				sectionTexts[name] = text
			}
		}
		if raw := message.Field("toolsAdded"); raw != nil {
			added := []*HarnessPiTool{}
			if err := json.Unmarshal(raw, &added); err != nil {
				return "", nil, nil, fmt.Errorf("%w: a system message's tools: %v", ErrSessionRenderRefused, err)
			}
			for _, tool := range added {
				schema, err := sessionHarnessJson(tool.Parameters)
				if err != nil {
					return "", nil, nil, err
				}
				if _, held := toolsByName[tool.Name]; !held {
					toolNames = append(toolNames, tool.Name)
				}
				toolsByName[tool.Name] = &InferTool{Name: tool.Name, Description: tool.Description, Schema: schema}
			}
		}
	}
	names := []string{}
	for name := range sectionTexts {
		if name != sessionHarnessSectionFirst && name != sessionHarnessSectionLast {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if _, ok := sectionTexts[sessionHarnessSectionFirst]; ok {
		names = append([]string{sessionHarnessSectionFirst}, names...)
	}
	if _, ok := sectionTexts[sessionHarnessSectionLast]; ok {
		names = append(names, sessionHarnessSectionLast)
	}
	texts := []string{}
	skillSectionByteCounts := make([]int, 0, len(names))
	for _, name := range names {
		text := sectionTexts[name]
		if text != "" {
			texts = append(texts, text)
		}
		if name == sessionHarnessSectionFirst {
			_, text = InferCacheSaltCut(text)
		}
		// the tool budget holds the tools and the skills (§7.4): the person's standing instructions (§33.7) are
		// theirs, as the spec's are, and a start's budget check counts neither
		if name != sessionHarnessSectionLast && name != harnessPersonInstructionsSection {
			skillSectionByteCounts = append(skillSectionByteCounts, len(text))
		}
	}
	var tools []*InferTool
	for _, name := range toolNames {
		tools = append(tools, toolsByName[name])
	}
	return strings.Join(texts, "\n\n"), tools, skillSectionByteCounts, nil
}

// JSON in RFC 8785 form, nil for none; a value that is no JSON kept as written, as a string, as Pi keeps a model's.
func sessionHarnessJson(value json.RawMessage) (json.RawMessage, error) {
	if len(value) == 0 {
		return nil, nil
	}
	canonical, err := CanonicalJson(value)
	if err != nil {
		quoted, err := json.Marshal(string(value))
		if err != nil {
			return nil, err
		}
		return quoted, nil
	}
	return canonical, nil
}

// A content block list's parts: its text blocks joined as one text part, then its images, in order. The text is
// fenced where the node is untrusted.
func sessionHarnessParts(blocks []*HarnessPiBlock, item *SessionRenderItem, quoteMeter bool) []*InferPart {
	texts := []string{}
	images := []*InferPart{}
	for _, block := range blocks {
		switch block.Type() {
		case HarnessPiBlockText:
			texts = append(texts, block.Text())
		case HarnessPiBlockImage:
			mediaType := block.object.str("mimeType")
			data := block.object.str("data")
			decoded, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				// a request hash's form, a part's reference in place of its bytes: kept as written
				decoded = []byte(data)
			}
			images = append(images, &InferPart{Kind: InferPartImage, MediaType: mediaType, Data: decoded})
		}
	}
	parts := []*InferPart{}
	if text := strings.Join(texts, ""); text != "" || len(images) == 0 {
		if quoteMeter && !item.Untrusted {
			text = harnessQuoteMeterLines(text)
		}
		parts = append(parts, &InferPart{Kind: InferPartText, Text: sessionHarnessFence(item, text)})
	}
	return append(parts, images...)
}

// text as the model reads it from item: between the markers where item is untrusted.
func sessionHarnessFence(item *SessionRenderItem, text string) string {
	if !item.Untrusted {
		return text
	}
	return HarnessUntrustedText(item.Sender, text)
}

// The message a context node renders to, nil for none. A node is untrusted where its entry says so, or its caller does.
// A meter shows its cached share where meterShare (harness-3), and not where harness-2 replays a call.
func sessionHarnessMessage(item *SessionRenderItem, untrustedWriter bool, meterShare bool) (*InferMessage, error) {
	entry, err := sessionHarnessEntryOf(item.Item)
	if err != nil {
		return nil, err
	}
	if untrusted, sender := sessionHarnessEntryTrust(entry); untrusted && !item.Untrusted {
		marked := *item
		marked.Untrusted, marked.Sender = true, sender
		item = &marked
	}
	userText := func(text string) *InferMessage {
		return &InferMessage{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: sessionHarnessFence(item, text)}}}
	}
	switch entry.Type() {
	case HarnessPiEntryCompaction:
		summary, _, _, _ := entry.Compaction()
		m := userText(sessionHarnessCompactionLead + summary)
		m.cacheSummary = true
		return m, nil
	case HarnessPiEntryBranchSummary:
		summary := ""
		json.Unmarshal(entry.Field("summary"), &summary)
		return userText(sessionHarnessBranchLead + summary), nil
	case HarnessPiEntryCustomMessage:
		content := ""
		json.Unmarshal(entry.Field("content"), &content)
		m := userText(content)
		m.cacheSummary = harnessIsCustomMessageOf(entry, harnessCompactionSummaryCustomType)
		m.cacheOpening = harnessIsCustomMessageOf(entry, harnessOpeningCustomType)
		return m, nil
	case HarnessPiEntryMessage:
	default:
		// model and effort changes, usage, custom state and links render nothing
		return nil, nil
	}
	message := entry.Message()
	if message == nil {
		return nil, fmt.Errorf("%w: a message entry with no message", ErrSessionRenderRefused)
	}
	switch message.Role() {
	case HarnessPiRoleUser:
		return &InferMessage{Role: InferRoleUser, Parts: sessionHarnessParts(message.Blocks(), item, false)}, nil
	case HarnessPiRoleAssistant:
		rendered := &InferMessage{Role: InferRoleAssistant}
		var carry planReasoning
		if !item.Untrusted && !untrustedWriter && message.object.decode(harnessPlanReasoningMember, &carry) &&
			(planLoginIdKnown(carry.Provider) || ProviderKeySlug(carry.Provider)) && message.object.str("provider") == carry.Provider {
			rendered.planReasoning = &carry
		}
		texts, thinking := []string{}, []string{}
		for _, block := range message.Blocks() {
			switch block.Type() {
			case HarnessPiBlockText:
				texts = append(texts, block.Text())
			case HarnessPiBlockThinking:
				thinking = append(thinking, block.Text())
			case HarnessPiBlockToolCall:
				toolCall := block.ToolCall()
				arguments, err := sessionHarnessJson(toolCall.Arguments)
				if err != nil {
					return nil, err
				}
				rendered.ToolCalls = append(rendered.ToolCalls, &InferToolCall{Id: toolCall.Id, Name: toolCall.Name, Arguments: string(arguments)})
			}
		}
		if text := strings.Join(texts, ""); text != "" {
			rendered.Parts = []*InferPart{{Kind: InferPartText, Text: text}}
		}
		rendered.Reasoning = strings.Join(thinking, "")
		if rendered.planReasoning == nil && len(rendered.Parts) == 0 && rendered.Reasoning == "" && len(rendered.ToolCalls) == 0 {
			return nil, nil
		}
		return rendered, nil
	case HarnessPiRoleToolResult:
		if untrustedWriter {
			// The reader could not establish authorship for the entire
			// result. Keep the record's text in the untrusted-data fence.
			marked := *item
			marked.Untrusted = true
			if marked.Sender == "" {
				marked.Sender = "recorded tool result"
			}
			item = &marked
		}
		parts := sessionHarnessParts(message.Blocks(), item, true)
		// a result past the model's cap: its view, then the Harness's notice (harness_tool_result.go)
		if cut := harnessResultCapRead(message); cut != nil {
			if shown, notice, ok := cut.view(message.Text(), entry.Id()); ok {
				parts = sessionHarnessParts([]*HarnessPiBlock{NewHarnessPiTextBlock(shown)}, item, true)
				if !untrustedWriter {
					parts = append(parts, &InferPart{Kind: InferPartText, Text: "\n" + notice})
				}
			}
		}
		if !untrustedWriter {
			if meter := message.TurnMeter(); meter != nil {
				parts = append(parts, &InferPart{Kind: InferPartText, Text: "\n" + meter.text(meterShare)})
			}
		}
		return &InferMessage{Role: InferRoleTool, ToolCallId: message.ToolCallId(), Parts: parts}, nil
	case HarnessPiRoleCustom:
		content := ""
		json.Unmarshal(message.Field("content"), &content)
		return userText(content), nil
	case HarnessPiRoleBashExecution:
		command := ""
		json.Unmarshal(message.Field("command"), &command)
		return userText("$ " + command + "\n" + message.Text()), nil
	case HarnessPiRoleCompactionSummary:
		m := userText(sessionHarnessCompactionLead + message.Text())
		m.cacheSummary = true
		return m, nil
	case HarnessPiRoleBranchSummary:
		return userText(sessionHarnessBranchLead + message.Text()), nil
	}
	// a system message in the context's nodes, or a role this build does not know: nothing
	return nil, nil
}

// Reads older Harness journals using their original context selection rules.
type sessionHarness1Renderer struct{}

// Returns the identifier stored in legacy Harness journal entries.
func (sessionHarness1Renderer) Id() string { return SessionRendererHarness1 }

// Selects the legacy Harness input without recognizing the newer packed-work envelope.
func (sessionHarness1Renderer) Context(path []*SessionRenderNode, systemNodeId *Id, _ func(nodeId Id) (*SessionRenderNode, bool)) (*SessionRenderInput, error) {
	return sessionHarnessContext(path, systemNodeId, false)
}

// The entry a node's place in a context is read from.
func sessionHarnessContextEntry(node *SessionRenderNode, packedWork bool) (*HarnessPiEntry, error) {
	item := node.Item
	if packedWork && sessionHasPackedWorkArguments(item) {
		// This copy is only for structural selection. The input keeps the
		// original item and part pointers for hash, send and display.
		restored, err := SessionItemRestore(item, node.Parts, nil)
		if err != nil {
			return nil, err
		}
		item = restored
	}
	return sessionHarnessEntryOf(item)
}

// Selects system entries and context after the last compaction while preserving the original journal nodes.
func sessionHarnessContext(path []*SessionRenderNode, systemNodeId *Id, packedWork bool) (*SessionRenderInput, error) {
	entries := make([]*HarnessPiEntry, 0, len(path))
	for _, node := range path {
		entry, err := sessionHarnessContextEntry(node, packedWork)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	systemAt := len(path) - 1
	if systemNodeId != nil {
		systemAt = slices.IndexFunc(path, func(node *SessionRenderNode) bool { return node.NodeId == *systemNodeId })
		if systemAt < 0 || !sessionHarnessIsSystem(entries[systemAt]) {
			return nil, fmt.Errorf("%w: the call's system node is no system message on its path", ErrSessionRenderRefused)
		}
	}
	compactionAt := -1
	for i, entry := range entries {
		if entry.Type() == HarnessPiEntryCompaction {
			compactionAt = i
		}
	}
	keepFrom := 0
	input := &SessionRenderInput{}
	if 0 <= compactionAt {
		_, firstKept, _, _ := entries[compactionAt].Compaction()
		keepFrom = compactionAt
		for i := range compactionAt {
			if entries[i].Id() == firstKept {
				keepFrom = i
				break
			}
		}
		input.Nodes = append(input.Nodes, path[compactionAt])
	}
	for i, entry := range entries {
		if sessionHarnessIsSystem(entry) {
			if i <= systemAt {
				input.System = append(input.System, path[i])
			}
			continue
		}
		if 0 <= compactionAt && (i < keepFrom || i == compactionAt) {
			continue
		}
		input.Nodes = append(input.Nodes, path[i])
	}
	return input, nil
}

// The request (the file header's rows).
func (sessionHarness1Renderer) Render(context *SessionRenderContext) (*InferRequest, error) {
	request := &InferRequest{}
	if len(context.Params) != 0 {
		decoder := json.NewDecoder(bytes.NewReader(context.Params))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(request); err != nil {
			return nil, fmt.Errorf("%w: params harness-1 does not take: %v", ErrSessionRenderRefused, err)
		}
		if request.Messages != nil || request.Tools != nil {
			return nil, fmt.Errorf("%w: params that hold messages or tools", ErrSessionRenderRefused)
		}
	}
	system, tools, err := sessionHarness1System(context.System)
	if err != nil {
		return nil, err
	}
	if system != "" {
		request.Messages = append(request.Messages, &InferMessage{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: system}}})
	}
	request.Tools = tools
	for _, node := range context.Nodes {
		message, err := sessionHarness1Message(node)
		if err != nil {
			return nil, err
		}
		if message != nil {
			request.Messages = append(request.Messages, message)
		}
	}
	return request, nil
}

// The system text and the tools of the system messages in force: the first whole, each later one a patch.
func sessionHarness1System(items []*SessionRenderItem) (string, []*InferTool, error) {
	sectionTexts := map[string]string{}
	toolNames := []string{}
	toolsByName := map[string]*InferTool{}
	for _, item := range items {
		entry, err := sessionHarnessEntryOf(item.Item)
		if err != nil {
			return "", nil, err
		}
		message := entry.Message()
		if message == nil || message.Role() != HarnessPiRoleSystem {
			return "", nil, fmt.Errorf("%w: a system node that is no system message", ErrSessionRenderRefused)
		}
		if raw := message.Field("sections"); raw != nil {
			sections := map[string]string{}
			if err := json.Unmarshal(raw, &sections); err != nil {
				return "", nil, fmt.Errorf("%w: a system message's sections: %v", ErrSessionRenderRefused, err)
			}
			for name, text := range sections {
				sectionTexts[name] = text
			}
		}
		if raw := message.Field("toolsAdded"); raw != nil {
			added := []*HarnessPiTool{}
			if err := json.Unmarshal(raw, &added); err != nil {
				return "", nil, fmt.Errorf("%w: a system message's tools: %v", ErrSessionRenderRefused, err)
			}
			for _, tool := range added {
				schema, err := sessionHarness1Json(tool.Parameters)
				if err != nil {
					return "", nil, err
				}
				if _, held := toolsByName[tool.Name]; !held {
					toolNames = append(toolNames, tool.Name)
				}
				toolsByName[tool.Name] = &InferTool{Name: tool.Name, Description: tool.Description, Schema: schema}
			}
		}
	}
	names := []string{}
	for name := range sectionTexts {
		if name != sessionHarnessSectionFirst && name != sessionHarnessSectionLast {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if _, ok := sectionTexts[sessionHarnessSectionFirst]; ok {
		names = append([]string{sessionHarnessSectionFirst}, names...)
	}
	if _, ok := sectionTexts[sessionHarnessSectionLast]; ok {
		names = append(names, sessionHarnessSectionLast)
	}
	texts := []string{}
	for _, name := range names {
		if text := sectionTexts[name]; text != "" {
			texts = append(texts, text)
		}
	}
	var tools []*InferTool
	for _, name := range toolNames {
		tools = append(tools, toolsByName[name])
	}
	return strings.Join(texts, "\n\n"), tools, nil
}

// JSON in RFC 8785 form, nil for none; a value that is no JSON kept as written, as a string, as Pi keeps a model's.
func sessionHarness1Json(value json.RawMessage) (json.RawMessage, error) {
	if len(value) == 0 {
		return nil, nil
	}
	canonical, err := CanonicalJson(value)
	if err != nil {
		quoted, err := json.Marshal(string(value))
		if err != nil {
			return nil, err
		}
		return quoted, nil
	}
	return canonical, nil
}

// A content block list's parts: its text blocks joined as one text part, then its images, in order. The text is
// fenced where the node is untrusted.
func sessionHarness1Parts(blocks []*HarnessPiBlock, item *SessionRenderItem) []*InferPart {
	texts := []string{}
	images := []*InferPart{}
	for _, block := range blocks {
		switch block.Type() {
		case HarnessPiBlockText:
			texts = append(texts, block.Text())
		case HarnessPiBlockImage:
			mediaType := block.object.str("mimeType")
			data := block.object.str("data")
			decoded, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				// a request hash's form, a part's reference in place of its bytes: kept as written
				decoded = []byte(data)
			}
			images = append(images, &InferPart{Kind: InferPartImage, MediaType: mediaType, Data: decoded})
		}
	}
	parts := []*InferPart{}
	if text := strings.Join(texts, ""); text != "" || len(images) == 0 {
		parts = append(parts, &InferPart{Kind: InferPartText, Text: sessionHarness1Fence(item, text)})
	}
	return append(parts, images...)
}

// text as the model reads it from item: between the markers where item is untrusted.
func sessionHarness1Fence(item *SessionRenderItem, text string) string {
	if !item.Untrusted {
		return text
	}
	return HarnessUntrustedText(item.Sender, text)
}

// The message a context node renders to, nil for none. A node is untrusted where its entry says so, or its caller does.
func sessionHarness1Message(item *SessionRenderItem) (*InferMessage, error) {
	entry, err := sessionHarnessEntryOf(item.Item)
	if err != nil {
		return nil, err
	}
	if untrusted, sender := sessionHarnessEntryTrust(entry); untrusted && !item.Untrusted {
		marked := *item
		marked.Untrusted, marked.Sender = true, sender
		item = &marked
	}
	userText := func(text string) *InferMessage {
		return &InferMessage{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: sessionHarness1Fence(item, text)}}}
	}
	switch entry.Type() {
	case HarnessPiEntryCompaction:
		summary, _, _, _ := entry.Compaction()
		return userText(sessionHarnessCompactionLead + summary), nil
	case HarnessPiEntryBranchSummary:
		summary := ""
		json.Unmarshal(entry.Field("summary"), &summary)
		return userText(sessionHarnessBranchLead + summary), nil
	case HarnessPiEntryCustomMessage:
		content := ""
		json.Unmarshal(entry.Field("content"), &content)
		return userText(content), nil
	case HarnessPiEntryMessage:
	default:
		// model and effort changes, usage, custom state and links render nothing
		return nil, nil
	}
	message := entry.Message()
	if message == nil {
		return nil, fmt.Errorf("%w: a message entry with no message", ErrSessionRenderRefused)
	}
	switch message.Role() {
	case HarnessPiRoleUser:
		return &InferMessage{Role: InferRoleUser, Parts: sessionHarness1Parts(message.Blocks(), item)}, nil
	case HarnessPiRoleAssistant:
		rendered := &InferMessage{Role: InferRoleAssistant}
		texts, thinking := []string{}, []string{}
		for _, block := range message.Blocks() {
			switch block.Type() {
			case HarnessPiBlockText:
				texts = append(texts, block.Text())
			case HarnessPiBlockThinking:
				thinking = append(thinking, block.Text())
			case HarnessPiBlockToolCall:
				toolCall := block.ToolCall()
				arguments, err := sessionHarness1Json(toolCall.Arguments)
				if err != nil {
					return nil, err
				}
				rendered.ToolCalls = append(rendered.ToolCalls, &InferToolCall{Id: toolCall.Id, Name: toolCall.Name, Arguments: string(arguments)})
			}
		}
		if text := strings.Join(texts, ""); text != "" {
			rendered.Parts = []*InferPart{{Kind: InferPartText, Text: text}}
		}
		rendered.Reasoning = strings.Join(thinking, "")
		if len(rendered.Parts) == 0 && rendered.Reasoning == "" && len(rendered.ToolCalls) == 0 {
			return nil, nil
		}
		return rendered, nil
	case HarnessPiRoleToolResult:
		return &InferMessage{Role: InferRoleTool, ToolCallId: message.ToolCallId(), Parts: sessionHarness1Parts(message.Blocks(), item)}, nil
	case HarnessPiRoleCustom:
		content := ""
		json.Unmarshal(message.Field("content"), &content)
		return userText(content), nil
	case HarnessPiRoleBashExecution:
		command := ""
		json.Unmarshal(message.Field("command"), &command)
		return userText("$ " + command + "\n" + message.Text()), nil
	case HarnessPiRoleCompactionSummary:
		return userText(sessionHarnessCompactionLead + message.Text()), nil
	case HarnessPiRoleBranchSummary:
		return userText(sessionHarnessBranchLead + message.Text()), nil
	}
	// a system message in the context's nodes, or a role this build does not know: nothing
	return nil, nil
}
