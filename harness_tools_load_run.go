//go:build !ios_extension && !sidecar_http

// tools_load(names) on a weak agent's loop (HARNESS-MODES's runtime contracts, DESIGN-COMPUTE §7.4). The tool is
// weak-only and R: a strong set never declares it (HarnessToolSpec.WeakOnly), and a call from an agent that is not weak
// is refused. A call is checked whole against the calling agent's profile, its explicit tool ceiling (the Harness-owned
// copy taken at its start or reopen), the model's tool budget and the tools the device serves now; one name that fails
// any of them loads none. Accepted names wait for the next turn's admission, so a call in the same batch to a tool it
// loads finds no such tool.
//
// At each main turn's admission, the Harness rechecks what tools_load
// declared before and what it accepted since, against the current registry, ceiling, entitlement and budget, never
// against the names in the record, and journals one patch: a custom entry naming the patch's last system entry, then
// system messages adding the accepted tools' sections and declarations, with the tools whose declaration changed since
// (a price in a description, say) declared again. A loaded tool the run may no longer use stops the turn with nothing
// sent: a later system message cannot take a declaration back. A name accepted earlier that fails the recheck is not
// declared, and a call to it is refused as any undeclared tool's. After the render, every loaded tool must appear in the
// request exactly as the patch declared it.
//
// Where the model's API defers tools (InferApiForm.defersTools), a loaded tool goes to the provider as a deferred
// definition, and the tools_load result that accepted it refers to it: the provider reads the definition there, and
// everything before that result from its cache (§31.6; entry 25 §50.4 rules 1 and 9). Elsewhere the load sends the tool
// list again once, a planned break. A loaded tool that brings a skill's section, or one declared again, still moves a
// byte the provider has cached, so its load is a planned break on every API.
//
// Reopen keeps the path before a patch whose last system entry did not reach the journal, takes the names the patches
// declared and the names later tools_load results accepted as requests only, and rebuilds their tools from the current
// registry under the same checks; the next admission rechecks them again.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The model's instructions for tools_load, fixed by the build.
const harnessToolsLoadDescription = "Load more of your tools by name. They are declared from your next turn, not in " +
	"this one, so call them after this turn's results. If any name is a tool you cannot use, or the names pass your " +
	"tool budget, none of them load."

// The Pi customType of the entry that starts a tools_load patch; its data names the patch's last system entry.
const harnessToolsLoadCustomType = "ur-harness-tools-load"

var (
	// A tools_load call that is not a weak agent's own.
	errHarnessToolsLoadCaller = errors.New("tools_load runs only in a weak agent's own call")
	// A tools_load call whose arguments are not a list of names within the Harness's limits.
	errHarnessToolsLoadArgs = errors.New("tools_load takes names, a list of tool names")
	// A tool an earlier patch declared that the run may no longer use, or that did not render as declared.
	errHarnessToolsLoadRevoked = errors.New("a loaded tool no longer holds, so nothing was sent")
)

// What tools_load holds for one agent, under the agent's stateLock.
type harnessToolsLoadState struct {
	// the tools the run's tools_load patches declared, in order: requests, rechecked at every admission
	declared []string
	// the declaration the newest patch gave each of them
	declarations map[string]HarnessPiTool
	// the names calls accepted since the newest patch, in order, declared at the next turn's admission
	pending []string
	// the call that accepted each name, whose result refers to the tool where the model's API defers it
	callIds map[string]string
	// the tools the last turn's request sent deferred, which its provider's prefix does not hold
	deferred []string
}

// The state, owning its lists.
func (self *harnessToolsLoadState) clone() harnessToolsLoadState {
	return harnessToolsLoadState{declared: slices.Clone(self.declared), declarations: maps.Clone(self.declarations),
		pending: slices.Clone(self.pending), callIds: maps.Clone(self.callIds), deferred: slices.Clone(self.deferred)}
}

// What a tools_load result's details hold: the names the call accepted, which reopen reads back as requests.
type harnessToolsLoadDetails struct {
	Names []string `json:"names"`
}

// Registers tools_load for both profiles, declared only by weak agents.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{
		Name:     harnessToolToolsLoad,
		Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave},
		BuiltIn:  true,
		WeakOnly: true,
		New:      newHarnessToolsLoadTool,
	})
}

// The tools_load tool of one Harness.
type harnessToolsLoadTool struct {
	harness *Harness
	schema  []byte
}

// The tool for harness, its schema taking the Harness's name limits.
func newHarnessToolsLoadTool(harness *Harness) (HarnessTool, error) {
	if harness == nil || harness.settings == nil {
		return nil, ErrHarnessToolOff
	}
	settings := harness.settings
	schema := fmt.Appendf(nil, `{"type":"object","properties":{"names":{"type":"array","minItems":1,"maxItems":%d,`+
		`"items":{"type":"string","minLength":1,"maxLength":%d}}},"required":["names"],"additionalProperties":false}`,
		max(settings.ToolsLoadNameCount, 0), max(settings.ToolsLoadNameByteCount, 0))
	return &harnessToolsLoadTool{harness: harness, schema: schema}, nil
}

// The tool's registered name.
func (self *harnessToolsLoadTool) Name() string { return harnessToolToolsLoad }

// The model's instructions for loading tools.
func (self *harnessToolsLoadTool) Description() string { return harnessToolsLoadDescription }

// The argument schema under the Harness's limits.
func (self *harnessToolsLoadTool) Schema() []byte { return self.schema }

// Sequential, so a batch's loads are accepted in the order the model wrote them.
func (self *harnessToolsLoadTool) Mode() string { return HarnessToolSequential }

// R: a load reads the registry and changes only the agent's next request.
func (self *harnessToolsLoadTool) Tier() string { return HarnessToolTierRead }

// Accepts the call's names whole for the calling agent's next turn, or refuses them all.
func (self *harnessToolsLoadTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok {
		return nil, errHarnessToolsLoadCaller
	}
	agent, ok := self.harness.agentOf(call.AgentId())
	if !ok || agent.isClosed() || agent.run != call.Run() || agent.profile != call.Profile() {
		return nil, errHarnessToolsLoadCaller
	}
	names, err := harnessToolsLoadNames(self.harness.settings, args)
	if err != nil {
		return nil, err
	}
	accepted, held, err := agent.acceptToolsLoad(ctx, callId, names)
	if err != nil {
		return nil, err
	}
	details, err := json.Marshal(&harnessToolsLoadDetails{Names: accepted})
	if err != nil {
		return nil, err
	}
	text := strings.Builder{}
	if 0 < len(accepted) {
		fmt.Fprintf(&text, "Loaded %s; they are declared from your next turn.", strings.Join(accepted, ", "))
	}
	if 0 < len(held) {
		if 0 < text.Len() {
			text.WriteString(" ")
		}
		fmt.Fprintf(&text, "Already declared or loading: %s.", strings.Join(held, ", "))
	}
	return &HarnessToolResult{Text: text.String(), Details: details, Trust: HarnessToolTrusted}, nil
}

// The names args gives, as the schema bounds them: a list of one to ToolsLoadNameCount names, each of one to
// ToolsLoadNameByteCount bytes of UTF-8, and nothing else.
func harnessToolsLoadNames(settings *HarnessSettings, args []byte) ([]string, error) {
	decoded := struct {
		Names []string `json:"names"`
	}{}
	decoder := json.NewDecoder(bytes.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, harnessArgumentsRefused(errHarnessToolsLoadArgs, err, decoded)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: more after the arguments", errHarnessToolsLoadArgs)
	}
	if len(decoded.Names) == 0 || settings.ToolsLoadNameCount < len(decoded.Names) {
		return nil, fmt.Errorf("%w: %d names, of 1 to %d", errHarnessToolsLoadArgs, len(decoded.Names), settings.ToolsLoadNameCount)
	}
	for _, name := range decoded.Names {
		if name == "" || settings.ToolsLoadNameByteCount < len(name) || !utf8.ValidString(name) {
			return nil, fmt.Errorf("%w: a name of %d bytes, of 1 to %d", errHarnessToolsLoadArgs, len(name), settings.ToolsLoadNameByteCount)
		}
	}
	return decoded.Names, nil
}

// The weak core skill the agent's budget counts: the weak prompt and the sidecar skill for its profile.
func (self *harnessAgent) toolsLoadCoreSkill() (string, error) {
	skillText, err := self.harness.skill.Text(self.profile)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrHarnessSkillUnavailable, err)
	}
	skillText = self.harness.withThreadGuidance(HarnessStrengthWeak, self.controls, skillText)
	return harnessStrengthSkillText(HarnessStrengthWeak, skillText), nil
}

// toolSet captured strictly under the agent's ceiling, the current registry and selection's tool budget: the set a
// load adds to, so the budget counts what the run declares already.
func (self *harnessAgent) toolsLoadBase(ctx context.Context, toolSet *harnessToolSet, selection *InferCatalogResolution) (*harnessToolSet, error) {
	coreSkill, err := self.toolsLoadCoreSkill()
	if err != nil {
		return nil, err
	}
	// as the run's first section says it, which the load is held against
	coreSkill = toolSet.ownText(coreSkill)
	settings := self.harness.settings.parallelFor(self.controls)
	return toolSet.prepareLoad(ctx, settings, self.harness.tools, self.profile, slices.Clone(self.spec.Tools), nil, coreSkill,
		harnessToolBudget(settings, selection.Entry))
}

// Accepts requested, the names callId's call gave, for the next turn, checked whole with the names accepted before it:
// answers the names this call added and those already declared or pending, or the refusal, with nothing accepted.
func (self *harnessAgent) acceptToolsLoad(ctx context.Context, callId string, requested []string) ([]string, []string, error) {
	if !self.weakHarness() {
		return nil, nil, errHarnessToolsLoadCaller
	}
	for _, name := range requested {
		if hint := self.urHint(ctx, name); hint != "" {
			return nil, nil, errors.New(hint)
		}
	}
	selection, err := self.harness.modelEntry(ctx, self.currentModel())
	if err != nil {
		return nil, nil, err
	}
	toolSet, pending := func() (*harnessToolSet, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.toolSet, slices.Clone(self.toolsLoad.pending)
	}()
	base, err := self.toolsLoadBase(ctx, toolSet, selection)
	if err != nil {
		return nil, nil, err
	}
	patch, err := base.prepareLoadPatch(ctx, self.harness.settings.parallelFor(self.controls), self.harness.tools, self.profile, slices.Clone(self.spec.Tools),
		slices.Concat(pending, requested), selection, self.contextStrength())
	if err != nil {
		return nil, nil, err
	}
	next := slices.Clone(patch.next.names[len(base.names):])
	accepted, held := []string{}, []string{}
	for _, name := range requested {
		switch {
		case slices.Contains(accepted, name) || slices.Contains(held, name):
		case slices.Contains(pending, name) || !slices.Contains(next, name):
			held = append(held, name)
		default:
			accepted = append(accepted, name)
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.toolSet != toolSet || !slices.Equal(self.toolsLoad.pending, pending) {
		return nil, nil, errHarnessToolLoadSnapshot
	}
	self.toolsLoad.pending = next
	if self.toolsLoad.callIds == nil {
		self.toolsLoad.callIds = map[string]string{}
	}
	for _, name := range accepted {
		self.toolsLoad.callIds[name] = callId
	}
	return accepted, held, nil
}

// The tools of names, strictly under ceiling, the current registry and entitlement, with fresh declarations; no
// budget, which the rendered request's check counts whole.
func harnessToolsLoadRecheck(ctx context.Context, settings *HarnessSettings, registry *HarnessToolRegistry, profile HarnessProfile,
	ceiling []string, names []string) (*harnessToolSet, error) {
	selection := harnessToolSelection{ceiling: ceiling, requireRegistered: true, requireAvailable: true, deferDeclarations: true, weak: true}
	set, _, err := selectHarnessTools(ctx, settings, registry, profile, names, "", selection)
	if err != nil {
		return nil, err
	}
	if _, err := set.captureDeclarations(settings, &harnessToolSet{}, ""); err != nil {
		return nil, err
	}
	return set, nil
}

// Whether two declarations are the same bytes.
func harnessPiToolSame(a HarnessPiTool, b HarnessPiTool) bool {
	return a.Name == b.Name && a.Description == b.Description && bytes.Equal(a.Parameters, b.Parameters)
}

// Brings the loaded tools to selection at a main turn's admission, as the file header says: rechecks the declared
// tools and declares again any whose declaration changed, declares the accepted ones that still hold, and journals
// them as one patch. A declared tool that no longer holds answers errHarnessToolsLoadRevoked, with nothing journaled.
func (self *harnessAgent) admitToolsLoad(ctx context.Context, selection *InferCatalogResolution) error {
	toolSet, state, leaf := func() (*harnessToolSet, harnessToolsLoadState, string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.toolSet, self.toolsLoad.clone(), self.leafNodeId
	}()
	if len(state.declared) == 0 && len(state.pending) == 0 {
		return nil
	}
	settings := self.harness.settings.parallelFor(self.controls)
	ceiling := slices.Clone(self.spec.Tools)
	next := toolSet
	tools := []*HarnessPiTool{}
	if 0 < len(state.declared) {
		current, err := harnessToolsLoadRecheck(ctx, settings, self.harness.tools, self.profile, ceiling, state.declared)
		if err != nil {
			return fmt.Errorf("%w: %w", errHarnessToolsLoadRevoked, err)
		}
		for i, declaration := range current.declarations {
			if held, ok := state.declarations[declaration.Name]; !ok || !harnessPiToolSame(held, declaration) {
				declared := declaration
				tools = append(tools, &declared)
			}
			if _, _, ok := next.tool(current.names[i]); !ok {
				// a reopen whose recheck failed then: the executor comes from the registry, never the record
				next = next.union(&harnessToolSet{names: current.names[i : i+1], tools: current.tools[i : i+1], specs: current.specs[i : i+1]})
			}
		}
	}
	var sections []*HarnessPiSection
	added := []string{}
	if 0 < len(state.pending) && self.weakHarness() {
		patch, err := func() (*harnessToolLoadPatch, error) {
			base, err := self.toolsLoadBase(ctx, next, selection)
			if err != nil {
				return nil, err
			}
			return base.prepareLoadPatch(ctx, settings, self.harness.tools, self.profile, ceiling, state.pending, selection, self.contextStrength())
		}()
		if err != nil {
			// fail closed: none of them is declared, and a call to one is refused as any undeclared tool's
			self.harness.log.Warningf("[harness]loaded tools were not declared at the turn's admission: %v", err)
		} else {
			next = patch.next
			sections = patch.sections
			for _, tool := range patch.tools {
				added = append(added, tool.Name)
			}
			tools = append(tools, patch.tools...)
		}
	}
	if len(sections) == 0 && len(tools) == 0 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.toolSet == toolSet {
			self.toolSet = next
			self.toolsLoad.pending = nil
		}
		return nil
	}
	now := self.harness.clock.Now()
	startId := NewHarnessPiEntryId()
	patches := harnessPiSystemEntries(startId, sections, harnessPiSystemToolRuns(sections, tools, settings.SystemToolByteCount), now)
	tailId := patches[len(patches)-1].Id()
	tail, err := json.Marshal(tailId)
	if err != nil {
		return err
	}
	start := NewHarnessPiCustomEntry(startId, leaf, now, harnessToolsLoadCustomType, tail)
	if func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.toolSet != toolSet || self.leafNodeId != leaf
	}() {
		return errHarnessToolLoadSnapshot
	}
	for _, entry := range append([]*HarnessPiEntry{start}, patches...) {
		if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
			return err
		}
	}
	// a deferred definition joins the context after all the provider has cached; a section, or a tool declared again, not
	kept := self.harness.apiForm(selection).defersTools() && len(sections) == 0 && len(tools) == len(added)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.toolSet = next
	self.leafNodeId = tailId
	self.systemNodeId = tailId
	if !kept {
		self.noteCacheBreakWithLock(InferCacheBreakToolLoad)
	}
	for _, node := range self.contextNodes {
		// a compaction branch from before the patch takes the system in force at its node
		node.needsToolsLoadPatch = true
	}
	if self.toolsLoad.declarations == nil {
		self.toolsLoad.declarations = map[string]HarnessPiTool{}
	}
	self.toolsLoad.declared = append(self.toolsLoad.declared, added...)
	for _, tool := range tools {
		self.toolsLoad.declarations[tool.Name] = *tool
	}
	self.toolsLoad.pending = nil
	return nil
}

// Checks that the rendered request declares every loaded tool exactly as its newest patch did, and that the agent
// holds each one's tool.
func (self *harnessAgent) checkLoadedToolsRendered(request *InferRequest) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, name := range self.toolsLoad.declared {
		declaration, ok := self.toolsLoad.declarations[name]
		index := slices.IndexFunc(request.Tools, func(tool *InferTool) bool { return tool != nil && tool.Name == name })
		if _, _, held := self.toolSet.tool(name); !ok || !held || index < 0 {
			return fmt.Errorf("%w: %s is not declared", errHarnessToolsLoadRevoked, name)
		}
		rendered := request.Tools[index]
		if rendered.Description != declaration.Description || !bytes.Equal(rendered.Schema, declaration.Parameters) {
			return fmt.Errorf("%w: %s did not render as declared", errHarnessToolsLoadRevoked, name)
		}
	}
	return nil
}

// Sends the tools tools_load declared deferred, where the model's API takes them so: marks each one's definition in
// request, has the result of the call that accepted it refer to it, and answers their names. A tool whose result is no
// longer in the context, as after a compaction, stays declared with the others. The marks are for the provider's writer
// alone, and the record keeps the request without them. What is marked is a copy, since a journal may keep what it
// rendered.
func (self *harnessAgent) deferLoadedTools(request *InferRequest, selection *InferCatalogResolution) []string {
	if !self.harness.apiForm(selection).defersTools() {
		return nil
	}
	state := func() harnessToolsLoadState {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.toolsLoad.clone()
	}()
	names := []string{}
	references := map[int][]inferCacheToolReference{}
	tools, messages := slices.Clone(request.Tools), slices.Clone(request.Messages)
	for _, name := range state.declared {
		callId := state.callIds[name]
		at := slices.IndexFunc(messages, func(message *InferMessage) bool {
			return message != nil && message.Role == InferRoleTool && message.ToolCallId == callId
		})
		index := slices.IndexFunc(tools, func(tool *InferTool) bool { return tool != nil && tool.Name == name })
		if callId == "" || at < 0 || index < 0 {
			continue
		}
		tool, deferred := *tools[index], true
		tool.deferLoading = &deferred
		tools[index] = &tool
		references[at] = append(references[at], inferCacheToolReference{afterParts: len(messages[at].Parts), name: name})
		names = append(names, name)
	}
	for at, loaded := range references {
		message := *messages[at]
		message.cacheToolReferences = loaded
		messages[at] = &message
	}
	request.Tools, request.Messages = tools, messages
	return names
}

// The last system entry the tools_load patch entry starts, and whether entry starts one.
func harnessToolsLoadTail(entry *HarnessPiEntry) (string, bool) {
	if entry == nil || entry.Type() != HarnessPiEntryCustom || entry.object.str("customType") != harnessToolsLoadCustomType {
		return "", false
	}
	return entry.object.str("data"), true
}

// Keeps only the path before a tools_load patch whose last system entry did not reach the journal.
func harnessCompleteToolsLoadPath(path []*HarnessJournalNode) []*HarnessJournalNode {
	for i, node := range path {
		tailId, started := harnessToolsLoadTail(node.Entry)
		if !started {
			continue
		}
		complete := false
		for _, patch := range path[i+1:] {
			if !sessionHarnessIsSystem(patch.Entry) {
				break
			}
			if patch.Entry.Id() == tailId {
				complete = true
				break
			}
		}
		if tailId == "" || !complete {
			return path[:i]
		}
	}
	return path
}

// What a reopened run's path says tools_load did: the names its patches declared, in order, each with its newest
// declaration, and the names tools_load results accepted after the newest patch, all requests only.
func harnessReopenedToolsLoad(path []*HarnessJournalNode) harnessToolsLoadState {
	state := harnessToolsLoadState{declarations: map[string]HarnessPiTool{}, callIds: map[string]string{}}
	tailId := ""
	for _, node := range path {
		entry := node.Entry
		if tail, started := harnessToolsLoadTail(entry); started {
			tailId = tail
			state.pending = nil
			continue
		}
		message := entry.Message()
		if message == nil {
			continue
		}
		for _, name := range message.toolsRemoved() {
			// a run taken up on another model took it back (harness_continue_tools.go)
			state.declared = slices.DeleteFunc(state.declared, func(held string) bool { return held == name })
			state.pending = slices.DeleteFunc(state.pending, func(held string) bool { return held == name })
			delete(state.declarations, name)
		}
		if tailId != "" && message.Role() == HarnessPiRoleSystem {
			declared := []*HarnessPiTool{}
			message.object.decode("toolsAdded", &declared)
			for _, tool := range declared {
				if tool == nil {
					continue
				}
				if _, held := state.declarations[tool.Name]; !held {
					state.declared = append(state.declared, tool.Name)
				}
				state.declarations[tool.Name] = *tool
			}
			if entry.Id() == tailId {
				tailId = ""
			}
			continue
		}
		if message.Role() == HarnessPiRoleToolResult && message.ToolName() == harnessToolToolsLoad && !message.IsError() {
			details := harnessToolsLoadDetails{}
			if json.Unmarshal(message.Details(), &details) != nil {
				continue
			}
			for _, name := range details.Names {
				if !slices.Contains(state.pending, name) && !slices.Contains(state.declared, name) {
					state.pending = append(state.pending, name)
					state.callIds[name] = message.ToolCallId()
				}
			}
		}
	}
	return state
}

// toolSet with the tools a reopened run's patches declared, rebuilt from the current registry under its ceiling;
// toolSet unchanged where they do not hold now, so the next admission stops the turn.
func (self *Harness) reopenedToolsLoad(ctx context.Context, profile HarnessProfile, ceiling []string, toolSet *harnessToolSet,
	state harnessToolsLoadState) *harnessToolSet {
	if len(state.declared) == 0 {
		return toolSet
	}
	current, err := harnessToolsLoadRecheck(ctx, self.settings, self.tools, profile, ceiling, state.declared)
	if err != nil {
		self.log.Warningf("[harness]a reopened run's loaded tools do not hold now: %v", err)
		return toolSet
	}
	return toolSet.union(&harnessToolSet{names: current.names, tools: current.tools, specs: current.specs})
}

// Where on path the run's newest tools_load patch ends, -1 for none.
func harnessToolsLoadPatchAt(path []*HarnessJournalNode) int {
	at := -1
	tailId := ""
	for i, node := range path {
		if tail, started := harnessToolsLoadTail(node.Entry); started {
			tailId = tail
			continue
		}
		if tailId != "" && node.Entry.Id() == tailId {
			at = i
			tailId = ""
		}
	}
	return at
}

// The system message a compaction branch from before a tools_load patch carries: it adds nothing, so the summary's
// call renders the system in force at the branch's node, and it sends no tools.
func newHarnessToolsLoadBranchPatch(parentId string, now time.Time) *HarnessPiEntry {
	return NewHarnessPiMessageEntry(NewHarnessPiEntryId(), parentId, now, NewHarnessPiSystemMessage(nil, nil, now.UnixMilli()))
}
