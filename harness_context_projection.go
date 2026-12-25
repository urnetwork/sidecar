//go:build !ios_extension && !sidecar_http

// Plans a weak context_edit as a new Pi branch. No original node is changed.
// The branch starts with a custom entry naming the leaf it leaves and its own
// last entry, then copies the path from the first edited turn on, edited, with
// fresh IDs. The loop publishes it (harness_context_edit.go) only with the
// native approval evidence it observed and the leaf it held. This planner
// does not register a tool, adopt a leaf, or change the run's security state.

package sidecar

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The planner recognizes the proposed control but does not register it.
const harnessContextProjectionEditorName = "context_edit"

// The Pi customType of the entry that starts a context_edit branch.
const harnessContextEditCustomType = "ur-harness-context-edit"

// What a context_edit branch's start entry holds: the leaf it leaves, its own
// last entry, its op and the original entries it replaced. The Harness writes
// it; nothing in it comes from the model's arguments.
type harnessContextEditStart struct {
	From    string   `json:"from"`
	Tail    string   `json:"tail"`
	Op      string   `json:"op"`
	Targets []string `json:"targets"`
	// More targets than HarnessSettings.ContextEditTargetCount, an id a line, in place of Targets. Raw, since a string the
	// journal kept by its hash alone is another value here, which loses the list and leaves the branch readable.
	TargetLines json.RawMessage `json:"target_lines,omitempty"`
}

// The original entries the edit replaced, in either form.
func (self *harnessContextEditStart) targets() []string {
	lines := ""
	if json.Unmarshal(self.TargetLines, &lines) != nil {
		return self.Targets
	}
	return strings.Split(lines, "\n")
}

// The start entry's data, and whether entry starts a context_edit branch.
func harnessContextEditStartOf(entry *HarnessPiEntry) (*harnessContextEditStart, bool) {
	if entry == nil || entry.Type() != HarnessPiEntryCustom || entry.object.str("customType") != harnessContextEditCustomType {
		return nil, false
	}
	start := &harnessContextEditStart{}
	if json.Unmarshal(entry.Field("data"), start) != nil {
		return &harnessContextEditStart{}, true
	}
	return start, true
}

// The last entry of the branch this entry starts, where the harness edited or compacted its own context, and whether it
// starts one. The entries from here to that last one repeat what the run said before.
func (self *HarnessPiEntry) ContextEditTail() (string, bool) {
	start, ok := harnessContextEditStartOf(self)
	if !ok {
		return "", false
	}
	return start.Tail, true
}

var errHarnessContextEditRefused = errors.New("context edit refused")

// A protocol tool name written into a drop stub never carries free-form text.
var harnessContextEditResultNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Arguments carry no protection metadata. Only the native execution evidence
// can attest that a result does not record an approval.
type harnessContextEditArgs struct {
	// Only the native compaction trigger sets this. The argument decoder rejects extra keys.
	clearing bool
	Op       string   `json:"op"`
	Ids      []string `json:"ids"`
	Summary  string   `json:"summary"`
}

// Strict arguments, including duplicate and unknown field refusal.
func parseHarnessContextEditArgs(raw []byte) (*harnessContextEditArgs, error) {
	canonical, err := CanonicalJson(raw)
	if err != nil {
		return nil, errHarnessContextEditRefused
	}
	fields := map[string]json.RawMessage{}
	if json.Unmarshal(canonical, &fields) != nil {
		return nil, errHarnessContextEditRefused
	}
	for key := range fields {
		if key != "op" && key != "ids" && key != "summary" {
			return nil, errHarnessContextEditRefused
		}
	}
	args := &harnessContextEditArgs{}
	if json.Unmarshal(canonical, args) != nil || args.Op == "" {
		return nil, errHarnessContextEditRefused
	}
	return args, nil
}

// The zero value is deliberately unknown and uneditable. An approved,
// refused or unresolved outward action is not a clear result.
type harnessContextEditAuthority uint8

const (
	harnessContextEditUnknown harnessContextEditAuthority = iota
	harnessContextEditOrdinary
	harnessContextEditApproval
	// the person's own answer, as ask_person returns it: a human message, never a target
	harnessContextEditPerson
)

// A node of the active single-run path, together with provenance held by
// the native loop and its journal, never the model's tool arguments.
type harnessContextEditNode struct {
	entry     *HarnessPiEntry
	tool      *HarnessJournalTool
	authority harnessContextEditAuthority
	untrusted bool
	sender    string
	// On a planned branch, the original entry the node copies; "" for the
	// start entry and a new summary.
	copyOf string
}

// A branch proposal. Nothing here moves the active leaf. A future commit has
// to check the previous leaf/system and retain at least these run restrictions.
type harnessContextEditBranch struct {
	previousLeafId   string
	previousSystemId string
	newSystemId      string
	entries          []*harnessContextEditNode
	tainted          bool
	marks            HarnessMark
}

// Names more replaced entries than targetCount as one text. The journal takes an entry past the session record's item
// (RecordBodySettings.SessionItemByteCount) only where strings set apart make it fit, and an entry id is too short to be.
func (self *harnessContextEditBranch) packTargets(targetCount int) error {
	entry := self.entries[0].entry
	start, ok := harnessContextEditStartOf(entry)
	if !ok || len(start.Targets) <= targetCount {
		return nil
	}
	lines, err := json.Marshal(strings.Join(start.Targets, "\n"))
	if err != nil {
		return err
	}
	start.Targets, start.TargetLines = []string{}, lines
	data, err := json.Marshal(start)
	if err != nil {
		return err
	}
	entry.object.setRaw("data", data)
	return nil
}

// A completed assistant turn and all of its results, consecutive and ordered.
type harnessContextEditTurn struct {
	first, last int
}

// Finds a finished assistant/tool exchange. A partial, duplicate, unmatched,
// unknown or out-of-order pair is not eligible for any operation.
func harnessContextFinishedTurn(path []*harnessContextEditNode, first int, end int) (harnessContextEditTurn, bool) {
	message := path[first].entry.Message()
	if message == nil || message.Role() != HarnessPiRoleAssistant {
		return harnessContextEditTurn{}, false
	}
	for _, block := range message.Blocks() {
		if block == nil {
			return harnessContextEditTurn{}, false
		}
	}
	calls := message.ToolCalls()
	if len(calls) == 0 {
		if first+1 < len(path) {
			if next := path[first+1].entry.Message(); next != nil && next.Role() == HarnessPiRoleToolResult {
				return harnessContextEditTurn{}, false
			}
		}
		return harnessContextEditTurn{first: first, last: first}, message.StopReason() == HarnessPiStopStop
	}
	if message.StopReason() != HarnessPiStopToolUse || end <= first+len(calls) {
		return harnessContextEditTurn{}, false
	}
	seen := map[string]bool{}
	for i, call := range calls {
		result := path[first+i+1].entry.Message()
		if call.Id == "" || seen[call.Id] || result == nil || result.Role() != HarnessPiRoleToolResult ||
			result.ToolCallId() != call.Id || result.ToolName() != call.Name {
			return harnessContextEditTurn{}, false
		}
		seen[call.Id] = true
	}
	last := first + len(calls)
	if last+1 < len(path) {
		if following := path[last+1].entry.Message(); following != nil && following.Role() == HarnessPiRoleToolResult {
			return harnessContextEditTurn{}, false
		}
	}
	return harnessContextEditTurn{first: first, last: last}, true
}

// The journal keeps the admitted built-in for retention. A command's Pi result
// stays paired with its ur call, and its commandTool records that same built-in.
// Neither a message field by itself nor a different command can authorize a copy.
func harnessContextResultMatches(tool *HarnessJournalTool, message *HarnessPiMessage) bool {
	if tool == nil || tool.Name == "" {
		return false
	}
	if len(message.Field("commandTool")) == 0 {
		return tool.Name == message.ToolName()
	}
	return tool.BuiltIn && tool.Name != harnessToolUr && message.ToolName() == harnessToolUr &&
		tool.Name == message.object.str("commandTool")
}

// Selects each named result once. A call ID repeated on the path is ambiguous
// even when only one of its results is in an editable turn.
func harnessContextEditResults(path []*harnessContextEditNode, args *harnessContextEditArgs, eligible map[int]bool) (map[int]*harnessContextEditNode, error) {
	edits := map[int]*harnessContextEditNode{}
	if len(args.Ids) == 0 || args.Summary != "" {
		return nil, errHarnessContextEditRefused
	}
	for _, id := range args.Ids {
		selected := -1
		for i, node := range path {
			message := node.entry.Message()
			match := id != "" && (node.entry.Id() == id || (message != nil && message.Role() == HarnessPiRoleToolResult && message.ToolCallId() == id))
			if !match {
				continue
			}
			if selected != -1 {
				return nil, errHarnessContextEditRefused
			}
			selected = i
		}
		if selected < 0 || !eligible[selected] || path[selected].authority != harnessContextEditOrdinary || edits[selected] != nil {
			return nil, errHarnessContextEditRefused
		}
		original := path[selected]
		message := original.entry.Message()
		if !harnessContextResultMatches(original.tool, message) ||
			!harnessContextEditResultNamePattern.MatchString(original.tool.Name) || len(message.Blocks()) == 0 {
			return nil, errHarnessContextEditRefused
		}
		for _, block := range message.Blocks() {
			if block == nil || block.Type() != HarnessPiBlockText {
				return nil, errHarnessContextEditRefused
			}
		}
		text := message.Text()
		replacement := fmt.Sprintf("[%s result, %d bytes dropped]", original.tool.Name, len(text))
		if args.clearing {
			replacement = fmt.Sprintf("[%s result, %d bytes. Use result_read with id %q]", original.tool.Name, len(text), original.entry.Id())
		}
		if args.Op == "shorten" {
			lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
			if len(lines) < 3 {
				return nil, errHarnessContextEditRefused
			}
			replacement = lines[0] + "\n[... result shortened ...]\n" + lines[len(lines)-1]
		}
		message.object.set("content", []*HarnessPiBlock{NewHarnessPiTextBlock(replacement)})
		copyNode := *original
		copyNode.entry = original.entry.Clone()
		copyNode.entry.object.set("message", message)
		edits[selected] = &copyNode
	}
	return edits, nil
}

// A summary replaces only contiguous complete assistant turns. The person's
// messages and system patches are never in these ranges. The agent's summary
// is fenced as such, not promoted to the person's instructions.
func harnessContextEditSummary(path []*harnessContextEditNode, args *harnessContextEditArgs, turns []harnessContextEditTurn,
	maxSummaryBytes int, now time.Time) (map[int]*harnessContextEditNode, error) {
	if strings.TrimSpace(args.Summary) == "" || maxSummaryBytes < len(args.Summary) || len(turns) == 0 {
		return nil, errHarnessContextEditRefused
	}
	// Prose can quote any result the model remembers, not just those in ids.
	// Do not synthesize a durable summary from a path with withheld data.
	for _, node := range path {
		if message := node.entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult &&
			(!harnessContextResultMatches(node.tool, message) || node.tool.KeepFalse || sessionMailTool(node.tool.Name)) {
			return nil, errHarnessContextEditRefused
		}
	}
	selected := []harnessContextEditTurn{}
	if len(args.Ids) == 0 {
		selected = append(selected, turns[len(turns)-1])
	} else {
		seen := map[int]bool{}
		for _, id := range args.Ids {
			// A turn is named by its entry's ID or by the ID of one of its
			// calls, the one the model can see; a call ID repeated on the
			// path is ambiguous.
			i := slices.IndexFunc(turns, func(turn harnessContextEditTurn) bool { return path[turn.first].entry.Id() == id })
			if i < 0 && id != "" {
				matches := 0
				for _, node := range path {
					if message := node.entry.Message(); message != nil && message.Role() == HarnessPiRoleAssistant &&
						slices.ContainsFunc(message.ToolCalls(), func(call *HarnessPiToolCall) bool { return call != nil && call.Id == id }) {
						matches += 1
					}
				}
				if matches == 1 {
					i = slices.IndexFunc(turns, func(turn harnessContextEditTurn) bool {
						return slices.ContainsFunc(path[turn.first].entry.Message().ToolCalls(), func(call *HarnessPiToolCall) bool { return call.Id == id })
					})
				}
			}
			if i < 0 || seen[i] {
				return nil, errHarnessContextEditRefused
			}
			seen[i] = true
			selected = append(selected, turns[i])
		}
	}
	slices.SortFunc(selected, func(left harnessContextEditTurn, right harnessContextEditTurn) int { return left.first - right.first })
	first, last := selected[0].first, selected[0].first-1
	for _, turn := range selected {
		if turn.first != last+1 {
			return nil, errHarnessContextEditRefused
		}
		for index := turn.first + 1; index <= turn.last; index++ {
			if path[index].authority != harnessContextEditOrdinary {
				return nil, errHarnessContextEditRefused
			}
		}
		last = turn.last
	}
	// The fixed native wrapper fences the model's prose without labelling
	// a clean run or its summary record as having read outside data.
	summary := HarnessUntrustedText("agent context summary", args.Summary)
	edits := map[int]*harnessContextEditNode{first: {
		entry: NewHarnessPiBranchSummaryEntry("", "", now, path[last].entry.Id(), summary),
	}}
	for i := first + 1; i <= last; i++ {
		edits[i] = nil
	}
	return edits, nil
}

// Produces a new suffix with fresh IDs, without writing or mutating the parent
// path. A prior compaction is a conservative editing boundary for this phase.
func planHarnessContextEdit(path []*harnessContextEditNode, systemId string, currentTurnId string, args *harnessContextEditArgs,
	tainted bool, marks HarnessMark, maxSummaryBytes int, now time.Time, nextId func() string) (*harnessContextEditBranch, error) {
	if len(path) == 0 || args == nil || nextId == nil {
		return nil, errHarnessContextEditRefused
	}
	seen := map[string]bool{}
	parentId, currentIndex, lower := "", -1, 0
	latestSystemId := ""
	for i, node := range path {
		if node == nil || node.entry == nil || node.entry.Id() == "" || seen[node.entry.Id()] {
			return nil, errHarnessContextEditRefused
		}
		if previous, held := node.entry.ParentId(); (i > 0 && (!held || previous != parentId)) || (i == 0 && held) {
			return nil, errHarnessContextEditRefused
		}
		id := node.entry.Id()
		if sessionHarnessIsSystem(node.entry) {
			latestSystemId = id
		}
		if id == currentTurnId {
			currentIndex = i
		}
		if node.entry.Type() == HarnessPiEntryCompaction {
			lower = i + 1
		}
		seen[id], parentId = true, id
	}
	if systemId == "" || latestSystemId != systemId || currentIndex < max(lower, 1) {
		return nil, errHarnessContextEditRefused
	}
	current, finished := harnessContextFinishedTurn(path, currentIndex, len(path))
	if !finished {
		return nil, errHarnessContextEditRefused
	}
	// A model edits in its own turn, which ends the path. A clearing also falls due on a prompt's first call, with the
	// person's message after the newest turn, and the branch copies that message as it is.
	if !args.clearing && (current.last != len(path)-1 || !slices.ContainsFunc(path[currentIndex].entry.Message().ToolCalls(),
		func(call *HarnessPiToolCall) bool { return call.Name == harnessContextProjectionEditorName })) {
		return nil, errHarnessContextEditRefused
	}
	turns := []harnessContextEditTurn{}
	editable := map[int]bool{}
	for i := lower; i < currentIndex; i++ {
		turn, ok := harnessContextFinishedTurn(path, i, currentIndex)
		if !ok {
			continue
		}
		turns = append(turns, turn)
		for index := turn.first + 1; index <= turn.last; index++ {
			editable[index] = true
		}
		i = turn.last
	}
	var edits map[int]*harnessContextEditNode
	var err error
	switch args.Op {
	case "drop", "shorten":
		edits, err = harnessContextEditResults(path, args, editable)
	case "summarize":
		edits, err = harnessContextEditSummary(path, args, turns, maxSummaryBytes, now)
	default:
		err = errHarnessContextEditRefused
	}
	if err != nil || len(edits) == 0 {
		return nil, errHarnessContextEditRefused
	}
	// The branch starts at the first edited turn's start, so a turn's call and
	// its results stay together on one side of the start entry.
	first := len(path)
	targets := []string{}
	for index := range path {
		if _, edited := edits[index]; !edited {
			continue
		}
		targets = append(targets, path[index].entry.Id())
		start := index
		for _, turn := range turns {
			if turn.first <= index && index <= turn.last {
				start = turn.first
			}
		}
		first = min(first, start)
	}
	if first < max(lower, 1) || currentIndex < first {
		return nil, errHarnessContextEditRefused
	}
	branch := &harnessContextEditBranch{previousLeafId: path[len(path)-1].entry.Id(), previousSystemId: systemId,
		newSystemId: systemId, tainted: tainted, marks: marks}
	parentId, _ = path[first].entry.ParentId()
	startId := nextId()
	if _, err := hex.DecodeString(startId); err != nil || len(startId) != 8 || seen[startId] {
		return nil, errHarnessContextEditRefused
	}
	seen[startId] = true
	startNode := &harnessContextEditNode{}
	branch.entries = append(branch.entries, startNode)
	copies := map[string]string{}
	parentId = startId
	for index := first; index < len(path); index++ {
		original := path[index]
		node := original
		if replacement, changed := edits[index]; changed {
			if replacement == nil {
				continue
			}
			node = replacement
		}
		id := nextId()
		if _, err := hex.DecodeString(id); err != nil || len(id) != 8 || seen[id] {
			return nil, errHarnessContextEditRefused
		}
		next := *node
		if message := node.entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
			// Retention belongs to the original result's admission, not the
			// message body. Without its native form we cannot copy live text.
			if !harnessContextResultMatches(node.tool, message) || sessionMailTool(node.tool.Name) ||
				(node.tool.Name == WebSearchToolName && node.tool.KeepFalse && len(node.tool.SearchStub) == 0) {
				return nil, errHarnessContextEditRefused
			}
			tool := *node.tool
			tool.SearchStub = bytes.Clone(node.tool.SearchStub)
			next.tool = &tool
		}
		next.entry = node.entry.Clone()
		next.entry.object.set("id", id)
		if parentId == "" {
			next.entry.object.setRaw("parentId", json.RawMessage("null"))
		} else {
			next.entry.object.set("parentId", parentId)
		}
		if original.entry.Id() == systemId {
			branch.newSystemId = id
		}
		if node == original {
			next.copyOf = original.entry.Id()
			copies[original.entry.Id()] = id
		} else if replacement := edits[index]; replacement != nil && replacement.entry.Type() != HarnessPiEntryBranchSummary {
			// an edited result still copies its original's place
			next.copyOf = original.entry.Id()
			copies[original.entry.Id()] = id
		}
		branch.entries = append(branch.entries, &next)
		seen[id], parentId = true, id
	}
	// A copied entry that names another entry of the suffix by ID (a
	// tools_load patch's or a change in strength's last system entry, an earlier
	// edit's tail) names its copy, so its own completeness reads the same.
	for _, node := range branch.entries[1:] {
		if node.entry.Type() != HarnessPiEntryCustom {
			continue
		}
		if earlier, ok := harnessContextEditStartOf(node.entry); ok {
			if copied, held := copies[earlier.Tail]; held {
				earlier.Tail = copied
				data, err := json.Marshal(earlier)
				if err != nil {
					return nil, errHarnessContextEditRefused
				}
				node.entry.object.setRaw("data", data)
			}
			continue
		}
		named := ""
		if json.Unmarshal(node.entry.Field("data"), &named) == nil {
			if copied, held := copies[named]; held {
				node.entry.object.set("data", copied)
			}
		}
	}
	data, err := json.Marshal(&harnessContextEditStart{From: branch.previousLeafId, Tail: parentId, Op: args.Op, Targets: targets})
	if err != nil {
		return nil, errHarnessContextEditRefused
	}
	startParent, _ := path[first].entry.ParentId()
	startNode.entry = NewHarnessPiCustomEntry(startId, startParent, now, harnessContextEditCustomType, data)
	return branch, nil
}
