//go:build !ios_extension && !sidecar_http

// Plans a lean context_edit as a new Pi branch. No original node is changed.
// The loop may publish a branch only after it can supply trusted approval
// provenance and commit its selected leaf with the record. This planner does
// not register a tool, adopt a leaf, or change the run's security state.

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

var errHarnessContextEditRefused = errors.New("context edit refused")

// A protocol tool name written into a drop stub never carries free-form text.
var harnessContextEditResultNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Arguments carry no protection metadata. Only the native execution evidence
// can attest that a result does not record an approval.
type harnessContextEditArgs struct {
	Op      string   `json:"op"`
	Ids     []string `json:"ids"`
	Summary string   `json:"summary"`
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
)

// A node of the active single-run path, together with provenance held by
// the native loop and its journal, never the model's tool arguments.
type harnessContextEditNode struct {
	entry     *HarnessPiEntry
	tool      *HarnessJournalTool
	authority harnessContextEditAuthority
	untrusted bool
	sender    string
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
		if !harnessContextEditResultNamePattern.MatchString(message.ToolName()) || len(message.Blocks()) == 0 {
			return nil, errHarnessContextEditRefused
		}
		for _, block := range message.Blocks() {
			if block == nil || block.Type() != HarnessPiBlockText {
				return nil, errHarnessContextEditRefused
			}
		}
		text := message.Text()
		replacement := fmt.Sprintf("[%s result, %d bytes dropped]", message.ToolName(), len(text))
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
			(node.tool == nil || node.tool.Name != message.ToolName() || node.tool.KeepFalse || sessionMailTool(node.tool.Name)) {
			return nil, errHarnessContextEditRefused
		}
	}
	selected := []harnessContextEditTurn{}
	if len(args.Ids) == 0 {
		selected = append(selected, turns[len(turns)-1])
	} else {
		seen := map[string]bool{}
		for _, id := range args.Ids {
			i := slices.IndexFunc(turns, func(turn harnessContextEditTurn) bool { return path[turn.first].entry.Id() == id })
			if i < 0 || seen[id] {
				return nil, errHarnessContextEditRefused
			}
			seen[id] = true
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
	if !finished || current.last != len(path)-1 || !slices.ContainsFunc(path[currentIndex].entry.Message().ToolCalls(),
		func(call *HarnessPiToolCall) bool { return call.Name == harnessContextProjectionEditorName }) {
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
	first := len(path)
	for index := range edits {
		first = min(first, index)
	}
	branch := &harnessContextEditBranch{previousLeafId: path[len(path)-1].entry.Id(), previousSystemId: systemId,
		newSystemId: systemId, tainted: tainted, marks: marks}
	parentId, _ = path[first].entry.ParentId()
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
			if node.tool == nil || node.tool.Name != message.ToolName() || sessionMailTool(node.tool.Name) ||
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
		branch.entries = append(branch.entries, &next)
		seen[id], parentId = true, id
	}
	return branch, nil
}
