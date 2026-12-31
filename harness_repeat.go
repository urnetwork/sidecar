//go:build !ios_extension && !sidecar_http

// A result that the prompt had before says so (§31.5). From the second time on, whatever came between, a line of the
// Harness's own stands after it: at which turn it was, that the session changed nothing since where that is so, and for a
// call whose arguments were refused, what to leave out where that alone makes it right. It goes by the call and its answer
// alone, and holds no word of either but a plain name. The loop guard (harness_amplifier.go) is what stops a run that goes
// on with it.
package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// The member of a tool result that says it isn't the first of its kind.
const harnessRepeatMember = "repeat"

// How a result repeats an earlier one of its prompt: the same call with the same answer, or another call that was refused or
// failed for the same reason, by the names of harness_progress.go.
type harnessRepeat struct {
	Kind string `json:"kind"`
	// The turn of the last one before it, as the status line numbers it, 0 for one of the same turn.
	Turn int `json:"turn,omitempty"`
	// Whether the session changed nothing since.
	Unchanged bool `json:"unchanged,omitempty"`
	// The member that a refused call is right without.
	LeaveOut string `json:"leaveOut,omitempty"`
	// How many there were before it.
	count int
}

// The line for the model, all of whose words are fixed.
func (self *harnessRepeat) text() string {
	at := "earlier in this turn"
	if 0 < self.Turn {
		at = "at turn " + strconv.Itoa(self.Turn)
	}
	since := ""
	if self.Unchanged {
		since = ", and you changed nothing since"
	}
	switch self.Kind {
	case harnessStallRefused:
		text := "[sidecar] Refused as " + at + ", for the same reason."
		if self.LeaveOut != "" {
			text += fmt.Sprintf(" Leave %q out: the rest of your call is right.", self.LeaveOut)
		}
		return text
	case harnessStallFailed:
		return "[sidecar] Failed as " + at + ", for the same reason" + since + "."
	}
	return "[sidecar] The same call as " + at + ", with the same answer" + since + "."
}

// The line that says of a result that it isn't the first of its kind, empty for one that is.
func (self *HarnessPiMessage) repeatText() string {
	if self.Role() != HarnessPiRoleToolResult {
		return ""
	}
	raw := self.Field(harnessRepeatMember)
	repeat := &harnessRepeat{}
	if raw == nil || json.Unmarshal(raw, repeat) != nil || repeat.Turn < 0 || repeat.LeaveOut != "" && !harnessPlainName(repeat.LeaveOut) {
		return ""
	}
	switch repeat.Kind {
	case harnessStallSame, harnessStallRefused, harnessStallFailed:
		return repeat.text()
	}
	return ""
}

// A result that the prompt had: its turn, and how many changes the session had made once it was there.
type harnessSaid struct {
	turn    int
	changes uint64
	count   int
}

// What the prompt's results were, by the digest of what makes two of them alike.
type harnessRepeats struct {
	said map[[sha256.Size]byte]harnessSaid
}

// How result repeats an earlier one, nil for the first of its kind. isKnown is false where something may have been changed
// that no record names. A receipt is no answer yet.
func (self *harnessRepeats) note(result *harnessCallResult, turn int, changes uint64, isKnown bool, history int) *harnessRepeat {
	if result.isReceipt {
		return nil
	}
	name := result.toolName()
	kind, digest := result.stall(), [sha256.Size]byte{}
	shell, isShell := result.shellResult()
	switch {
	case kind == harnessStallRefused || kind == harnessStallFailed && (result.isError || isShell && strings.TrimSpace(shell.Stderr) != ""):
		digest = harnessResultDigest(kind, name, result.text)
	default:
		// a script that failed without a word is like another only if it is the same
		call := harnessCallDigest(result.toolCall)
		kind = harnessStallSame
		digest = harnessResultDigest(kind, name, result.text, string(call[:]))
	}
	before, had := self.said[digest]
	if self.said == nil || !had && history <= len(self.said) {
		self.said = map[[sha256.Size]byte]harnessSaid{}
	}
	self.said[digest] = harnessSaid{turn: turn, changes: changes, count: before.count + 1}
	if !had {
		return nil
	}
	repeat := &harnessRepeat{Kind: kind, Unchanged: isKnown && before.changes == changes, count: before.count}
	if before.turn != turn {
		repeat.Turn = before.turn
	}
	if kind == harnessStallRefused && harnessPlainName(result.leaveOut) {
		repeat.LeaveOut = result.leaveOut
	}
	return repeat
}

// The turn as the model's status line numbers it.
func (self *harnessAgent) shownTurn() int {
	if 0 < self.turnCap() {
		return self.lastTurn
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return int(self.meter.turns)
}

// The one member that a refused call is right without, empty where there is none, or more than one. Only for a member that
// the declaration doesn't name, or a tool that only reads: elsewhere what is left could do another thing than was asked.
func harnessLeaveOut(schema *harnessToolSchema, tool HarnessTool, spec *HarnessToolSpec, call *HarnessPiToolCall, limit int) string {
	value, _ := readHarnessToolSchemaJSON(call.Arguments)
	object, _ := value.(map[string]any)
	if schema == nil || len(object) == 0 || harnessLeaveOutMemberCount < len(object) {
		return ""
	}
	found := ""
	for _, name := range slices.Sorted(maps.Keys(object)) {
		if strings.EqualFold(name, harnessToolNetworkMember) || schema.properties[name] != nil && !harnessOnlyReads(tool) {
			continue
		}
		rest := maps.Clone(object)
		delete(rest, name)
		args, err := harnessToolReadingJson(rest)
		if err != nil {
			return ""
		}
		if harnessReadCall(schema, tool, spec, &HarnessPiToolCall{Id: call.Id, Name: call.Name, Arguments: args}, limit).Refusal() != "" {
			continue
		}
		if found != "" {
			return ""
		}
		found = name
	}
	return found
}

// A call with more members than this isn't tried without each.
const harnessLeaveOutMemberCount = 16
