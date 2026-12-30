//go:build !ios_extension && !sidecar_http

// A strong harness can suggest batching independent reads (§34.12). The
// native invocation supplies the read tier. Nothing in the returned text
// itself can request a reminder or supply words for one.
package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"unicode"
)

// The strong prompt's sentence, which agent_launch says too.
const harnessBatchReminder = "Make the calls that don't depend on each other in one response."

// What the reminder says after three reads in a row that didn't need one another. A read of one file each has a better way
// than three calls at once, where the agent has a shell.
const (
	harnessBatchNote      = "[sidecar] Your last 3 calls didn't need one another. Make such calls together, in one response."
	harnessBatchFilesNote = "[sidecar] Your last 3 calls read one file each. One call reads several: cat "
)

// The reminder for messages that end with three such reads. It holds the three paths only where they are plain names.
func (self *harnessAgent) batchNote(messages []*HarnessPiMessage) string {
	_, _, scripts := self.toolSet.tool(HarnessToolUrBash)
	_, _, commands := self.toolSet.tool(harnessToolBash)
	if !scripts && !commands {
		return harnessBatchNote
	}
	paths := []string{}
	for _, message := range messages[max(0, len(messages)-6):] {
		for _, call := range message.ToolCalls() {
			read := struct {
				Path   string          `json:"path"`
				Offset json.RawMessage `json:"offset"`
				Limit  json.RawMessage `json:"limit"`
			}{}
			if call.Name != "read" || json.Unmarshal(call.recordedArguments(), &read) != nil || read.Offset != nil || read.Limit != nil ||
				!self.run.plainName(read.Path) || slices.Contains(paths, read.Path) || !scripts && isEvsPlaceText(read.Path) {
				return harnessBatchNote
			}
			paths = append(paths, read.Path)
		}
	}
	if len(paths) != 3 {
		return harnessBatchNote
	}
	return harnessBatchFilesNote + strings.Join(paths, " ")
}

// Keep paths, ids and ordinary words recognizable in both JSON strings and
// free text. Copies never outlive this comparison.
func harnessBatchWords(text string, visit func(string)) {
	for _, word := range strings.FieldsFunc(text, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._/-", r)
	}) {
		if word = strings.Trim(word, "."); word != "" {
			visit(word)
		}
	}
}

// Only argument values can identify a prior result. Schema field names are
// the same across many independent calls.
func harnessBatchArguments(raw json.RawMessage, visit func(string)) bool {
	var value any
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if decoder.Decode(&value) != nil {
		return false
	}
	var walk func(any)
	walk = func(value any) {
		switch item := value.(type) {
		case json.Number:
			visit(string(item))
		case string:
			harnessBatchWords(item, visit)
		case []any:
			for _, part := range item {
				walk(part)
			}
		case map[string]any:
			for _, part := range item {
				walk(part)
			}
		}
	}
	walk(value)
	return true
}

// Three consecutive single reads qualify only if no argument was first
// supplied by an earlier result. Stop at the prompt boundary or at a
// previous reminder. Compare only words in these arguments, so a large
// earlier result cannot fill a retained vocabulary.
func harnessIndependentReads(messages []*HarnessPiMessage) bool {
	var reads [3]int
	last := len(messages) - 1
	for i := len(reads) - 1; i >= 0; i-- {
		if last < 1 {
			return false
		}
		result, assistant := messages[last], messages[last-1]
		if result.Role() != HarnessPiRoleToolResult || !result.readResult || result.IsError() ||
			assistant.Role() != HarnessPiRoleAssistant {
			return false
		}
		calls := assistant.ToolCalls()
		if len(calls) != 1 || calls[0].Id != result.ToolCallId() {
			return false
		}
		reads[i] = last - 1
		last -= 2
	}
	for _, index := range reads[1:] {
		candidates := map[string]bool{}
		if !harnessBatchArguments(messages[index].ToolCalls()[0].Arguments, func(word string) { candidates[word] = true }) {
			return false
		}
		for _, prior := range messages[:index] {
			depends := false
			harnessBatchWords(prior.Text(), func(word string) {
				if candidates[word] && prior.Role() == HarnessPiRoleToolResult {
					depends = true
				}
				delete(candidates, word)
			})
			if depends {
				return false
			}
			for _, call := range prior.ToolCalls() {
				harnessBatchArguments(call.Arguments, func(word string) { delete(candidates, word) })
			}
			if len(candidates) == 0 {
				break
			}
		}
	}
	return true
}

// Journal the fixed reminder before either the next model request or the
// person's listener can see it. An unsuccessful write produces no message.
func (self *harnessAgent) deliverBatchReminder(ctx context.Context, messages *[]*HarnessPiMessage) {
	if self.weakHarness() || !self.controls.BatchReminders.enabled(true) || !harnessIndependentReads(*messages) {
		return
	}
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	now := self.harness.clock.Now()
	const kind = harnessBatchReminderCustomType
	text := self.batchNote(*messages)
	entry := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, now, kind, text, false)
	untrusted := self.run.Tainted()
	if err := self.journalWith(ctx, entry, nil, untrusted, "batch reminder"); err != nil {
		self.harness.log.Warningf("[harness]a batching reminder was not journaled: %v", err)
		return
	}
	tokens := self.entryTokens(entry)
	self.stateLock.Lock()
	self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: tokens})
	self.stateLock.Unlock()
	self.emitDeliveredMessage(NewHarnessPiCustomMessage(kind, text, false, nil, now.UnixMilli()).journaledAs(entry, untrusted), messages)
}
