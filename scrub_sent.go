// Where text went as written before the redactor saw it, for the caveats of a redaction (DESIGN-COMPUTE §37.10, §37.13;
// D-SCRUB-7): the kinds a destination has, the company an attached harness's own model answers from, and how what
// captures such a session notes both on the person's list.

package sidecar

import "slices"

// Each destination's kind. Format values.
const (
	RedactionSentToModel = "model"
	// an attached harness's own model, which read its session before the capture did
	RedactionSentToHarness = "harness"
	// a git remote outside EVS
	RedactionSentToPush = "push"
)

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

// The entries of the person's list whose values text holds, by id, each once: none where no list applies or it does not
// read. Nothing joins the list.
func (self *Redactor) ListedIn(text []byte) []string {
	list := self.activeList()
	if list == nil {
		return nil
	}
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if list.loadWithLock() != nil {
		return nil
	}
	var ids []string
	for _, candidate := range scrubFindCandidates(text, false, list.decodeSettingsWithLock(), list.windowCandidatesWithLock) {
		entry := candidate.entry
		if entry == nil {
			entry = list.lookupWithLock(candidate.value)
		}
		if entry != nil && !slices.Contains(ids, entry.Id) {
			ids = append(ids, entry.Id)
		}
	}
	return ids
}

// Notes on the person's list that the entries' values went to sentTo as written, once a destination and run.
func (self *Redactor) NoteSent(entryIds []string, sentTo *RedactionSentTo) {
	list := self.activeList()
	if list == nil || len(entryIds) == 0 || sentTo == nil {
		return
	}
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if list.loadWithLock() != nil {
		return
	}
	entries := []*RedactionEntry{}
	for _, id := range entryIds {
		if entry := list.entries[id]; entry != nil {
			entries = append(entries, entry)
		}
	}
	list.noteSentWithLock(entries, sentTo)
	// a write that fails leaves the note in memory, written again with the list's next change
	_ = list.flushWithLock()
}
