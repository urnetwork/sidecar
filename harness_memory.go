//go:build !ios_extension && !sidecar_http

// Recall and admission (§31.12, §33.7). Success notes use the actual
// result and the person's task. A model may propose a quoted preference,
// and cannot commit it, supply a new source or bypass a later taint.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// The literal preference must come from the identified person message.
const HarnessToolMemoryNote = "memory_note"

// The operation requires a real private vault and a verified source.
var errHarnessMemorySource = errors.New("memory_note requires an untainted run and exact words from the person's source message")

// Register on the local profile. Standalone harnesses without a member
// network have no private memory file.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{Name: HarnessToolMemoryNote, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true,
		New: func(harness *Harness) (HarnessTool, error) {
			if _, ok := harness.network.(*harnessSidecarNetwork); !ok {
				return nil, ErrHarnessToolOff
			}
			return &harnessAgentTool{
				harness: harness, name: HarnessToolMemoryNote, tier: HarnessToolTierWrite,
				description: "Returns a pending preference. Quote the person's correction exactly, with why, how to apply it and source message id or latest. It is remembered only after a successful check or explicit approval.",
				schema:      []byte(`{"type":"object","properties":{"text":{"type":"string"},"why":{"type":"string"},"how":{"type":"string"},"source":{"type":"string"}},"required":["text","why","how","source"],"additionalProperties":false}`),
				execute:     harnessMemoryNote,
			}, nil
		}})
}

// A prompt's recalled vault and proposals. Access runs in the owning turn,
// including the sequential memory_note tool.
type harnessMemoryPrompt struct {
	vault  Id
	task   harnessPersonMessage
	notes  []HarnessMemoryEntry
	saved  []HarnessMemoryEntry
	repair harnessRepairHistory
	// how many notes this prompt had to let go of
	lostCount int
	// How the paired mentor says the work was done, given with its PASS.
	approach string
	// The prompt's work is in the vault, or waits to go there. The run's end check may bring another reply, which adds no second
	// entry.
	kept bool
}

// What the paired mentor is asked for beside its verdict, where the run may leave an entry.
const harnessMemoryApproachAsk = " Below a line that says only PASS, say in at most three lines how the work was done, for the person's memory of it."

// What a mentor said below its PASS, or empty.
func harnessMentorApproach(advice string) string {
	_, text, passed := strings.Cut(advice, "\nPASS\n")
	if !passed {
		return ""
	}
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), "[/Mentor]"))
}

// The same where the mentor grades by criteria (harness_rubric.go), whose array must stand alone.
const harnessMemoryGradeAsk = " Below the array write a line that says only HOW, and after it say in at most three lines how the work was done, for the person's memory of it."

// A mentor's grade apart from what it said below it.
func harnessGradeApproach(answer string) (grade string, approach string) {
	grade, approach, _ = strings.Cut(answer, "\nHOW\n")
	return grade, strings.TrimSpace(approach)
}

// The entry a prompt's checked work leaves, once: the repair where a check failed before it passed, and the work itself
// otherwise. The paired mentor's words say how the work was done where it gave any, and a template from the record does
// elsewhere. A repair keeps the record's own lesson, by which a later one of the same failure joins it (§31.14.1).
func (self *harnessMemoryPrompt) checkedWork(run Id, guard *harnessAmplifier, limit int) (HarnessMemoryEntry, bool) {
	if self.kept || limit <= 0 {
		return HarnessMemoryEntry{}, false
	}
	if self.repair.failed != "" {
		return self.repair.entry(run, self.task, guard.checks, limit)
	}
	if guard.checks.status != "passed" || self.task.id == "" {
		return HarnessMemoryEntry{}, false
	}
	how := self.approach
	if how == "" {
		how = fmt.Sprintf("Verified %d workspace files.", len(guard.files))
		if len(guard.commands) > 0 {
			how += fmt.Sprintf(" Ran %d commands.", len(guard.commands))
		}
		if len(guard.files) > 0 {
			how += "\n" + strings.Join(slices.Sorted(maps.Keys(guard.files)), ", ")
		}
	}
	return HarnessMemoryEntry{Id: NewId(), Run: run, Source: self.task.id, Kind: harnessMemorySuccess, Text: self.task.text, Why: guard.checks.detail, How: how}, true
}

// Proposals are staged only. A taint later in the prompt still excludes them.
func harnessMemoryNote(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error) {
	var in struct {
		Text   string `json:"text"`
		Why    string `json:"why"`
		How    string `json:"how"`
		Source string `json:"source"`
	}
	if err := harnessDesignArgs(args, &in); err != nil {
		return nil, err
	}
	if !caller.mayRemember() || caller.memory.vault == (Id{}) {
		return nil, errHarnessMemorySource
	}
	settings := caller.harness.settings
	if strings.TrimSpace(in.Text) == "" || strings.TrimSpace(in.Why) == "" || strings.TrimSpace(in.How) == "" ||
		strings.ContainsAny(in.Text+in.Why+in.How, "\n\r") || len(in.Text)+len(in.Why)+len(in.How) > settings.MemoryPreferenceByteCount ||
		len(caller.memory.notes) >= settings.MemoryRecordCount {
		return nil, errHarnessMemorySource
	}
	source := func() string {
		caller.stateLock.Lock()
		defer caller.stateLock.Unlock()
		for i, message := range slices.Backward(caller.personMessages) {
			if in.Source == message.id || in.Source == "latest" && i == len(caller.personMessages)-1 {
				if strings.Contains(message.text, in.Text) {
					return message.id
				}
				break
			}
		}
		return ""
	}()
	if source == "" {
		return nil, errHarnessMemorySource
	}
	caller.memory.notes = append(caller.memory.notes, HarnessMemoryEntry{Id: NewId(), Run: caller.run.Id(), Source: source, Kind: harnessMemoryPreference, Text: in.Text, Why: in.Why, How: in.How, TimeMillis: caller.harness.clock.Now().UnixMilli()})
	return &HarnessToolResult{Text: "Preference pending a successful check or the person's approval.", Trust: HarnessToolTrusted}, nil
}

// Keep only actual words, case-folded, and count a repeated one once.
func harnessMemoryWords(text string) map[string]bool {
	terms := map[string]bool{}
	for _, word := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsNumber(r) && !unicode.IsLetter(r) }) {
		terms[word] = true
	}
	return terms
}

// Rank by Jaccard overlap, then recency. With equal scores and times,
// preserve the vault's order. A task with no common terms adds no memory.
func harnessRankMemory(entries []HarnessMemoryEntry, task string, preferences bool) []HarnessMemoryEntry {
	terms := harnessMemoryWords(task)
	scores := map[Id]float64{}
	var ranked []HarnessMemoryEntry
	for _, entry := range entries {
		if (entry.Kind == harnessMemoryPreference) != preferences {
			continue
		}
		words := harnessMemoryWords(entry.Text + " " + entry.Why)
		common := 0
		for word := range words {
			if terms[word] {
				common++
			}
		}
		if common == 0 && !preferences {
			continue
		}
		scores[entry.Id] = float64(common) / float64(max(1, len(words)+len(terms)-common))
		ranked = append(ranked, entry)
	}
	slices.SortStableFunc(ranked, func(a, b HarnessMemoryEntry) int {
		if order := cmp.Compare(scores[b.Id], scores[a.Id]); order != 0 {
			return order
		}
		return cmp.Compare(b.TimeMillis, a.TimeMillis)
	})
	return ranked
}

// Keep whole notes and never split a code point or trust marker.
func harnessMemorySection(label string, entries []HarnessMemoryEntry, count, limit int) string {
	if count <= 0 || limit <= 0 {
		return ""
	}
	var text strings.Builder
	for _, entry := range entries {
		line := entry.recallText()
		if text.Len()+len(line)+1 > limit {
			continue
		}
		text.WriteString(line)
		text.WriteByte('\n')
		count--
		if count == 0 {
			break
		}
	}
	if text.Len() == 0 {
		return ""
	}
	return HarnessUntrustedText(label, text.String()) + "\n"
}

// Recall the most relevant successes within the actual model's working
// budget. Preferences keep their independent newest-first limit.
func harnessMemoryContext(memory *HarnessMemory, task string, settings *HarnessSettings, room int, recall bool) string {
	if memory == nil || memory.Disabled || room <= 0 {
		return ""
	}
	var preferences []HarnessMemoryEntry
	for _, entry := range memory.Entries {
		if entry.Kind == harnessMemoryPreference {
			preferences = append(preferences, entry)
		}
	}
	text := harnessMemorySection("the person's preferences", preferences, len(preferences), min(room, settings.MemoryPreferencesByteCount))
	if recall {
		text += harnessMemorySection("memory", harnessRankMemory(memory.Entries, task, false), settings.MemoryRecallCount, room-len(text))
	}
	if len(preferences) > 0 {
		text += harnessMemorySection("preferences relevant to this request", harnessRankMemory(preferences, task, true), len(preferences), min(room-len(text), settings.MemoryPreferenceByteCount))
	}
	if len(text) > room {
		return ""
	}
	return text
}

// Only a private member's direct prompt reads memory. Another agent cannot
// fetch a member's preferences by supplying a task to a child.
func (self *harnessAgent) recallMemory(ctx context.Context, origin *HarnessOrigin, task string, messages *[]*HarnessPiMessage) error {
	self.memory = harnessMemoryPrompt{}
	source, ok := self.harness.network.(*harnessSidecarNetwork)
	if !ok || self.profile != HarnessProfileLocal || origin == nil || origin.Kind != HarnessOriginPerson || self.parent != nil {
		return nil
	}
	memory, err := source.sidecar.promptHarnessMemory(ctx)
	if err != nil {
		// The prompt goes on without the memory. What it learns goes into the vault that the network's config names all the
		// same, or is said not to be stored (notesNotStored), and that write finds out whether the person turned memory off.
		if store, err := source.sidecar.memoryStore(); err == nil {
			self.memory.vault = store.place.vaultId
		}
		return nil
	}
	if memory.Disabled {
		return nil
	}
	self.memory.vault = memory.Vault
	model, err := self.harness.modelEntry(ctx, self.currentModel())
	if err != nil {
		return nil
	}
	settings := self.harness.settings
	budget, _ := harnessWorkingBudget(settings, model.Entry)
	room := int(max(0, budget-self.contextTokens()))*settings.TokenEstimateByteCount - len(task)
	text := harnessMemoryContext(memory, task, settings, room, self.controls.Memory.enabled(!self.weakHarness()))
	if text == "" {
		return nil
	}
	if err := self.run.Mark(ctx, HarnessMarkPrivate); err != nil {
		return err
	}
	return self.steerAmplifier(ctx, nil, text, messages)
}

// A later private reader or tainted call invalidates all earlier proposals.
func (self *harnessAgent) mayRemember() bool {
	return self.profile == HarnessProfileLocal && self.parent == nil && !self.run.Tainted() && !self.run.readerTargets.any()
}

// Keep a compact record of the actual work. Redaction must happen before
// shortening the text or the last credential could be cut into an unrecognizable prefix.
func (self *harnessMemoryStore) checkedEntry(entry HarnessMemoryEntry, limit int) (HarnessMemoryEntry, error) {
	if limit <= 0 {
		return HarnessMemoryEntry{}, errHarnessMemoryInvalid
	}
	if err := self.redact(&entry); err != nil {
		return HarnessMemoryEntry{}, err
	}
	for _, field := range []*string{&entry.Text, &entry.Why, &entry.How} {
		*field = self.cut(*field, limit)
	}
	if strings.TrimSpace(entry.Text) == "" {
		return HarnessMemoryEntry{}, errHarnessMemoryInvalid
	}
	return entry, nil
}

// Notes whose write failed or is still unanswered, for the vault they go to, newest first, and why
// (HarnessNotesNotStored's id). They are written with the next prompt's, for as long as the run remembers at all.
type harnessMemoryWaiting struct {
	vault  Id
	notes  []HarnessMemoryEntry
	reason string
}

// HarnessNotesNotStored's ids.
const (
	// the memory's older versions couldn't be read to their end in time (errHarnessMemoryNotRead)
	HarnessNotesNotRead = "memory_not_read"
	// the memory couldn't be reached, or a note couldn't be redacted
	HarnessNotesUnavailable = "memory_unavailable"
)

// agent_end's notesNotStored: how many of the run's notes aren't in the person's memory as the prompt ends, and why, by
// an id each app has its own words for. The run stores them with its next prompt's where it still holds them; one that
// ends first leaves them out, so whoever shows the run's end says so (decision 1189).
type HarnessNotesNotStored struct {
	Id    string `json:"id"`
	Count int    `json:"count"`
}

const harnessNotesNotStoredMember = "notesNotStored"

// The sentence ur shows.
func (self *HarnessNotesNotStored) Text() string {
	notes := "1 note from this run isn't"
	if self.Count != 1 {
		notes = fmt.Sprintf("%d notes from this run aren't", self.Count)
	}
	reason := "your memory couldn't be reached"
	if self.Id == HarnessNotesNotRead {
		reason = "your memory couldn't be read to its end in time"
	}
	return notes + " saved to your memory: " + reason
}

// What agent_end says isn't stored, nil for nothing, another type or a member that doesn't read.
func (self *HarnessEvent) NotesNotStored() *HarnessNotesNotStored {
	notStored := &HarnessNotesNotStored{}
	if self == nil || self.Type != HarnessEventAgentEnd || !self.Decode(harnessNotesNotStoredMember, notStored) || notStored.Count <= 0 {
		return nil
	}
	return notStored
}

// What of the run's notes isn't stored now, nil for none.
func (self *harnessAgent) notesNotStored() *HarnessNotesNotStored {
	count := len(self.memoryWaiting.notes) + self.memory.lostCount
	if count == 0 {
		return nil
	}
	id := self.memoryWaiting.reason
	if id == "" {
		id = HarnessNotesUnavailable
	}
	return &HarnessNotesNotStored{Id: id, Count: count}
}

// The store had not kept what a run learned within MemoryKeepTimeout; its write goes on.
var errHarnessMemoryLate = errors.New("the store has not answered the memory's write yet")

// Runs a write of what the run learned and answers what it came to, or errHarnessMemoryLate past MemoryKeepTimeout, from
// when it goes on behind the run until the agent closes: an answer that is there waits for no store (D-PAR-10). A stop
// ends a write the run still waits for.
func (self *harnessAgent) keepMemory(ctx context.Context, write func(ctx context.Context) error) error {
	writeCtx, cancel := context.WithCancel(self.lifeCtx)
	kept, expired := make(chan error, 1), make(chan struct{})
	stop := self.harness.clock.AfterFunc(self.harness.settings.MemoryKeepTimeout, func() { close(expired) })
	defer stop()
	self.summaries.Go(func() {
		defer cancel()
		kept <- write(writeCtx)
	})
	select {
	case err := <-kept:
		return err
	case <-ctx.Done():
		cancel()
		return ctx.Err()
	case <-expired:
		return errHarnessMemoryLate
	}
}

// Stores what the prompt remembers, and the notes that wait since an earlier one.
func (self *harnessAgent) finishMemory(ctx context.Context) {
	source, ok := self.harness.network.(*harnessSidecarNetwork)
	if !ok || self.memory.vault == (Id{}) || !self.mayRemember() {
		return
	}
	store, err := source.sidecar.memoryStore()
	if err != nil || store.place.vaultId != self.memory.vault {
		self.memory.lostCount = len(self.memory.notes)
		return
	}
	notes, err := self.promptMemory(ctx, store)
	if err != nil {
		self.memory.lostCount = len(self.memory.notes)
	}
	if self.mayRemember() {
		self.storeMemory(ctx, store, notes)
	}
}

// Writes notes and the ones that wait for the same vault. Where that fails they all wait, but not once the person turned
// their memory off or changed networks.
func (self *harnessAgent) storeMemory(ctx context.Context, store *harnessMemoryStore, notes []HarnessMemoryEntry) {
	settings := self.harness.settings
	if self.memoryWaiting.vault == self.memory.vault {
		notes = slices.Concat(notes, self.memoryWaiting.notes)
	}
	if len(notes) == 0 {
		return
	}
	notes = notes[:min(len(notes), max(0, settings.MemoryRecordCount))]
	vault, written := self.memory.vault, slices.Clone(notes)
	for i := range written {
		// a write that goes on behind the run has notes of its own to redact
		written[i].RepairSources = slices.Clone(written[i].RepairSources)
	}
	// a late write goes on, and the next prompt's finds by their ids the notes that it stored
	err := self.keepMemory(ctx, func(ctx context.Context) error { return store.append(ctx, vault, written, settings) })
	self.memoryWaiting = harnessMemoryWaiting{}
	if err != nil {
		if !errors.Is(err, ErrHarnessConfigRefused) {
			reason := HarnessNotesUnavailable
			if errors.Is(err, errHarnessMemoryNotRead) {
				reason = HarnessNotesNotRead
			}
			self.memoryWaiting = harnessMemoryWaiting{vault: vault, notes: notes, reason: reason}
		}
		return
	}
	for _, note := range written {
		if note.Kind == harnessMemoryPreference {
			self.memory.saved = append(self.memory.saved, note)
		}
	}
}

// The prompt's notes, redacted, and with the person's yes where nothing checked them. An error where they can't be
// redacted: none of them may be stored then.
//
// Never store the worker's free-form summary. A repair is identified from
// check history. The preference source, task and evidence are redacted on write.
func (self *harnessAgent) promptMemory(ctx context.Context, store *harnessMemoryStore) ([]HarnessMemoryEntry, error) {
	settings := self.harness.settings
	notes := slices.Clone(self.memory.notes)
	for i := range notes {
		if err := store.redact(&notes[i]); err != nil {
			return nil, err
		}
	}
	// each proposal is asked about or kept once, whatever other replies the prompt still brings
	self.memory.notes = nil
	if len(notes) > 0 && self.amplifier.checks.status != "passed" {
		preview, _ := json.Marshal(notes)
		approved, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{Method: HarnessUiConfirm, Title: "Remember these preferences?", Message: HarnessSanitize(string(preview))})
		if err != nil || approved == nil || approved.Cancelled || approved.Confirmed == nil || !*approved.Confirmed {
			return nil, nil
		}
	}
	if work, ok := self.memory.checkedWork(self.run.Id(), &self.amplifier, settings.MemoryEvidenceByteCount); ok {
		work.TimeMillis = self.harness.clock.Now().UnixMilli()
		var err error
		if work.Kind == harnessMemorySuccess {
			work, err = store.checkedEntry(work, settings.MemoryEvidenceByteCount)
		}
		if err == nil {
			// it is stored now or waits (storeMemory), so another reply to this prompt leaves no second record of its work
			notes, self.memory.kept = append(notes, work), true
		}
	}
	return notes, nil
}
