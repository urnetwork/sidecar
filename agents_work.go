//go:build !ios_extension && !sidecar_http

// Work reported by one native Harness agent in one run (DESIGN-UI, Program progress and activity).
// Tool arguments carry the work alone. The run owns the state and all its views are for the Harness.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// The six reported states. The aliases are accepted at input and stored in canonical form.
type AgentWorkState string

const (
	AgentWorkTodo    AgentWorkState = "todo"
	AgentWorkDoing   AgentWorkState = "doing"
	AgentWorkDone    AgentWorkState = "done"
	AgentWorkFailed  AgentWorkState = "failed"
	AgentWorkSkipped AgentWorkState = "skipped"
	AgentWorkBlocked AgentWorkState = "blocked"
)

// The stored state for an input state or alias, empty for an unknown value.
func (self AgentWorkState) canonical() AgentWorkState {
	switch self {
	case "pending":
		return AgentWorkTodo
	case "in_progress":
		return AgentWorkDoing
	case "completed":
		return AgentWorkDone
	case AgentWorkTodo, AgentWorkDoing, AgentWorkDone, AgentWorkFailed, AgentWorkSkipped, AgentWorkBlocked:
		return self
	}
	return ""
}

// Whether the report marks the step as terminal.
func (self AgentWorkState) finished() bool {
	return self == AgentWorkDone || self == AgentWorkFailed || self == AgentWorkSkipped
}

// How soon the person should know of it, the least first.
func (self AgentWorkState) urgency() int {
	switch self {
	case AgentWorkFailed:
		return 0
	case AgentWorkBlocked:
		return 1
	case AgentWorkDoing:
		return 2
	case AgentWorkTodo:
		return 3
	case AgentWorkDone:
		return 4
	}
	return 5
}

// An itemless batch can report counts larger than an item list can hold.
type AgentWorkCount struct {
	Done  int64  `json:"done"`
	Total int64  `json:"total"`
	Unit  string `json:"unit,omitempty"`
}

var errAgentWorkCountFields = fmt.Errorf("%w: a batch count needs integer done and total fields and an optional unit", ErrAgentToolArguments)

// Requires both integers even when the number done is zero.
func (self *AgentWorkCount) UnmarshalJSON(data []byte) error {
	var count struct {
		Done  *int64 `json:"done"`
		Total *int64 `json:"total"`
		Unit  string `json:"unit"`
	}
	if err := jsonv2.Unmarshal(data, &count, jsonv2.RejectUnknownMembers(true)); err != nil ||
		count.Done == nil || count.Total == nil {
		return errAgentWorkCountFields
	}
	*self = AgentWorkCount{Done: *count.Done, Total: *count.Total, Unit: count.Unit}
	return nil
}

// A whole plan and its ordered steps, also used to validate a declared plan.
type AgentWorkPlan struct {
	Goal      string          `json:"goal"`
	OpenEnded bool            `json:"open_ended,omitempty"`
	Steps     []AgentWorkStep `json:"steps"`
}

// One reported step. A batch count and a named item list are mutually exclusive.
type AgentWorkStep struct {
	After    []string      `json:"after,omitempty"`
	Makes    []string      `json:"makes,omitempty"`
	Pass     AgentWorkPass `json:"pass,omitempty"`
	Estimate int           `json:"estimate,omitempty"`
	Skeleton bool          `json:"skeleton,omitempty"`
	// How many cores the step keeps busy at once, one where it says nothing.
	// The estimate is its time on that many (§35.17).
	Width int `json:"width,omitempty"`
	// The width is independent test shards, which need not share one host.
	Shards bool             `json:"shards,omitempty"`
	Agent  *AgentWorkLaunch `json:"agent,omitempty"`

	Id    string          `json:"id"`
	Title string          `json:"title"`
	State AgentWorkState  `json:"state"`
	Note  string          `json:"note,omitempty"`
	Count *AgentWorkCount `json:"count,omitempty"`
}

// One upserted item. Its id is local to a step.
type AgentWorkItem struct {
	Id    string         `json:"id"`
	Name  string         `json:"name"`
	State AgentWorkState `json:"state"`
	Note  string         `json:"note,omitempty"`
}

// Returns an independently owned plan with canonical states and checks the same declaration used by work_plan.
func ValidateAgentWorkPlan(plan *AgentWorkPlan, settings *AgentWorkSettings) (*AgentWorkPlan, error) {
	if settings == nil {
		settings = DefaultAgentWorkSettings()
	}
	if plan == nil {
		return nil, fmt.Errorf("%w: a plan needs a goal", ErrAgentToolArguments)
	}
	if err := checkAgentWorkText(plan.Goal, "the goal", settings.TitleCharCount, true); err != nil {
		return nil, err
	}
	if settings.StepCount < len(plan.Steps) {
		return nil, fmt.Errorf("%w: a plan can have at most %d steps", ErrAgentToolArguments, settings.StepCount)
	}
	checked := &AgentWorkPlan{Goal: plan.Goal, OpenEnded: plan.OpenEnded, Steps: make([]AgentWorkStep, len(plan.Steps))}
	stepIds := make(map[string]bool, len(plan.Steps))
	for i, step := range plan.Steps {
		var err error
		step.State, err = checkAgentWorkEntry(step.Id, step.Title, step.State, "the step title", settings)
		if err == nil {
			err = checkAgentWorkText(step.Note, "the note", settings.NoteCharCount, step.State == AgentWorkBlocked)
		}
		if err != nil {
			return nil, fmt.Errorf("step %d: %w", i+1, err)
		}
		if stepIds[step.Id] {
			return nil, fmt.Errorf("%w: step %d repeats an id in this plan", ErrAgentToolArguments, i+1)
		}
		stepIds[step.Id] = true
		if step.Count != nil {
			count := *step.Count
			if count.Total <= 0 || count.Done < 0 || count.Total < count.Done {
				return nil, fmt.Errorf("%w: step %d needs a positive batch total and done within that total", ErrAgentToolArguments, i+1)
			}
			if err := checkAgentWorkText(count.Unit, "the batch unit", settings.TitleCharCount, false); err != nil {
				return nil, fmt.Errorf("step %d: %w", i+1, err)
			}
			step.Count = &count
		}
		if err := step.ownGraph(settings); err != nil {
			return nil, fmt.Errorf("step %d: %w", i+1, err)
		}
		checked.Steps[i] = step
	}
	if _, err := checked.Graph(); err != nil {
		return nil, err
	}
	return checked, nil
}

// User-supplied ids are bounded labels used as step references in compact status.
const agentWorkIdPattern = `^[A-Za-z0-9._:/-]+$`

var agentWorkIdRegexp = &lazyRegexp{expression: agentWorkIdPattern}

// Whether the label fits the grammar and length used in tool schemas.
func agentWorkIdValid(id string, settings *AgentWorkSettings) bool {
	return len(id) <= settings.IdCharCount && agentWorkIdRegexp.MatchString(id)
}

// Text follows the same single-line UTF-8 rule as agent status text. Refusals describe the rule without echoing values.
func checkAgentWorkText(text string, field string, maxCharCount int, required bool) error {
	if err := checkAgentStatusText(text, field, maxCharCount); err != nil {
		return fmt.Errorf("%w: %s must be one line of at most %d characters", ErrAgentToolArguments, field, maxCharCount)
	}
	if required && strings.TrimSpace(text) == "" {
		return fmt.Errorf("%w: %s cannot be empty", ErrAgentToolArguments, field)
	}
	return nil
}

// text as a plan has room for it: on one line, a cut shown by its last character. A model that wrote more loses no turn to
// it, and the record of its call holds the whole text.
func fitAgentWorkText(text string, maxCharCount int) string {
	if checkAgentStatusText(text, "", maxCharCount) == nil {
		return text
	}
	return harnessCut(strings.Join(strings.Fields(text), " "), maxCharCount)
}

// The grammar shared by a step and an item.
func checkAgentWorkEntry(id string, title string, state AgentWorkState, titleField string, settings *AgentWorkSettings) (AgentWorkState, error) {
	if !agentWorkIdValid(id, settings) {
		return "", fmt.Errorf("%w: an id needs 1 to %d letters, digits or ._:/- characters", ErrAgentToolArguments, settings.IdCharCount)
	}
	if err := checkAgentWorkText(title, titleField, settings.TitleCharCount, true); err != nil {
		return "", err
	}
	state = state.canonical()
	if state == "" {
		return "", fmt.Errorf("%w: use todo, doing, done, failed, skipped or blocked for state", ErrAgentToolArguments)
	}
	return state, nil
}

// A batch of item upserts and an optional declared total for one step.
type agentWorkItemUpdate struct {
	Step  string          `json:"step"`
	Total *int            `json:"total,omitempty"`
	Items []AgentWorkItem `json:"items"`
}

// A validated update. A nil plan and item update together clear the goal.
type agentWorkUpdate struct {
	Plan   *AgentWorkPlan       `json:"plan,omitempty"`
	Items  *agentWorkItemUpdate `json:"items,omitempty"`
	Intent *agentWorkIntent     `json:"intent,omitempty"`
}

// Reads at most limit entries, even if the caller issued a much larger JSON array.
func decodeAgentWorkArray[T any](data []byte, limit int, field string) ([]T, error) {
	decoder := jsontext.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.ReadToken(); err != nil || token.Kind() != '[' {
		return nil, fmt.Errorf("%w: %s must be an array", ErrAgentToolArguments, field)
	}
	entries := []T{}
	for decoder.PeekKind() != ']' {
		if limit <= len(entries) {
			return nil, fmt.Errorf("%w: %s can contain at most %d entries", ErrAgentToolArguments, field, limit)
		}
		var entry T
		if err := jsonv2.UnmarshalDecode(decoder, &entry, jsonv2.RejectUnknownMembers(true)); err != nil {
			if errors.Is(err, errAgentWorkCountFields) {
				return nil, fmt.Errorf("%s entry %d: %w", field, len(entries)+1, errAgentWorkCountFields)
			}
			return nil, fmt.Errorf("%w: %s entry %d has invalid fields", ErrAgentToolArguments, field, len(entries)+1)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// Decodes whole reports without accepting unknown fields, duplicate keys or identity and activity claims.
func decodeAgentWorkUpdate(name string, data []byte, settings *AgentWorkSettings) (*agentWorkUpdate, error) {
	if settings.ToolArgumentByteCount < len(data) {
		return nil, fmt.Errorf("%w: the report can have at most %d bytes", ErrAgentToolArguments, settings.ToolArgumentByteCount)
	}
	switch name {
	case AgentToolWorkPlan:
		var args struct {
			Goal      json.RawMessage `json:"goal"`
			OpenEnded bool            `json:"open_ended"`
			Steps     json.RawMessage `json:"steps"`
			agentWorkIntentArgs
		}
		if err := jsonv2.Unmarshal(data, &args, jsonv2.RejectUnknownMembers(true)); err != nil || len(args.Goal) == 0 {
			return nil, fmt.Errorf("%w: send a goal and steps, or goal null to clear the plan", ErrAgentToolArguments)
		}
		var goal *string
		if err := jsonv2.Unmarshal(args.Goal, &goal); err != nil {
			return nil, fmt.Errorf("%w: the goal must be text or null", ErrAgentToolArguments)
		}
		var steps []AgentWorkStep
		if len(args.Steps) != 0 {
			var err error
			steps, err = decodeAgentWorkArray[AgentWorkStep](args.Steps, settings.StepCount, "steps")
			if err != nil {
				return nil, err
			}
		}
		if goal == nil {
			if args.OpenEnded || len(steps) != 0 {
				return nil, fmt.Errorf("%w: a cleared goal has no steps and cannot be open-ended", ErrAgentToolArguments)
			}
			if args.agentWorkIntentArgs.present() {
				return nil, fmt.Errorf("%w: omit intent fields when clearing the plan", ErrAgentToolArguments)
			}
			return &agentWorkUpdate{}, nil
		}
		goalCharCount := settings.TitleCharCount
		if args.agentWorkIntentArgs.present() {
			goalCharCount = min(goalCharCount, settings.IntentGoalCharCount)
		}
		for i := range steps {
			steps[i].Title = fitAgentWorkText(steps[i].Title, settings.TitleCharCount)
			steps[i].Note = fitAgentWorkText(steps[i].Note, settings.NoteCharCount)
		}
		plan, err := ValidateAgentWorkPlan(&AgentWorkPlan{Goal: fitAgentWorkText(*goal, goalCharCount), OpenEnded: args.OpenEnded, Steps: steps}, settings)
		if err != nil {
			return nil, err
		}
		intent, err := args.agentWorkIntentArgs.decode(plan.Goal, settings)
		if err != nil {
			return nil, err
		}
		return &agentWorkUpdate{Plan: plan, Intent: intent}, nil
	case AgentToolWorkItems:
		var args struct {
			Step  string          `json:"step"`
			Total json.RawMessage `json:"total"`
			Items json.RawMessage `json:"items"`
		}
		if err := jsonv2.Unmarshal(data, &args, jsonv2.RejectUnknownMembers(true)); err != nil ||
			!agentWorkIdValid(args.Step, settings) {
			return nil, fmt.Errorf("%w: name a valid step id and send items or a total", ErrAgentToolArguments)
		}
		var items []AgentWorkItem
		if len(args.Items) != 0 {
			var err error
			items, err = decodeAgentWorkArray[AgentWorkItem](args.Items, settings.ItemUpdateCount, "items")
			if err != nil {
				return nil, err
			}
		}
		var total *int
		if len(args.Total) != 0 {
			if err := jsonv2.Unmarshal(args.Total, &total); err != nil ||
				total == nil || *total <= 0 || settings.StepItemCount < *total {
				return nil, fmt.Errorf("%w: an item total must be an integer from 1 to %d", ErrAgentToolArguments, settings.StepItemCount)
			}
		}
		if len(items) == 0 && total == nil {
			return nil, fmt.Errorf("%w: send one or more items or declare an item total", ErrAgentToolArguments)
		}
		itemIds := make(map[string]bool, len(items))
		for i, item := range items {
			var err error
			item.Name = fitAgentWorkText(item.Name, settings.TitleCharCount)
			item.Note = fitAgentWorkText(item.Note, settings.NoteCharCount)
			item.State, err = checkAgentWorkEntry(item.Id, item.Name, item.State, "the item name", settings)
			if err == nil {
				err = checkAgentWorkText(item.Note, "the note", settings.NoteCharCount, false)
			}
			if err != nil {
				return nil, fmt.Errorf("item %d: %w", i+1, err)
			}
			if itemIds[item.Id] {
				return nil, fmt.Errorf("%w: item %d repeats an id in this call", ErrAgentToolArguments, i+1)
			}
			itemIds[item.Id] = true
			items[i] = item
		}
		if len(items) == 0 {
			items = nil
		}
		return &agentWorkUpdate{Items: &agentWorkItemUpdate{Step: args.Step, Total: total, Items: items}}, nil
	}
	return nil, ErrAgentToolArguments
}

// Counts are exact even when a view shows only part of a list.
type agentWorkCounts struct {
	Todo    int `json:"todo,omitempty"`
	Doing   int `json:"doing,omitempty"`
	Done    int `json:"done,omitempty"`
	Failed  int `json:"failed,omitempty"`
	Skipped int `json:"skipped,omitempty"`
	Blocked int `json:"blocked,omitempty"`
}

// Adjusts one state's tally when a step or item enters or leaves it.
func (self *agentWorkCounts) add(state AgentWorkState, delta int) {
	switch state {
	case AgentWorkTodo:
		self.Todo += delta
	case AgentWorkDoing:
		self.Doing += delta
	case AgentWorkDone:
		self.Done += delta
	case AgentWorkFailed:
		self.Failed += delta
	case AgentWorkSkipped:
		self.Skipped += delta
	case AgentWorkBlocked:
		self.Blocked += delta
	}
}

// Named items for one step, their exact tallies, and the revision used to scope item cursors.
type agentWorkItemList struct {
	clocks   map[string]HarnessItemDeadline
	idItems  map[string]AgentWorkItem
	counts   agentWorkCounts
	total    int // zero when no total was declared
	revision uint64
}

// The current definition and live details for one reported step.
type agentWorkStepState struct {
	cut *HarnessPlanCut
	// The person moved the step back into the first pass, where no later cut takes it.
	restored   bool
	launch     string
	step       AgentWorkStep
	finishedAt time.Time
	items      *agentWorkItemList
}

// Whether a terminal step's details have reached the open-ended plan's age limit.
func (self *agentWorkStepState) expired(cutoff time.Time) bool {
	return self.step.State.finished() && !self.finishedAt.After(cutoff)
}

// A retired step's state and finish time for subsequent reports of the same id.
type agentWorkFinish struct {
	state AgentWorkState
	at    time.Time
}

// One goal's live steps and compact accounting for retired terminal steps.
type agentWorkGoal struct {
	revision          uint64
	updatedAt         time.Time
	goal              string
	intent            *agentWorkIntent
	openEnded         bool
	added             int
	steps             []agentWorkStepState
	retiredIdFinishes map[string]agentWorkFinish
	retiredCounts     agentWorkCounts
	recentIdDoneTimes map[string]time.Time
	// The person reordered the later items, and a report keeps their order.
	moved bool
	// The mentor did, which the person's own order replaces.
	ranked bool
}

// Keeps an expired or omitted terminal step's count and id without retaining its text or items.
func (self *agentWorkGoal) retireWithLock(step agentWorkStepState, cutoff time.Time) {
	if self.retiredIdFinishes == nil {
		self.retiredIdFinishes = map[string]agentWorkFinish{}
	}
	id, state := step.step.Id, step.step.State
	self.retiredIdFinishes[id] = agentWorkFinish{state: state, at: step.finishedAt}
	self.retiredCounts.add(state, 1)
	if state == AgentWorkDone && step.finishedAt.After(cutoff) {
		if self.recentIdDoneTimes == nil {
			self.recentIdDoneTimes = map[string]time.Time{}
		}
		self.recentIdDoneTimes[id] = step.finishedAt
	}
}

// A reused id moves from the historical totals back into the reported plan.
func (self *agentWorkGoal) unretireWithLock(id string) {
	if finish, found := self.retiredIdFinishes[id]; found {
		self.retiredCounts.add(finish.state, -1)
		delete(self.retiredIdFinishes, id)
		delete(self.recentIdDoneTimes, id)
	}
}

// Releases finished step details at the first accepted write or view after the window.
func (self *agentWorkGoal) expireWithLock(cutoff time.Time) {
	if !self.openEnded {
		return
	}
	self.steps = slices.DeleteFunc(self.steps, func(step agentWorkStepState) bool {
		if !step.expired(cutoff) {
			return false
		}
		self.retireWithLock(step, cutoff)
		return true
	})
	for id, at := range self.recentIdDoneTimes {
		if !at.After(cutoff) {
			delete(self.recentIdDoneTimes, id)
		}
	}
}

// A receipt from a successful call, paired with a digest of its normalized report.
type agentWorkAppliedCall struct {
	fingerprint [sha256.Size]byte
	revision    uint64
}

// State is scoped to one run. Retries remember the accepted report without keeping another copy of its text.
type agentWorkRun struct {
	writeLock    sync.Mutex
	stateLock    sync.Mutex
	revision     uint64
	observedAt   time.Time
	current      *agentWorkGoal
	earlierGoals []*agentWorkSnapshot
	keyCalls     map[[sha256.Size]byte]agentWorkAppliedCall
}

// Applies a validated report once. Each rejection leaves the plan, totals, history and retry state intact.
func (self *agentWorkRun) apply(ctx context.Context, callId string, update *agentWorkUpdate, now time.Time, settings *AgentWorkSettings) (uint64, error) {
	if callId == "" || update == nil {
		return 0, ErrHarnessRunInvalid
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	encoded, err := json.Marshal(update)
	if err != nil {
		return 0, ErrAgentToolArguments
	}
	key, fingerprint := sha256.Sum256([]byte(callId)), sha256.Sum256(encoded)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if call, found := self.keyCalls[key]; found {
		if call.fingerprint != fingerprint {
			return 0, fmt.Errorf("%w: this tool call already accepted a different report", ErrAgentToolArguments)
		}
		return call.revision, nil
	}
	now = now.UTC()
	if now.Before(self.observedAt) {
		now = self.observedAt
	}
	revision := self.revision + 1
	cutoff := now.Add(-settings.FinishedStepWindow)
	if update.Items != nil {
		if err := self.upsertItemsWithLock(update.Items, revision, cutoff, settings); err != nil {
			return 0, err
		}
	} else if err := self.replacePlanWithLock(update.Plan, update.Intent, revision, now, settings); err != nil {
		return 0, err
	}
	self.revision, self.observedAt = revision, now
	if self.current != nil {
		self.current.expireWithLock(cutoff)
		self.current.updatedAt = now
	}
	if self.keyCalls == nil {
		self.keyCalls = map[[sha256.Size]byte]agentWorkAppliedCall{}
	}
	self.keyCalls[key] = agentWorkAppliedCall{fingerprint: fingerprint, revision: revision}
	return revision, nil
}

// Retains item lists by step id within a goal and freezes the old goal's summary at a rollover or clear.
func (self *agentWorkRun) replacePlanWithLock(plan *AgentWorkPlan, intent *agentWorkIntent, revision uint64, now time.Time, settings *AgentWorkSettings) error {
	current := self.current
	sameGoal := current != nil && plan != nil && current.goal == plan.Goal
	if !sameGoal {
		if current != nil {
			closed := current.snapshotWithLock(self.revision, now, settings.FinishedStepWindow, 0)
			closed.ClosedAt = now
			self.earlierGoals = append(self.earlierGoals, closed)
		}
		if plan == nil {
			self.current = nil
			return nil
		}
		current = &agentWorkGoal{goal: plan.Goal, revision: revision}
	}
	plan, intent = current.keepMoved(plan, intent)

	idSteps := make(map[string]agentWorkStepState, len(current.steps))
	for _, old := range current.steps {
		idSteps[old.step.Id] = old
	}
	steps := make([]agentWorkStepState, len(plan.Steps))
	added := 0
	if sameGoal && !plan.OpenEnded {
		added = max(len(steps)-len(current.steps), 0)
	}
	cutoff := now.Add(-settings.FinishedStepWindow)
	for i, step := range plan.Steps {
		old, kept := idSteps[step.Id]
		if kept && current.openEnded && old.expired(cutoff) {
			old.items = nil
		}
		if old.items != nil && step.Count != nil {
			return fmt.Errorf("%w: step %d already has items and cannot report a batch count", ErrAgentToolArguments, i+1)
		}
		priorFinish, retired := current.retiredIdFinishes[step.Id]
		steps[i] = agentWorkStepState{step: step, items: old.items, cut: harnessStepCut(old, step, now), restored: old.restored}
		// A report can retain a running child, but cannot revive a
		// retired child or transfer its answer to a replacement.
		if old.launch != "" && step.Agent != nil && (step.State == AgentWorkDoing || step.State == AgentWorkTodo) &&
			old.step.Agent.Model == step.Agent.Model && old.step.Agent.Instructions == step.Agent.Instructions &&
			old.step.Agent.Workspace == step.Agent.Workspace && slices.Equal(old.step.Agent.Tools, step.Agent.Tools) &&
			slices.Equal(old.step.After, step.After) && slices.Equal(old.step.Makes, step.Makes) {
			steps[i].step.State = AgentWorkDoing
			steps[i].launch = old.launch
		}
		if step.State.finished() {
			finishedAt := now
			if kept && old.step.State == step.State {
				finishedAt = old.finishedAt
			} else if retired && priorFinish.state == step.State {
				finishedAt = priorFinish.at
			}
			steps[i].finishedAt = finishedAt
		}
		delete(idSteps, step.Id)
	}
	if current.openEnded || plan.OpenEnded {
		for _, old := range idSteps {
			if old.step.State.finished() {
				current.retireWithLock(old, cutoff)
			}
		}
	}
	for _, step := range steps {
		current.unretireWithLock(step.step.Id)
	}
	current.openEnded, current.steps, current.added = plan.OpenEnded, steps, added
	current.intent = intent.clone()
	self.current = current
	return nil
}

// Validates the post-upsert count before changing any item or aggregate.
func (self *agentWorkRun) upsertItemsWithLock(update *agentWorkItemUpdate, revision uint64, cutoff time.Time, settings *AgentWorkSettings) error {
	if self.current == nil {
		return fmt.Errorf("%w: report the step in a work plan first", ErrAgentToolArguments)
	}
	index := slices.IndexFunc(self.current.steps, func(step agentWorkStepState) bool { return step.step.Id == update.Step })
	if index < 0 || self.current.openEnded && self.current.steps[index].expired(cutoff) {
		return fmt.Errorf("%w: the step id is absent from the current plan", ErrAgentToolArguments)
	}
	step := &self.current.steps[index]
	if step.step.Count != nil {
		return fmt.Errorf("%w: remove the step's batch count before reporting its items", ErrAgentToolArguments)
	}
	list := step.items
	if list == nil {
		list = &agentWorkItemList{idItems: map[string]AgentWorkItem{}}
	}
	known, total := len(list.idItems), list.total
	for _, item := range update.Items {
		if _, exists := list.idItems[item.Id]; !exists {
			known++
		}
	}
	if settings.StepItemCount < known {
		return fmt.Errorf("%w: a step can have at most %d items", ErrAgentToolArguments, settings.StepItemCount)
	}
	if update.Total != nil {
		total = *update.Total
	}
	if total != 0 && total < known {
		return fmt.Errorf("%w: the item total must cover all %d distinct items", ErrAgentToolArguments, known)
	}
	for _, item := range update.Items {
		if old, exists := list.idItems[item.Id]; exists {
			list.counts.add(old.State, -1)
		}
		list.idItems[item.Id] = item
		list.counts.add(item.State, 1)
	}
	list.total, list.revision = total, revision
	step.items = list
	return nil
}

// The summary shared by a step and its item pages. A missing declaration uses the number of known items.
type agentWorkItemSummary struct {
	Known        int             `json:"known"`
	Total        int             `json:"total"`
	Counts       agentWorkCounts `json:"counts"`
	ProblemItems []AgentWorkItem `json:"problem_items,omitempty"`
}

// Copies the exact tallies and selects a bounded preview, with failures first.
func (self *agentWorkItemList) summaryWithLock(previewCount int) *agentWorkItemSummary {
	summary := &agentWorkItemSummary{Known: len(self.idItems), Total: max(self.total, len(self.idItems)), Counts: self.counts}
	limit := min(previewCount, self.counts.Failed+self.counts.Blocked)
	if limit <= 0 {
		return summary
	}
	compare := func(a AgentWorkItem, b AgentWorkItem) int {
		if a.State != b.State {
			if a.State == AgentWorkFailed {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Id, b.Id)
	}
	preview := make([]AgentWorkItem, 0, limit)
	for _, item := range self.idItems {
		if item.State != AgentWorkFailed && item.State != AgentWorkBlocked {
			continue
		}
		index, _ := slices.BinarySearchFunc(preview, item, compare)
		if index >= limit {
			continue
		}
		if len(preview) < limit {
			preview = slices.Insert(preview, index, item)
		} else {
			copy(preview[index+1:], preview[index:])
			preview[index] = item
		}
	}
	summary.ProblemItems = preview
	return summary
}

// A private view of the reported plan. Text in these fields is plain text for the person's views.
type agentWorkSnapshot struct {
	Graph        *AgentWorkGraph    `json:"graph,omitempty"`
	Goal         string             `json:"goal"`
	GoalRevision uint64             `json:"goal_revision"`
	Revision     uint64             `json:"revision"`
	OpenEnded    bool               `json:"open_ended,omitempty"`
	Source       string             `json:"source"`
	UpdatedAt    time.Time          `json:"updated"`
	ClosedAt     time.Time          `json:"closed_at,omitzero"`
	Counts       agentWorkCounts    `json:"counts"`
	Done24h      *int               `json:"done_24h,omitempty"`
	Progress     *AgentWorkProgress `json:"progress,omitempty"`
	// Only the sealed status projection includes these display hints.
	NeedsYou     uint16              `json:"needs_you,omitempty"`
	Oldest       *AgentStatusWait    `json:"oldest,omitempty"`
	Added        int                 `json:"added,omitempty"`
	Steps        []agentWorkStepView `json:"steps"`
	Truncated    bool                `json:"truncated,omitempty"`
	OmittedSteps int                 `json:"omitted_steps,omitempty"`
}

// A step's text and state, with either a batch count or a summary of its item list.
type agentWorkStepView struct {
	After    []string      `json:"after,omitempty"`
	Makes    []string      `json:"makes,omitempty"`
	Pass     AgentWorkPass `json:"pass,omitempty"`
	Estimate int           `json:"estimate,omitempty"`
	Skeleton bool          `json:"skeleton,omitempty"`
	Width    int           `json:"width,omitempty"`
	Shards   bool          `json:"shards,omitempty"`
	Agent    bool          `json:"agent,omitempty"`

	Id    string                `json:"id"`
	Title string                `json:"title,omitempty"`
	State AgentWorkState        `json:"state"`
	Note  string                `json:"note,omitempty"`
	Count *AgentWorkCount       `json:"count,omitempty"`
	Items *agentWorkItemSummary `json:"items,omitempty"`
}

// Copies the visible plan and keeps aged and omitted finishes in its counts.
func (self *agentWorkGoal) snapshotWithLock(revision uint64, now time.Time, window time.Duration, previewCount int) *agentWorkSnapshot {
	self.expireWithLock(now.Add(-window))
	result := &agentWorkSnapshot{
		Goal: self.goal, GoalRevision: self.revision, Revision: revision, OpenEnded: self.openEnded, Source: "agent",
		UpdatedAt: self.updatedAt, Added: self.added, Steps: make([]agentWorkStepView, 0, len(self.steps)),
	}
	done24h := len(self.recentIdDoneTimes)
	if self.openEnded {
		result.Counts = self.retiredCounts
		result.Done24h = &done24h
	}
	for _, current := range self.steps {
		step := current.step
		result.Counts.add(step.State, 1)
		if self.openEnded && step.State == AgentWorkDone {
			done24h++
		}
		view := agentWorkStepView{Id: step.Id, Title: step.Title, State: step.State, Note: step.Note,
			After: slices.Clone(step.After), Makes: slices.Clone(step.Makes), Pass: step.Pass, Estimate: step.Estimate,
			Skeleton: step.Skeleton, Width: step.Width, Shards: step.Shards, Agent: step.Agent != nil}
		if step.Count != nil {
			count := *step.Count
			view.Count = &count
		}
		if current.items != nil {
			view.Items = current.items.summaryWithLock(previewCount)
		}
		result.Steps = append(result.Steps, view)
	}
	if slices.ContainsFunc(self.steps, func(current agentWorkStepState) bool { return current.step.graphStep() }) {
		plan := &AgentWorkPlan{Steps: make([]AgentWorkStep, len(self.steps))}
		for i, current := range self.steps {
			plan.Steps[i] = current.step
		}
		if graph, err := plan.Graph(); err == nil {
			result.Graph = graph
		}
	}
	return result
}

// The latest view, nil until a goal is reported and after it is cleared.
func (self *agentWorkRun) snapshot(now time.Time, settings *AgentWorkSettings) *agentWorkSnapshot {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.current == nil {
		return nil
	}
	if self.observedAt.Before(now) {
		self.observedAt = now.UTC()
	}
	return self.current.snapshotWithLock(self.revision, self.observedAt, settings.FinishedStepWindow, settings.ItemPreviewCount)
}

// A status preserves counts and step references ahead of optional display text and item previews.
func (self *agentWorkRun) status(now time.Time, settings *AgentWorkSettings) (*agentWorkSnapshot, error) {
	snapshot := self.snapshot(now, settings)
	if snapshot == nil {
		return nil, nil
	}
	fits := func() bool {
		encoded, err := json.Marshal(snapshot)
		return err == nil && len(encoded) <= settings.StatusByteCount
	}
	if fits() {
		return snapshot, nil
	}
	snapshot.Truncated = true
	for i := range snapshot.Steps {
		if items := snapshot.Steps[i].Items; items != nil {
			items.ProblemItems = nil
		}
	}
	if fits() {
		return snapshot, nil
	}
	for i := range snapshot.Steps {
		snapshot.Steps[i].Note = ""
		if count := snapshot.Steps[i].Count; count != nil {
			count.Unit = ""
		}
	}
	if fits() {
		return snapshot, nil
	}
	for i := range snapshot.Steps {
		snapshot.Steps[i].Title = ""
	}
	if fits() {
		return snapshot, nil
	}
	snapshot.Graph = nil
	snapshot.OmittedSteps = len(snapshot.Steps)
	snapshot.Steps = []agentWorkStepView{}
	if fits() {
		return snapshot, nil
	}
	return nil, fmt.Errorf("the work summary exceeds its %d-byte status budget", settings.StatusByteCount)
}

// A page from frozen goals, newest first. Before is the preceding page's last goal revision, or zero.
func (self *agentWorkRun) history(before uint64, settings *AgentWorkSettings) []*agentWorkSnapshot {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	end := len(self.earlierGoals)
	if before != 0 {
		end = sort.Search(end, func(i int) bool { return before <= self.earlierGoals[i].GoalRevision })
	}
	result := make([]*agentWorkSnapshot, 0, min(end, max(settings.EarlierGoalPageCount, 0)))
	for i := end - 1; i >= 0 && len(result) < settings.EarlierGoalPageCount; i-- {
		pageGoal := *self.earlierGoals[i]
		pageGoal.Steps = slices.Clone(pageGoal.Steps)
		if pageGoal.Done24h != nil {
			done24h := *pageGoal.Done24h
			pageGoal.Done24h = &done24h
		}
		for j := range pageGoal.Steps {
			step := &pageGoal.Steps[j]
			if step.Count != nil {
				count := *step.Count
				step.Count = &count
			}
			if step.Items != nil {
				items := *step.Items
				step.Items = &items
			}
		}
		result = append(result, &pageGoal)
	}
	return result
}

var errAgentWorkCursor = errors.New("the item page cursor is invalid or stale")

// A private view's filter and cursor for a single step's live items.
type agentWorkItemQuery struct {
	Step   string
	State  AgentWorkState
	Search string
	Cursor string
	// Over 0, the page also has the whole of the matching items as at most this many cells.
	Cells int
}

// A cell of the strip over a step's matching items: a run of them in id order, as even as the others.
type agentWorkItemCell struct {
	// The most urgent state among its items.
	State AgentWorkState `json:"state"`
	Count int            `json:"count"`
	// The page that starts with its first item, empty for the first page.
	Cursor string `json:"cursor,omitempty"`
}

// One page of matching items, accompanied by the totals for the whole step.
type agentWorkItemPage struct {
	Cells     []agentWorkItemCell            `json:"cells,omitempty"`
	Deadlines map[string]HarnessItemDeadline `json:"deadlines,omitempty"`
	Summary   *agentWorkItemSummary          `json:"summary"`
	Items     []AgentWorkItem                `json:"items"`
	Cursor    string                         `json:"cursor,omitempty"`
}

// Pages one run's current items in id order. A cursor is bound to this list's revision and the same filter and query.
func (self *HarnessRun) workItemPage(query agentWorkItemQuery, now time.Time, settings *AgentWorkSettings) (*agentWorkItemPage, error) {
	if err := checkAgentWorkText(query.Search, "the search", settings.TitleCharCount, false); err != nil {
		return nil, err
	}
	state := query.State.canonical()
	if query.State != "" && state == "" {
		return nil, fmt.Errorf("%w: the state filter is invalid", ErrAgentToolArguments)
	}
	search := strings.ToLower(strings.TrimSpace(query.Search))
	work := &self.work
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	if work.current == nil {
		return nil, fmt.Errorf("%w: there is no work plan", ErrAgentToolArguments)
	}
	if work.observedAt.Before(now) {
		work.observedAt = now.UTC()
	}
	work.current.expireWithLock(work.observedAt.Add(-settings.FinishedStepWindow))
	index := slices.IndexFunc(work.current.steps, func(step agentWorkStepState) bool { return step.step.Id == query.Step })
	if index < 0 || work.current.steps[index].items == nil {
		return nil, fmt.Errorf("%w: there is no item list for that step", ErrAgentToolArguments)
	}
	list := work.current.steps[index].items
	scope := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d\x00%s\x00%s\x00%s", self.Id(), list.revision, query.Step, state, search))
	prefix := hex.EncodeToString(scope[:]) + "."
	after := ""
	if query.Cursor != "" {
		var ok bool
		after, ok = strings.CutPrefix(query.Cursor, prefix)
		if !ok || !agentWorkIdValid(after, settings) {
			return nil, errAgentWorkCursor
		}
	}
	page := &agentWorkItemPage{Summary: list.summaryWithLock(0), Items: []AgentWorkItem{}}
	itemIds := make([]string, 0, len(list.idItems))
	for id, item := range list.idItems {
		if (state == "" || state == item.State) &&
			(strings.Contains(strings.ToLower(item.Name), search) || strings.Contains(strings.ToLower(id), search)) {
			itemIds = append(itemIds, id)
		}
	}
	slices.Sort(itemIds)
	// no more cells than a page has items, so they cost no more than one
	if cellCount := min(query.Cells, len(itemIds), settings.ItemPageCount); 0 < cellCount {
		page.Cells = list.cellsWithLock(itemIds, cellCount, prefix)
	}
	if after != "" {
		index, found := slices.BinarySearch(itemIds, after)
		if !found {
			return nil, errAgentWorkCursor
		}
		itemIds = itemIds[index+1:]
	}
	count := min(len(itemIds), max(settings.ItemPageCount, 0))
	for _, id := range itemIds[:count] {
		page.Items = append(page.Items, list.idItems[id])
		if clock, ok := list.clocks[id]; ok {
			if page.Deadlines == nil {
				page.Deadlines = map[string]HarnessItemDeadline{}
			}
			page.Deadlines[id] = clock.at(now)
		}
	}
	if 0 < count && count < len(itemIds) {
		page.Cursor = prefix + itemIds[count-1]
	}
	return page, nil
}

// The items of these ids, in their order, as count cells. A cursor names the item before its page.
func (self *agentWorkItemList) cellsWithLock(itemIds []string, count int, cursorPrefix string) []agentWorkItemCell {
	cells := make([]agentWorkItemCell, count)
	for i := range cells {
		start, end := i*len(itemIds)/count, (i+1)*len(itemIds)/count
		cells[i].Count = end - start
		if 0 < start {
			cells[i].Cursor = cursorPrefix + itemIds[start-1]
		}
		for _, id := range itemIds[start:end] {
			if state := self.idItems[id].State; cells[i].State == "" || state.urgency() < cells[i].State.urgency() {
				cells[i].State = state
			}
		}
	}
	return cells
}
