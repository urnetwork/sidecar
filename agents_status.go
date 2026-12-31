//go:build !ios_extension && !sidecar_http

// An agent's live status (DESIGN-COMPUTE §20.6, R-SKILL-6, D-SKILL-2; SKILL-M11-03): status/<name>.json in its
// member's agents repo, versionless (DESIGN §11.7), so only the newest stands, written mechanically with no model call:
//
//	{"state": "working|waiting|idle|blocked|offline", "activity": "<= 200 chars", "task": "<= 120 chars",
//	 "updated": "<RFC 3339, UTC>", "run_id": "<32 hex>" | "", "stopped": true, "deadline": "<RFC 3339, UTC>",
//	 "first_pass": "3/5|ready|overdue", "work": <optional bounded plan>}
//
// stopped is there only for an agent that was stopped and has had no prompt since, which its person's message doesn't
// start (owner decision 1477). The clock stands only while the run has a deadline (§35.5; agents_status_deadline.go).
//
// A plan can include needs_you and oldest. Without a plan, a positive count and its oldest wait can
// appear in work_waits. Both use the same sealed file, writer and minute gate (QD-1862, QD-2082).
//
//	write     AgentsClient.WriteStatus, by the card's own sidecar alone (agentsReaderCheck's writer), its push sealing
//	          the agent's id and the run's tainted bit; EvsWriteOptions{Versioning: off}. The card is kept from one write to the next and
//	          read again once it moved (agents_cards_kept.go). A write that loses a versionless race
//	          (ErrEvsVersionlessConflict) is never written again over the winner: the next note writes anew
//	when      AgentStatusWriter, one a network, whose goroutine writes a noted status at most once a
//	          SkillSettings.StatusMinInterval, the newest note winning, and while a run stays open writes its last
//	          status again every StatusRefreshInterval, so a reader tells an idle agent from a gone one. Notes come
//	          from the Harness's turn hooks (a turn's start and end, ordinary settlement, and tool execution including approval waits)
//	          and from ur hook (mcp/hook.go: SessionStart, PreToolUse, Stop), and return at once: no hook waits on a
//	          write
//	again     a note whose write fails is written a StatusMinInterval later unless a newer one came, since an agent that
//	          waits sends no other. One that lost a versionless race is, only where the Harness measures its run's
//	          state anew for the write. Neither is once it is OfflineAfter old, when it would read offline anyway
//	retired   an agent that works on after its card retired (agents_retire.go), its device away for so long or its
//	          harness not started, has the card stand again with its next status (AgentsClient.standAgain)
//	read      held to the card's own sidecar as cards are (agentsReaderCheck): the newest version that sidecar
//	          pushed, every other passed over and alarmed once a push; a status older than SkillSettings.OfflineAfter
//	          reads offline, the clearly intended reading of "whose sidecar holds no live client", since no reader sees
//	          another sidecar's clients; its age is the push's time, never the writer's updated
//	trust     the text is trusted only on IC-12's terms (agentsTextTrusted, agents_stub.go); any other writer's reaches
//	          a model only as an AgentStub
//
// A Sidecar's Harness reaches its own registered status writer through its turn hook. A standalone Harness can use
// status writers explicitly constructed by its host.
// The person's me card carries no status: it is the member's, and no run writes it.
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/connect"
)

// What a status says an agent is doing (§20.6).
type AgentState string

const (
	AgentStateWorking AgentState = "working"
	AgentStateWaiting AgentState = "waiting"
	AgentStateIdle    AgentState = "idle"
	AgentStateBlocked AgentState = "blocked"
	AgentStateOffline AgentState = "offline"
)

// The status directory of an agents repo (§20.4's layout).
const agentStatusDirectory = "status"

// A status that does not read: a field out of its grammar or bound, or bytes that are no object. It names the field,
// never its value.
var ErrAgentStatusInvalid = errors.New("agent status invalid")

// The turn hook's name (RegisterHarnessTurnHook).
const agentsTurnHookName = "agents"

// The barriers around a status write, keyed by the agents repo's id.
const (
	agentsStatusWriteBefore = "agents_status.write.before"
	agentsStatusWriteAfter  = "agents_status.write.after"
)

// Whether state is one of §20.6's.
func (self AgentState) valid() bool {
	switch self {
	case AgentStateWorking, AgentStateWaiting, AgentStateIdle, AgentStateBlocked, AgentStateOffline:
		return true
	}
	return false
}

// One status, as §20.6 writes it.
type AgentStatus struct {
	State    AgentState
	Activity string
	Task     string
	// The writer's word for when: a reader ages a status by its push's time.
	Updated time.Time
	// The run the status is of, zero for none.
	RunId Id
	// The agent was stopped and has had no prompt since: until then nothing starts a turn of it, a message of its
	// person's neither.
	Stopped bool
	// When the run is due, zero for a run with no deadline.
	Deadline time.Time
	// How far the run's first pass is: ready, overdue or its checked items of its items ("3/5"), "" for none yet and
	// for a run with no deadline.
	FirstPass string
	// The current reported plan for the person's views, when present.
	Work *AgentWorkSnapshot `json:"work,omitempty"`
	// Only in the absence of a status plan, including before the first reported goal.
	WorkWaits *AgentStatusWaits `json:"work_waits,omitempty"`
	// What the run's own check found when it last ended, nil while it works and for a harness that checks nothing.
	Check *AgentStatusCheck `json:"check,omitempty"`
	// What the run did so far in plain numbers, nil from a writer that says nothing of it.
	Counts *AgentWorkCounts `json:"counts,omitempty"`
}

// The status as its file's bytes, in §20.6's field order.
type agentStatusWire struct {
	State     string            `json:"state"`
	Activity  string            `json:"activity"`
	Task      string            `json:"task"`
	Updated   string            `json:"updated"`
	RunId     string            `json:"run_id"`
	Stopped   bool              `json:"stopped,omitempty"`
	Deadline  string            `json:"deadline,omitempty"`
	FirstPass string            `json:"first_pass,omitempty"`
	Work      json.RawMessage   `json:"work,omitempty"`
	WorkWaits *AgentStatusWaits `json:"work_waits,omitempty"`
	Check     *AgentStatusCheck `json:"check,omitempty"`
	Counts    json.RawMessage   `json:"counts,omitempty"`
}

// The optional member's overhead in a status whose earlier fields are present.
const agentStatusWorkMember = `,"work":`

// A status's free text: UTF-8 within maxCharCount characters, no control character.
func checkAgentStatusText(text string, field string, maxCharCount int) error {
	if !utf8.ValidString(text) {
		return fmt.Errorf("%w: %s is not UTF-8", ErrAgentStatusInvalid, field)
	}
	if maxCharCount < utf8.RuneCountInString(text) {
		return fmt.Errorf("%w: %s is past %d characters", ErrAgentStatusInvalid, field, maxCharCount)
	}
	for _, r := range text {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
			return fmt.Errorf("%w: %s holds a control character", ErrAgentStatusInvalid, field)
		}
	}
	return nil
}

// text cut to maxCharCount characters at a character's edge, its control characters made spaces: what a writer puts
// in a status from words it did not choose, such as a task or a tool's name.
func AgentStatusText(text string, maxCharCount int) string {
	cleaned := strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, text)
	cleaned = strings.TrimSpace(cleaned)
	if utf8.RuneCountInString(cleaned) <= maxCharCount {
		return cleaned
	}
	runes := []rune(cleaned)
	return strings.TrimSpace(string(runes[:max(maxCharCount, 0)]))
}

// text as a card's free field from words its writer did not choose, such as a harness's or model's name: each byte
// outside printable ASCII dropped, cut to SkillSettings.CardFieldMaxByteCount.
func AgentCardFieldText(text string, settings *SkillSettings) string {
	kept := make([]byte, 0, min(len(text), settings.CardFieldMaxByteCount))
	for i := 0; i < len(text) && len(kept) < settings.CardFieldMaxByteCount; i += 1 {
		if 0x20 <= text[i] && text[i] <= 0x7e {
			kept = append(kept, text[i])
		}
	}
	return strings.TrimSpace(string(kept))
}

// The status's bytes, refusing one that would not read back.
func EncodeAgentStatus(status *AgentStatus, settings *SkillSettings) ([]byte, error) {
	wire := &agentStatusWire{
		State:     string(status.State),
		Activity:  status.Activity,
		Task:      status.Task,
		Updated:   agentCardTimeText(status.Updated),
		RunId:     agentCardIdText(status.RunId),
		Stopped:   status.Stopped,
		FirstPass: status.FirstPass,
		WorkWaits: status.WorkWaits,
	}
	if !status.Deadline.IsZero() {
		wire.Deadline = agentCardTimeText(status.Deadline)
	}
	if status.Work != nil {
		work, err := json.Marshal(status.Work)
		if err != nil {
			return nil, ErrAgentStatusInvalid
		}
		wire.Work = work
	}
	wire.Check = status.Check
	if status.Counts != nil {
		counts, err := json.Marshal(status.Counts)
		if err != nil || !status.Counts.valid() || status.RunId == (Id{}) {
			return nil, ErrAgentStatusInvalid
		}
		wire.Counts = counts
	}
	encoded := bytes.Buffer{}
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(wire); err != nil {
		return nil, err
	}
	data := encoded.Bytes()
	if _, err := ParseAgentStatus(data, settings); err != nil {
		return nil, err
	}
	return data, nil
}

// The read bound reserves space for the optional work value alone. The old
// base fields, unknown fields and padding still share the original bound.
func agentStatusReadByteCount(settings *SkillSettings) int {
	return settings.StatusMaxByteCount + len(agentStatusWorkMember) + DefaultAgentWorkSettings().StatusByteCount
}

// One status's bytes as a reader takes them: the state one of §20.6's, each text within its bound, the run 32 hex
// digits or none. Fields a later release adds are passed over.
func ParseAgentStatus(data []byte, settings *SkillSettings) (*AgentStatus, error) {
	if agentStatusReadByteCount(settings) < len(data) {
		return nil, ErrAgentStatusInvalid
	}
	wire := &agentStatusWire{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(wire); err != nil {
		return nil, fmt.Errorf("%w: not one JSON object", ErrAgentStatusInvalid)
	}
	if decoder.More() {
		return nil, fmt.Errorf("%w: bytes past the object", ErrAgentStatusInvalid)
	}
	workByteCount := 0
	workSettings := DefaultAgentWorkSettings()
	if len(wire.Work) != 0 && !bytes.Equal(wire.Work, []byte("null")) {
		if workSettings.StatusByteCount < len(wire.Work) {
			return nil, fmt.Errorf("%w: work is past %d bytes", ErrAgentStatusInvalid, workSettings.StatusByteCount)
		}
		workByteCount = len(wire.Work) + len(agentStatusWorkMember)
	}
	if settings.StatusMaxByteCount < len(data)-workByteCount {
		return nil, fmt.Errorf("%w: past %d bytes", ErrAgentStatusInvalid, settings.StatusMaxByteCount)
	}
	status := &AgentStatus{State: AgentState(wire.State), Activity: wire.Activity, Task: wire.Task, Stopped: wire.Stopped}
	if !status.State.valid() {
		return nil, fmt.Errorf("%w: state", ErrAgentStatusInvalid)
	}
	if err := checkAgentStatusText(status.Activity, "activity", settings.StatusActivityCharCount); err != nil {
		return nil, err
	}
	if err := checkAgentStatusText(status.Task, "task", settings.StatusTaskCharCount); err != nil {
		return nil, err
	}
	var err error
	if status.Updated, err = parseAgentCardTime(wire.Updated, "updated", false); err != nil {
		return nil, fmt.Errorf("%w: updated", ErrAgentStatusInvalid)
	}
	if status.RunId, err = parseAgentCardId(wire.RunId, "run_id", true); err != nil {
		return nil, fmt.Errorf("%w: run_id", ErrAgentStatusInvalid)
	}
	if status.Deadline, err = parseAgentCardTime(wire.Deadline, "deadline", true); err != nil ||
		!status.Deadline.IsZero() && status.RunId == (Id{}) {
		return nil, fmt.Errorf("%w: deadline", ErrAgentStatusInvalid)
	}
	if wire.FirstPass != "" {
		if status.Deadline.IsZero() || !agentFirstPassValid(wire.FirstPass) {
			return nil, fmt.Errorf("%w: first_pass", ErrAgentStatusInvalid)
		}
		status.FirstPass = wire.FirstPass
	}
	if wire.WorkWaits != nil {
		if workByteCount != 0 || status.RunId == (Id{}) || !wire.WorkWaits.valid() {
			return nil, fmt.Errorf("%w: work_waits", ErrAgentStatusInvalid)
		}
		status.WorkWaits = wire.WorkWaits
	}
	if wire.Check != nil {
		if status.RunId == (Id{}) || !wire.Check.valid(settings) {
			return nil, fmt.Errorf("%w: check", ErrAgentStatusInvalid)
		}
		status.Check = wire.Check
	}
	if status.RunId != (Id{}) {
		// counts of a later version are none here, and take nothing from the rest
		status.Counts = readAgentWorkCounts(wire.Counts)
	}
	if workByteCount != 0 {
		if status.RunId == (Id{}) || json.Unmarshal(wire.Work, &status.Work) != nil || !agentStatusWorkValid(status.Work, workSettings) {
			return nil, fmt.Errorf("%w: work", ErrAgentStatusInvalid)
		}
	}
	// Existing base fields remain forward compatible. New wait summaries must have one
	// interpretation, including the count embedded in an otherwise extensible plan.
	if (status.WorkWaits != nil || status.Work.statusWaits() != nil) && !jsontext.Value(data).IsValid() {
		return nil, ErrAgentStatusInvalid
	}
	return status, nil
}

// Checks the work projection before any reader treats it as a plan.
func agentStatusWorkValid(work *AgentWorkSnapshot, settings *AgentWorkSettings) bool {
	if work == nil || work.GoalRevision == 0 || work.Revision < work.GoalRevision ||
		work.UpdatedAt.IsZero() || !work.ClosedAt.IsZero() || work.Added < 0 ||
		(work.Source != "agent" && work.Source != "manifest") ||
		(work.Done24h != nil && (*work.Done24h < 0 || !work.OpenEnded)) ||
		work.OmittedSteps < 0 || settings.StepCount-len(work.Steps) < work.OmittedSteps ||
		(work.OmittedSteps != 0 && !work.Truncated) ||
		checkAgentWorkText(work.Goal, "goal", settings.TitleCharCount, true) != nil ||
		!agentStatusWorkCountsValid(work.Counts, math.MaxInt) ||
		work.Progress != nil && !work.Progress.validFor(work, settings) {
		return false
	}
	if waits := work.statusWaits(); waits != nil && !waits.valid() {
		return false
	}
	stepIds := make(map[string]bool, len(work.Steps))
	for _, step := range work.Steps {
		if !agentWorkIdValid(step.Id, settings) || stepIds[step.Id] ||
			step.State == "" || step.State.canonical() != step.State ||
			checkAgentWorkText(step.Title, "step title", settings.TitleCharCount, !work.Truncated) != nil ||
			checkAgentWorkText(step.Note, "step note", settings.NoteCharCount, !work.Truncated && step.State == AgentWorkBlocked) != nil {
			return false
		}
		stepIds[step.Id] = true
		if step.Count != nil && (step.Items != nil || step.Count.Done < 0 || step.Count.Total <= 0 ||
			step.Count.Total < step.Count.Done || checkAgentWorkText(step.Count.Unit, "unit", settings.TitleCharCount, false) != nil) {
			return false
		}
		if items := step.Items; items != nil && !agentStatusWorkItemsValid(items, settings) {
			return false
		}
	}
	return true
}

// Counts cannot be negative or overflow their supplied total.
func agentStatusWorkCountsValid(counts agentWorkCounts, left int) bool {
	for _, count := range []int{counts.Todo, counts.Doing, counts.Done, counts.Failed, counts.Skipped, counts.Blocked} {
		if count < 0 || left < count {
			return false
		}
		left -= count
	}
	return true
}

// Only a bounded, distinct set of failed or blocked items belongs in status.
func agentStatusWorkItemsValid(items *agentWorkItemSummary, settings *AgentWorkSettings) bool {
	if items.Known < 0 || items.Total < items.Known || settings.StepItemCount < items.Total ||
		!agentStatusWorkCountsValid(items.Counts, items.Known) ||
		min(settings.ItemPreviewCount, items.Counts.Failed+items.Counts.Blocked) < len(items.ProblemItems) {
		return false
	}
	counts := items.Counts
	if counts.Todo+counts.Doing+counts.Done+counts.Failed+counts.Skipped+counts.Blocked != items.Known {
		return false
	}
	itemIds := make(map[string]bool, len(items.ProblemItems))
	for _, item := range items.ProblemItems {
		if !agentWorkIdValid(item.Id, settings) || itemIds[item.Id] ||
			(item.State != AgentWorkFailed && item.State != AgentWorkBlocked) ||
			checkAgentWorkText(item.Name, "item name", settings.TitleCharCount, true) != nil ||
			checkAgentWorkText(item.Note, "item note", settings.NoteCharCount, false) != nil {
			return false
		}
		itemIds[item.Id] = true
	}
	return true
}

// All existing readers still have the 2 KiB whole-file limit. Keep the
// writer's base status and as much of its work as fits that limit.
func encodeCompatibleAgentStatus(status *AgentStatus, settings *SkillSettings) ([]byte, error) {
	base := *status
	base.Work, base.WorkWaits, base.Check, base.Counts = nil, nil, nil, nil
	base.Deadline, base.FirstPass = time.Time{}, ""
	data, err := EncodeAgentStatus(&base, settings)
	if err != nil {
		return nil, err
	}
	if !status.Deadline.IsZero() {
		clocked := base
		clocked.Deadline, clocked.FirstPass = status.Deadline, status.FirstPass
		if encoded, err := EncodeAgentStatus(&clocked, settings); err == nil {
			base, data = clocked, encoded
		}
	}
	if status.Check != nil {
		// how the run ended comes before its plan, and the older fields before both
		checked := base
		checked.Check = status.Check
		if encoded, err := EncodeAgentStatus(&checked, settings); err == nil {
			base, data = checked, encoded
		}
	}
	if status.Counts != nil {
		counted := base
		counted.Counts = status.Counts
		if encoded, err := EncodeAgentStatus(&counted, settings); err == nil {
			base, data = counted, encoded
		}
	}
	waits := status.WorkWaits
	if status.Work != nil {
		if waits != nil || !agentStatusWorkValid(status.Work, DefaultAgentWorkSettings()) || status.RunId == (Id{}) {
			return nil, ErrAgentStatusInvalid
		}
		budget := settings.StatusMaxByteCount - len(data) - len(agentStatusWorkMember)
		if base.Work = projectAgentStatusWork(status.Work, budget); base.Work != nil {
			return EncodeAgentStatus(&base, settings)
		}
		waits = status.Work.statusWaits()
	}
	if waits == nil {
		return data, nil
	}
	if !waits.valid() || status.RunId == (Id{}) {
		return nil, ErrAgentStatusInvalid
	}
	// A missing plan cannot be replaced with invented goal and revision data. Leave room
	// for every pre-existing field even if the optional summary must be omitted.
	encoded, err := json.Marshal(waits)
	if err != nil {
		return nil, ErrAgentStatusInvalid
	}
	if len(data)+len(`,"work_waits":`)+len(encoded) > settings.StatusMaxByteCount {
		return data, nil
	}
	base.WorkWaits = waits
	return EncodeAgentStatus(&base, settings)
}

// Keeps counts and step references before optional item examples or display
// text. Truncation never edits an in-memory snapshot used by another view.
func projectAgentStatusWork(work *AgentWorkSnapshot, budget int) *AgentWorkSnapshot {
	fits := func(work *AgentWorkSnapshot) bool {
		data, err := json.Marshal(work)
		return err == nil && len(data) <= budget
	}
	if fits(work) {
		return work
	}
	projected := *work
	projected.Truncated = true
	projected.Steps = append([]agentWorkStepView{}, work.Steps...)
	for i := range projected.Steps {
		step := &projected.Steps[i]
		if step.Items != nil && len(step.Items.ProblemItems) != 0 {
			items := *step.Items
			items.ProblemItems = nil
			step.Items = &items
		}
	}
	if fits(&projected) {
		return &projected
	}
	for i := range projected.Steps {
		step := &projected.Steps[i]
		step.Note = ""
		if step.Count != nil && step.Count.Unit != "" {
			count := *step.Count
			count.Unit = ""
			step.Count = &count
		}
	}
	if fits(&projected) {
		return &projected
	}
	for i := range projected.Steps {
		projected.Steps[i].Title = ""
	}
	if fits(&projected) {
		return &projected
	}
	steps := projected.Steps
	for kept := len(steps) / 2; ; kept /= 2 {
		projected.Steps = steps[:kept]
		projected.OmittedSteps = work.OmittedSteps + len(steps) - kept
		if fits(&projected) {
			return &projected
		}
		if kept == 0 {
			return nil
		}
	}
}

// What one status write asks.
type AgentStatusWrite struct {
	Name   AgentName
	Status *AgentStatus
	// The run's tainted bit, which the push's sealed provenance carries (EvsWritePathsArgs.Tainted).
	Tainted bool
	// Native plans follow their registered agent even if another run reused the name.
	agentId Id
}

// The card a status or summary write is made for: standing, unretired and this sidecar's own agent's, never the
// person's me.
func (self *AgentsClient) ownCard(ctx context.Context, place *agentsPlace, name AgentName) (*AgentCardRead, error) {
	return self.ownCardRead(place, name, func(name AgentName) (*AgentCardRead, error) { return self.readCard(ctx, place, name) })
}

// ownCard for a status write, whose card is kept from one write to the next: this device writes the statuses of all its
// agents to the one repo, hundreds for a run with hundreds of helpers. The pass that looks for cards that moved also
// spares the write the pushes it has checked itself (agents_cards_kept.go). A write beside another reads the card for
// itself.
func (self *AgentsClient) statusCard(ctx context.Context, place *agentsPlace, name AgentName) (*AgentCardRead, error) {
	select {
	case self.statusCardsToken <- struct{}{}:
		defer func() { <-self.statusCardsToken }()
		read, err := self.ownCardRead(place, name, self.statusCards.cardReader(ctx, place))
		if err == nil {
			self.statusCards.raiseStatus(place, agentStatusPath(name))
		}
		return read, err
	default:
		return self.ownCardRead(place, name, self.cardReader(ctx, place))
	}
}

// Notes for statusCard's next pass that this device wrote name's status. A write beside another notes nothing, and the
// file's next write reads it from its own last read.
func (self *AgentsClient) statusWritten(name AgentName) {
	select {
	case self.statusCardsToken <- struct{}{}:
		defer func() { <-self.statusCardsToken }()
		self.statusCards.statusWritten(agentStatusPath(name))
	default:
	}
}

// ownCard as readCard reads it.
func (self *AgentsClient) ownCardRead(place *agentsPlace, name AgentName, readCard func(name AgentName) (*AgentCardRead, error)) (*AgentCardRead, error) {
	read, err := readCard(name)
	if err != nil {
		return nil, err
	}
	if read.Card == nil || read.Card.IsRetired() {
		return nil, fmt.Errorf("%w: %s", ErrAgentCardAbsent, name)
	}
	if read.Card.Person() || read.Card.SidecarId != place.sidecarId {
		return nil, fmt.Errorf("%w: %s is another sidecar's agent", ErrAgentsNotWriter, name)
	}
	return read, nil
}

// Writes status/<name>.json once (see the file header): ErrAgentCardAbsent where no unretired card stands at the name,
// ErrAgentsNotWriter where it is another sidecar's agent, and an error wrapping ErrEvsVersionlessConflict where another
// write landed first, which the caller never writes again over.
func (self *AgentsClient) WriteStatus(ctx context.Context, write *AgentStatusWrite) error {
	_, err := self.writeStatus(ctx, write)
	return err
}

// Also reports whether the write reached the repository publication path.
// Before that point an error cannot have committed a status version.
func (self *AgentsClient) writeStatus(ctx context.Context, write *AgentStatusWrite) (bool, error) {
	if write == nil || write.Status == nil {
		return false, fmt.Errorf("%w: a status write", errInvalidSettings)
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return false, err
	}
	read, err := self.statusCard(ctx, place, write.Name)
	if err != nil {
		return false, err
	}
	if write.agentId != (Id{}) && read.Card.AgentId != write.agentId {
		return false, ErrAgentsNotWriter
	}
	data, err := encodeCompatibleAgentStatus(write.Status, self.settings)
	if err != nil {
		return false, err
	}
	agentId := read.Card.AgentId
	key := place.agentsRepoId.String()
	testHookBarrier(agentsStatusWriteBefore, key)
	_, err = place.agentsRepo.WritePaths(ctx, &EvsWritePathsArgs{
		Writes: []*EvsPathWrite{{
			Path:    agentStatusPath(write.Name),
			Content: bytes.NewReader(data),
			Options: &EvsWriteOptions{Versioning: EvsVersioningOff},
		}},
		AgentId: &agentId,
		Tainted: write.Tainted,
	})
	testHookBarrier(agentsStatusWriteAfter, key)
	if err == nil {
		self.statusWritten(write.Name)
	}
	if agentsWriteConflict(err) && !errors.Is(err, ErrEvsVersionlessConflict) {
		// another write of the path landed between the plan's read and the push: lost, as a versionless race is
		return true, fmt.Errorf("%w: %w", ErrEvsVersionlessConflict, err)
	}
	return true, err
}

// One status path as a reader judged it.
type AgentStatusRead struct {
	// The status as written, nil where no version its writer pushed stands.
	Status *AgentStatus
	// What a reader shows: the written state, or offline once the push is older than SkillSettings.OfflineAfter.
	State AgentState
	// The push's time and how long ago it was.
	Time time.Time
	Age  time.Duration
	// The path version taken, its signer and its push's provenance (nil where evs gave none).
	Version         uint64
	WriterSidecarId Id
	Provenance      *EvsPushProvenance
	// Whether the text is trusted on IC-12's terms (agentsTextTrusted).
	Trusted bool
	// For a model, a newer status waits for the sponsor's release (AgentsClient.ReadAgents).
	Held bool
	// The versions passed over, each alarmed once a push, newest first.
	PassedOver []uint64
}

// Whether the agent was stopped and waits for a prompt, as its last status says.
func (self *AgentStatusRead) stopped() bool {
	return self.Status != nil && self.Status.Stopped && self.State != AgentStateOffline && self.State != AgentStateWorking
}

// The status of card's agent in memberId's agents repo: its newest version its writer pushed (see the file header),
// each other version passed over through alarm. A path evs shows nothing of, or whose newest kept version's content evs
// no longer serves, reads as no status. A version its writer replaced between the listing and its content is read again
// from a fresh listing, at most SkillSettings.StatusReadRestartCount times, while each listing shows a newer one.
func agentsReadStatus(ctx context.Context, repo AgentsRepoAccess, authority AgentsAuthority, memberId Id, card *AgentCard,
	settings *SkillSettings, now time.Time, alarm func(version *EvsHistoryVersion)) (*AgentStatusRead, error) {
	replaced := uint64(0)
	for attempt := 0; ; attempt += 1 {
		read, gone, err := agentsReadListedStatus(ctx, repo, authority, memberId, card, settings, now, alarm)
		if err != nil || gone == 0 || gone == replaced || settings.StatusReadRestartCount <= attempt {
			return read, err
		}
		replaced = gone
	}
}

// One listing's status, and the listing's newest version where evs no longer held its content.
func agentsReadListedStatus(ctx context.Context, repo AgentsRepoAccess, authority AgentsAuthority, memberId Id, card *AgentCard,
	settings *SkillSettings, now time.Time, alarm func(version *EvsHistoryVersion)) (*AgentStatusRead, uint64, error) {
	read := &AgentStatusRead{}
	if card == nil || card.Person() {
		return read, 0, nil
	}
	path := agentStatusPath(card.Name)
	history, err := repo.History(ctx, &EvsReadArgs{Path: path})
	if errors.Is(err, ErrEvsPathAbsent) {
		return read, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	for i, version := range history.Versions {
		if settings.SummaryHistoryMaxCount <= i {
			break
		}
		if version.Removed || version.Ignored || !agentCardWriter(authority, memberId, card, version.SignerSidecarId) {
			read.PassedOver = append(read.PassedOver, version.Version)
			if alarm != nil {
				alarm(version)
			}
			continue
		}
		buffer := &agentCardBuffer{maxByteCount: agentStatusReadByteCount(settings)}
		info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: path, Version: version.Version, Provenance: true}, buffer)
		if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsCollected) {
			// a versionless version replaced and collected: none stands where its successor was passed over
			if len(read.PassedOver) != 0 {
				return read, 0, nil
			}
			return read, version.Version, nil
		}
		if errors.Is(err, errAgentCardOversize) {
			read.PassedOver = append(read.PassedOver, version.Version)
			if alarm != nil {
				alarm(version)
			}
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		status, err := ParseAgentStatus(buffer.data, settings)
		if err != nil {
			read.PassedOver = append(read.PassedOver, version.Version)
			if alarm != nil {
				alarm(version)
			}
			continue
		}
		read.Status, read.State, read.Version, read.WriterSidecarId, read.Time = status, status.State, version.Version, version.SignerSidecarId, version.Time
		if info != nil {
			read.Provenance = info.Provenance
		}
		status.checkWaitWriter(card, read.Provenance)
		read.Age = max(now.Sub(version.Time), 0)
		if settings.OfflineAfter <= read.Age {
			read.State = AgentStateOffline
		}
		read.Trusted = agentsTextTrusted(authority, memberId, version.SignerSidecarId, read.Provenance)
		return read, 0, nil
	}
	return read, 0, nil
}

// The status of the agent at name, held to its writer: no status where none stands.
func (self *AgentsClient) Status(ctx context.Context, name AgentName) (*AgentStatusRead, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	card, err := self.readCard(ctx, place, name)
	if err != nil {
		return nil, err
	}
	if card.Card == nil {
		return nil, fmt.Errorf("%w: %s", ErrAgentCardAbsent, name)
	}
	return agentsReadStatus(ctx, place.agentsRepo, place.authority, place.memberId, card.Card, self.settings, self.clock.Now(),
		func(version *EvsHistoryVersion) { self.alarm(place.agentsRepoId, version) })
}

// What a note of a status says.
type AgentStatusNote struct {
	Name    AgentName
	Status  *AgentStatus
	Tainted bool
	// Where the run's end is heard: the status is written again every StatusRefreshInterval until it closes. Nil
	// refreshes until Release.
	Done <-chan struct{}
	// The registration to make first where the agent has no card, as an external harness's first hook does; nil
	// registers nothing.
	Register *AgentRegisterArgs
	// A mechanical summary to write once the status is (AgentSummaryClock's), nil for none.
	Summary *AgentSummary
	work    *agentStatusWork
}

// The current native work state and the card allowed to publish it.
type agentStatusWork struct {
	agentId  Id
	run      *HarnessRun
	settings *AgentWorkSettings
	agent    *harnessAgent
}

// One agent's status line as a writer holds it.
type agentStatusLine struct {
	name AgentName
	// the newest note not yet written, and its summary
	pending        *AgentStatus
	pendingTainted bool
	// A queued native tool note reads the run's taint off the execution path.
	pendingToolRun *HarnessRun
	pendingSummary *AgentSummary
	register       *AgentRegisterArgs
	// the last status written, when and with what bit
	last        *AgentStatus
	lastTainted bool
	lastAt      time.Time
	written     bool
	// The latest status is also available while that note's job is in flight.
	latest *AgentStatus
	work   *agentStatusWork
	cardId Id
	// refreshed while open, until done closes
	open bool
	done <-chan struct{}
	// the run whose newest write failed, and why; none once a write lands
	failedRunId Id
	failure     error
	// another network's agent, or one that is not this sidecar's: left alone
	foreign bool
	// Native calls of one run, true while the gate actually holds them for approval.
	toolRunId        Id
	waitingToolCalls map[*HarnessCall]bool
}

// When the line is due a write: a pending note StatusMinInterval after the last write (at once before the first), or an
// open line's refresh StatusRefreshInterval after it. False for none.
func (self *agentStatusLine) dueWithLock(settings *SkillSettings) (time.Time, bool) {
	if self.foreign {
		return time.Time{}, false
	}
	if self.pending != nil || self.pendingSummary != nil {
		if !self.written {
			return time.Time{}, true
		}
		return self.lastAt.Add(settings.StatusMinInterval), true
	}
	if self.done != nil {
		select {
		case <-self.done:
			self.open = false
			self.work = nil
			return time.Time{}, false
		default:
		}
	}
	if self.open && self.last != nil {
		return self.lastAt.Add(settings.StatusRefreshInterval), true
	}
	return time.Time{}, false
}

// What a writer is made with.
type AgentStatusWriterArgs struct {
	Client *AgentsClient
	// Nil logs nothing.
	Log Logger
	// Called after each write the writer makes, its error nil for one that landed: a test's or a view's. Nil for none.
	Written func(name AgentName, err error)
}

// One network's status writer: see the file header.
type AgentStatusWriter struct {
	client   func() (*AgentsClient, error)
	settings *SkillSettings
	clock    Clock
	log      Logger
	written  func(name AgentName, err error)
	ctx      context.Context
	cancel   context.CancelFunc
	wake     chan struct{}
	done     chan struct{}
	// Notified once a write's outcome stands on its line.
	settled *connect.Monitor

	stateLock sync.Mutex
	lines     map[AgentName]*agentStatusLine
}

// The status writer's compute component's name.
const agentsStatusComponentName = "agents-status"

// Registers the writer on every Sidecar of a compute leg.
func init() {
	registerComputeComponent(agentsStatusComponentName, newSidecarAgentStatus, func(writer *AgentStatusWriter) {
		writer.Close()
	})
}

// The writer resolves the registered agents client on write, once startup has
// published the compute components.
func newSidecarAgentStatus(sidecar *Sidecar) (*AgentStatusWriter, error) {
	settings := sidecar.settings.Skill
	clock, written := agentStatusFixtureOptions(settings, sidecar.settings.Clock)
	return newAgentStatusWriter(sidecar.AgentsClient, settings, clock, sidecar.log, written), nil
}

// This Sidecar's status writer, or why it has none: what ur hook notes an external harness's status into.
func (self *Sidecar) AgentStatus() (*AgentStatusWriter, error) {
	return sidecarComputeComponent[AgentStatusWriter](self, agentsStatusComponentName)
}

// The live standalone writers, listed when their host constructs and closes them.
var agentsStatusWriters = struct {
	stateLock sync.Mutex
	writers   map[*AgentStatusWriter]bool
}{writers: map[*AgentStatusWriter]bool{}}

// A writer over args.Client, its goroutine running until Close.
func NewAgentStatusWriter(args *AgentStatusWriterArgs) (*AgentStatusWriter, error) {
	if args == nil || args.Client == nil {
		return nil, fmt.Errorf("%w: a status writer's client", errInvalidSettings)
	}
	client := args.Client
	writer := newAgentStatusWriter(func() (*AgentsClient, error) { return client, nil }, client.settings, client.clock, args.Log, args.Written)
	func() {
		agentsStatusWriters.stateLock.Lock()
		defer agentsStatusWriters.stateLock.Unlock()
		agentsStatusWriters.writers[writer] = true
	}()
	return writer, nil
}

// Starts the writer with the client and timing used by its status jobs.
func newAgentStatusWriter(client func() (*AgentsClient, error), settings *SkillSettings, clock Clock, log Logger,
	written func(name AgentName, err error)) *AgentStatusWriter {
	if settings == nil {
		settings = DefaultSkillSettings()
	}
	ctx, cancel := context.WithCancel(context.Background())
	writer := &AgentStatusWriter{
		client:   client,
		settings: settings,
		clock:    clockOrReal(clock),
		log:      loggerOrDefault(log),
		written:  written,
		ctx:      ctx,
		cancel:   cancel,
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
		settled:  connect.NewMonitor(),
		lines:    map[AgentName]*agentStatusLine{},
	}
	go writer.run()
	return writer
}

// Ends the writer's goroutine, waiting for it, and takes it out of the turn hook's reach.
func (self *AgentStatusWriter) Close() {
	func() {
		agentsStatusWriters.stateLock.Lock()
		defer agentsStatusWriters.stateLock.Unlock()
		delete(agentsStatusWriters.writers, self)
	}()
	self.cancel()
	<-self.done
}

// The writer's skill settings, shared with the registered agent client.
func (self *AgentStatusWriter) Settings() *SkillSettings {
	return self.settings
}

// Wakes the goroutine without waiting.
func (self *AgentStatusWriter) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Notes a status, returning at once: the newest note is written once the line is due (see the file header).
func (self *AgentStatusWriter) Note(note *AgentStatusNote) {
	self.note(note, false)
}

// Queues a status update, optionally preserving the activity of the same run.
func (self *AgentStatusWriter) note(note *AgentStatusNote, keepActivity bool) {
	self.noteWithToolActivity(note, nil, 0, keepActivity)
}

// Applies any tool transition under the writer lock and wakes the writer only for an accepted update.
func (self *AgentStatusWriter) noteWithToolActivity(note *AgentStatusNote, toolCall *HarnessCall, activity harnessToolActivity, keepActivity bool) {
	if note == nil || note.Status == nil {
		return
	}
	enqueued := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		line := self.lines[note.Name]
		if line == nil {
			if toolCall != nil && activity != harnessToolStarted {
				return false
			}
			line = &agentStatusLine{name: note.Name}
			self.lines[note.Name] = line
		}
		var cardId Id
		if note.work != nil {
			cardId = note.work.agentId
		}
		if line.foreign && (cardId == (Id{}) || cardId == line.cardId) {
			return false
		}
		line.foreign = false
		line.cardId = cardId
		status := *note.Status
		if keepActivity && line.latest != nil && line.latest.RunId == status.RunId {
			status.State, status.Activity, status.Task = line.latest.State, line.latest.Activity, line.latest.Task
		}
		lineToolRun := (*HarnessRun)(nil)
		if toolCall != nil {
			if !line.noteToolActivityWithLock(&status, toolCall, activity, self.settings.StatusActivityCharCount) {
				return false
			}
			lineToolRun = toolCall.run
		}
		line.pending, line.pendingTainted, line.pendingToolRun = &status, note.Tainted, lineToolRun
		line.latest, line.work = &status, note.work
		if note.Summary != nil {
			line.pendingSummary = note.Summary
		}
		if note.Register != nil && !line.written {
			line.register = note.Register
		}
		line.open, line.done = note.Status.State != AgentStateOffline, note.Done
		return true
	}()
	if enqueued {
		self.signal()
	}
}

// Stops refreshing name's status: its run closed.
func (self *AgentStatusWriter) Release(name AgentName) {
	self.releaseRun(name, Id{})
}

// Releases this run's refresh without changing a replacement run's note.
func (self *AgentStatusWriter) releaseRun(name AgentName, runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if line := self.lines[name]; line != nil && (runId == (Id{}) || line.latest != nil && line.latest.RunId == runId) {
		line.open = false
		if line.pending == nil && line.pendingSummary == nil {
			line.work = nil
		}
	}
}

// Waits until a status of name's run is written: another device reads it before it starts a child of that run, and the
// write lags the turn that noted it, by the time it takes or, soon after a run before, by StatusMinInterval. Nil as
// well where the writer holds no note of the run, so that no write is to come. A write that failed is the answer, though
// it may be tried again.
func (self *AgentStatusWriter) AwaitRun(ctx context.Context, name AgentName, runId Id) error {
	for {
		settled := self.settled.NotifyChannel()
		waits, err := func() (bool, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			line := self.lines[name]
			switch {
			case line == nil, line.foreign, runId == Id{}, line.latest == nil || line.latest.RunId != runId:
				return false, nil
			case line.last != nil && line.last.RunId == runId:
				return false, nil
			case line.failedRunId == runId:
				return false, line.failure
			}
			return true, nil
		}()
		if !waits {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.done:
			return ErrSidecarClosed
		case <-settled:
		}
	}
}

// One write the goroutine makes, taken from a line under the lock.
type agentStatusJob struct {
	name             AgentName
	status           *AgentStatus
	tainted          bool
	toolRun          *HarnessRun
	summary          *AgentSummary
	register         *AgentRegisterArgs
	refresh          bool
	statusReturnedAt time.Time
	statusPublished  bool
	work             *agentStatusWork
}

// The jobs due at now, and how long until the next one; 0 waits for a note.
func (self *AgentStatusWriter) takeDue(now time.Time) ([]*agentStatusJob, time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	jobs := []*agentStatusJob{}
	next := time.Time{}
	for _, line := range self.lines {
		at, due := line.dueWithLock(self.settings)
		if !due {
			continue
		}
		if now.Before(at) {
			if next.IsZero() || at.Before(next) {
				next = at
			}
			continue
		}
		job := &agentStatusJob{name: line.name, register: line.register, work: line.work}
		switch {
		case line.pending != nil:
			job.status, job.tainted, job.toolRun = line.pending, line.pendingTainted, line.pendingToolRun
		case line.pendingSummary != nil && line.last != nil:
			job.status, job.tainted = line.last, line.lastTainted
		case line.pendingSummary == nil:
			refreshed := *line.last
			refreshed.Updated = now
			job.status, job.tainted, job.refresh = &refreshed, line.lastTainted, true
		default:
			// a summary with no status written yet: noted with its status, so wait for one
			continue
		}
		job.summary = line.pendingSummary
		line.pending, line.pendingToolRun, line.pendingSummary, line.register = nil, nil, nil, nil
		if !line.open {
			line.work = nil
		}
		// the line counts as written from the try on, so a failing write waits StatusMinInterval too
		line.lastAt, line.written = now, true
		jobs = append(jobs, job)
	}
	return jobs, next
}

// Records a job's outcome on its line: written, lost to another write, or another network's agent, left alone.
func (self *AgentStatusWriter) settle(job *agentStatusJob, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	defer self.settled.NotifyAll()
	line := self.lines[job.name]
	if line == nil {
		return
	}
	// WriteStatus may have committed immediately before its return,
	// including when its acknowledgement was lost. A later job cannot
	// use the earlier dequeue time to publish ahead of the minute floor.
	if line.lastAt.Before(job.statusReturnedAt) {
		line.lastAt = job.statusReturnedAt
	}
	if job.statusPublished {
		line.last, line.lastTainted = job.status, job.tainted
		line.failedRunId, line.failure = Id{}, nil
		return
	}
	line.failedRunId, line.failure = job.status.RunId, err
	switch {
	case errors.Is(err, ErrAgentCardAbsent), errors.Is(err, ErrAgentsNotWriter):
		// no card of this sidecar's at the name in this network: another network's agent, left alone here. A network
		// whose feature is off, or whose agents repo is not made yet, is tried again at the next note
		if job.work != nil && line.cardId != job.work.agentId {
			return
		}
		line.foreign = true
		line.pending, line.pendingToolRun, line.pendingSummary = nil, nil, nil
		line.waitingToolCalls = nil
		line.work = nil
	case self.writesAgainWithLock(line, job, err):
		line.pending, line.pendingTainted, line.pendingToolRun = job.status, job.tainted, job.toolRun
		if line.pendingSummary == nil {
			line.pendingSummary = job.summary
		}
		if line.register == nil {
			line.register = job.register
		}
		if line.work == nil {
			line.work = job.work
		}
	}
}

// Whether a note whose write failed goes back on its line (see the file header).
func (self *AgentStatusWriter) writesAgainWithLock(line *agentStatusLine, job *agentStatusJob, err error) bool {
	switch {
	case err == nil, job.refresh, line.pending != nil:
		return false
	case errors.Is(err, ErrAgentReposOff), errors.Is(err, ErrAgentsRepoAbsent):
		// nowhere to write yet: the next note tries
		return false
	case errors.Is(err, ErrEvsVersionlessConflict) && job.work == nil:
		return false
	case job.work != nil && line.cardId != job.work.agentId:
		return false
	}
	return self.clock.Now().Sub(job.status.Updated) < self.settings.OfflineAfter
}

// One job: the registration first where the agent has no card, or its retired card set standing, then the status, then a
// mechanical summary.
func (self *AgentStatusWriter) write(job *agentStatusJob) error {
	ctx := self.ctx
	client, err := self.client()
	if err != nil {
		return err
	}
	if job.toolRun != nil {
		job.tainted = job.toolRun.Tainted()
	}
	status := *job.status
	write := &AgentStatusWrite{Name: job.name, Status: &status, Tainted: job.tainted}
	if job.work != nil {
		write.agentId = job.work.agentId
		// The status still stands if a configured work projection budget is too tight.
		status.Work, status.WorkWaits = nil, nil
		var waits *AgentStatusWaits
		snapshot := job.work.run.work.snapshot(self.clock.Now(), job.work.settings)
		if native := job.work.agent; native != nil {
			now := native.harness.clock.Now()
			member, _, _ := native.workMember(now)
			if job.toolRun == nil {
				state, activity := agentsMemberState(member)
				status.State, status.Activity = state, AgentStatusText(activity, self.settings.StatusActivityCharCount)
			}
			status.Stopped = native.wasStopped()
			// a run that ended since the note says so in this write
			status.Check = native.statusCheck(status.RunId, self.settings)
			if status.Counts = nil; member.RunId == status.RunId && status.RunId != (Id{}) {
				status.Counts = member.Counts
			}
			native.noteStatusClock(&status)
			native.projectWorkSnapshot(snapshot, now)
			if member.RunId == status.RunId && status.RunId != (Id{}) {
				waits = agentStatusObservedWaits(&member)
				if snapshot != nil && waits != nil {
					snapshot.NeedsYou, snapshot.Oldest = waits.NeedsYou, waits.Oldest
				}
			}
		}
		if agentStatusWorkValid(snapshot, DefaultAgentWorkSettings()) {
			status.Work = projectAgentStatusWork(snapshot, job.work.settings.StatusByteCount)
		}
		if status.Work == nil {
			status.WorkWaits = waits
		}
		write.Tainted = write.Tainted || job.work.run.Tainted()
	}
	putStatus := func() error {
		attempted, err := client.writeStatus(ctx, write)
		if attempted {
			job.statusReturnedAt = self.clock.Now()
		}
		job.statusPublished = attempted && err == nil
		if job.statusPublished {
			job.status, job.tainted = write.Status, write.Tainted
		}
		return err
	}
	err = putStatus()
	if errors.Is(err, ErrAgentCardAbsent) {
		if job.register != nil {
			_, err = client.Register(ctx, job.register)
		} else {
			err = client.standAgain(ctx, job.name, write.agentId)
		}
		if err != nil {
			return err
		}
		err = putStatus()
	}
	if err != nil {
		return err
	}
	if job.summary != nil {
		return client.WriteSummary(ctx, &AgentSummaryWrite{Name: job.name, Summary: job.summary, Tainted: job.tainted})
	}
	return nil
}

// The writer's rounds: each due job written, then a wait for the next due time, a note or Close. No round starts once
// the writer has closed, a signal taken as it closed included, so no status, registration or summary is taken off its
// line or written past Close, and a closed writer asks the clock for nothing.
func (self *AgentStatusWriter) run() {
	defer close(self.done)
	// select takes either of its ready cases at random: a note's or a due time's signal taken as the writer closed reads
	// as the end
	for self.ctx.Err() == nil {
		jobs, next := self.takeDue(self.clock.Now())
		for _, job := range jobs {
			err := self.write(job)
			if err != nil && !errors.Is(err, ErrEvsVersionlessConflict) && self.log.V(1).Enabled() {
				if job.statusPublished {
					self.log.Infof("[agents]a status was written but its summary was not: %v", err)
				} else {
					self.log.Infof("[agents]a status was not written: %v", err)
				}
			}
			self.settle(job, err)
			if self.written != nil {
				self.written(job.name, err)
			}
		}
		if self.ctx.Err() != nil {
			// a writer that closed as the round wrote asks the clock for nothing
			return
		}
		if 0 < len(jobs) {
			continue
		}
		stop := func() bool { return false }
		if !next.IsZero() {
			stop = ClockAfterFuncAt(self.clock, next, self.signal)
		}
		select {
		case <-self.ctx.Done():
		case <-self.wake:
		}
		stop()
	}
}

// Whether a run that starts under name now has its status written at once: no other run's waits there or is kept fresh,
// and none was written within StatusMinInterval.
func (self *AgentStatusWriter) writesAtOnce(name AgentName) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	line := self.lines[name]
	if line == nil {
		return true
	}
	if _, due := line.dueWithLock(self.settings); due {
		return false
	}
	return !line.written || !self.clock.Now().Before(line.lastAt.Add(self.settings.StatusMinInterval))
}

// The writer's line of name as it stands: whether it is open and when it last wrote. For tests and views.
func (self *AgentStatusWriter) line(name AgentName) (open bool, lastAt time.Time, found bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	line := self.lines[name]
	if line == nil {
		return false, time.Time{}, false
	}
	return line.open, line.lastAt, true
}

// The Harness's turn hook (§20.6): status goes to its owner's writer and the
// agent's summary clock is consulted at turn end. Each call returns promptly.
type agentsTurnHook struct {
	stateLock sync.Mutex
	// each agent's summary clock, by agent id, made at its first turn and dropped once its run ends
	agentIdClocks map[Id]*agentsTurnClock
}

// One agent's summary clock and where its end is heard.
type agentsTurnClock struct {
	clock *AgentSummaryClock
	// the id its card carries, which the sidecar keeps for the agent's name; zero for an agent with no card
	cardId Id
	done   <-chan struct{}
}

// The turn hook, including the per-agent summary clocks.
var agentsHarnessTurnHook = &agentsTurnHook{agentIdClocks: map[Id]*agentsTurnClock{}}

// Registers the turn hook with the Harness.
func init() {
	RegisterHarnessTurnHook(agentsTurnHookName, agentsHarnessTurnHook)
}

// Where an agent's end is heard: the Harness's agent's life, nil for another implementation.
func harnessAgentDone(agent HarnessAgent) <-chan struct{} {
	if concrete, ok := agent.(*harnessAgent); ok && concrete.lifeCtx != nil {
		return concrete.lifeCtx.Done()
	}
	return nil
}

// The live standalone writers.
func agentsLiveStatusWriters() []*AgentStatusWriter {
	agentsStatusWriters.stateLock.Lock()
	defer agentsStatusWriters.stateLock.Unlock()
	writers := make([]*AgentStatusWriter, 0, len(agentsStatusWriters.writers))
	for writer := range agentsStatusWriters.writers {
		writers = append(writers, writer)
	}
	return writers
}

// The status writer for a Sidecar-backed Harness, or the explicit standalone writers.
func agentsTurnWriters(agent HarnessAgent) []*AgentStatusWriter {
	if native, ok := agent.(*harnessAgent); ok && native.harness != nil {
		if owner, ok := native.harness.network.(*harnessSidecarNetwork); ok {
			writer, err := owner.sidecar.AgentStatus()
			if err != nil {
				return nil
			}
			return []*AgentStatusWriter{writer}
		}
	}
	return agentsLiveStatusWriters()
}

// Builds the writer's native note with the owner and current run outside the writer lock.
func agentsTurnStatusNote(agent HarnessAgent, writer *AgentStatusWriter, run *HarnessRun, state AgentState, activity string) *AgentStatusNote {
	if run.awaitsCard() {
		return nil
	}
	name, err := ParseAgentName(agent.Name(), writer.settings)
	if err != nil {
		return nil
	}
	runId := Id{}
	if run != nil {
		runId = run.Id()
	}
	var work *agentStatusWork
	var check *AgentStatusCheck
	if native, ok := agent.(*harnessAgent); ok {
		check = native.statusCheck(runId, writer.settings)
	}
	if native, ok := agent.(*harnessAgent); ok && native.harness != nil && run != nil && native.cardId() != (Id{}) {
		if owner, bound := native.statusWriter(); bound && owner == writer {
			work = &agentStatusWork{agentId: native.cardId(), run: run, settings: native.harness.workSettings(), agent: native}
		}
	}
	status := &AgentStatus{
		State:    state,
		Activity: AgentStatusText(activity, writer.settings.StatusActivityCharCount),
		Updated:  writer.clock.Now(),
		RunId:    runId,
		Check:    check,
	}
	if native, ok := agent.(*harnessAgent); ok {
		native.noteStatusClock(status)
	}
	return &AgentStatusNote{
		Name:   name,
		Status: status,
		Done:   harnessAgentDone(agent),
		work:   work,
	}
}

// Notes agent's status into every live writer: only the one whose network holds its card writes it.
func (self *agentsTurnHook) note(agent HarnessAgent, state AgentState, activity string, summary *AgentSummary) {
	self.noteStatus(agent, state, activity, summary, false)
}

// A native report is another reason to write status, through the same minute gate.
func (self *agentsTurnHook) noteWork(agent *harnessAgent) {
	state, activity := agentsMeasuredState(agent)
	self.noteStatus(agent, state, activity, nil, true)
}

// Native states follow observed work even when a turn is queued or waiting.
func (self *agentsTurnHook) noteMeasured(agent *harnessAgent, summary *AgentSummary) {
	state, activity := agentsMeasuredState(agent)
	self.noteStatus(agent, state, activity, summary, false)
}

// The agent's measured state and what it does.
func agentsMeasuredState(agent *harnessAgent) (AgentState, string) {
	member, _, _ := agent.workMember(agent.harness.clock.Now())
	return agentsMemberState(member)
}

// The state and words of a status that says what member measured. An idle agent reads "idle", as every other writer's
// idle note does.
func agentsMemberState(member AgentWorkMember) (AgentState, string) {
	if member.Busy == AgentStateIdle && member.Activity == "" {
		return member.Busy, "idle"
	}
	return member.Busy, member.Activity
}

// Routes native work only to its actual network's writer.
func (self *agentsTurnHook) noteStatus(agent HarnessAgent, state AgentState, activity string, summary *AgentSummary, workOnly bool) {
	run := agent.Run()
	if run.awaitsCard() {
		// a status stands beside a card, and is noted once there is one
		return
	}
	runId, tainted := Id{}, true
	if run != nil {
		runId, tainted = run.Id(), run.Tainted()
	}
	writers := agentsTurnWriters(agent)
	var work *agentStatusWork
	if native, ok := agent.(*harnessAgent); ok && run != nil {
		if writer, bound := native.statusWriter(); bound {
			if writer == nil {
				return
			}
			writers = []*AgentStatusWriter{writer}
			if native.cardId() != (Id{}) {
				work = &agentStatusWork{agentId: native.cardId(), run: run, settings: native.harness.workSettings(), agent: native}
			}
		}
	}
	if workOnly && work == nil {
		return
	}
	for _, writer := range writers {
		name, err := ParseAgentName(agent.Name(), writer.settings)
		if err != nil {
			continue
		}
		status := &AgentStatus{
			State:    state,
			Activity: AgentStatusText(activity, writer.settings.StatusActivityCharCount),
			Updated:  writer.clock.Now(),
			RunId:    runId,
		}
		if native, ok := agent.(*harnessAgent); ok {
			status.Check = native.statusCheck(runId, writer.settings)
			native.noteStatusClock(status)
		}
		writer.note(&AgentStatusNote{
			Name:    name,
			Status:  status,
			Tainted: tainted,
			Done:    harnessAgentDone(agent),
			Summary: summary,
			work:    work,
		}, workOnly)
	}
}

// Finds the native agent's own status writer from its Harness's network.
func (self *harnessAgent) statusWriter() (*AgentStatusWriter, bool) {
	skill, ok := self.harness.skill.(*AgentsHarnessSkill)
	if !ok || skill.statusWriter == nil {
		return nil, false
	}
	writer, _ := skill.statusWriter()
	return writer, true
}

// Waits until the agent's own status writer has written a status of its run, where that writer has one to write.
func (self *harnessAgent) awaitRunStatus(ctx context.Context) error {
	writer, _ := self.statusWriter()
	if writer == nil {
		return nil
	}
	name, err := ParseAgentName(self.cardName(), writer.settings)
	if err != nil {
		return err
	}
	return writer.AwaitRun(ctx, name, self.run.Id())
}

// Drops refresh state on close while allowing any due final status to write.
func (self *harnessAgent) releaseWorkStatus() {
	if writer, _ := self.statusWriter(); writer != nil {
		if name, err := ParseAgentName(self.cardName(), writer.settings); err == nil {
			writer.releaseRun(name, self.run.Id())
		}
	}
}

// The agent's summary clock, made at its first turn with the first live writer's settings; clocks of agents whose
// runs ended go as one is made.
func (self *agentsTurnHook) summaryClock(agent HarnessAgent, writers []*AgentStatusWriter) *AgentSummaryClock {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.agentIdClocks[agent.Id()]; entry != nil {
		return entry.clock
	}
	for agentId, entry := range self.agentIdClocks {
		if entry.done == nil {
			continue
		}
		select {
		case <-entry.done:
			delete(self.agentIdClocks, agentId)
		default:
		}
	}
	settings := DefaultSkillSettings()
	if 0 < len(writers) {
		settings = writers[0].settings
	}
	entry := &agentsTurnClock{clock: NewAgentSummaryClock(settings, settings.SummaryMinutes), done: harnessAgentDone(agent)}
	if native, ok := agent.(*harnessAgent); ok {
		entry.cardId = native.cardId()
	}
	self.agentIdClocks[agent.Id()] = entry
	return entry.clock
}

// Notes the card that an agent got after its first turn, by which its clock is found.
func (self *agentsTurnHook) cardWritten(agentId Id, cardId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if entry := self.agentIdClocks[agentId]; entry != nil {
		entry.cardId = cardId
	}
}

// The writer's time, or real time for a Harness without a writer.
func agentsTurnHookNow(writers []*AgentStatusWriter) time.Time {
	if 0 < len(writers) {
		return writers[0].clock.Now()
	}
	return RealClock{}.Now()
}

// A turn starts: working. A native agent's measured state is used where it is working or names what it waits for;
// before the turn's first operation it reads only as running, which is this turn's start.
func (self *agentsTurnHook) TurnStart(agent HarnessAgent) {
	writers := agentsTurnWriters(agent)
	self.summaryClock(agent, writers).TurnStart(agentsTurnHookNow(writers))
	if native, ok := agent.(*harnessAgent); ok {
		member, _, _ := native.workMember(native.harness.clock.Now())
		if member.Busy == AgentStateWorking || member.Activity != "" {
			self.noteStatus(native, member.Busy, member.Activity, nil, false)
			return
		}
	}
	self.note(agent, AgentStateWorking, "working on a turn", nil)
}

// A turn ends: working while the run goes on, else idle; a summary due puts a reminder in the agent's next turn, and
// after SummaryReminderCount unanswered a mechanical one is written for it.
func (self *agentsTurnHook) TurnEnd(agent HarnessAgent) {
	writers := agentsTurnWriters(agent)
	clock := self.summaryClock(agent, writers)
	outcome := AgentSummaryOutcome{}
	if native, ok := agent.(*harnessAgent); ok && !native.controls.SummaryReminders.enabled(!native.weakHarness()) {
		// a weak agent is never reminded: the Harness writes the summary itself once it is due (Q-HARN-33)
		outcome = clock.TurnEndUnreminded(agentsTurnHookNow(writers))
	} else {
		outcome = clock.TurnEnd(agentsTurnHookNow(writers))
	}
	var summary *AgentSummary
	switch {
	case outcome.Mechanical:
		var facts *AgentSummaryFactSet
		if teller, ok := agent.(AgentSummaryFacts); ok {
			facts = teller.SummaryFacts()
		}
		summary = clock.MechanicalSummary(facts)
	case outcome.Remind:
		if native, ok := agent.(*harnessAgent); ok {
			native.steerOwn(AgentSummaryReminderText)
		} else {
			agent.Steer(AgentSummaryReminderText)
		}
	}
	if native, ok := agent.(*harnessAgent); ok {
		self.noteMeasured(native, summary)
		return
	}
	if agent.Running() {
		self.note(agent, AgentStateWorking, "between turns", summary)
		return
	}
	self.note(agent, AgentStateIdle, "idle", summary)
}

// Ordinary settlement publishes idle after the last turn and any queued input.
func (self *agentsTurnHook) runSettled(agent HarnessAgent) {
	self.note(agent, AgentStateIdle, "idle", nil)
}

// A tool call runs past HarnessSettings.ToolCallSlowAfter: working, naming the tool.
func (self *agentsTurnHook) ToolCallSlow(agent HarnessAgent, toolCallId string, toolName string) {
	if native, ok := agent.(*harnessAgent); ok {
		self.noteMeasured(native, nil)
		return
	}
	self.note(agent, AgentStateWorking, "running "+toolName, nil)
}
