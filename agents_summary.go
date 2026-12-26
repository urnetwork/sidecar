//go:build !ios_extension && !sidecar_http

// An agent's summaries (DESIGN-COMPUTE §20.6, R-SKILL-3, D-SKILL-2; SKILL-M11-03): summary/<name>.md in its member's
// agents repo, versioned, so its history is the summaries, each the agent's own words through agent_summary, in
// markdown under the sections Completed, In progress, Blocked and Next, at most SkillSettings.SummaryByteCount:
//
//	---
//	source: agent | harness
//	---
//	## Completed
//	...
//
//	source    front matter the writer puts first: agent for the agent's own words, harness for a mechanical one the
//	          Harness wrote after SummaryReminderCount reminders went unanswered (§20.6's "source": "harness"), which a
//	          reader shows as such; the source is the writer's word, its trust the push's (agentsTextTrusted)
//	clock     AgentSummaryClock counts an agent's active work, the time its turns run, and makes a summary due every
//	          skill.summary_minutes of it (SkillSettings.SummaryMinutes, 15, within 5 to 60; Q-SKILL-3, QD-1353), at a
//	          task's end, at session end and on request; at a turn's end a due summary puts a reminder in the agent's
//	          next turn (the Harness's steer), and the next due turn's end past SummaryReminderCount reminders writes a
//	          mechanical summary from AgentSummaryFactSet (files touched, commands run, the last user request)
//	facts     sidecar's own agents keep them as their calls end, and the person's last request, each redacted before it
//	          is written; where none can be read a mechanical summary says so, rather than inventing any
//	read      held to the card's own sidecar as cards are: the newest version that sidecar pushed, however many others
//	          wrote over it, the newest of each other writer alarmed once a push (agents_walk.go)
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Who wrote a summary's words (§20.6).
type AgentSummarySource string

const (
	// The agent's own words, through agent_summary.
	AgentSummarySourceAgent AgentSummarySource = "agent"
	// A mechanical summary the Harness wrote for an agent that left its reminders unanswered.
	AgentSummarySourceHarness AgentSummarySource = "harness"
)

// The summary directory of an agents repo, a summary's suffix, and its front matter's fence and source key.
const (
	agentSummaryDirectory  = "summary"
	agentSummaryFileSuffix = ".md"
	agentSummaryFence      = "---"
	agentSummarySourceKey  = "source: "
)

// The sections of a summary, in their order (§20.6).
const (
	AgentSummarySectionCompleted  = "Completed"
	AgentSummarySectionInProgress = "In progress"
	AgentSummarySectionBlocked    = "Blocked"
	AgentSummarySectionNext       = "Next"
)

// What a due summary puts in the agent's next turn: fixed by the build, the Harness's own text.
const AgentSummaryReminderText = "A summary of your work is due: call agent_summary with what you completed, what is in progress, " +
	"what is blocked and what is next, under those four headings."

// A summary that does not read: no front matter, a source of neither kind, not UTF-8, or past its bound.
var ErrAgentSummaryInvalid = errors.New("agent summary invalid")

// summary/<name>.md, the summary's path in the agents repo.
func AgentSummaryPath(name AgentName) string {
	return agentSummaryDirectory + "/" + string(name) + agentSummaryFileSuffix
}

// One summary.
type AgentSummary struct {
	Source AgentSummarySource
	// The markdown below the front matter.
	Text string
}

// The summary's bytes: its front matter, then its text, refusing one that would not read back.
func EncodeAgentSummary(summary *AgentSummary, settings *SkillSettings) ([]byte, error) {
	encoded := agentSummaryFence + "\n" + agentSummarySourceKey + string(summary.Source) + "\n" + agentSummaryFence + "\n" +
		strings.TrimRight(summary.Text, "\n") + "\n"
	data := []byte(encoded)
	if _, err := ParseAgentSummary(data, settings); err != nil {
		return nil, err
	}
	return data, nil
}

// One summary's bytes as a reader takes them: see the file header.
func ParseAgentSummary(data []byte, settings *SkillSettings) (*AgentSummary, error) {
	if settings.SummaryByteCount < len(data) {
		return nil, fmt.Errorf("%w: past %d bytes", ErrAgentSummaryInvalid, settings.SummaryByteCount)
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("%w: not UTF-8 text", ErrAgentSummaryInvalid)
	}
	lines := strings.SplitN(string(data), "\n", 4)
	if len(lines) < 4 || lines[0] != agentSummaryFence || lines[2] != agentSummaryFence {
		return nil, fmt.Errorf("%w: no front matter", ErrAgentSummaryInvalid)
	}
	source, found := strings.CutPrefix(lines[1], agentSummarySourceKey)
	summary := &AgentSummary{Source: AgentSummarySource(source), Text: strings.TrimRight(lines[3], "\n")}
	if !found || (summary.Source != AgentSummarySourceAgent && summary.Source != AgentSummarySourceHarness) {
		return nil, fmt.Errorf("%w: source", ErrAgentSummaryInvalid)
	}
	return summary, nil
}

// A summary's markdown from its four sections, each a list of lines, a section with none saying so.
func AgentSummaryMarkdown(completed []string, inProgress []string, blocked []string, next []string) string {
	builder := strings.Builder{}
	for i, section := range []struct {
		heading string
		lines   []string
	}{
		{heading: AgentSummarySectionCompleted, lines: completed},
		{heading: AgentSummarySectionInProgress, lines: inProgress},
		{heading: AgentSummarySectionBlocked, lines: blocked},
		{heading: AgentSummarySectionNext, lines: next},
	} {
		if 0 < i {
			builder.WriteString("\n")
		}
		builder.WriteString("## " + section.heading + "\n")
		if len(section.lines) == 0 {
			builder.WriteString("- none\n")
			continue
		}
		for _, line := range section.lines {
			builder.WriteString("- " + strings.ReplaceAll(line, "\n", " ") + "\n")
		}
	}
	return builder.String()
}

// What one summary write asks.
type AgentSummaryWrite struct {
	Name    AgentName
	Summary *AgentSummary
	// The run's tainted bit, which the push's sealed provenance carries.
	Tainted bool
}

// Writes summary/<name>.md as a new version (see the file header): ErrAgentCardAbsent where no unretired card stands at
// the name, ErrAgentsNotWriter where it is another sidecar's agent. An agent's own summary resets its summary clock.
func (self *AgentsClient) WriteSummary(ctx context.Context, write *AgentSummaryWrite) error {
	if write == nil || write.Summary == nil {
		return fmt.Errorf("%w: a summary write", errInvalidSettings)
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return err
	}
	read, err := self.ownCard(ctx, place, write.Name)
	if err != nil {
		return err
	}
	data, err := EncodeAgentSummary(write.Summary, self.settings)
	if err != nil {
		return err
	}
	agentId := read.Card.AgentId
	_, err = place.agentsRepo.WritePaths(ctx, &EvsWritePathsArgs{
		Writes:  []*EvsPathWrite{{Path: AgentSummaryPath(write.Name), Content: bytes.NewReader(data)}},
		AgentId: &agentId,
		Tainted: write.Tainted,
	})
	if err != nil {
		return err
	}
	agentsHarnessTurnHook.summaryWritten(agentId)
	return nil
}

// One summary path as a reader judged it.
type AgentSummaryRead struct {
	// The newest summary its writer pushed, nil for none.
	Summary *AgentSummary
	Version uint64
	Time    time.Time
	// The signer, its provenance and whether the text is trusted on IC-12's terms.
	WriterSidecarId Id
	Provenance      *EvsPushProvenance
	Trusted         bool
	// The versions passed over, newest first, at most SkillSettings.SummaryHistoryMaxCount.
	PassedOver []uint64
	// No summary was found so far, and one may stand below the versions read: the next read goes on there.
	NotRead bool
}

// The summaries of card's agent in repo its writer pushed, newest first, each handed to take until that answers false.
// Answers the versions passed over, newest first and the newest of each writer alarmed, and whether the walk came to its
// end: with more than SkillSettings.SummaryHistoryMaxCount of them a read, the next one goes on below.
func (self *agentsWalks) eachSummary(ctx context.Context, repo AgentsRepoAccess, repoId Id, judge *agentCardJudge, card *AgentCard,
	take func(read *AgentSummaryRead) bool) ([]uint64, bool, error) {
	passedOver := []uint64{}
	passOver := func(version *EvsHistoryVersion) {
		if judge.alarm != nil {
			judge.alarm(version)
		}
	}
	maxCount := judge.settings.SummaryHistoryMaxCount
	key := vaultFileKey{vaultId: repoId, path: AgentSummaryPath(card.Name)}
	writers := &vaultFileJudge{
		counts: func(sidecarId Id) bool { return agentCardWriter(judge.authority, judge.memberId, card, sidecarId) },
		since:  judge.since(),
	}
	for range maxCount {
		walk, err := self.files.read(ctx, repo, key, writers, &EvsReadArgs{}, maxCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			return passedOver, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		passedOver = append(passedOver, walk.passedOver[:min(len(walk.passedOver), max(maxCount-len(passedOver), 0))]...)
		for _, version := range walk.writers {
			passOver(version)
		}
		version := walk.taken
		if version == nil {
			return passedOver, !walk.isUnfinished(), nil
		}
		key.below = version.Version
		if version.Removed {
			passedOver = append(passedOver, version.Version)
			passOver(version)
			continue
		}
		buffer := &agentCardBuffer{maxByteCount: judge.settings.SummaryByteCount}
		info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: key.path, Version: version.Version, Provenance: true}, buffer)
		if errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsCollected) {
			// evs serves its text no longer
			continue
		}
		var summary *AgentSummary
		if err == nil {
			summary, err = ParseAgentSummary(buffer.data, judge.settings)
		} else if !errors.Is(err, errAgentCardOversize) {
			return nil, false, err
		}
		if err != nil {
			passedOver = append(passedOver, version.Version)
			passOver(version)
			continue
		}
		read := &AgentSummaryRead{Summary: summary, Version: version.Version, Time: version.Time, WriterSidecarId: version.SignerSidecarId}
		if info != nil {
			read.Provenance = info.Provenance
		}
		read.Trusted = agentsTextTrusted(judge.authority, judge.memberId, version.SignerSidecarId, read.Provenance)
		if !take(read) {
			return passedOver, true, nil
		}
	}
	return passedOver, false, nil
}

// The newest summary of card's agent its writer pushed: none, with NotRead, where one may stand below what was read.
func (self *agentsWalks) readSummary(ctx context.Context, repo AgentsRepoAccess, repoId Id, judge *agentCardJudge, card *AgentCard) (*AgentSummaryRead, error) {
	read := &AgentSummaryRead{}
	if card == nil || card.Person() {
		return read, nil
	}
	passedOver, isEnd, err := self.eachSummary(ctx, repo, repoId, judge, card, func(newest *AgentSummaryRead) bool {
		read = newest
		return false
	})
	if err != nil {
		return nil, err
	}
	read.PassedOver, read.NotRead = passedOver, !isEnd
	return read, nil
}

// A card's summary, read from the agents repo at place.
func (self *AgentsClient) readSummary(ctx context.Context, place *agentsPlace, card *AgentCard) (*AgentSummaryRead, error) {
	return self.walks.readSummary(ctx, place.agentsRepo, place.agentsRepoId, self.cardJudge(place), card)
}

// The newest summary of card's agent its writer pushed, each version passed over before it alarmed through alarm, read
// whole in one call: at most agentsWalkReadMaxCount times SkillSettings.SummaryHistoryMaxCount versions.
func agentsReadSummary(ctx context.Context, repo AgentsRepoAccess, authority AgentsAuthority, memberId Id, card *AgentCard,
	settings *SkillSettings, alarm func(version *EvsHistoryVersion)) (*AgentSummaryRead, error) {
	walks := newAgentsWalks()
	judge := &agentCardJudge{authority: authority, memberId: memberId, settings: settings, alarm: alarm}
	for count := 1; ; count += 1 {
		read, err := walks.readSummary(ctx, repo, Id{}, judge, card)
		if err != nil || !read.NotRead || agentsWalkReadMaxCount <= count {
			return read, err
		}
	}
}

// The newest summary of the agent at name, held to its writer.
func (self *AgentsClient) Summary(ctx context.Context, name AgentName) (*AgentSummaryRead, error) {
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
	return self.readSummary(ctx, place, card.Card)
}

// What a mechanical summary is made from (§20.6), newest last.
type AgentSummaryFactSet struct {
	FilesTouched    []string
	CommandsRun     []string
	LastUserRequest string
}

// Adds value as the newest of values, once, keeping the newest maxCount.
func agentSummaryFact(values []string, value string, maxCount int) []string {
	values = slices.DeleteFunc(values, func(kept string) bool { return kept == value })
	values = append(values, value)
	return slices.Delete(values, 0, max(len(values)-max(maxCount, 0), 0))
}

// Keeps what a tool call that worked touched or ran, for a mechanical summary. The turn loop's alone.
func (self *harnessAgent) keepSummaryFacts(result *harnessCallResult) {
	maxCount := DefaultSkillSettings().SummaryFactCount
	if result.writtenPath != "" {
		self.summaryFacts.FilesTouched = agentSummaryFact(self.summaryFacts.FilesTouched, result.writtenPath, maxCount)
	}
	if call := result.executed; call != nil && call.Name == harnessToolBash {
		var in harnessBashArgs
		if json.Unmarshal(call.Arguments, &in) == nil && in.Command != nil {
			self.summaryFacts.CommandsRun = agentSummaryFact(self.summaryFacts.CommandsRun, *in.Command, maxCount)
		}
	}
}

// The run's facts as a summary may hold them, which the member's cloud agents read too: each redacted whole, before the
// summary cuts it. Nil, so the summary says none were kept, where the redactor cannot be read. The turn loop's alone.
func (self *harnessAgent) redactedSummaryFacts() *AgentSummaryFactSet {
	owner, ok := self.harness.network.(*harnessSidecarNetwork)
	if !ok {
		return nil
	}
	spool, err := owner.sidecar.Spool()
	if err != nil || spool.Redactor() == nil {
		return nil
	}
	return self.summaryFactsBy(spool.Redactor())
}

// The run's facts, each redacted by redactor.
func (self *harnessAgent) summaryFactsBy(redactor *Redactor) *AgentSummaryFactSet {
	redact := func(text string) string {
		redacted, _ := redactor.Redact([]byte(text))
		return string(redacted)
	}
	facts := &AgentSummaryFactSet{}
	for _, file := range self.summaryFacts.FilesTouched {
		facts.FilesTouched = append(facts.FilesTouched, redact(file))
	}
	for _, command := range self.summaryFacts.CommandsRun {
		facts.CommandsRun = append(facts.CommandsRun, redact(command))
	}
	facts.LastUserRequest = redact(func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.personMessages) == 0 {
			return ""
		}
		return self.personMessages[len(self.personMessages)-1].text
	}())
	return facts
}

// What a turn's end asks of the agent's summary.
type AgentSummaryOutcome struct {
	// A summary is due: put a reminder in the agent's next turn.
	Remind bool
	// SummaryReminderCount reminders went unanswered: write a mechanical summary now.
	Mechanical bool
}

// skill.summary_minutes as a cadence: minutes within SummaryMinutesMin to SummaryMinutesMax, a value outside them held
// to the nearer bound, and 0 the default.
func AgentSummaryInterval(minutes int, settings *SkillSettings) time.Duration {
	if minutes == 0 {
		minutes = settings.SummaryMinutes
	}
	minutes = min(max(minutes, settings.SummaryMinutesMin), settings.SummaryMinutesMax)
	return time.Duration(minutes) * time.Minute
}

// One agent's summary cadence: see the file header.
type AgentSummaryClock struct {
	settings *SkillSettings
	interval time.Duration

	stateLock sync.Mutex
	// when the running turn started, zero between turns
	turnStart time.Time
	// active work since the last summary
	active time.Duration
	due    bool
	// reminders put in since the last summary
	reminders int
}

// A clock for skill.summary_minutes minutes (AgentSummaryInterval), no work counted yet.
func NewAgentSummaryClock(settings *SkillSettings, minutes int) *AgentSummaryClock {
	return &AgentSummaryClock{settings: settings, interval: AgentSummaryInterval(minutes, settings)}
}

// The cadence in force.
func (self *AgentSummaryClock) Interval() time.Duration {
	return self.interval
}

// A turn starts at now: its time counts as active work.
func (self *AgentSummaryClock) TurnStart(now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.turnStart = now
}

// A turn ends at now: its time is counted, and a summary due asks for a reminder, or past SummaryReminderCount
// reminders for a mechanical summary, which starts the cadence again.
func (self *AgentSummaryClock) TurnEnd(now time.Time) AgentSummaryOutcome {
	return self.turnEnd(now, true)
}

// TurnEnd for an agent that takes no reminders, a weak one (DESIGN-COMPUTE §7.4, Q-HARN-33): a summary due is the
// Harness's mechanical one at once.
func (self *AgentSummaryClock) TurnEndUnreminded(now time.Time) AgentSummaryOutcome {
	return self.turnEnd(now, false)
}

// TurnEnd, putting in reminders only where remind.
func (self *AgentSummaryClock) turnEnd(now time.Time, remind bool) AgentSummaryOutcome {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.turnStart.IsZero() && now.After(self.turnStart) {
		self.active += now.Sub(self.turnStart)
	}
	self.turnStart = time.Time{}
	if self.interval <= self.active {
		self.due = true
	}
	if !self.due {
		return AgentSummaryOutcome{}
	}
	if remind && self.reminders < self.settings.SummaryReminderCount {
		self.reminders += 1
		return AgentSummaryOutcome{Remind: true}
	}
	self.resetWithLock()
	return AgentSummaryOutcome{Mechanical: true}
}

// A summary is due at the next turn's end: a task ended, the session ends, or the person asked for one.
func (self *AgentSummaryClock) Due() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.due = true
}

// The agent wrote its summary: the cadence starts again.
func (self *AgentSummaryClock) Written() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.resetWithLock()
}

// Starts the cadence again.
func (self *AgentSummaryClock) resetWithLock() {
	self.active, self.due, self.reminders = 0, false, 0
}

// The active work counted and the reminders put in since the last summary.
func (self *AgentSummaryClock) State() (time.Duration, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.active, self.reminders
}

const agentWorkPlanReminderType = "ur-harness-work-plan-reminder"
const agentWorkPlanReminderText = "For a task with three or more steps, call work_plan with your goal and steps and keep it current."

// A run's plan reminder cadence (Q-UI-101), owned by the agent's turn loop.
type agentWorkPlanReminder struct {
	// A reopened agent may have a system prompt from before work_plan was added.
	toolNotDeclared bool
	hasPlan         bool
	workedTurns     int
	reminderCount   int
}

// A change in plan presence starts another streak. Clearing an already absent plan has no effect.
func (self *agentWorkPlanReminder) setPlan(present bool) bool {
	if self.hasPlan == present {
		return false
	}
	self.hasPlan = present
	self.workedTurns = 0
	return true
}

// Counts a completed turn without a plan until a reminder is due.
func (self *agentWorkPlanReminder) worked(settings *SkillSettings) {
	if !self.hasPlan && self.workedTurns < settings.WorkPlanReminderTurnCount {
		self.workedTurns++
	}
}

// Like a summary reminder, another is due after the next completed turn if the agent still has no plan.
func (self *agentWorkPlanReminder) reminded(settings *SkillSettings, count int) {
	self.reminderCount = count
	self.workedTurns = min(self.workedTurns, max(0, settings.WorkPlanReminderTurnCount-1))
}

// Whether reminders are enabled, the run has a slot left, and the model has the plan tool. A weak agent takes none
// and counts no turns toward one (DESIGN-COMPUTE §7.4; DESIGN-UI Q-UI-101).
func (self *harnessAgent) canRemindWorkPlan() bool {
	settings := self.harness.skillSettings
	reminder := &self.workPlanReminder
	if !self.controls.PlanReminders.enabled(!self.weakHarness()) || reminder.toolNotDeclared || settings.WorkPlanReminderTurnCount <= 0 ||
		settings.WorkPlanReminderMaxCount <= reminder.reminderCount {
		return false
	}
	_, _, available := self.toolSet.tool(AgentToolWorkPlan)
	return available
}

// Reads plan presence without building a view or aging any work.
func (self *harnessAgent) refreshWorkPlanReminder() bool {
	present, revision := self.run.work.reminderPlan()
	// Before plan replay is wired, reopened work can still have an accepted receipt on the path.
	if revision == 0 && !present {
		return false
	}
	return self.workPlanReminder.setPlan(present)
}

// Reads plan presence and the run's work revision under the same lock.
func (self *agentWorkRun) reminderPlan() (bool, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.current != nil, self.revision
}

// Called beside the summary hook when the turn's response and any tool results have completed.
func (self *harnessAgent) countWorkPlanTurn() {
	if self.canRemindWorkPlan() && !self.refreshWorkPlanReminder() {
		self.workPlanReminder.worked(self.harness.skillSettings)
	}
}

// Puts a due reminder into the next model turn. Its encrypted context node also records that it was used.
func (self *harnessAgent) deliverWorkPlanReminder(ctx context.Context, newMessages *[]*HarnessPiMessage) {
	if ctx.Err() != nil || !self.canRemindWorkPlan() {
		return
	}
	self.refreshWorkPlanReminder()
	settings, reminder := self.harness.skillSettings, &self.workPlanReminder
	if reminder.hasPlan || reminder.workedTurns < settings.WorkPlanReminderTurnCount {
		return
	}
	nextCount := reminder.reminderCount + 1
	if store, ok := self.harness.openRuns.(harnessWorkPlanReminderStore); ok {
		// The vault the next daemon reads can lag the local session journal.
		reserved, err := store.spendWorkPlanReminder(self.run.Id(), nextCount)
		if err != nil {
			if reminder.reminderCount < reserved {
				reminder.reminded(settings, reserved)
			}
			self.harness.log.Warningf("[harness]a work plan reminder was not reserved: %v", err)
			return
		}
	}
	// A journal failure may follow an append. Spend this slot before writing, and never send unjournaled text.
	reminder.reminded(settings, nextCount)
	leaf := func() string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leafNodeId
	}()
	now := self.harness.clock.Now()
	entry := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, now,
		agentWorkPlanReminderType, agentWorkPlanReminderText, false)
	if err := self.journalWith(ctx, entry, nil, false, ""); err != nil {
		self.harness.log.Warningf("[harness]a work plan reminder was not journaled: %v", err)
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.contextNodes = append(self.contextNodes, &harnessContextNode{entry: entry, tokens: self.entryTokens(entry)})
	}()
	message := NewHarnessPiCustomMessage(agentWorkPlanReminderType, agentWorkPlanReminderText, false, nil, now.UnixMilli())
	self.emitDeliveredMessage(message, newMessages)
}

// Rebuilds the worked-turn cadence from the active path. A turn with tools counts once its last result is present.
// The record can mark every node of a tainted run as untrusted text. Its structured native entries still describe what
// the Harness did in this run.
func (self *harnessAgent) restoreWorkPlanReminder(path []*HarnessJournalNode, reservedCount int) {
	settings, reminder := self.harness.skillSettings, &self.workPlanReminder
	reminder.toolNotDeclared = true
	var toolCalls []*HarnessPiToolCall
	turnHasPlan := false
	acceptedCallIds := map[string]bool{}
	// a weak interval counts no worked turns, as a weak agent's loop counts none
	weak := false
	worked := func() {
		if !weak {
			reminder.worked(settings)
		}
	}
	for _, node := range path {
		if node.RunId != self.run.Id() {
			continue
		}
		if node.Entry.Type() == HarnessPiEntryModelChange {
			weak = harnessModelChangeStrength(node.Entry) == HarnessStrengthWeak
			continue
		}
		if node.Entry.Type() == HarnessPiEntryCustomMessage && node.Entry.object.str("customType") == agentWorkPlanReminderType {
			reminder.reminded(settings, reminder.reminderCount+1)
			continue
		}
		message := node.Entry.Message()
		if message == nil {
			continue
		}
		switch message.Role() {
		case HarnessPiRoleSystem:
			tools := []*HarnessPiTool{}
			if message.object.decode("toolsAdded", &tools) {
				for _, tool := range tools {
					if tool != nil && tool.Name == AgentToolWorkPlan {
						reminder.toolNotDeclared = false
						break
					}
				}
			}
		case HarnessPiRoleUser:
			if len(toolCalls) != 0 {
				reminder.setPlan(turnHasPlan)
			}
			toolCalls = nil
		case HarnessPiRoleAssistant:
			if len(toolCalls) != 0 {
				reminder.setPlan(turnHasPlan)
			}
			toolCalls, turnHasPlan = nil, reminder.hasPlan
			stop := message.StopReason()
			if reminder.toolNotDeclared || (stop != HarnessPiStopStop && stop != HarnessPiStopToolUse && stop != HarnessPiStopLength) {
				continue
			}
			toolCalls = message.ToolCalls()
			if len(toolCalls) == 0 {
				worked()
			}
		case HarnessPiRoleToolResult:
			if len(toolCalls) == 0 || toolCalls[0].Id != message.ToolCallId() || toolCalls[0].Name != message.ToolName() {
				continue
			}
			call := toolCalls[0]
			toolCalls = toolCalls[1:]
			if call.Name == AgentToolWorkPlan && !message.IsError() && !acceptedCallIds[call.Id] {
				var receipt struct {
					Revision uint64 `json:"revision"`
				}
				var args struct {
					Goal *string `json:"goal"`
				}
				if json.Unmarshal(message.Details(), &receipt) == nil && receipt.Revision != 0 &&
					json.Unmarshal(call.Arguments, &args) == nil {
					acceptedCallIds[call.Id] = true
					turnHasPlan = args.Goal != nil
				}
			}
			if len(toolCalls) == 0 && !reminder.setPlan(turnHasPlan) {
				worked()
			}
		}
	}
	if len(toolCalls) != 0 {
		reminder.setPlan(turnHasPlan)
	}
	if reminder.reminderCount < reservedCount {
		// The missing reminder also has no completed turn after it in the recovered record.
		reminder.reminded(settings, reservedCount)
	}
	self.refreshWorkPlanReminder()
}

// A mechanical summary from facts, marked source harness: the files touched and commands run, the newest
// SummaryFactCount of each, and the last user request; nil facts say the Harness kept none.
func (self *AgentSummaryClock) MechanicalSummary(facts *AgentSummaryFactSet) *AgentSummary {
	newest := func(values []string) []string {
		if self.settings.SummaryFactCount < len(values) {
			values = values[len(values)-self.settings.SummaryFactCount:]
		}
		lines := []string{}
		for _, value := range values {
			lines = append(lines, AgentStatusText(value, self.settings.CardFieldMaxByteCount))
		}
		return lines
	}
	completed, inProgress := []string{}, []string{}
	if facts == nil {
		completed = append(completed, "the Harness kept no facts of this run")
	} else {
		for _, file := range newest(facts.FilesTouched) {
			completed = append(completed, "touched "+file)
		}
		for _, command := range newest(facts.CommandsRun) {
			completed = append(completed, "ran "+command)
		}
		if facts.LastUserRequest != "" {
			inProgress = append(inProgress, "the last request: "+AgentStatusText(facts.LastUserRequest, self.settings.StatusTaskCharCount))
		}
	}
	summary := &AgentSummary{Source: AgentSummarySourceHarness, Text: AgentSummaryMarkdown(completed, inProgress, nil, nil)}
	// held to the bound: the newest facts kept, the list cut from the front until it fits
	for len(summary.Text)+len(agentSummaryFence)*2+len(agentSummarySourceKey)+16 > self.settings.SummaryByteCount && 1 < len(completed) {
		completed = completed[1:]
		summary.Text = AgentSummaryMarkdown(completed, inProgress, nil, nil)
	}
	return summary
}

// The agent's own summary reset its clock, where the turn hook holds one.
func (self *agentsTurnHook) summaryWritten(agentId Id) {
	self.stateLock.Lock()
	entry := self.agentIdClocks[agentId]
	self.stateLock.Unlock()
	if entry != nil {
		entry.clock.Written()
	}
}
