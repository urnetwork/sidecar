//go:build !ios_extension && !sidecar_http

// The run card is a private projection of native work receipts. An id
// or revision in a rendered card never becomes a grant for a tool.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Evidence for a first pass or later result stays in the run's journal.
const harnessPassResultEntry = "ur_pass_result"

// Deadline changes cross both the SDK and daemon boundaries. Reject
// duplicate keys, aliases, nulls and additional choices even when false.
func (self *HarnessDeadlineChange) UnmarshalJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("invalid deadline change")
	}
	var next HarnessDeadlineChange
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return errors.New("ambiguous deadline change")
		}
		seen[name] = true
		var field any
		switch name {
		case "revision":
			field = &next.Revision
		case "due":
			field = &next.Due
		case "extend":
			field = &next.Extend
		case "remove":
			field = &next.Remove
		case "stop":
			field = &next.Stop
		default:
			return errors.New("unknown deadline change")
		}
		if err := decoder.Decode(field); err != nil {
			return err
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || len(seen) != 2 || next.Revision == 0 ||
		next.Due.IsZero() && next.Extend <= 0 && !next.Remove && !next.Stop {
		return errors.New("choose one change and its displayed deadline revision")
	}
	*self = next
	return nil
}

// A projection of the plan, omitting agent launch instructions and tool arguments.
type HarnessCardStep struct {
	Id       string         `json:"id"`
	Title    string         `json:"title"`
	State    AgentWorkState `json:"state"`
	Estimate int            `json:"estimate,omitempty"`
	Later    bool           `json:"later,omitempty"`
	Skeleton bool           `json:"skeleton,omitempty"`
}

// An untrusted, ranked improvement from the private plan. An offer does
// not grant permission to start the proposed work.
type HarnessCardLater struct {
	Text string `json:"text"`
	Why  string `json:"why"`
	Kind string `json:"kind"`
}

// A claim that the agent intends to do or offer further work.
type HarnessCardAlso agentWorkIntentAlso

// An unresolved question or the assumption the agent plans to use.
type HarnessCardUnclear agentWorkIntentUnclear

// Host data and result evidence are visible only to the person. Refreshing
// a view does not signal review, change an estimate or launch later work.
type HarnessRunCard struct {
	Ask          string               `json:"ask,omitempty"`
	Done         string               `json:"done,omitempty"`
	Asks         []AgentWorkAsk       `json:"asks,omitempty"`
	Also         []HarnessCardAlso    `json:"also,omitempty"`
	Unclear      []HarnessCardUnclear `json:"unclear,omitempty"`
	Goal         string               `json:"goal,omitempty"`
	FirstPass    []string             `json:"first_pass,omitempty"`
	Estimate     int                  `json:"estimate,omitempty"`
	Later        []HarnessCardLater   `json:"later,omitempty"`
	WorkRevision uint64               `json:"work_revision,omitempty"`
	At           time.Time            `json:"at"`
	Agent        Id                   `json:"agent"`
	Clock        HarnessDeadline      `json:"clock"`
	Fit          HarnessDeadlineFit   `json:"fit"`
	Results      []HarnessPassResult  `json:"results,omitempty"`
	Steps        []HarnessCardStep    `json:"steps,omitempty"`
	// What a stopped run leaves for the next plan: the later items not kept, in ranked order, then the calls its
	// deadline withdrew before the person decided them.
	Left     []string            `json:"left,omitempty"`
	Hosts    []HarnessHostSample `json:"hosts,omitempty"`
	Reviewed bool                `json:"reviewed,omitempty"`
	// What the run met of the person's secrets and asked them for (§37.22), counted; nil for none.
	Private *RunPrivateCounts `json:"private,omitempty"`
}

// A signed journal item is still bound to one prompt. Treat all strings
// in checks and reviews as untrusted evidence, never a control.
type harnessRecordedPass struct {
	Requested time.Time         `json:"requested"`
	Result    HarnessPassResult `json:"result"`
	// Result.Missing, a line each, where the titles are past JournalNameByteCount: a plan can name a hundred steps, each
	// too short for the journal to set apart.
	Missing string `json:"missing,omitempty"`
}

// Record evidence before publishing the result or sending the wake.
func (self *harnessAgent) recordPass(ctx context.Context, result HarnessPassResult) error {
	if err := self.journalDeadlines(ctx); err != nil {
		return err
	}
	state := &self.deadline
	state.writeLock.Lock()
	defer state.writeLock.Unlock()
	state.lock.Lock()
	record := harnessRecordedPass{Requested: state.current.Requested, Result: result}
	state.lock.Unlock()
	if missing := strings.Join(result.Missing, "\n"); self.harness.settings.Deadline.JournalNameByteCount < len(missing) {
		record.Result.Missing, record.Missing = nil, missing
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), leaf, result.At, harnessPassResultEntry, data)
	if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
		return err
	}
	state.lock.Lock()
	defer state.lock.Unlock()
	if state.current.Requested != record.Requested {
		return errors.New("a different prompt owns this run")
	}
	self.delivery.results = append(self.delivery.results, result)
	return nil
}

// Do not revive a prior prompt's private branch or duplicate its notice.
func (self *harnessAgent) restorePass(node *HarnessJournalNode) error {
	var record harnessRecordedPass
	if node.Untrusted || node.untrustedAccounting || json.Unmarshal(node.Entry.Field("data"), &record) != nil ||
		record.Requested.IsZero() || record.Result.At.Before(record.Requested) || record.Result.Index < 0 {
		return ErrHarnessReopenUnread
	}
	r := record.Result
	if record.Missing != "" {
		if len(r.Missing) != 0 {
			return ErrHarnessReopenUnread
		}
		r.Missing = strings.Split(record.Missing, "\n")
	}
	clock := self.deadline.current
	partial := r.Stage == harnessPassPartial
	if !record.Requested.Equal(clock.Requested) || clock.FirstReady.IsZero() != partial || r.At.Before(clock.FirstReady) {
		return ErrHarnessReopenUnread
	}
	prior := self.delivery.results
	open := len(prior) == 0 || prior[len(prior)-1].Stage == harnessPassPartial
	if partial {
		// It never stands for the first pass, so it leaves the run's one notice unused.
		if !open || 0 < len(prior) && !r.At.After(prior[len(prior)-1].At) || r.Notice || r.Index != 0 || len(r.Missing) == 0 ||
			(r.Checkpoint == "") != (r.Checks != "passed") {
			return ErrHarnessReopenUnread
		}
		self.delivery.results = append(prior, r)
		return nil
	}
	switch r.Stage {
	case "delivered":
		if !open || !r.At.Equal(clock.FirstReady) || r.Index != 0 || r.Checks != "passed" {
			return ErrHarnessReopenUnread
		}
	case "kept", "tried, not kept":
		if open || r.Notice || r.Index <= prior[len(prior)-1].Index || r.Stage == "kept" && r.Checks != "passed" {
			return ErrHarnessReopenUnread
		}
		self.deadline.laterTaken = r.Index
	default:
		return ErrHarnessReopenUnread
	}
	self.delivery.results = append(prior, r)
	self.delivery.notified = true
	return nil
}

// Host access can be revoked while a card is open. Read only fresh,
// currently authorized samples and keep their order stable for the view.
func (self *HarnessHostPool) cardHosts(ctx context.Context) []HarnessHostSample {
	if self == nil {
		return nil
	}
	var reports []HarnessHostSample
	for _, source := range self.sourceSnapshot() {
		if !source.Allowed(ctx) {
			continue
		}
		self.stateLock.Lock()
		host := self.activeHostWithLock(source)
		if host == nil {
			self.stateLock.Unlock()
			continue
		}
		sample := host.sample.clone()
		ok := host.reachable && self.clock.Now().Sub(sample.At) <= self.settings.MaximumAge
		self.stateLock.Unlock()
		if ok && source.Allowed(ctx) {
			reports = append(reports, sample)
		}
	}
	slices.SortFunc(reports, func(a, b HarnessHostSample) int { return slices.Compare(a.SidecarId[:], b.SidecarId[:]) })
	return reports
}

// Capture delivery and revision together, including the first check and
// rejected later attempts. A refresh after a prompt change gets the new card.
func (self *Harness) RunCard(ctx context.Context, agentId, runId Id) (*HarnessRunCard, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, err
	}
	card := &HarnessRunCard{Agent: agentId, At: self.clock.Now()}
	state := &agent.deadline
	state.lock.Lock()
	card.Clock = state.current
	card.Results = slices.Clone(agent.delivery.results)
	card.Reviewed = state.reviewed
	scope, withdrawn := state.scope, slices.Clone(state.withdrawn)
	state.lock.Unlock()
	if card.Clock.Revision == 0 {
		return nil, errors.New("the agent has not started a prompt")
	}
	card.Clock.phaseAt(card.At, self.settings.Deadline)
	if card.Clock.Phase == "stop" {
		card.Left = harnessLeftForLater(scope, card.Results, withdrawn)
	}
	card.Fit = agent.deadlineFit(card.At)
	agent.run.work.fillCard(card)
	card.addOffers(scope)
	card.Hosts = self.hostPool().cardHosts(ctx)
	card.Private = agent.run.privateCounts()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state.lock.Lock()
	current := state.current.Revision
	state.lock.Unlock()
	agent.run.work.stateLock.Lock()
	workRevision := agent.run.work.revision
	agent.run.work.stateLock.Unlock()
	if current != card.Clock.Revision || card.WorkRevision != workRevision {
		return nil, errors.New("the run changed while the card was loading")
	}
	return card, nil
}

// Ranks the extras the Harness noted for the person after the plan's own later items. The plan never held them, so a
// card filled from the plan alone would drop what the agent was told was noted.
func (self *HarnessRunCard) addOffers(scope *agentWorkIntent) {
	if scope == nil {
		return
	}
	for _, item := range scope.Later {
		if item.Kind != agentWorkIntentOffer || slices.ContainsFunc(self.Later, func(later HarnessCardLater) bool { return later.Text == item.Text }) {
			continue
		}
		self.Later = append(self.Later, HarnessCardLater{Text: item.Text, Why: item.Why, Kind: item.Kind})
	}
}

// The later items that no step stands for, such as an extra the agent noted as an offer. A stopped run names those it
// left once, among what it left.
func (self *HarnessRunCard) unplanned() []HarnessCardLater {
	items := []HarnessCardLater{}
	for _, item := range self.Later {
		planned := slices.ContainsFunc(self.Steps, func(step HarnessCardStep) bool {
			return strings.EqualFold(step.Title, item.Text) || step.Id == item.Text
		})
		if !planned && !slices.Contains(self.Left, item.Text) {
			items = append(items, item)
		}
	}
	return items
}

// A read can be pinned to a known run. Only an explicit confirmation
// with its displayed revision records the person's first-pass review.
func (self *Harness) RunCardAction(ctx context.Context, agent HarnessAgent, params *HarnessDeadlineParams) (*HarnessRunCard, error) {
	if params.Change != nil || !params.Card || params.Run != (Id{}) && params.Run != agent.Run().Id() {
		return nil, errors.New("the run card no longer matches")
	}
	if params.Move != nil {
		if params.Run == (Id{}) || params.ReviewRevision != 0 {
			return nil, errHarnessPlanMove
		}
		active, err := self.workAgent(agent.Id(), params.Run)
		if err != nil {
			return nil, err
		}
		if err := active.movePlan(ctx, *params.Move); err != nil {
			return nil, err
		}
	}
	if params.ReviewRevision != 0 {
		if params.Run == (Id{}) {
			return nil, errors.New("review needs the displayed run")
		}
		if err := self.reviewedFirstPass(ctx, agent.Id(), params.Run, params.ReviewRevision); err != nil {
			return nil, err
		}
	}
	return self.RunCard(ctx, agent.Id(), agent.Run().Id())
}

// The local terminal and the CLI share these words. Overdue is measured
// against the actual due time, never the scheduler's internal first target.
func (self HarnessDeadline) CardLine(at time.Time) string {
	due := "No deadline"
	if !self.Due.IsZero() {
		due = "due " + self.Due.Local().Format("3:04 pm")
	}
	first := fmt.Sprintf("first pass %d of %d", self.FirstChecked, self.FirstCount)
	switch {
	case self.Phase == "Overdue" && !self.Due.IsZero():
		// whole minutes past it, as the agent's own meter line counts them
		return fmt.Sprintf("Overdue %d min · %s · %s", int(max(0, at.Sub(self.Due))/time.Minute), first, due)
	case !self.FirstReady.IsZero():
		first = "First pass ready"
		if self.LaterCount > 0 {
			first += fmt.Sprintf(" · later %d of %d", self.LaterKept, self.LaterCount)
		}
	case self.RemainingMinutes > 0:
		first = fmt.Sprintf("%d of %d · first pass in about %d min", self.FirstChecked, self.FirstCount, self.RemainingMinutes)
	case self.FirstCount == 0:
		first = ""
	}
	line := due
	if first != "" {
		line = first + " · " + line
	}
	if self.Tier != "" {
		line += " · " + HarnessSanitizeLine(self.Tier)
	}
	if self.Phase == "wrap-up" || self.Phase == "finalize" || self.Phase == "stop" {
		line += " · " + self.Phase
	}
	return line
}

// The agreed later items a run did not keep, in ranked order, then the calls its deadline withdrew.
func harnessLeftForLater(scope *agentWorkIntent, results []HarnessPassResult, withdrawn []string) []string {
	left := []string{}
	if scope != nil {
		for i, item := range scope.Later {
			if !slices.ContainsFunc(results, func(result HarnessPassResult) bool { return result.Stage == "kept" && result.Index == i+1 }) {
				left = append(left, item.Text)
			}
		}
	}
	for _, tool := range withdrawn {
		left = append(left, tool+", not approved in time")
	}
	return left
}

// A stopped run's result in one line, timed by its stop: the first pass can have been ready long before.
func (self HarnessDeadline) deliveredLine() string {
	if self.Phase != "stop" {
		return ""
	}
	at := self.StoppedAt
	if at.IsZero() {
		// A run that has not taken its last boundary yet, or one recorded before the stop had its own time.
		at = self.Due
	}
	when := "Delivered"
	if !at.IsZero() {
		when += " at " + at.Local().Format("3:04 pm")
	}
	if self.FirstReady.IsZero() {
		return fmt.Sprintf("%s · first pass %d of %d", when, self.FirstChecked, self.FirstCount)
	}
	return fmt.Sprintf("%s · first pass and %d of %d later items · %d left for later", when, self.LaterKept, self.LaterCount, max(0, self.LaterCount-self.LaterKept))
}

// Ordered display lines. Keep evidence off the status line until the
// person opens this detailed view rather than rendering it as a command.
func (self *HarnessRunCard) Lines() []string {
	lines := []string{self.Clock.CardLine(self.At)}
	if self.Fit.SkeletonWorking {
		lines = append(lines, "Skeleton working")
	}
	for _, later := range []bool{false, true} {
		shown := false
		for _, step := range self.Steps {
			if step.Later != later {
				continue
			}
			if !shown {
				heading := "First pass"
				if later {
					heading = "Later"
				}
				lines = append(lines, heading)
				shown = true
			}
			title := HarnessSanitizeLine(step.Title)
			if step.Estimate > 0 {
				title += fmt.Sprintf(" · about %d min", step.Estimate)
			}
			if step.Skeleton {
				title += " · skeleton"
			}
			if later && step.State == AgentWorkFailed {
				title += " · tried, not kept"
			}
			lines = append(lines, title)
		}
		if !later {
			continue
		}
		for _, item := range self.unplanned() {
			if !shown {
				lines = append(lines, "Later")
				shown = true
			}
			title := HarnessSanitizeLine(item.Text)
			if item.Kind == agentWorkIntentOffer {
				title += " · offered"
			}
			if strings.TrimSpace(item.Why) != "" {
				title += " · " + HarnessSanitizeLine(item.Why)
			}
			lines = append(lines, title)
		}
	}
	for _, cut := range self.Fit.Cuts {
		lines = append(lines, cut.Line())
	}
	for _, result := range self.Results {
		heading := "First pass"
		if result.Index > 0 {
			heading = fmt.Sprintf("Later item %d", result.Index)
		}
		line := fmt.Sprintf("%s · %s at %s · %s", heading, HarnessSanitizeLine(result.Stage), result.At.Local().Format("3:04 pm"), HarnessSanitizeLine(result.Checks))
		if strings.TrimSpace(result.Detail) != "" {
			line += " · " + HarnessSanitizeLine(result.Detail)
		}
		lines = append(lines, line)
		if len(result.Missing) > 0 {
			missing := make([]string, len(result.Missing))
			for i, title := range result.Missing {
				missing[i] = HarnessSanitizeLine(title)
			}
			lines = append(lines, "Missing · "+strings.Join(missing, " · "))
		}
		if result.Review != "" {
			lines = append(lines, "Review · "+HarnessSanitizeLine(result.Review))
		}
	}
	if line := self.Clock.deliveredLine(); line != "" {
		lines = append(lines, line)
	}
	if len(self.Left) > 0 {
		left := make([]string, len(self.Left))
		for i, text := range self.Left {
			left[i] = HarnessSanitizeLine(text)
		}
		lines = append(lines, "Left for later · "+strings.Join(left, " · "))
	}
	lines = append(lines, self.Private.Lines()...)
	if cpu := harnessHostsLine(self.Hosts, DefaultHarnessSettings().Hosts); cpu != "" {
		lines = append(lines, cpu)
	}
	for _, host := range self.Hosts {
		lines = append(lines, fmt.Sprintf("Host %s · CPU %.0f%% · memory %d of %d MiB", host.SidecarId, host.Load*100, (host.Total-host.Available)>>20, host.Total>>20))
		for _, volume := range host.Volumes {
			lines = append(lines, fmt.Sprintf("Storage %s · %d of %d MiB", HarnessSanitizeLine(volume.Name), (volume.Total-volume.Free)>>20, volume.Total>>20))
		}
	}
	return lines
}
