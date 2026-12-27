//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// A run card is a read-only view until the person confirms one scoped action.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// DUE-1 and DUE-4. A clock read, a review and a change have different authority.
func TestHarnessDeadlineCardReviewOnce(t *testing.T) {
	world, value := newHarnessWorkEventWorld(t, nil)
	agent := value.(*harnessAgent)
	h := agent.harness
	ctx := t.Context()
	if _, err := h.RunCard(ctx, agent.id, agent.run.Id()); err == nil {
		t.Fatal("a run without a prompt showed a deadline")
	}
	agent.startDeadline(&harnessInput{requested: world.clock.Now(), text: "in 20 minutes", origin: HarnessPersonOrigin()})
	read := &HarnessDeadlineParams{Agent: agent.id.String(), Card: true}
	card, err := h.RunCardAction(ctx, value, read)
	if err != nil || card.Reviewed || card.Clock.Run != agent.run.Id() || card.Agent != agent.id {
		t.Fatalf("card %+v, %v", card, err)
	}
	review := &HarnessDeadlineParams{Agent: read.Agent, Card: true, Run: card.Clock.Run, ReviewRevision: card.Clock.Revision}
	if _, err := h.RunCardAction(ctx, value, review); err == nil {
		t.Fatal("review succeeded before first delivery")
	}
	now := world.clock.Now()
	agent.deadline.lock.Lock()
	changed := agent.deadline.current
	changed.FirstReady = now
	agent.setDeadlineWithLock(changed, now)
	agent.deadline.lock.Unlock()
	result := HarnessPassResult{At: now, Checks: "passed", Stage: "delivered", Detail: "checks passed"}
	if err := agent.recordPass(ctx, result); err != nil {
		t.Fatal(err)
	}
	if _, err := h.RunCardAction(ctx, value, review); err == nil {
		t.Fatal("review replayed after a clock change")
	}
	ready, err := h.RunCardAction(ctx, value, read)
	if err != nil || ready.Reviewed || len(ready.Results) != 1 || !reflect.DeepEqual(ready.Results[0], result) {
		t.Fatalf("delivery %+v, %v", ready, err)
	}
	ready.Results[0].Checks = "changed by viewer"
	review.ReviewRevision = ready.Clock.Revision
	world.clock.Advance(3 * time.Minute)
	world.journal.stateLock.Lock()
	world.journal.gate = func(*HarnessJournalNode) error { return errors.New("unavailable") }
	world.journal.stateLock.Unlock()
	if _, err := h.RunCardAction(ctx, value, review); err == nil {
		t.Fatal("review ignored journal refusal")
	}
	world.journal.stateLock.Lock()
	world.journal.gate = nil
	world.journal.stateLock.Unlock()
	reviewed, err := h.RunCardAction(ctx, value, review)
	if err != nil || !reviewed.Reviewed || !reflect.DeepEqual(reviewed.Results[0], result) {
		t.Fatalf("review %+v, %v", reviewed, err)
	}
	if _, err := h.RunCardAction(ctx, value, review); err == nil {
		t.Fatal("duplicate review")
	}
	reader := &harnessTestRunReader{journal: world.journal}
	nodes, err := reader.Nodes(ctx, agent.run.Id())
	if err != nil {
		t.Fatal(err)
	}
	reopened := &harnessAgent{id: agent.id, harness: h, run: &HarnessRun{runId: agent.run.Id(), agentId: agent.id}}
	if err := reopened.restoreDeadline(nodes); err != nil || !reopened.deadline.reviewed || len(reopened.delivery.results) != 1 {
		t.Fatalf("review lost on replay: %v", err)
	}
	found := false
	for i, node := range nodes {
		var kind string
		if node.Entry.object.decode("customType", &kind) && kind == harnessReviewEntry {
			found = true
			if err := reopened.restoreFirstReview(node); !errors.Is(err, ErrHarnessReopenUnread) {
				t.Fatalf("duplicate journal entry accepted: %v", err)
			}
			altered := *node
			altered.Untrusted = true
			deniedNodes := append([]*HarnessJournalNode(nil), nodes...)
			deniedNodes[i] = &altered
			denied := &harnessAgent{id: agent.id, harness: h, run: &HarnessRun{runId: agent.run.Id(), agentId: agent.id}}
			if err := denied.restoreDeadline(deniedNodes); !errors.Is(err, ErrHarnessReopenUnread) || denied.deadline.reviewed {
				t.Fatalf("accepted an untrusted review: %v", err)
			}
		}
	}
	if !found {
		t.Fatal("no review in journal")
	}
	review.Change = &HarnessDeadlineChange{Stop: true, Revision: review.ReviewRevision}
	if _, err := h.RunCardAction(ctx, value, review); err == nil {
		t.Fatal("mixed review and change")
	}
	if _, err := h.DeadlineAction(ctx, value, review); err == nil {
		t.Fatal("mixed change and review")
	}
	read.Run = NewId()
	if _, err := h.RunCardAction(ctx, value, read); err == nil {
		t.Fatal("a different run was exposed")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := h.RunCard(canceled, agent.id, agent.run.Id()); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled card: %v", err)
	}
}

// DUE-10. The console conveys the actual grace interval, the scope cut
// and the rejected later attempt without executing terminal controls.
func TestHarnessDeadlineCardLines(t *testing.T) {
	at := time.Date(2026, time.April, 1, 14, 3, 0, 0, time.Local)
	clock := HarnessDeadline{Due: at.Add(-3 * time.Minute), Phase: "Overdue", FirstChecked: 3, FirstCount: 5}
	card := HarnessRunCard{Clock: clock, At: at,
		Fit:     HarnessDeadlineFit{SkeletonWorking: true, Cuts: []HarnessPlanCut{{Step: "oauth", Title: "OAuth", BehindMinutes: 40, Why: "optional\n\x1b[2Jlogin"}}},
		Steps:   []HarnessCardStep{{Title: "Login", Estimate: 3}, {Title: "OAuth", Later: true, Estimate: 10}},
		Results: []HarnessPassResult{{Stage: "tried, not kept", Index: 1, Checks: "failed", Detail: "broken\n\x1b[31merror", At: at}},
	}
	lines := strings.Join(card.Lines(), "\n")
	for _, need := range []string{"Overdue 3 min · first pass 3 of 5 · due 2:00 pm", "Skeleton working", "First pass\nLogin · about 3 min", "Later\nOAuth · about 10 min", "Cut: OAuth → later; 40 min behind · optional", "tried, not kept", "failed"} {
		if !strings.Contains(lines, need) {
			t.Fatalf("no %q in %q", need, lines)
		}
	}
	if strings.ContainsAny(lines, "\x1b\r") || strings.Contains(lines, "broken\n") {
		t.Fatalf("unsafe control in %q", lines)
	}
	// DUE-6. Five seconds later the person still reads the minutes their agent does.
	meter := &HarnessDeadlineMeter{Used: 33, Window: 30, Phase: "Overdue"}
	if line := clock.CardLine(at.Add(5 * time.Second)); !strings.HasPrefix(line, "Overdue 3 min · ") || !strings.HasPrefix(meter.text(), "Overdue 3 min · ") {
		t.Fatalf("the card reads %q and the meter %q", line, meter.text())
	}
	// An open first pass delivers what works by its stop, and the card names the rest.
	card.Clock.Phase, card.Clock.Stopped, card.Clock.StoppedAt = "stop", true, at.Add(7*time.Minute)
	card.Results = []HarnessPassResult{{Stage: harnessPassPartial, Checks: "passed", At: at.Add(7 * time.Minute), Missing: []string{"Login\n\x1b[31mform", "OAuth"}}}
	lines = strings.Join(card.Lines(), "\n")
	for _, need := range []string{"First pass · partial at 2:10 pm · passed", "Missing · Login", " · OAuth", "Delivered at 2:10 pm · first pass 3 of 5"} {
		if !strings.Contains(lines, need) {
			t.Fatalf("no %q in %q", need, lines)
		}
	}
	if strings.ContainsAny(lines, "\x1b\r") || strings.Contains(lines, "Login\n\x1b") {
		t.Fatalf("unsafe control in %q", lines)
	}
	// The delivery is timed by the stop, not by the first pass that was ready long before.
	card.Clock.FirstReady, card.Clock.StoppedAt = at.Add(-5*time.Minute), at.Add(-3*time.Minute)
	card.Clock.LaterKept, card.Clock.LaterCount = 1, 3
	if !strings.Contains(strings.Join(card.Lines(), "\n"), "Delivered at 2:00 pm · first pass and 1 of 3 later items · 2 left for later") {
		t.Fatal(card.Lines())
	}
}

// DUE-18. The detailed card must follow actual reachability and current grant.
func TestHarnessDeadlineCardHostRevocation(t *testing.T) {
	clock := newHarnessTestClock()
	id := Id{1}
	sample := testHarnessHostSample(clock, id)
	// Install the callback before registration. The card reads the active
	// host, which owns its own copy of the source.
	reads, revokeAt := 0, 0
	source := HarnessHostSource{
		SidecarId: id, Local: true, Enclave: true,
		Sample: func(context.Context) (*HarnessHostSample, error) { return &sample, nil },
		Allowed: func(ctx context.Context) bool {
			reads++
			return ctx.Err() == nil && (revokeAt == 0 || reads < revokeAt)
		},
	}
	pool, err := NewHarnessHostPool(DefaultHarnessSettings().Hosts, clock, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.refresh(t.Context(), source, false); err != nil {
		t.Fatal(err)
	}
	reads = 0
	if got := pool.cardHosts(t.Context()); len(got) != 1 || got[0].SidecarId != id || reads != 2 {
		t.Fatalf("authorized sample missing or unchecked: %d samples, %d checks", len(got), reads)
	}
	reads, revokeAt = 0, 2
	if len(pool.cardHosts(t.Context())) != 0 || reads != 2 {
		t.Fatalf("revoked sample exposed or recheck missed after %d checks", reads)
	}
	reads, revokeAt = 0, 1
	if len(pool.cardHosts(t.Context())) != 0 || reads != 1 {
		t.Fatalf("initial denial ignored after %d checks", reads)
	}
	reads, revokeAt = 0, 0
	clock.Advance(pool.settings.MaximumAge + time.Nanosecond)
	if len(pool.cardHosts(t.Context())) != 0 || reads != 1 {
		t.Fatalf("stale sample exposed or grant not checked: %d checks", reads)
	}
}

// Duplicate keys do not select a different change in the two backends.
func TestHarnessDeadlineCardRejectsAmbiguousChange(t *testing.T) {
	for _, bad := range []string{
		`{"revision":1,"stop":false}`, `{"revision":1,"stop":null}`, `{"revision":1,"STOP":true}`,
		`{"revision":1,"stop":true,"unknown":1}`, `{"revision":1,"stop":true,"remove":false}`,
		`{"revision":1,"revision":3,"stop":true}`, `{"revision":1,"stop":false,"stop":true}`,
		`{"revision":1,"extend":-1}`, `{"revision":1,"due":"bad"}`, `{"stop":true}`, `null`,
	} {
		var change HarnessDeadlineChange
		if json.Unmarshal([]byte(bad), &change) == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	var change HarnessDeadlineChange
	if json.Unmarshal([]byte(`{"revision":5,"extend":900000000000}`), &change) != nil || change.Revision != 5 || change.Extend != 15*time.Minute {
		t.Fatal(change)
	}
}

// The delivered receipt must match this prompt's own checked instant.
// A second copy, an unrelated delivery or a later notice has no authority.
func TestHarnessDeadlineCardReceiptReplay(t *testing.T) {
	now := time.Date(2026, time.April, 1, 12, 0, 0, 0, time.UTC)
	agent := &harnessAgent{}
	agent.deadline.current = HarnessDeadline{Requested: now, FirstReady: now.Add(time.Minute)}
	first := HarnessPassResult{At: now.Add(time.Minute), Stage: "delivered", Checks: "passed", Notice: true}
	later := HarnessPassResult{At: now.Add(time.Minute * 2), Stage: "kept", Checks: "passed", Index: 1}
	restore := func(requested time.Time, result HarnessPassResult) error {
		data, err := json.Marshal(harnessRecordedPass{Requested: requested, Result: result})
		if err != nil {
			t.Fatal(err)
		}
		return agent.restorePass(&HarnessJournalNode{Entry: NewHarnessPiCustomEntry(NewHarnessPiEntryId(), "", result.At, harnessPassResultEntry, data)})
	}
	reject := func(requested time.Time, result HarnessPassResult) {
		t.Helper()
		if !errors.Is(restore(requested, result), ErrHarnessReopenUnread) {
			t.Fatalf("replayed %+v", result)
		}
	}
	reject(now, later)
	reject(now.Add(time.Second), first)
	old := first
	old.At = old.At.Add(time.Second)
	reject(now, old)
	if err := restore(now, first); err != nil {
		t.Fatal(err)
	}
	reject(now, first)
	later.Notice = true
	reject(now, later)
	later.Notice = false
	if err := restore(now, later); err != nil {
		t.Fatal(err)
	}
	reject(now, later)
	if len(agent.delivery.results) != 2 {
		t.Fatal("an invalid receipt changed the delivery history")
	}
	// A partial delivery stands only where no first pass was ever ready, and it keeps the run's one notice for that.
	partial := HarnessPassResult{At: now.Add(20 * time.Minute), Stage: harnessPassPartial, Checks: "passed", Checkpoint: "kept", Missing: []string{"Login"}}
	reject(now, partial)
	agent.deadline.current.FirstReady = time.Time{}
	agent.delivery = harnessDelivery{}
	nothing, noticed, whole := partial, partial, partial
	nothing.Checkpoint, noticed.Notice, whole.Missing = "", true, nil
	for _, forged := range []HarnessPassResult{nothing, noticed, whole} {
		reject(now, forged)
	}
	if err := restore(now, partial); err != nil {
		t.Fatal(err)
	}
	reject(now, partial)
	if len(agent.delivery.results) != 1 || agent.delivery.notified {
		t.Fatalf("partial delivery restored as %+v, notified %t", agent.delivery.results, agent.delivery.notified)
	}
}

// DUE-7. What an agent noted for later stands on the card its person reads in a
// terminal too, with why, though no step of the plan is for it.
func TestHarnessDeadlineCardNamesNotedItems(t *testing.T) {
	at := time.Date(2026, time.April, 1, 14, 3, 0, 0, time.Local)
	noted := HarnessCardLater{Text: "Restyle the docs\x1b[2J", Why: "outside the first pass", Kind: agentWorkIntentOffer}
	card := HarnessRunCard{Clock: HarnessDeadline{Due: at.Add(20 * time.Minute)}, At: at,
		Steps: []HarnessCardStep{{Id: "footer", Title: "Fix the footer"}, {Id: "sitemap", Title: "Draw the sitemap", Later: true, Estimate: 2}},
		Later: []HarnessCardLater{{Text: "draw the sitemap", Kind: agentWorkIntentDo}, noted}}
	if lines := strings.Join(card.Lines(), "\n"); !strings.Contains(lines, "Later\nDraw the sitemap · about 2 min\nRestyle the docs") ||
		!strings.Contains(lines, " · offered · outside the first pass") || strings.Contains(lines, "draw the sitemap") || strings.Contains(lines, "\x1b") {
		t.Fatalf("the card reads %q", lines)
	}
	card.Steps = card.Steps[:1]
	card.Later = card.Later[1:]
	if lines := strings.Join(card.Lines(), "\n"); !strings.Contains(lines, "Fix the footer\nLater\nRestyle the docs") {
		t.Fatalf("with no later step the card reads %q", lines)
	}
	card.Left = []string{noted.Text}
	if lines := strings.Join(card.Lines(), "\n"); strings.Contains(lines, "offered") || strings.Count(lines, "Restyle the docs") != 1 {
		t.Fatalf("a stopped run's card reads %q", lines)
	}
}
