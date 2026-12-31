// CN1 and CN9 share the signed-in review. Display text never selects a command or authorizes
// an action. The original review and approved preview are discarded when their identities change.
package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

const urHarnessThreadsPill = "Left open"

// What the console says is left open: the review, nil while it can't be read, and what is left beside it.
type urHarnessLeftOpen struct {
	review *sidecar.ThreadReview
	here   urLeftHere
	// the line of a network that needs a newer version, "" for none (cmd_newer_version.go)
	newerVersion string
}

// A snapshot received by the terminal's event loop. An unavailable daemon is not a verified zero.
func urHarnessThreadBadge(left urHarnessLeftOpen, narrow bool) string {
	text, unsaved := urHarnessReviewBadge(left.review, narrow), left.here.kept.label()
	switch {
	case text == "" && unsaved != "":
		return unsaved
	case text == "" && left.here.none():
		return "Nothing left behind"
	case text == "" && 0 < left.here.held.count:
		return urHarnessThreadsPill
	case text == "":
		return "No open threads"
	case unsaved != "" && (left.review != nil || left.here.kept.read):
		return text + " · " + unsaved
	}
	return text
}

// The review's own part, "" where it has nothing open.
func urHarnessReviewBadge(review *sidecar.ThreadReview, narrow bool) string {
	if review == nil {
		return "Left open unavailable"
	}
	count := review.Work + review.Questions + review.Problems
	if count == 0 {
		return ""
	}
	if narrow {
		return fmt.Sprintf("%d open", count)
	}
	quantity := func(n int, label string) string {
		if n != 1 {
			label += "s"
		}
		return fmt.Sprintf("%d %s", n, label)
	}
	text := quantity(review.Questions, "question") + fmt.Sprintf(" · %d unmerged", review.Work)
	if review.Problems > 0 {
		text += " · " + quantity(review.Problems, "problem")
	}
	return text
}

// Only the person's terminal reads the review. It is never included in a JSON transcript or prompt.
func (self *urHarnessView) threadRead(ctx context.Context, after string) (*sidecar.ThreadReview, error) {
	if !self.person || self.json || self.cli == nil {
		return nil, sidecar.ErrHarnessPersonOnly
	}
	method := sidecar.ThreadDaemonList
	if after != "" {
		method = sidecar.ThreadDaemonWatch
	}
	review := &sidecar.ThreadReview{}
	if err := self.cli.callDaemon(ctx, method, &sidecar.ThreadDaemonParams{Network: self.network, After: after}, false, review); err != nil {
		return nil, err
	}
	if review.Cursor == "" {
		return nil, sidecar.ErrThreadVaultUnavailable
	}
	return review, nil
}

// What is left here beside the review.
func (self *urHarnessView) threadLeft(ctx context.Context) urLeftHere {
	return urLeftHereOf(ctx, self.cli, self.network)
}

// A separate control socket lets a waiting review coexist with keyboard input and the run's events. The daemon ends each
// wait within its own bound, so what is left beside the review is read again that often.
func (self *urHarnessView) threadFeed(ctx context.Context) <-chan urHarnessLeftOpen {
	if !self.person || self.json || self.cli == nil {
		return nil
	}
	out := make(chan urHarnessLeftOpen)
	go func() {
		defer close(out)
		cursor := ""
		first := true
		var here urLeftHere
		newerVersion := ""
		for ctx.Err() == nil {
			review, err := self.threadRead(ctx, cursor)
			before, versionBefore := here, newerVersion
			here, newerVersion = self.threadLeft(ctx), self.cli.readNewerVersion(ctx)
			if first || here != before || newerVersion != versionBefore || err != nil && cursor != "" || err == nil && cursor != review.Cursor {
				select {
				case out <- urHarnessLeftOpen{review: review, here: here, newerVersion: newerVersion}:
				case <-ctx.Done():
					return
				}
			}
			first = false
			if err != nil {
				cursor = ""
				timer := time.NewTimer(defaultUrHarnessConsoleSettings().threadRetry)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			} else {
				cursor = review.Cursor
			}
		}
	}()
	return out
}

// Whether row, of a group of kind, is an open thread of the folder the console runs in. Read from the review alone: a
// label cannot cause a filesystem scan.
func urHarnessThreadHere(kind string, row *sidecar.ThreadReviewRow, here string) bool {
	if kind == "closed" || kind == "dropped" {
		return false
	}
	return slices.ContainsFunc([]string{row.Repository, row.Worktree}, func(folder string) bool {
		if !filepath.IsAbs(folder) || filepath.Clean(folder) != folder {
			return false
		}
		rel, err := filepath.Rel(folder, here)
		return err == nil && filepath.IsLocal(rel)
	})
}

// The hint naming how many threads are open in the folder the console runs in, "" for none.
func urHarnessThreadsHere(review *sidecar.ThreadReview) string {
	if review == nil {
		return ""
	}
	here, err := os.Getwd()
	if err != nil {
		return ""
	}
	count := 0
	for _, group := range review.Groups {
		for _, row := range group.Rows {
			if urHarnessThreadHere(group.Kind, row, here) {
				count++
			}
		}
	}
	if count == 0 {
		return ""
	}
	if count == 1 {
		return "1 open thread here"
	}
	return fmt.Sprintf("%d open threads here", count)
}

// Stable typed targets. Pressing Enter on a detail row never implies a choice, even if its
// title says “Confirm” or resembles a slash command.
type urHarnessThreadChoice struct {
	row      *sidecar.ThreadReviewRow
	choice   *sidecar.ThreadChoice
	digest   string
	question *sidecar.HarnessQuestionRequest
	input    bool
}

type urHarnessThreadPage struct {
	columns  int
	sequence int
	actions  map[string]urHarnessThreadChoice
	rows     []urHarnessConsoleChoice
	// The row the page opens at, by its place in rows: the first thread of the folder the console runs in.
	first int
}

func (self *urHarnessLiveScreen) threadSnapshot(left urHarnessLeftOpen) {
	prior, review := self.input.frame.threads.review, left.review
	cursor := func(v *sidecar.ThreadReview) string { s, _, _ := strings.Cut(v.Cursor, "."); return s }
	self.input.frame.threads = left
	self.input.frame.newerVersion = left.newerVersion
	self.input.frame.threadHint = urHarnessThreadsHere(review)
	if self.input.activePill.choice == urHarnessThreadsPill && (prior == nil || review == nil || cursor(prior) != cursor(review)) {
		self.input.prompt()
		self.input.frame.hint = "The review changed. Open /threads again."
		self.threadPage.actions = nil
		self.threadPage.rows = nil
		self.answer = urHarnessConsoleFrame{}
	}
}

// A new page receives fresh selection ids and an empty answer field.
func (self *urHarnessLiveScreen) threadBegin(title string) {
	self.title = urThreadText(title)
	self.answer = urHarnessConsoleFrame{}
	self.threadPage.sequence++
	self.threadPage.actions = map[string]urHarnessThreadChoice{}
	self.threadPage.rows = nil
	self.threadPage.first = 0
}

func (self *urHarnessLiveScreen) threadLine(text string, action urHarnessThreadChoice) {
	page := &self.threadPage
	key := fmt.Sprintf("threads-%d-%d", page.sequence, len(page.rows))
	row := urHarnessLiveChoice(self.view.agent.Run, key, urThreadText(text))
	row.disabled = action.row == nil && action.choice == nil
	if !row.disabled {
		page.actions[key] = action
	}
	page.rows = append(page.rows, row)
}

// Keep every visible preview line accessible by the arrows, even with a narrow terminal.
func (self *urHarnessLiveScreen) threadDetail(lines ...string) {
	width := max(1, self.threadPage.columns-3)
	for _, line := range lines {
		if line == "" {
			continue
		}
		for _, part := range urHarnessConsoleWrap(urThreadText(line), width) {
			self.threadLine(part, urHarnessThreadChoice{})
		}
	}
}

func (self *urHarnessLiveScreen) threadShow() {
	page := &self.threadPage
	if len(page.rows) == 0 {
		self.threadDetail(urHarnessThreadBadge(self.input.frame.threads, false))
	}
	pill := urHarnessConsoleChoiceId{subject: self.view.agent.Run, choice: urHarnessThreadsPill}
	input := &self.input
	input.focus = urHarnessFocusTakeover
	input.activePill = pill
	input.takeover = urHarnessConsoleTakeover{pill: pill, rows: page.rows, initial: page.rows[page.first].id}
	input.selection = input.takeover.initial
}

// Show time only when the current move belongs to this person.
func urHarnessThreadAge(row *sidecar.ThreadReviewRow) string {
	if row == nil || row.WaitsOn != "person" || row.State == "finished" || row.State == "dropped" {
		return ""
	}
	return row.Age()
}

// Reload from the daemon before opening the rows. Never reuse a snapshot from another network.
func (self *urHarnessLiveScreen) threadOpen(ctx context.Context) error {
	review, err := self.view.threadRead(ctx, "")
	left := urHarnessLeftOpen{review: review, here: self.view.threadLeft(ctx), newerVersion: self.input.frame.newerVersion}
	self.threadSnapshot(left)
	if err != nil {
		self.input.prompt()
		return err
	}
	self.threadBegin(urHarnessThreadsPill + " · " + urHarnessThreadBadge(left, false))
	if line := urThreadsWeeklyLine(review); line != "" {
		self.threadDetail(line)
	}
	self.threadDetail(left.here.lines()...)
	here, err := os.Getwd()
	if err != nil {
		here = ""
	}
	for _, group := range review.Groups {
		self.threadLine(fmt.Sprintf("%s (%d)", group.Name, len(group.Rows)), urHarnessThreadChoice{})
		for _, row := range group.Rows {
			prefix := ""
			if row.Untrusted {
				prefix = "[untrusted] "
			}
			if age := urHarnessThreadAge(row); age != "" {
				if row.Amber {
					prefix += "• "
				}
				prefix += age + " · "
			}
			label := prefix + row.Title
			for _, detail := range []string{row.Next, row.Repository, row.Branch, row.Worktree, strings.Join(row.Marks(), " · "), row.Source} {
				if detail != "" {
					label += " · " + detail
				}
			}
			if row.Kind == "problem" {
				label += fmt.Sprintf(" · %d reports", len(row.ProblemRunIds))
			}
			if self.threadPage.first == 0 && urHarnessThreadHere(group.Kind, row, here) {
				self.threadPage.first = len(self.threadPage.rows)
			}
			self.threadLine(label, urHarnessThreadChoice{row: row})
		}
		if group.Kind == "backlog" && group.Backlog != "" {
			self.threadLine("Drop this backlog", urHarnessThreadChoice{choice: &sidecar.ThreadChoice{Verb: sidecar.ThreadDrop, Backlog: group.Backlog}})
		}
		if group.Kind == "repository" && len(group.Rows) > 0 && group.Rows[0].Repository != "" {
			self.threadLine("Finish all in this repository", urHarnessThreadChoice{choice: &sidecar.ThreadChoice{Verb: sidecar.ThreadFinish, All: true, Repository: group.Rows[0].Repository}})
		}
	}
	if review.Work > 0 {
		self.threadLine("Finish all", urHarnessThreadChoice{choice: &sidecar.ThreadChoice{Verb: sidecar.ThreadFinish, All: true}})
	}
	self.threadShow()
	if review.Digest != nil {
		return self.view.cli.callDaemon(ctx, sidecar.ThreadDaemonAck, &sidecar.ThreadDaemonParams{Network: self.view.network, Notice: review.Digest.Id}, false, nil)
	}
	return nil
}

// A thread that belongs to the redactor or editor is decided only in its owning surface.
func (self *urHarnessLiveScreen) threadRow(row *sidecar.ThreadReviewRow) {
	self.threadBegin(row.Title)
	defer self.threadShow()
	if row.Untrusted {
		self.threadDetail("Untrusted report")
	}
	self.threadDetail(row.Why, row.Next, row.Repository, row.Worktree, row.Branch, strings.Join(row.Marks(), " · "), row.Source)
	for _, id := range row.ProblemRunIds {
		self.threadDetail("Reported in " + sidecar.ToolIdTextOf(id))
	}
	action := func(label, verb string) {
		self.threadLine(label, urHarnessThreadChoice{choice: &sidecar.ThreadChoice{Verb: verb, Id: row.Id}})
	}
	switch {
	case row.Unverified || row.What == "unreadable":
		self.threadDetail("Unavailable")
	case row.What == "redacted":
		self.threadDetail("Review in Privacy")
	case row.What == "editor draft":
		self.threadDetail("Open this draft in the editor")
	case row.State == "dropped":
		if row.RestoreUntilMillis > 0 {
			action("Restore", sidecar.ThreadRestore)
		}
	case row.State == "finished" || row.State == "finishing":
		self.threadDetail(row.Closed)
	default:
		label := "Finish"
		if row.Kind == "problem" {
			label = "Fixed"
		}
		if row.What != "pull request" && row.What != "change" {
			action(label, sidecar.ThreadFinish)
		}
		if row.Question == nil {
			action("Drop", sidecar.ThreadDrop)
		}
		if row.Kind == "question" && (row.Default != "" || row.Question != nil) {
			self.threadLine("Use the recommended answer", urHarnessThreadChoice{choice: &sidecar.ThreadChoice{Verb: sidecar.ThreadFinish, Id: row.Id, Recommended: true}})
		}
	}
}

// Keep typed text out of the run's draft. Numbers name exactly the options displayed for the current
// question. More than one is accepted only when this question explicitly allows multiple answers.
func urHarnessThreadAnswer(choice *sidecar.ThreadChoice, request *sidecar.HarnessQuestionRequest, raw string) error {
	value := strings.TrimSpace(raw)
	if value == "" {
		return sidecar.ErrHarnessQuestionAnswer
	}
	if request == nil {
		choice.Answer = value
		return nil
	}
	i := len(choice.Answers)
	if i >= len(request.Questions) {
		return sidecar.ErrHarnessQuestionAnswer
	}
	question := request.Questions[i]
	answer, err := urHarnessQuestionAnswer(question, i, value)
	if err != nil {
		return err
	}
	choice.Answers = append(choice.Answers, answer)
	return nil
}

func (self *urHarnessLiveScreen) threadQuestion(choice *sidecar.ThreadChoice, request *sidecar.HarnessQuestionRequest) {
	self.threadBegin("Answer")
	if request != nil {
		q := request.Questions[len(choice.Answers)]
		self.threadDetail(q.Question)
		for _, i := range q.ListedOptions() {
			option := q.Options[i]
			self.threadDetail(fmt.Sprintf("%d. %s", i+1, q.ListedLabel(i)), option.Description, option.Preview)
		}
		self.threadDetail("Enter a number, or type Other: followed by your answer.")
		if q.MultiSelect {
			self.threadDetail("Separate multiple choices with commas.")
		}
	}
	self.threadLine("Type your answer", urHarnessThreadChoice{choice: choice, question: request, input: true})
	self.threadShow()
}

// The same preview is used in the app and line command. Every displayed choice is a typed value
// from this page; no prompt or transcript text supplies a command.
func (self *urHarnessLiveScreen) threadChoose(ctx context.Context, key string) error {
	action, ok := self.threadPage.actions[key]
	if !ok || !self.view.person || self.view.json {
		return sidecar.ErrHarnessPersonOnly
	}
	if action.row != nil {
		self.threadRow(action.row)
		return nil
	}
	if action.choice == nil {
		return sidecar.ErrThreadInvalid
	}
	choice := *action.choice
	if action.input {
		if err := urHarnessThreadAnswer(&choice, action.question, self.answer.draft); err != nil {
			return err
		}
		if action.question != nil && len(choice.Answers) < len(action.question.Questions) {
			self.threadQuestion(&choice, action.question)
			return nil
		}
	}
	args := &sidecar.ThreadDaemonParams{Network: self.view.network, Choice: &choice, Digest: action.digest}
	if action.digest != "" {
		self.input.prompt()
		self.threadPage.actions = nil
		self.threadPage.rows = nil
		if err := self.view.cli.callDaemon(ctx, sidecar.ThreadDaemonApply, args, true, nil); err != nil {
			return err
		}
		return self.threadOpen(ctx)
	}
	p := &sidecar.ThreadPreview{}
	if err := self.view.cli.callDaemon(ctx, sidecar.ThreadDaemonPreview, args, false, p); err != nil {
		return err
	}
	if p.Need == "answer" || p.Need == "answers" {
		if p.Question != nil && len(p.Question.Questions) == 0 {
			return sidecar.ErrHarnessQuestionAnswer
		}
		self.threadQuestion(&choice, p.Question)
		return nil
	}
	self.threadBegin(p.Title)
	if p.Untrusted {
		self.threadDetail("Untrusted content")
	}
	self.threadDetail(p.Lines...)
	if p.Blocked != "" {
		self.threadDetail(p.Blocked)
	}
	if p.Need == "practice" && choice.All && choice.Repository == "" {
		self.threadDetail("Choose a practice for each repository first")
	} else if p.Need == "practice" {
		merge, pull := choice, choice
		merge.Practice = sidecar.ThreadFinishMerge
		pull.Practice = sidecar.ThreadFinishPull
		self.threadLine("Merge and push", urHarnessThreadChoice{choice: &merge})
		self.threadLine("Open a pull request", urHarnessThreadChoice{choice: &pull})
	} else if p.Digest != "" && p.Blocked == "" && p.Need == "" {
		self.threadLine("Confirm "+choice.Verb, urHarnessThreadChoice{choice: &choice, digest: p.Digest})
		if p.ClosePullAvailable && !choice.ClosePull && choice.Verb == sidecar.ThreadDrop && choice.Id != "" {
			also := choice
			also.ClosePull = true
			self.threadLine("Review closing the pull request too", urHarnessThreadChoice{choice: &also})
		}
		if !p.Untrusted && p.Plan != nil && !choice.Always && (!choice.All || choice.Repository != "") {
			standing := choice
			standing.Always = true
			self.threadLine("Review Always for this repository", urHarnessThreadChoice{choice: &standing})
		}
	}
	self.threadShow()
	return nil
}
