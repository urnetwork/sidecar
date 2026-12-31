// One console view owns all input gestures, daemon events and display state.
package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar"
)

// One attended view, its active run and the terminal's current input focus.
type urHarnessLiveScreen struct {
	fileCommand string
	// the text of a message that the last line took back, for the draft
	returned   string
	settings   urHarnessConsoleSettings
	view       *urHarnessView
	input      urHarnessConsoleInputView
	transcript *urHarnessConsoleTranscript
	// A renderer of the run's events into the transcript that has shown none yet.
	newRenderer    func() *sidecar.HarnessTerminalRenderer
	scrollback     urHarnessConsoleScrollback
	direction      int
	pending        string
	nextAgent      string
	title          string
	shortGuide     bool
	modelTask      sidecar.PickerTask
	pickerClosed   bool
	answer         urHarnessConsoleFrame
	threadPage     urHarnessThreadPage
	templates      *urTemplateConsole
	skills         *urSkillConsole
	templateClosed bool
	// Whether the approval over the screen stands for a request that is not read yet, or not whole (approvalWaits).
	approvalUnread bool
	// The providers' questions as last read, and whether the person is looking at what Stop using would move.
	overruns        *sidecar.ComputeOverrunsView
	overrunStopping bool
	// The private inputs that wait as last read, how each answer ended, and the attached screen's life, which a call for
	// one lasts no longer than (harness_console_human.go).
	humans        *sidecar.DaemonHumanPending
	humanOutcomes chan string
	humanCtx      context.Context
	// The prompt's own lines under an /open, which the person comes back to.
	fileDraft string
}

// A row must match the live request or agent as well as the action. Its displayed text is never a command.
func urHarnessLiveChoice(subject, choice, text string) urHarnessConsoleChoice {
	return urHarnessConsoleChoice{id: urHarnessConsoleChoiceId{subject: subject, choice: choice}, text: text}
}

// Keep focus only while its subject is present. Reopening a question after Escape requires a new gesture.
func (self *urHarnessLiveScreen) refreshPills(ctx context.Context) {
	view := self.view
	input := &self.input
	pending := ""
	input.frame.needsYouCount = 0
	if dialog := view.renderer.Dialog(); dialog != nil {
		pending = "dialog:" + dialog.Id
		input.frame.needsYouCount++
	}
	if request := view.questions.request; request != nil {
		pending = fmt.Sprintf("question:%s:%d", request.Id, len(view.questions.answers))
		input.frame.needsYouCount++
	}
	input.frame.needsYouCount += len(view.approvals)
	waiting := pending
	if waiting == "" && len(view.approvals) != 0 {
		waiting = urHarnessApprovalSubject + view.approvals[0].id.String()
	}
	// a provider's question waits in the pill as an approval does, and never takes the keys from what the person types
	if _, question := self.overrunPending(); question != "" {
		input.frame.needsYouCount += len(urHarnessOverrunsOpen(self.overruns))
		if waiting == "" {
			waiting = question
		}
	}
	// a private input can wait for hours, so it comes last here, and its row stands under whatever else waits
	if subject := self.humanSubject(); subject != "" {
		input.frame.needsYouCount += len(self.humansWaiting()) + self.humans.MoreCount
		if waiting == "" {
			waiting = subject
		}
	}
	input.frame.running, input.frame.counts = view.running, ""
	if view.work != nil {
		if view.work.isFooted = true; view.work.latest == nil || view.work.latest.Work == nil {
			input.frame.counts = urHarnessCountsText(view.work.counts, false)
		}
	}
	input.pills = nil
	for _, name := range []string{"Session", "Model", "Harness", "Agents", "Balance"} {
		input.pills = append(input.pills, urHarnessLiveChoice(view.agent.Run, name, name))
	}
	if waiting != "" {
		input.pills = append(input.pills, urHarnessLiveChoice(waiting, "Needs you", "Needs you"))
	}
	if view.running {
		input.pills = append(input.pills, urHarnessLiveChoice(view.agent.Run, "Stop", "Stop"))
	}
	input.frame.threadShown = true
	input.pills = append(input.pills, urHarnessLiveChoice(view.agent.Run, urHarnessThreadsPill, urHarnessThreadsPill))
	if input.focus == urHarnessFocusTakeover && input.activeTakeoverRows() == nil ||
		input.focus == urHarnessFocusPills && urHarnessConsoleChoiceIndex(input.pills, input.selection) < 0 {
		input.prompt()
	}
	if pending != self.pending {
		self.pending = pending
		if pending != "" {
			if self.templates != nil || self.skills != nil {
				self.skills = nil
				self.templates = nil
				self.templateClosed = true
			}
			self.open(ctx, urHarnessConsoleChoiceId{subject: pending, choice: "Needs you"})
		}
	}
}

// A text response has its own blank field, never initialized from the person's prompt.
func (self *urHarnessLiveScreen) answering() bool {
	input := &self.input
	if input.focus == urHarnessFocusTakeover && input.activePill.choice == urHarnessThreadsPill {
		return self.threadPage.actions[input.selection.choice].input
	}
	return input.focus == urHarnessFocusTakeover && input.activePill.choice == "Needs you" &&
		(input.selection.choice == "input" || input.selection.choice == "ack")
}

// Gives every displayed control exactly one owner. A declined dialog never consumes a normal prompt.
func (self *urHarnessLiveScreen) receive(ctx context.Context, event *urHarnessConsoleInputEvent) {
	input := &self.input
	if event == nil || input.lifetime == nil || input.lifetime != event.lifetime || input.lifetime.delivery != event || input.lifetime.closed {
		return
	}
	// A private gesture cannot refresh normal history, answer a question
	// from an agent, or be reinterpreted as a prompt.
	if input.lifetime.private != nil {
		input.apply(event)
		return
	}
	if self.templateClosed && event.key != urHarnessKeyDetach {
		return
	}
	if self.skills != nil {
		if !self.skills.receive(ctx, self.view, event) {
			self.skills = nil
			self.templateClosed = true
			input.prompt()
		}
		return
	}
	if self.templates != nil {
		if !self.templates.receive(ctx, self.view, event) {
			self.templates = nil
			self.templateClosed = true
			input.prompt()
		}
		return
	}
	if self.answering() {
		switch event.key {
		case urHarnessKeyText, urHarnessKeyPaste, urHarnessKeyLeft, urHarnessKeyRight, urHarnessKeyBackspace, urHarnessKeyDelete, urHarnessKeyNewline:
			field := urHarnessConsoleInputView{lifetime: input.lifetime, frame: self.answer}
			field.apply(event)
			if input.lifetime.private != nil {
				self.answer = urHarnessConsoleFrame{}
				input.paintPrivate()
				return
			}
			if len(field.frame.draft) <= max(0, self.settings.draftBytes) {
				self.answer = field.frame
			}
			return
		}
	}
	// Ignore queued keys after leaving the picker until the draft is on screen.
	// In particular a second Enter cannot submit a prompt alongside the pick.
	if self.pickerClosed && event.key != urHarnessKeyDetach {
		return
	}
	if input.frame.picker != nil && input.focus == urHarnessFocusTakeover {
		switch event.key {
		case urHarnessKeyEscape:
			self.pickerClosed = true
		case urHarnessKeyLeft, urHarnessKeyRight, urHarnessKeyUp, urHarnessKeyDown, urHarnessKeyEnter, urHarnessKeyClear, urHarnessKeyDetach:
		default:
			return
		}
	}
	if event.key == urHarnessKeySearch || event.key == urHarnessKeyUp && input.focus == urHarnessFocusPrompt {
		self.readHistory(ctx)
	}
	frame := input.frame
	if input.focus == urHarnessFocusHistory && event.key == urHarnessKeyEnter {
		input.apply(event)
		if i := urHarnessConsoleChoiceIndex(input.history, input.selection); i >= 0 {
			input.frame.draft = ""
			input.frame.draftCursor = 0
			input.frame.insertPaste(input.history[i].text)
			input.prompt()
		}
		return
	}
	intent := input.apply(event)
	if input.activePill.choice == "Model" && (intent.kind == urHarnessIntentOpenPill || intent.kind == urHarnessIntentChoose) {
		if !self.view.person || input.activePill.subject != self.view.agent.Run {
			input.prompt()
			self.pickerClosed = true
			return
		}
		previous := input.frame.picker
		if err := input.pickerIntent(ctx, self.view.cli, self.view.network, self.modelTask, intent); err != nil {
			input.prompt()
			self.pickerClosed = true
			input.frame.hint = err.Error()
		} else if previous != nil && input.focus == urHarnessFocusPrompt {
			self.pickerClosed = true
			self.modelTask = previous.view.Task
			input.frame.hint = "Saved for new " + self.modelTask.Label() + " runs. Use /model to switch this run."
		}
		return
	}
	switch intent.kind {
	case urHarnessIntentPrompt:
		if err := self.submit(ctx, intent.text); err != nil {
			input.frame.hint = err.Error()
		} else {
			// a message taken back is there to edit, and to send again or not
			input.frame.draft, self.returned = self.returned, ""
			input.frame.draftCursor = utf8.RuneCountInString(input.frame.draft)
			input.frame.insertPaste(self.fileDraft)
			self.fileDraft = ""
			self.scrollback = urHarnessConsoleScrollback{}
		}
	case urHarnessIntentOpenPill:
		self.open(ctx, intent.target)
	case urHarnessIntentChoose:
		if err := self.choose(ctx, intent.target); err != nil {
			input.frame.hint = err.Error()
		}
	case urHarnessIntentScroll:
		self.direction = intent.direction
	case urHarnessIntentSearch:
		input.search = urHarnessConsoleSearchResults{query: intent.text}
		for _, row := range input.history {
			if strings.Contains(strings.ToLower(row.text), strings.ToLower(intent.text)) {
				input.search.rows = append(input.search.rows, row)
			}
		}
		input.moveChoice(input.search.rows, 1)
	case urHarnessIntentComplete:
		self.complete(ctx)
	}
	if len(input.frame.draft) > max(0, self.settings.draftBytes) {
		input.frame = frame
		input.frame.hint = "That draft is too long."
	}
}

// Send an explicit prompt or steer. Only the Stop takeover may send abort.
func (self *urHarnessLiveScreen) submit(ctx context.Context, text string) error {
	view := self.view
	line := strings.TrimSpace(text)
	mode := sidecar.HarnessPromptModePrompt
	if handled, returned, err := view.runAct(ctx, view.agent.Agent, line); handled {
		self.returned = returned
		return err
	}
	switch {
	case line == "":
		return nil
	case line == "/skills":
		gallery, err := openUrSkillConsole(ctx, view)
		if err != nil {
			return err
		}
		self.skills = gallery
		return nil
	case strings.HasPrefix(line, "/skills "):
		view.notice("Use /skills to review the featured list.")
		return nil
	case line == "/open":
		return fmt.Errorf("Use /open <path or words>")
	case strings.HasPrefix(line, "/open "):
		// the lines under the command stay the prompt's, for when the person is back from the file
		command, kept, _ := strings.Cut(line, "\n")
		words := strings.TrimSpace(strings.TrimPrefix(command, "/open "))
		if words == "" {
			return fmt.Errorf("Use /open <path or words>")
		}
		self.fileCommand, self.fileDraft = words, kept
		return nil
	case line == "/threads":
		return self.threadOpen(ctx)
	case line == "/templates" || strings.HasPrefix(line, "/templates "):
		gallery, err := openUrTemplateConsole(view, strings.TrimSpace(strings.TrimPrefix(line, "/templates")))
		if err != nil {
			return err
		}
		self.templates = gallery
		return nil
	case line == "/guide":
		guide := urHarnessConsoleFullGuide
		if columns := self.threadPage.columns; 0 < columns {
			guide = urHarnessConsoleGuideDocument(columns)
		}
		_, err := self.transcript.WriteString("\n" + guide)
		return err
	case line == "/help":
		view.notice("/guide · /redact · /threads · /templates · /skills · /model <name> · /follow <text> · /queued · /back [message] · /jobs · /stop <job> · /open <path or words> · /read · ↓ pills · Ctrl-D leave")
		return nil
	case line == "/read":
		return view.markRead(ctx)
	case strings.HasPrefix(line, "/model "):
		return view.switchModel(ctx, view.agent.Agent, strings.TrimSpace(strings.TrimPrefix(line, "/model ")))
	case strings.HasPrefix(line, "/plan "):
		if view.running {
			return fmt.Errorf("Wait for the active turn to finish before asking for a plan.")
		}
	case strings.HasPrefix(line, "/follow "):
		mode = sidecar.HarnessPromptModeFollowUp
		text = strings.TrimSpace(strings.TrimPrefix(line, "/follow "))
	case strings.HasPrefix(line, "/"):
		return fmt.Errorf("Use /help for commands, Stop to stop a turn, or Ctrl-D to leave.")
	case view.running:
		mode = sidecar.HarnessPromptModeSteer
	}
	if view.planFirst && mode == sidecar.HarnessPromptModePrompt && !strings.HasPrefix(line, "/plan ") {
		text = "/plan " + text
	}
	params := &sidecar.HarnessPromptParams{Network: view.network, Agent: view.agent.Agent, Mode: mode, Text: text}
	var reply sidecar.HarnessPromptReply
	err := view.call(ctx, sidecar.HarnessDaemonMethodPrompt, params, &reply)
	if err != nil && mode == sidecar.HarnessPromptModePrompt && strings.Contains(err.Error(), sidecar.ErrHarnessAgentRunning.Error()) {
		params.Mode = sidecar.HarnessPromptModeSteer
		err = view.call(ctx, sidecar.HarnessDaemonMethodPrompt, params, &reply)
	}
	if err == nil {
		self.input.frame.hint = ""
		if params.Mode == sidecar.HarnessPromptModeSteer {
			self.input.frame.hint = "Steer queued"
		}
	}
	return err
}

// History is refreshed on entry and cannot fall back to another member's view or a local file.
func (self *urHarnessLiveScreen) readHistory(ctx context.Context) {
	self.input.history = nil
	if self.input.frame.withholdHistory {
		return
	}
	params := &urHarnessConsoleSessionParams{Network: self.view.network, History: true}
	var reply urHarnessConsoleSession
	if err := self.view.call(ctx, urHarnessConsoleSessionMethod, params, &reply); err != nil {
		self.input.frame.hint = "Prompt history unavailable"
		return
	}
	for index, text := range reply.Prompts {
		self.input.history = append(self.input.history, urHarnessLiveChoice("prompt", strconv.Itoa(index), text))
	}
}

// Complete only a unique local path, registered agent name or command. Never interpret shell syntax.
func (self *urHarnessLiveScreen) complete(ctx context.Context) {
	frame := &self.input.frame
	before := string([]rune(frame.draft)[:frame.draftCursor])
	token := before[strings.LastIndexAny(before, " \t\n")+1:]
	if token == "" {
		return
	}
	var candidates []string
	switch {
	case token == before && strings.HasPrefix(token, "/") && !strings.Contains(token[1:], "/"):
		candidates = []string{"/guide", "/help", "/model ", "/follow ", "/queued", "/back", "/jobs", "/stop ", "/open ", "/read", "/redact", "/threads", "/templates", "/skills"}
	case strings.HasPrefix(token, "@"):
		var list sidecar.AgentList
		if self.view.call(ctx, sidecar.DaemonMethodAgentsList, &sidecar.DaemonAgentsListParams{Network: self.view.network}, &list) != nil {
			return
		}
		for _, agent := range list.Agents {
			if agent.Stub == nil {
				candidates = append(candidates, "@"+agent.Name)
			}
		}
	default:
		dir, _ := filepath.Split(token)
		entries, err := os.ReadDir(filepath.Clean(dir))
		if err != nil {
			return
		}
		for _, entry := range entries {
			candidate := dir + entry.Name()
			if entry.IsDir() {
				candidate += string(os.PathSeparator)
			}
			candidates = append(candidates, candidate)
		}
	}
	var matches []string
	for _, candidate := range candidates {
		if strings.HasPrefix(candidate, token) {
			matches = append(matches, candidate)
		}
	}
	if len(matches) == 1 {
		frame.insertPaste(strings.TrimPrefix(matches[0], token))
	} else {
		frame.hint = fmt.Sprintf("%d completions", len(matches))
	}
}

// Paint a bounded transcript or just the selected slice of an open takeover.
func (self *urHarnessLiveScreen) layout(size urHarnessConsoleSize) urHarnessConsoleLayout {
	self.templateClosed = false
	if self.skills != nil {
		return self.skills.layout(size)
	}
	if self.templates != nil {
		return self.templates.layout(size)
	}
	input := &self.input
	frame := input.frame
	if self.threadPage.columns != 0 && self.threadPage.columns != size.columns && input.activePill.choice == urHarnessThreadsPill {
		input.prompt()
		self.threadPage.actions = nil
		input.frame.hint = "The terminal width changed. Open /threads again."
		frame = input.frame
	}
	self.threadPage.columns = size.columns
	direction := self.direction
	self.direction = 0
	if self.transcript != nil && self.transcript.applyRedactions(frame) {
		self.scrollback = urHarnessConsoleScrollback{}
		direction = 0
	}
	if frame.privateText != "" {
		return frame.layoutPrivate(size)
	}
	self.pickerClosed = false
	if input.focus == urHarnessFocusTakeover && input.activePill.choice == "Model" && frame.picker != nil && len(input.activeTakeoverRows()) > 0 {
		return input.pickerLayout(size)
	}
	var rows []urHarnessConsoleChoice
	var title string
	switch input.focus {
	case urHarnessFocusPills:
		frame.focusedPill = input.selection.choice
	case urHarnessFocusTakeover:
		if self.answering() {
			frame.draft = self.answer.draft
			frame.draftCursor = self.answer.draftCursor
			frame.hint = "Enter answer · Esc leave unanswered"
		} else {
			frame.focusedPill = input.activePill.choice
		}
		rows = input.activeTakeoverRows()
		title = self.title
	case urHarnessFocusHistory:
		rows = input.history
		title = "Prompt history"
	case urHarnessFocusSearch:
		rows = input.search.rows
		title = "Search prompts · " + input.query
	case urHarnessFocusEditor:
		frame.hint = "Editing prompt · Alt-Enter new line · Esc prompt"
		return frame.layout(size, "")
	}
	if title == "" {
		guide := urHarnessConsoleShortGuide
		if !self.shortGuide {
			guide = urHarnessConsoleGuideDocument(size.columns)
		}
		return frame.layoutViewport(size, guide+string(self.transcript.data), &self.scrollback, direction)
	}
	layout := frame.layoutRegions(size)
	if layout.transcriptRows == 0 {
		return layout
	}
	title = sidecar.HarnessSanitizeLine(title)
	heading := []string{urHarnessConsoleClip(title, size.columns)}
	if input.activePill.choice == "Needs you" {
		// a person reads the whole question they answer where it fits above its choices; a region of two rows or more
		// always shows the choice they are on
		heading = urHarnessConsoleWrap(title, size.columns)
		heading = heading[:min(len(heading), max(1, layout.transcriptRows-max(1, len(rows))))]
	}
	copy(layout.rows, heading)
	selected := urHarnessConsoleChoiceIndex(rows, input.selection)
	first := max(0, selected-(layout.transcriptRows-len(heading))+1)
	for i := first; i < len(rows) && i-first+len(heading) < layout.transcriptRows; i++ {
		marker := "  "
		if i == selected {
			marker = "› "
		}
		at := i - first + len(heading)
		layout.rows[at] = urHarnessConsoleClip(marker+sidecar.HarnessSanitizeLine(rows[i].text), size.columns)
		if input.activePill.choice == urHarnessThreadsPill {
			row := self.threadPage.actions[rows[i].id.choice].row
			if row != nil && row.Amber {
				if layout.amberAges == nil {
					layout.amberAges = map[int]string{}
				}
				layout.amberAges[at] = urHarnessThreadAge(row)
			}
		}
	}
	return layout
}
