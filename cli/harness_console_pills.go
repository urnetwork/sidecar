// The console uses the same daemon views and person-only question answers as the line commands.
package main

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Read a fresh view on every open. Do not retain choices across a failed refresh.
func (self *urHarnessLiveScreen) open(ctx context.Context, pill urHarnessConsoleChoiceId) {
	input := &self.input
	input.frame.picker = nil
	if pill.choice == urHarnessThreadsPill {
		if err := self.threadOpen(ctx); err != nil {
			input.frame.hint = err.Error()
		}
		return
	}
	input.focus = urHarnessFocusTakeover
	input.activePill = pill
	self.title = pill.choice
	self.answer = urHarnessConsoleFrame{}
	rows, err := self.rows(ctx, pill)
	if err != nil || len(rows) == 0 {
		message := "No entries"
		if err != nil {
			message = err.Error()
		}
		row := urHarnessLiveChoice(pill.subject, "empty", message)
		row.disabled = true
		rows = []urHarnessConsoleChoice{row}
	}
	initial := rows[0].id
	if strings.HasPrefix(pill.subject, urHarnessApprovalSubject) {
		// the action's own lines stand above its answers
		if index := slices.IndexFunc(rows, func(row urHarnessConsoleChoice) bool { return !row.disabled }); 0 <= index {
			initial = rows[index].id
		}
	}
	input.takeover = urHarnessConsoleTakeover{pill: pill, rows: rows, initial: initial}
	input.selection = input.takeover.initial
}

// Fetch live views over the authenticated control socket. A label cannot grant a row an action.
func (self *urHarnessLiveScreen) rows(ctx context.Context, pill urHarnessConsoleChoiceId) ([]urHarnessConsoleChoice, error) {
	view := self.view
	var rows []urHarnessConsoleChoice
	add := func(key, text string, enabled bool) {
		row := urHarnessLiveChoice(pill.subject, key, text)
		row.disabled = !enabled
		rows = append(rows, row)
	}
	switch pill.choice {
	case "Session":
		var sizes sidecar.SessionSizes
		if err := view.call(ctx, sidecar.HarnessDaemonMethodRuns, &sidecar.HarnessRunsParams{Network: view.network}, &sizes); err != nil {
			return nil, err
		}
		for _, run := range sizes.Runs {
			text := fmt.Sprintf("%s · %s · %s", run.AgentLabel, run.Model, run.RunId)
			if run.Open && run.AgentId != nil {
				add(run.AgentId.String(), text, run.RunId.String() != view.agent.Run)
			} else {
				add(run.RunId.String(), text+" · closed", false)
			}
		}
	case "Harness":
		add("active", fmt.Sprintf("%s · %s · run %s", view.agent.Name, view.agent.Model, view.agent.Run), false)
		add("enclave", "Open an enclave with ur harness --enclave <name>", false)
	case "Agents":
		var list sidecar.AgentList
		if err := view.call(ctx, sidecar.DaemonMethodAgentsList, &sidecar.DaemonAgentsListParams{Network: view.network}, &list); err != nil {
			return nil, err
		}
		for i, agent := range list.Agents {
			add(strconv.Itoa(i), strings.Join(urAgentsLsLines(agent), " · "), false)
		}
	case "Balance":
		var balance sidecar.ComputeBalance
		if err := view.call(ctx, sidecar.DaemonMethodComputeBalance, &sidecar.DaemonComputeParams{Network: view.network}, &balance); err != nil {
			return nil, err
		}
		add("balance", "Balance "+sidecar.ComputeMoneyText(balance.BalanceNanoUsd), false)
		add("available", "Available "+sidecar.ComputeMoneyText(balance.AvailableNanoUsd), false)
		add("held", "Held "+sidecar.ComputeMoneyText(balance.HeldNanoUsd), false)
	case "Needs you":
		if request := view.questions.request; request != nil {
			question := request.Questions[len(view.questions.answers)]
			self.title = question.Header + " · " + question.Question
			for _, i := range question.ListedOptions() {
				add(strconv.Itoa(i+1), question.ListedLabel(i)+" · "+question.Options[i].Description, true)
			}
			self.humanRows(add)
			return rows, nil
		}
		if approval := view.approval(pill.subject); approval != nil {
			self.approvalRows(ctx, approval, add)
			self.humanRows(add)
			return rows, nil
		}
		dialog := view.renderer.Dialog()
		if dialog == nil {
			if provider, subject := self.overrunPending(); provider != nil && subject == pill.subject {
				rows = self.overrunRows(pill, provider)
			} else if pill.subject == self.humanSubject() {
				self.title = "Private input goes to its call alone, never to an agent"
			}
			self.humanRows(add)
			return rows, nil
		}
		self.title = strings.TrimSpace(dialog.Title + " " + dialog.Message)
		if self.title == "" {
			self.title = "Needs you"
		}
		switch dialog.Method {
		case sidecar.HarnessUiSelect:
			for i, text := range dialog.Options {
				add(strconv.Itoa(i+1), text, true)
			}
		case sidecar.HarnessUiConfirm:
			add("no", "No", true)
			add("yes", "Yes", true)
		case sidecar.HarnessUiInput:
			add("input", "Enter your answer below · "+dialog.Placeholder, true)
		case sidecar.HarnessUiDisclosure:
			self.title = "Disclosure " + dialog.DisclosureId
			add(sidecar.HarnessUiDisclosureDecline, sidecar.HarnessUiDisclosureDecline, true)
			// The disclosure text must be reviewed in the session. Never turn a highlighted row into an acknowledgment.
			add("ack", "Read the disclosure in the session. Type "+sidecar.HarnessDisclosureAcknowledgment+" here after reading it.", true)
		default:
			add("device", "Approve in the app on this device", false)
		}
		self.humanRows(add)
	case "Stop":
		if view.running {
			add("abort", "Stop the turn and its agents · "+view.agent.Name, true)
		}
	}
	return rows, nil
}

// Recheck the active identity immediately before acting. Esc and Ctrl-D never enter this path.
func (self *urHarnessLiveScreen) choose(ctx context.Context, target urHarnessConsoleChoiceId) error {
	view := self.view
	input := &self.input
	pill := input.activePill
	if target.subject != pill.subject {
		return nil
	}
	if pill.choice == urHarnessThreadsPill {
		return self.threadChoose(ctx, target.choice)
	}
	input.prompt()
	switch pill.choice {
	case "Session":
		self.nextAgent = target.choice
	case "Stop":
		if view.running && target.subject == view.agent.Run && target.choice == "abort" {
			return view.call(ctx, sidecar.HarnessDaemonMethodPrompt, &sidecar.HarnessPromptParams{Network: view.network, Agent: view.agent.Agent, Mode: sidecar.HarnessPromptModeAbort}, &sidecar.HarnessPromptReply{})
		}
	case "Needs you":
		if strings.HasPrefix(target.choice, urHarnessHumanRow) {
			return self.humanOpen(ctx, target.choice)
		}
		if strings.HasPrefix(target.subject, urHarnessApprovalSubject) {
			return self.decideApproval(ctx, target)
		}
		if strings.HasPrefix(target.subject, urHarnessOverrunSubject) {
			return self.overrunChoose(ctx, pill, target.choice)
		}
		if self.pending != target.subject {
			return nil
		}
		if request := view.questions.request; request != nil {
			_, err := view.answerQuestionLine(ctx, urHarnessInputLine{text: target.choice, question: request.Id})
			self.refreshPills(ctx)
			return err
		}
		dialog := view.renderer.Dialog()
		if dialog == nil || target.subject != "dialog:"+dialog.Id {
			return nil
		}
		answer := target.choice
		if dialog.Method == sidecar.HarnessUiInput || target.choice == "ack" {
			answer = self.answer.draft
			if target.choice == "ack" && answer != sidecar.HarnessDisclosureAcknowledgment {
				return fmt.Errorf("Read the disclosure and type the acknowledgment first.")
			}
		}
		_, err := view.line(ctx, urHarnessInputLine{text: answer}, &sidecar.HarnessCloseReply{})
		self.refreshPills(ctx)
		return err
	}
	return nil
}
