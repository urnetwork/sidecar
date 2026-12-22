//go:build !ios_extension && !sidecar_http

// The mentor's check of the asks a run marked answered (DESIGN-COMPUTE §36.6's checked, §31.10): a mark is the agent's
// claim, so the delivery consult names each ask the result doesn't answer, on a line of its own, and that ask counts as
// unanswered again: the end check files it unless the run then answers it somewhere else.

package sidecar

import (
	"slices"
	"strings"
)

// The start of the line on which the mentor names one ask the result doesn't answer.
const harnessMentorUnansweredPrefix = "UNANSWERED: "

// An ask's words apart from case and spacing, by which its marks are matched.
func harnessAskKey(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(text), " "))
}

// What the delivery consult asks of the marks, empty where the run marked no ask.
func (self *harnessAgent) asksCheckedAsk() string {
	if !slices.ContainsFunc(self.threadCheck.asks, func(ask AgentWorkAsk) bool { return ask.Answered != "" }) {
		return ""
	}
	return " For each ask marked answered that the result does not answer, write a line " + strings.TrimSpace(harnessMentorUnansweredPrefix) +
		" and the ask in its own words."
}

// The asks the mentor's advice names as unanswered.
func harnessMentorUnanswered(advice string) []string {
	named := []string{}
	for _, line := range strings.Split(advice, "\n") {
		if ask, ok := strings.CutPrefix(strings.TrimSpace(line), harnessMentorUnansweredPrefix); ok && strings.TrimSpace(ask) != "" {
			named = append(named, strings.Trim(strings.TrimSpace(ask), "\"“”"))
		}
	}
	return named
}

// Lets the delivery consult read the result where its one consult came before a mark did, as at a first pass, which is
// delivered before the last message a mark may name. The run's cap still holds.
func (self *harnessAgent) reviewNewMarks() {
	if !slices.ContainsFunc(self.threadCheck.asks, func(ask AgentWorkAsk) bool {
		return ask.Answered != "" && self.threadCheck.checked[harnessAskKey(ask.Text)] != ask.Answered
	}) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mentor.changed = true
}

// Keeps the marks that stood once the mentor read the result, so it reads each of them once.
func (self *harnessThreadCheck) marksChecked() {
	self.checked = map[string]string{}
	for _, ask := range self.asks {
		if ask.Answered != "" {
			self.checked[harnessAskKey(ask.Text)] = ask.Answered
		}
	}
}

// Takes back the marks of the named asks. Where the result stands, the same mark again is no new answer, so it stays
// refuted; where the run goes on to repair it, the agent may mark the ask anew. A name that matches no marked ask
// changes nothing.
func (self *harnessThreadCheck) refuteAsks(named []string, stands bool) {
	for _, text := range named {
		key := harnessAskKey(text)
		for at := range self.asks {
			ask := &self.asks[at]
			if ask.Answered == "" || harnessAskKey(ask.Text) != key {
				continue
			}
			if stands {
				if self.refuted == nil {
					self.refuted = map[string]string{}
				}
				self.refuted[key] = ask.Answered
			}
			ask.Answered = ""
		}
	}
}

// Each request of the person's with the mark the run's last plan gave it, in the plan card's words. A mark is the
// agent's claim: it closes no thread.
func harnessAskLines(asks []AgentWorkAsk) []string {
	lines := []string{}
	for _, ask := range asks {
		if ask.Answered == "" {
			lines = append(lines, "Open request · "+HarnessSanitizeLine(ask.Text))
		} else {
			lines = append(lines, "Claimed answer · "+HarnessSanitizeLine(ask.Text)+" · "+HarnessSanitizeLine(ask.Answered))
		}
	}
	return lines
}
