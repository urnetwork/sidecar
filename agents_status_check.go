//go:build !ios_extension && !sidecar_http

// How a run last ended, as its agent's card and its program's page show it (§31.7, DESIGN-UI.md T29): the same check its
// agent_end carries, in the same words, for a person who did not watch the run.
package sidecar

import "strings"

// What a run's own check found.
type AgentStatusCheck struct {
	// passed, failed or none.
	Result string `json:"result"`
	// What was checked, what failed, or why nothing was checked: one line, never a command's output.
	Detail string `json:"detail,omitempty"`
}

// The check as a person reads it, one line.
func (self *AgentStatusCheck) Text() string {
	return HarnessCheckText(self.Result, self.Detail)
}

// Whether the check found anything a list of agents has room for: a result that passed or failed.
func (self *AgentStatusCheck) Told() bool {
	return self != nil && self.Result != "none"
}

// Whether the result is one a check can have and the detail fits settings' bound.
func (self *AgentStatusCheck) valid(settings *SkillSettings) bool {
	switch self.Result {
	case "passed", "failed", "none":
		return checkAgentStatusText(self.Detail, "check", settings.StatusCheckCharCount) == nil
	}
	return false
}

// A run's check in the words every view shows: "Checked: tests pass", "Check failed: ..." or "Not checked: ...".
func HarnessCheckText(result string, detail string) string {
	label := "Not checked"
	switch result {
	case "passed":
		label = "Checked"
	case "failed":
		label = "Check failed"
	}
	if detail != "" {
		label += ": " + HarnessSanitizeLine(detail)
	}
	return label
}

// The check of the agent's last ended prompt in runId, nil while a prompt runs or before the first ended.
func (self *harnessAgent) statusCheck(runId Id, settings *SkillSettings) *AgentStatusCheck {
	run := self.Run()
	if run == nil || runId == (Id{}) || run.Id() != runId {
		return nil
	}
	outcome := func() harnessOutcome {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.lastCheck
	}()
	if outcome.status == "" {
		return nil
	}
	// the lines after the first are evidence, such as the tests' output, which stays with the run
	detail, _, _ := strings.Cut(outcome.detail, "\n")
	return &AgentStatusCheck{Result: outcome.status, Detail: AgentStatusText(detail, settings.StatusCheckCharCount)}
}
