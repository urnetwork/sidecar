//go:build !ios_extension && !sidecar_http

// A new repository that an agent asked for (harness_tool_repository.go) and that its person hasn't answered, at the end of
// the run. The request stays open, and nothing is made. So that nobody takes the work for done, the agent's last message
// says it in its first line: the answer to the request asks for that, and the one look before a run ends names each that the
// message says nothing of (harness_run_end.go). What is still not said after it stands in the final check, for the person.

package sidecar

import (
	"cmp"
	"slices"
	"strings"
)

// What an agent hears of a request that waits: that nothing is made, what to do now, and how to end.
func repositoryWaitsText(name string) string {
	return "Nothing is made yet: your person was asked for a repository " + name + ", and their yes makes it. " +
		"The request is kept, so do all the rest of the work now, everything that doesn't need " + name + ". You hear when they answer. " +
		"If that work is done before they do, begin your last message with: " + repositoryWaitsLine(name)
}

// The first line of a last message while a repository waits for its person.
func repositoryWaitsLine(name string) string {
	return "Not made yet: the repository " + name + " waits for your yes"
}

// The names of the repositories that agent asked for and its person hasn't answered, in the order of the requests.
func (self *harnessParkedCalls) repositoriesWaiting(agentId Id) []string {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	waiting := []*harnessParkedCall{}
	for _, entry := range self.agents[agentId] {
		if entry.view.Outcome == "" && !entry.executing && entry.action != nil && SidecarActionKind(entry.action.Action.GetKind()) == SidecarActionRepositoryCreate {
			waiting = append(waiting, entry)
		}
	}
	slices.SortFunc(waiting, func(a *harnessParkedCall, b *harnessParkedCall) int {
		return cmp.Or(a.view.ParkedAt.Compare(b.view.ParkedAt), a.view.Id.Cmp(b.view.Id))
	})
	names := []string{}
	for _, entry := range waiting {
		if create, err := parseRepositoryCreate(entry.action.Action.GetDeviceAction()); err == nil && !slices.Contains(names, create.Name) {
			names = append(names, create.Name)
		}
	}
	return names
}

// What a line says of something that isn't there yet. A message in another language gets one turn more than it needs.
var harnessWaitsWords = []string{"wait", "not made", "n't made", "not created", "n't created", "not yet", "n't there", "approv", "your yes", "you say yes", "pending"}

// Whether the message says in its first line that the repository waits.
func harnessSaysWaiting(message string, name string) bool {
	line, _, _ := strings.Cut(strings.TrimSpace(message), "\n")
	line = strings.ToLower(line)
	return strings.Contains(line, strings.ToLower(name)) && slices.ContainsFunc(harnessWaitsWords, func(word string) bool { return strings.Contains(line, word) })
}

// The repositories that wait for the agent's person and that message doesn't say so of.
func (self *harnessAgent) repositoriesUnsaid(message string) []string {
	return slices.DeleteFunc(self.harness.parked.repositoriesWaiting(self.id), func(name string) bool { return harnessSaysWaiting(message, name) })
}

// What the look before the run's end tells the agent of them, a line for each.
func (self *harnessAgent) repositoriesUnsaidFacts(message string) []string {
	facts := []string{}
	for _, name := range self.repositoriesUnsaid(message) {
		facts = append(facts, "the repository "+name+" isn't made: your person was asked for it, and the request is kept. Begin your last message with: "+repositoryWaitsLine(name))
	}
	return facts
}

// The final check with them, for the person.
func (self *harnessAgent) withWaiting(checks harnessOutcome, message string) harnessOutcome {
	for _, name := range self.repositoriesUnsaid(message) {
		checks = checks.noting("The repository " + name + " isn't made: it waits for a yes")
	}
	return checks
}
