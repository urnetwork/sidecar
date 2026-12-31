//go:build !ios_extension && !sidecar_http

// A new repository that an agent asked for (harness_tool_repository.go) and that its person hasn't answered, at the end of
// the run. The request stays open, and nothing is made. So that nobody takes the work for done, the agent's last message
// says it in its first line: the answer to the request asks for that, and the one look before a run ends names each that the
// message says nothing of (harness_run_end.go). What is still not said after it stands in the final check, for the person.
//
// One that the person's words want and that the run missed without asking for it is told there as well: one line for all that
// was to go into it, with the call that asks for it, or for an agent without that call what its person runs. That isn't a
// call that failed: a model that read so ended with "no such repository can be made".

package sidecar

import (
	"cmp"
	"context"
	"slices"
	"strconv"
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

// Whether the message says so in any of its lines.
func harnessSaysWaitingAnywhere(message string, name string) bool {
	return slices.ContainsFunc(strings.Split(message, "\n"), func(line string) bool { return harnessSaysWaiting(line, name) })
}

// The repositories that wait for the agent's person and that message doesn't say so of.
func (self *harnessAgent) repositoriesUnsaid(message string) []string {
	return slices.DeleteFunc(self.harness.parked.repositoriesWaiting(self.id), func(name string) bool { return harnessSaysWaiting(message, name) })
}

// What the look before the run's end tells the agent of them, a line for each.
func (self *harnessAgent) repositoriesUnsaidFacts(message string) []*harnessEndFact {
	facts := []*harnessEndFact{}
	for _, name := range self.repositoriesUnsaid(message) {
		facts = append(facts, &harnessEndFact{isWaiting: true, isSaid: harnessSaysWaitingAnywhere(message, name),
			text: "the repository " + name + " isn't made: your person was asked for it, and the request is kept. Begin your last message with: " + repositoryWaitsLine(name)})
	}
	return facts
}

// What that look tells of the repositories that changes missed, a line for each repository.
func (self *harnessAgent) absentRepositoryFacts(ctx context.Context, look *harnessOpenLook, changes []*harnessOpenChange, message string) []*harnessEndFact {
	type missing struct {
		name string
		// The files that were to move there, and those that were to be made in it.
		moved, made []string
	}
	repositories, facts := []*missing{}, []*harnessEndFact{}
	for _, change := range changes {
		name := harnessNoRepositoryOf(change.why)
		at := slices.IndexFunc(repositories, func(one *missing) bool { return one.name == name })
		if at < 0 {
			at, repositories = len(repositories), append(repositories, &missing{name: name})
		}
		if !self.run.plainName(change.file) {
			continue
		}
		if one := repositories[at]; change.until == harnessOpenUntilGone {
			one.moved = append(one.moved, change.file)
		} else if change.file != evsPlaceRoot+"/"+name {
			one.made = append(one.made, change.file)
		}
	}
	if len(repositories) == 0 {
		return facts
	}
	settings, waiting, repos := DefaultHarnessNoteSettings(), self.harness.parked.repositoriesWaiting(self.id), look.repos()
	for _, one := range repositories {
		if slices.Contains(waiting, one.name) || !harnessPlainName(one.name) || self.run.checkedText(one.name) != one.name {
			// repositoriesUnsaidFacts has the first
			continue
		}
		left := ""
		switch {
		case len(one.moved) == 1:
			left = harnessNoteNames(one.moved, settings) + " is where it was"
		case len(one.moved) != 0:
			left = harnessNoteNames(one.moved, settings) + " are where they were"
		case len(one.made) == 1:
			left = harnessNoteNames(one.made, settings) + " isn't there"
		case len(one.made) != 0:
			left = harnessNoteNames(one.made, settings) + " aren't there"
		}
		near, isAsked := harnessRepositoryAsked(look.asked, one.name, repos)
		if len(near) != 0 || len(repos) != 0 && !isAsked {
			if left != "" {
				left += ": " + "there is no repository " + strconv.Quote(one.name)
				if len(near) != 0 {
					left += ", but " + harnessNoteNames(near, settings)
				}
				facts = append(facts, &harnessEndFact{text: left, isWeighed: len(near) == 0})
			}
			continue
		}
		text, call := "the repository "+one.name+" isn't made", repoCreateText(one.name, false)
		if left != "" {
			text += ", so " + left
		}
		if self.repoMaker(ctx) == RepoMakerAsked {
			facts = append(facts, &harnessEndFact{text: text + ". Only your person makes one, and this asks them for it", call: call})
			continue
		}
		facts = append(facts, &harnessEndFact{text: text + ". They make it with", call: call, isWaiting: true,
			isSaid: strings.Contains(message, call) || harnessSaysWaitingAnywhere(message, one.name)})
	}
	return facts
}

// The whole names of the repositories that the call may read.
func (self *harnessOpenLook) repos() []string {
	repos := []string{}
	if self.look == nil {
		return repos
	}
	repoIds, _ := self.look.repos(self.places)
	for _, repoId := range repoIds {
		repos = append(repos, self.places.Path(repoId, ""))
	}
	return repos
}

// The final check with them, for the person.
func (self *harnessAgent) withWaiting(checks harnessOutcome, message string) harnessOutcome {
	for _, name := range self.repositoriesUnsaid(message) {
		checks = checks.noting("The repository " + name + " isn't made: it waits for a yes")
	}
	return checks
}
