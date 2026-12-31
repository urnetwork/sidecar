//go:build !ios_extension && !sidecar_http

// What is said where something is to be made in a repository that isn't there (DESIGN-COMPUTE §31.5): by a script, by git
// and by the file tools, all from here.
//
//	RepoAbsentText   why it failed, in the command's own line, the same for everybody: which repository is missing, and
//	                 which ones there are, the nearest name first
//	RepoAbsentNote   what the caller can do about it, said once beside the output. That is one of three things, by who calls
//	                 (RepoMaker): a person makes one, an agent asks its person for one, and an agent that has no command
//	                 for it goes on and says so in its last message
//
// What else a person alone does is said in the same way (harnessPersonAlone).

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Who can make the repository that a caller misses.
type RepoMaker string

const (
	// The caller, a person at their own terminal.
	RepoMakerSelf RepoMaker = ""
	// The caller's person, whom ur repo create asks (harness_tool_repository.go).
	RepoMakerAsked RepoMaker = "asked"
	// The caller's person, by their own doing.
	RepoMakerPerson RepoMaker = "person"
	// Nobody is told here: who runs the script says it after it, with what else the script did (harness_absent.go).
	RepoMakerTold RepoMaker = "told"
)

// The most repositories that a line names.
const repoAbsentNameCount = 6

// Why nothing can be made in a repository called name, which isn't there: `there is no repository "attic". There is one:
// boat`. repos is what the ones there are called.
func RepoAbsentText(name string, repos []string) string {
	text := "there is no repository " + strconv.Quote(name)
	nearest := harnessNearestNames(name, repos)
	ordered := slices.Clone(nearest)
	for _, repo := range repos {
		if !slices.Contains(nearest, repo) {
			ordered = append(ordered, repo)
		}
	}
	count := len(ordered)
	if count == 0 {
		return text
	}
	for i, repo := range ordered {
		ordered[i] = harnessShownName(repo)
	}
	listed := strings.Join(ordered[:min(count, repoAbsentNameCount)], ", ")
	switch {
	case count == 1:
		text += ". There is one: " + listed
	case count <= repoAbsentNameCount:
		text += ". There are " + strconv.Itoa(count) + ": " + listed
	default:
		text += ". There are " + strconv.Itoa(count) + ", " + listed + " among them"
	}
	return HarnessSanitizeLine(text)
}

// The command that makes a repository called name, "" for any, or asks for it.
func repoCreateText(name string, git bool) string {
	if name == "" {
		return "ur repo create and its name"
	}
	return HarnessSanitizeLine((&RepositoryCreate{Name: name, Git: git}).command())
}

// What maker's caller can do about a repository that isn't there, one for Git where git misses it.
func RepoAbsentNote(name string, maker RepoMaker, git bool) string {
	command := repoCreateText(name, git)
	switch maker {
	case RepoMakerTold:
		return ""
	case RepoMakerSelf:
		return command + " makes it"
	case RepoMakerAsked:
		return "Your person makes a new repository, and " + command + " asks them for it. The request is kept, so do all the rest of what they asked now: you hear when they answer"
	}
	return "A new repository is made by your person alone. Do all the rest of what they asked now. Then ask them in your last message to run: " + command
}

// Who makes a repository for this agent, by the commands that it can give.
func (self *harnessAgent) repoMaker(ctx context.Context) RepoMaker {
	if _, _, asks := self.commandTool(ctx, harnessUrCommand{tool: HarnessToolRepoCreate}); !asks {
		return RepoMakerPerson
	}
	if self.servesUr() {
		return RepoMakerAsked
	}
	self.stateLock.Lock()
	tools := self.toolSet
	self.stateLock.Unlock()
	if tools == nil {
		return RepoMakerPerson
	}
	if _, _, scripts := tools.tool(HarnessToolUrBash); !scripts {
		return RepoMakerPerson
	}
	return RepoMakerAsked
}

// A refusal of a call that was to make something in a repository that isn't there: what was not done, why, and what to do.
func repoAbsentRefusal(refusal error, undone string, name string, repos []string, note string) error {
	return refusalSaying(refusal, "nothing was "+undone+": "+RepoAbsentText(name, repos)+". "+note)
}

// The refusal of a command that is the person's alone.
func harnessPersonAlone(command string) error {
	return errors.New("nothing was done: only your person runs ur " + command + ". If it is needed, ask them to in your last message")
}
