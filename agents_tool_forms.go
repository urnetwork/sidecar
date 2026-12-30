//go:build !ios_extension && !sidecar_http

// The agents' tools take and answer repositories, files and ids as every tool does (DESIGN-COMPUTE §31.5; CO-253). A card, a
// message and what the apps read of them keep their 32 digits, so the answers are changed here and not where they are made.

package sidecar

import (
	"context"
	"errors"
)

// The places of the tools' network; those of a network with no names where none is set.
func (self *AgentsTools) places(ctx context.Context) *EvsPlaces {
	if self.args.Places == nil {
		return NewEvsPlaces(&EvsPlacesArgs{})
	}
	return self.args.Places(ctx)
}

// The zone that the answers' times are in, nil for an app's or a terminal's, which take UTC.
func (self *AgentsTools) zone() *TimeZone {
	if self.args.Zone == nil {
		return nil
	}
	return self.args.Zone()
}

// The answer as a model reads it. Without places it is an app's or a terminal's, which stays.
func (self *AgentsTools) shown(ctx context.Context, answer *AgentsToolAnswer) *AgentsToolAnswer {
	if self.args.Places == nil {
		return answer
	}
	places, zone := self.args.Places(ctx), self.zone()
	repo := func(text string) string {
		repoId, err := ParseId(text)
		if err != nil {
			return text
		}
		return places.Repo(repoId)
	}
	entry := func(entry *AgentListEntry) *AgentListEntry {
		if entry == nil {
			return nil
		}
		shown := *entry
		shown.AgentRepo, shown.Run = repo(entry.AgentRepo), ToolIdTextOf(entry.Run)
		for _, text := range []*string{&shown.Started, &shown.Retired, &shown.Updated, &shown.Deadline} {
			*text = zone.TextOf(*text)
		}
		return &shown
	}
	shown := *answer
	switch data := answer.Data.(type) {
	case *AgentRegisterToolResult:
		held := *data
		held.AgentRepo, held.AgentsRepo = repo(data.AgentRepo), repo(data.AgentsRepo)
		shown.Data = &held
	case *AgentSendToolResult:
		held := *data
		held.Id, held.Thread, held.Repo = ToolIdTextOf(data.Id), ToolIdTextOf(data.Thread), repo(data.Repo)
		shown.Data = &held
	case *AgentInboxResult:
		held := *data
		held.Messages = []*AgentInboxMessage{}
		for _, message := range data.Messages {
			inbox := *message
			inbox.Id, inbox.Thread, inbox.Repo, inbox.Refs = ToolIdTextOf(message.Id), ToolIdTextOf(message.Thread), repo(message.Repo), nil
			inbox.Created = zone.TextOf(message.Created)
			for _, ref := range message.Refs {
				written := &AgentToolRef{Repo: repo(ref.Repo), Path: ref.Path, Version: ref.Version}
				if repoId, err := ParseId(ref.Repo); err == nil {
					written.Path = places.Path(repoId, ref.Path)
				}
				inbox.Refs = append(inbox.Refs, written)
			}
			held.Messages = append(held.Messages, &inbox)
		}
		shown.Data = &held
	case *AgentList:
		held := *data
		held.Agents = []*AgentListEntry{}
		for _, agent := range data.Agents {
			held.Agents = append(held.Agents, entry(agent))
		}
		shown.Data = &held
	case *AgentFindResult:
		held := *data
		held.Matches = []*AgentFindMatch{}
		for _, match := range data.Matches {
			found := *match
			found.Agent = entry(match.Agent)
			held.Matches = append(held.Matches, &found)
		}
		if data.Team != nil {
			team := *data.Team
			team.Matches = []*AgentFindTeamMatch{}
			for _, match := range data.Team.Matches {
				found := *match
				found.Member, found.Device, found.AgentId, found.Runs = ToolIdTextOf(match.Member), ToolIdTextOf(match.Device), ToolIdTextOf(match.AgentId), []*SearchToolRun{}
				for _, run := range match.Runs {
					ran := *run
					ran.RunId = ToolIdTextOf(run.RunId)
					ran.Started, ran.LastActivity, ran.Ended = zone.TextOf(run.Started), zone.TextOf(run.LastActivity), zone.TextOf(run.Ended)
					found.Runs = append(found.Runs, &ran)
				}
				team.Matches = append(team.Matches, &found)
			}
			held.Team = &team
		}
		shown.Data = &held
	}
	return &shown
}

// The thread that a call names by its whole id. One that a message goes to takes no start of an id.
func agentToolThread(text string) (AgentThreadId, error) {
	id, err := ParseToolId(text)
	if err != nil {
		return AgentThreadId{}, refusalSaying(ErrAgentToolArguments, agentToolTakesThread)
	}
	return AgentThreadId(id), nil
}

// The thread to read that a call names, by the start of its id too, where one thread of the agent's messages has it.
func (self *AgentsTools) threadRead(ctx context.Context, client *AgentsClient, name AgentName, text string) (AgentThreadId, error) {
	thread, err := agentToolThread(text)
	if _, isStart := repoIdStart(text); err == nil || !isStart {
		return thread, err
	}
	messages, listErr := self.inboxMessages(ctx, client, name, false)
	if listErr != nil {
		return AgentThreadId{}, err
	}
	known := []Id{}
	for _, message := range messages {
		known = append(known, Id(message.Message.Thread))
	}
	id, err := ParseToolIdStart(text, known)
	if errors.Is(err, ErrToolIdShared) {
		return AgentThreadId{}, refusalNaming(ErrAgentToolArguments, err, "thread", agentToolTakesThread)
	} else if err != nil {
		return AgentThreadId{}, refusalSaying(ErrAgentToolArguments, agentToolTakesThread)
	}
	return AgentThreadId(id), nil
}

// Where a model that looks for the person's mail in its own inbox finds it, by the tool and by the command that ur_bash has.
const agentToolPersonsMail = ". For your person's mail, use mail_list or ur mail list"

// What refs takes.
const agentToolTakesRefs = "refs is a list of files, each with repo and path, and with version for an older one"

// A ref list as the client takes it.
func agentToolRefs(refs []*AgentToolRef, places *EvsPlaces) ([]*AgentMessageRef, error) {
	parsed := []*AgentMessageRef{}
	for _, ref := range refs {
		if ref == nil {
			return nil, refusalSaying(ErrAgentToolArguments, agentToolTakesRefs)
		}
		place, err := places.Place(ref.Repo, ref.Path)
		switch {
		case err != nil:
			return nil, refusalNaming(ErrAgentToolArguments, err, "refs", agentToolTakesRefs)
		case place.RepoId == (Id{}):
			return nil, refusalNaming(ErrAgentToolArguments, places.Explained(ErrEvsPlaceRepo, ref.Repo, ref.Path), "refs", agentToolTakesRefs)
		case place.Ref != "":
			return nil, refusalSaying(ErrAgentToolArguments, "a ref names a file of the main version, never of a branch")
		}
		parsed = append(parsed, &AgentMessageRef{RepoId: place.RepoId, Path: place.Path, Version: ref.Version})
	}
	return parsed, nil
}
