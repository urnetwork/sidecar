// ur agents for the sessions that people show to their team (owner decisions 1490, 1513, 1516, 1517): the same acts as the
// apps' pages, over the daemon's team.agents methods (daemon_team_agents.go in the root). A session is one person's agent
// with its helpers, in a harness on one device; what is shared is always the whole of it.
//
//	ur agents team                     the sessions that the team shows, whose each is, and what this person may do there
//	ur agents ask <agent>              asks to use one: to see whether it works, or with --prompt to give it tasks up to
//	                                   --limit dollars. It ends, a day later where --for says nothing
//	ur agents asked                    this person's own requests, and teammates' for theirs; --cancel takes one back
//	ur agents answer <request>         yes or no to a teammate's, by ur approve's own path
//	ur agents use <agent> [<text>]     what a teammate's session does and what came of the last task, or gives it one
//	                                   Either opens the way to their device with this computer's unlock
//	ur agents answers [<answer>]       what this person's sessions answered teammates, which goes out only once they read
//	                                   the whole of it here and send it
//	ur agents share <agent> on|off     shows a session of this device to the team, or no longer
//	ur agents end <agent> [<person>]   ends a teammate's access to an own session, or gives up what this person was given
//
// A person's terminal alone. Every act is asked on /dev/tty and sent confirmed; no terminal, or any answer but yes, sends
// nothing, and the daemon refuses each method, a read too, under an agent. What is printed is other people's text, so it
// isn't printed off a terminal. <agent> is a session's name, or <device>/<session> as ur agents team lists it where two
// have one name.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The usage lines, before the search's, which takes any word.
var urAgentsTeamUsage = []string{
	"  ur agents team [--network=<network>]",
	"  ur agents ask <agent> [--prompt] [--limit=<usd>] [--for=<duration>] [--reason=<text>] [--network=<network>]",
	"  ur agents asked [--cancel=<request>] [--network=<network>]",
	"  ur agents answer <request> (--yes | --no) [--network=<network>]",
	"  ur agents answers [<answer>] [--send | --keep] [--network=<network>]",
	"  ur agents use <agent> [<text>] [--stop] [--network=<network>]",
	"  ur agents share <agent> <setting> [--network=<network>]",
	"  ur agents end <agent> [<person>] [--network=<network>]",
}

var urAgentsTeamSubcommands = map[string]func(ctx context.Context, cli *urCli, options docopt.Opts) error{
	"team":    runUrAgentsTeam,
	"ask":     runUrAgentsAsk,
	"asked":   runUrAgentsAsked,
	"answer":  runUrAgentsAnswer,
	"answers": runUrAgentsAnswers,
	"use":     runUrAgentsUse,
	"share":   runUrAgentsShare,
	"end":     runUrAgentsEnd,
}

const (
	// The time that a request asks for where the person says none, and the longest.
	urAgentsAskDefault = 24 * time.Hour
	urAgentsAskMax     = 30 * 24 * time.Hour
)

// What the apps say in the same places, word for word (agent_access_cant and agent_access_cant_yours).
const (
	urAgentsCant = "For you it can't run shell commands, open web pages, read mail or calendars, use other sessions, or change what others in " +
		"the team can read. %s reads its answer first and decides whether you get it."
	urAgentsCantYours = "For them it can't run shell commands, open web pages, read your mail or calendar, use your other sessions, or change what " +
		"others in the team can read. It can read and change the files it works with, also ones that you or your sessions run later. You read its " +
		"answer first and decide whether they get it."
)

var (
	errUrAgentsTeamTerminal = errors.New("this shows what teammates wrote, so it prints only on a terminal")
	errUrAgentsTeamNothing  = errors.New("nothing was changed")
	errUrAgentsTeamUnread   = errors.New("the requests that wait for you can't be read right now: try again")
)

// Asks question on /dev/tty, and sends method confirmed on a yes.
func urAgentsTeamAct(ctx context.Context, cli *urCli, method string, params any, question string, reply any) error {
	yes, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !yes {
		return errUrAgentsTeamNothing
	}
	switch method {
	case sidecar.DaemonMethodTeamAgentTask, sidecar.DaemonMethodTeamAgentStop:
		return urAgentsTeamReach(ctx, cli, method, params, true, reply)
	}
	return cli.callDaemon(ctx, method, params, true, reply)
}

// A call that opens the way to a teammate's device: ur daemon asks for this computer's unlock first, and says why there is
// no way where it doesn't come.
func urAgentsTeamReach(ctx context.Context, cli *urCli, method string, params any, confirmed bool, reply any) error {
	return urHarnessLinkError(cli.callDaemonUnlocks(ctx, 0, method, params, confirmed, reply))
}

// The team's sessions, each printed text safe.
func urAgentsTeamList(ctx context.Context, cli *urCli, network string) (*sidecar.TeamAgents, error) {
	if !cli.stdoutIsTerminal() {
		return nil, errUrAgentsTeamTerminal
	}
	list := &sidecar.TeamAgents{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTeamAgents, &sidecar.DaemonTeamAgentParams{Network: network}, false, list); err != nil {
		return nil, err
	}
	list.Agents = slices.DeleteFunc(list.Agents, func(agent *sidecar.TeamAgent) bool { return agent == nil })
	for _, agent := range list.Agents {
		agent.Name, agent.DeviceName, agent.MemberName = urSearchSafe(agent.Name), urSearchSafe(agent.DeviceName), urSearchSafe(agent.MemberName)
	}
	return list, nil
}

// The one session of a teammate's that text names: its <device>/<session>, or its name where no other has it.
func urAgentsTeamOne(list *sidecar.TeamAgents, text string) (*sidecar.TeamAgent, error) {
	named := []*sidecar.TeamAgent{}
	for _, agent := range list.Agents {
		if agent.Own {
			continue
		}
		if agent.TeamAgentRef.String() == text {
			return agent, nil
		}
		if agent.Name == text {
			named = append(named, agent)
		}
	}
	switch len(named) {
	case 0:
		return nil, fmt.Errorf("no teammate shows a session %s: ur agents team lists them", urSearchSafe(text))
	case 1:
		return named[0], nil
	}
	lines := []string{fmt.Sprintf("%d sessions are named %s. Name one of these instead:", len(named), urSearchSafe(text))}
	for _, agent := range named {
		lines = append(lines, "  "+agent.TeamAgentRef.String()+"  "+urAgentsTeamWhere(agent))
	}
	return nil, errors.New(strings.Join(lines, "\n"))
}

// A harness by the name that people know it by.
func urAgentsTeamHarness(id string) string {
	if id == "ur" {
		return "URnetwork"
	}
	return urSearchSafe(sidecar.SharedSessionHarnessName(id))
}

// The same for a sentence, which needs a name.
func urAgentsTeamHarnessNamed(id string) string {
	if name := urAgentsTeamHarness(id); name != "" {
		return name
	}
	return "another program"
}

// Whose a session is, and where it is.
func urAgentsTeamWhere(agent *sidecar.TeamAgent) string {
	where := urAgentsTeamPerson(agent.MemberName, agent.DeviceName)
	if agent.Own {
		where = "yours"
	}
	if harness := urAgentsTeamHarness(agent.HarnessName); harness != "" {
		where += ", " + harness
	}
	if agent.DeviceName != "" {
		where += " on " + agent.DeviceName
	}
	return where
}

// A teammate by their address, else by their device.
func urAgentsTeamPerson(memberName string, deviceName string) string {
	switch {
	case memberName != "":
		return urSearchSafe(memberName)
	case deviceName != "":
		return urSearchSafe(deviceName)
	}
	return "your teammate"
}

func urAgentsTeamTime(millis int64) string {
	return time.UnixMilli(millis).Local().Format("2006-01-02 15:04 MST")
}

func urAgentsTeamUsd(nanoUsd uint64) string {
	return urComputeEstimateUsd(int64(min(nanoUsd, 1<<62)))
}

// What a level allows, for whom it is given.
func urAgentsTeamLevel(level sidecar.TeamAgentLevel, limitNanoUsd uint64) string {
	if level == sidecar.TeamAgentLevelPrompt {
		return "give it tasks and stop it, for at most " + urAgentsTeamUsd(limitNanoUsd)
	}
	return "see whether it's working"
}

// What this person has of a session now, nil for nothing that stands.
func urAgentsTeamGiven(agent *sidecar.TeamAgent, now time.Time) *sidecar.TeamAgentGiven {
	if agent.Given == nil || agent.Given.UntilMillis <= now.UnixMilli() {
		return nil
	}
	return agent.Given
}

// What this person has of a session, or asked for: a line each.
func urAgentsTeamStanding(agent *sidecar.TeamAgent, now time.Time) []string {
	if agent.Own {
		return nil
	}
	lines := []string{}
	given, request := urAgentsTeamGiven(agent, now), agent.Request
	if given != nil {
		line := "you may " + urAgentsTeamLevel(given.Level, given.LimitNanoUsd) + ", until " + urAgentsTeamTime(given.UntilMillis)
		switch agent.Work {
		case sidecar.TeamAgentWorks:
			line += "; it's working"
		case sidecar.TeamAgentWaits:
			line += "; it waits for a task"
		case sidecar.TeamAgentAway:
			line += "; it can't be reached"
		}
		lines = append(lines, line)
	} else if agent.Given != nil {
		lines = append(lines, "your access has ended")
	}
	switch {
	case request != nil && (given == nil || request.State != sidecar.DirectoryRequestApproved):
		lines = append(lines, "you asked to "+urAgentsTeamLevel(request.Level, request.LimitNanoUsd)+": "+urAgentsTeamRequestState(request, now))
	case given == nil && !agent.Open:
		lines = append(lines, "it takes no requests")
	case given == nil:
		lines = append(lines, "you can ask to use it")
	}
	return lines
}

func urAgentsTeamRequestState(request *sidecar.TeamAgentRequest, now time.Time) string {
	switch request.State {
	case sidecar.DirectoryRequestPending:
		if request.NotAfterMillis != 0 && request.NotAfterMillis <= now.UnixMilli() {
			return "nobody answered in time"
		}
		return "waiting for an answer until " + urAgentsTeamTime(request.NotAfterMillis)
	case sidecar.DirectoryRequestApproved:
		if request.Landing {
			return "approved, and it can be used in a moment"
		}
		return "approved"
	case sidecar.DirectoryRequestDenied:
		return "denied"
	case sidecar.DirectoryRequestExpired:
		return "nobody answered in time"
	}
	return urSearchSafe(string(request.State))
}

// ur agents team.
func runUrAgentsTeam(ctx context.Context, cli *urCli, options docopt.Opts) error {
	list, err := urAgentsTeamList(ctx, cli, urOptionString(options, "--network"))
	if err != nil {
		return err
	}
	if len(list.Agents) == 0 {
		cli.printf("nobody shares a session yet\n")
	}
	now := time.Now()
	for _, agent := range list.Agents {
		cli.printf("%s  %s\n    %s\n", agent.Name, urAgentsTeamWhere(agent), agent.TeamAgentRef)
		for _, line := range urAgentsTeamStanding(agent, now) {
			cli.printf("    %s\n", line)
		}
	}
	if list.Closed {
		cli.printf("your team's rules don't allow asking for sessions yet; an administrator has to allow it first\n")
	}
	return nil
}

// ask's params from its options, but for the session.
func urAgentsAskParams(options docopt.Opts, now time.Time) (*sidecar.DaemonTeamAgentAskParams, error) {
	params := &sidecar.DaemonTeamAgentAskParams{
		Network: urOptionString(options, "--network"), Level: sidecar.TeamAgentLevelLook, Reason: strings.TrimSpace(urOptionString(options, "--reason")),
	}
	limit := urOptionString(options, "--limit")
	switch prompts := urOptionBool(options, "--prompt"); {
	case prompts && limit == "":
		return nil, errors.New("--prompt takes --limit, the most your tasks may cost the person the session belongs to, in dollars")
	case !prompts && limit != "":
		return nil, errors.New("--limit goes with --prompt: seeing whether a session works costs nothing")
	case prompts:
		nanoUsd, err := parseUrComputeUsd(limit)
		if err != nil {
			return nil, err
		}
		if nanoUsd <= 0 {
			return nil, errors.New("--limit is more than $0")
		}
		params.Level, params.LimitNanoUsd = sidecar.TeamAgentLevelPrompt, uint64(nanoUsd)
	}
	duration, err := parseUrDirectoryDuration(options, "--for")
	if err != nil {
		return nil, err
	}
	if duration == 0 {
		duration = urAgentsAskDefault
	}
	if urAgentsAskMax < duration {
		return nil, errors.New("--for is 30d at most: access to a session always ends")
	}
	params.UntilMillis = now.Add(duration).UnixMilli()
	// a request ends with the time it asks for, so a yes always gives some
	params.NotAfterMillis = now.Add(min(duration, sidecar.DirectoryRequestDefaultExpiry)).UnixMilli()
	return params, nil
}

// ur agents ask <agent>.
func runUrAgentsAsk(ctx context.Context, cli *urCli, options docopt.Opts) error {
	now := time.Now()
	params, err := urAgentsAskParams(options, now)
	if err != nil {
		return &urExitError{code: urExitUsage, err: err}
	}
	list, err := urAgentsTeamList(ctx, cli, params.Network)
	if err != nil {
		return err
	}
	agent, err := urAgentsTeamOne(list, urOptionString(options, "<agent>"))
	if err != nil {
		return err
	}
	params.Ref = agent.TeamAgentRef
	person := urAgentsTeamPerson(agent.MemberName, agent.DeviceName)
	lines := []string{
		fmt.Sprintf("Ask to use %s (%s)?", agent.Name, urAgentsTeamWhere(agent)),
		fmt.Sprintf("You could %s, until %s.", urAgentsTeamLevel(params.Level, params.LimitNanoUsd), urAgentsTeamTime(params.UntilMillis)),
	}
	if params.Reason != "" {
		lines = append(lines, "Your reason: "+urSearchSafe(params.Reason))
	}
	if given := urAgentsTeamGiven(agent, now); given != nil {
		lines = append(lines, fmt.Sprintf("You have access until %s. If they approve, the new access replaces it.", urAgentsTeamTime(given.UntilMillis)))
	}
	if params.Level == sidecar.TeamAgentLevelPrompt {
		lines = append(lines, fmt.Sprintf(urAgentsCant, person))
	}
	filed := &sidecar.DaemonTeamAgentAskReply{}
	if err := urAgentsTeamAct(ctx, cli, sidecar.DaemonMethodTeamAgentAsk, params, strings.Join(lines, "\n")+"\n", filed); err != nil {
		return err
	}
	cli.printf("asked: request %s. %s decides on it\n", filed.RequestId, person)
	return nil
}

// The requests of teammates for this person's sessions that wait on this device.
func urAgentsTeamWaiting(ctx context.Context, cli *urCli, network string) ([]*sidecar.DaemonApprovalsAppItem, error) {
	reply := &sidecar.DaemonApprovalsAppReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsAppRequests, &sidecar.DaemonApprovalsAppParams{Network: network}, false, reply); err != nil {
		return nil, err
	}
	if reply.Unread {
		return nil, errUrAgentsTeamUnread
	}
	return slices.DeleteFunc(reply.Items, func(item *sidecar.DaemonApprovalsAppItem) bool {
		return item == nil || item.TeamAgent == nil || item.ApprovalId == nil
	}), nil
}

// What a teammate's request asks, in lines.
func urAgentsTeamAsks(facts *sidecar.TeamAgentRequestFacts) []string {
	name := "a session that this device doesn't know"
	if facts.AgentName != "" {
		name = "your session " + urSearchSafe(facts.AgentName)
	}
	who := urAgentsTeamPerson(facts.MemberName, facts.DeviceName)
	if facts.MemberName != "" && facts.DeviceName != "" {
		who += " on " + urSearchSafe(facts.DeviceName)
	}
	lines := []string{
		fmt.Sprintf("%s asks to use %s", who, name),
		fmt.Sprintf("they could %s, until %s", urAgentsTeamLevel(facts.Level, facts.LimitNanoUsd), urAgentsTeamTime(facts.UntilMillis)),
	}
	if facts.Copied && facts.Level == sidecar.TeamAgentLevelPrompt {
		lines = append(lines, "their tasks are worked on by URnetwork's harness, on a copy of your session in "+urAgentsTeamHarnessNamed(facts.HarnessName)+"; your session and your files stay as they are")
	}
	if facts.Reason != "" {
		lines = append(lines, fmt.Sprintf("their reason: %q", urSearchSafe(facts.Reason)))
	}
	if stands := facts.Replaces; stands != nil {
		lines = append(lines, fmt.Sprintf("they may %s until %s; if you approve, the new access replaces that",
			urAgentsTeamLevel(stands.Level, stands.LimitNanoUsd), urAgentsTeamTime(stands.UntilMillis)))
	}
	return lines
}

// ur agents asked.
func runUrAgentsAsked(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	list, err := urAgentsTeamList(ctx, cli, network)
	if err != nil {
		return err
	}
	if urOptionString(options, "--cancel") != "" {
		return urAgentsTakeBack(ctx, cli, options, list)
	}
	now, shown := time.Now(), false
	for _, agent := range list.Agents {
		if request := agent.Request; request != nil {
			shown = true
			cli.printf("%s  you asked for %s (%s)\n    to %s\n    %s\n", request.RequestId, agent.Name, urAgentsTeamWhere(agent),
				urAgentsTeamLevel(request.Level, request.LimitNanoUsd), urAgentsTeamRequestState(request, now))
		}
	}
	waiting, err := urAgentsTeamWaiting(ctx, cli, network)
	if err != nil {
		return err
	}
	for _, item := range waiting {
		shown = true
		cli.printf("%s  %s\n", item.ApprovalId, strings.Join(urAgentsTeamAsks(item.TeamAgent), "\n    "))
	}
	if 0 < len(waiting) {
		cli.printf("ur agents answer <request> --yes or --no decides a teammate's\n")
	}
	if !shown {
		cli.printf("nobody asked for a session\n")
	}
	return nil
}

// ur agents asked --cancel=<request>.
func urAgentsTakeBack(ctx context.Context, cli *urCli, options docopt.Opts, list *sidecar.TeamAgents) error {
	requestId, err := urDirectoryIdArgument(options, "--cancel")
	if err != nil {
		return err
	}
	index := slices.IndexFunc(list.Agents, func(agent *sidecar.TeamAgent) bool {
		return agent.Request != nil && agent.Request.RequestId == requestId && agent.Request.State == sidecar.DirectoryRequestPending
	})
	if index < 0 {
		return errors.New("no such request of yours waits for an answer")
	}
	agent := list.Agents[index]
	question := fmt.Sprintf("Take back your request for %s (%s)?", agent.Name, urAgentsTeamWhere(agent))
	params := &sidecar.DaemonTeamAgentParams{Network: urOptionString(options, "--network"), RequestId: &requestId}
	if err := urAgentsTeamAct(ctx, cli, sidecar.DaemonMethodTeamAgentCancel, params, question, nil); err != nil {
		return err
	}
	cli.printf("request %s is taken back\n", requestId)
	return nil
}

// ur agents answer <request>: ur approve's own decision, which says what a yes gives, for a teammate's request alone.
func runUrAgentsAnswer(ctx context.Context, cli *urCli, options docopt.Opts) error {
	approvalId, err := urDirectoryIdArgument(options, "<request>")
	if err != nil {
		return err
	}
	if !cli.stdoutIsTerminal() {
		return errUrAgentsTeamTerminal
	}
	waiting, err := urAgentsTeamWaiting(ctx, cli, urOptionString(options, "--network"))
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(waiting, func(item *sidecar.DaemonApprovalsAppItem) bool { return *item.ApprovalId == approvalId }) {
		return errors.New("no teammate's request with this id waits on this device")
	}
	return runUrApproveRequest(ctx, cli, approvalId, docopt.Opts{"--deny": urOptionBool(options, "--no"), "--network": options["--network"]})
}

// ur agents use <agent> [<text>].
func runUrAgentsUse(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	text, stop := strings.TrimSpace(urOptionString(options, "<text>")), urOptionBool(options, "--stop")
	if text != "" && stop {
		return &urExitError{code: urExitUsage, err: errors.New("either a task or --stop")}
	}
	list, err := urAgentsTeamList(ctx, cli, network)
	if err != nil {
		return err
	}
	agent, err := urAgentsTeamOne(list, urOptionString(options, "<agent>"))
	if err != nil {
		return err
	}
	given := urAgentsTeamGiven(agent, time.Now())
	if given == nil {
		return fmt.Errorf("you have no access to %s: ur agents ask %s asks for it", agent.Name, agent.TeamAgentRef)
	}
	if (text != "" || stop) && given.Level != sidecar.TeamAgentLevelPrompt {
		return errors.New("you can only see whether it's working. To give it tasks, ask for more access")
	}
	person := urAgentsTeamPerson(agent.MemberName, agent.DeviceName)
	switch {
	case stop:
		params := &sidecar.DaemonTeamAgentParams{Network: network, Ref: &agent.TeamAgentRef}
		if err := urAgentsTeamAct(ctx, cli, sidecar.DaemonMethodTeamAgentStop, params, "Stop what "+agent.Name+" does for you?", nil); err != nil {
			return err
		}
		cli.printf("%s stops what it does for you\n", agent.Name)
		return nil
	case text != "":
		cant := fmt.Sprintf(urAgentsCant, person)
		if agent.Copied {
			cant += fmt.Sprintf("\nURnetwork's harness works on it, on a copy of this session. It doesn't know what %s did in %s after the copy was made.",
				person, urAgentsTeamHarnessNamed(agent.HarnessName))
		}
		question := fmt.Sprintf("Give %s (%s) this task? Your tasks may cost %s in all.\n%s\n%s\n", agent.Name, urAgentsTeamWhere(agent),
			urAgentsTeamUsd(given.LimitNanoUsd), urAgentsTeamLines(text), cant)
		params := &sidecar.DaemonTeamAgentTaskParams{Network: network, Ref: agent.TeamAgentRef, TaskId: sidecar.NewId(), Text: text}
		if err := urAgentsTeamAct(ctx, cli, sidecar.DaemonMethodTeamAgentTask, params, question, nil); err != nil {
			return err
		}
		cli.printf("%s has it. ur agents use %s shows what comes of it\n", agent.Name, agent.TeamAgentRef)
		return nil
	}
	use := &sidecar.TeamAgentUse{}
	if err := urAgentsTeamReach(ctx, cli, sidecar.DaemonMethodTeamAgentUse, &sidecar.DaemonTeamAgentParams{Network: network, Ref: &agent.TeamAgentRef}, false, use); err != nil {
		return err
	}
	agent.Work = use.Work
	cli.printf("%s  %s\n", agent.Name, urAgentsTeamWhere(agent))
	for _, line := range urAgentsTeamStanding(agent, time.Now()) {
		cli.printf("%s\n", line)
	}
	for _, line := range urAgentsUseLines(use, person) {
		cli.printf("%s\n", line)
	}
	return nil
}

// Why a teammate's session did no more, and what came of the last task.
func urAgentsUseLines(use *sidecar.TeamAgentUse, person string) []string {
	lines := []string{}
	switch use.Held {
	case sidecar.TeamAgentHeldLimit:
		lines = append(lines, "the spending limit for your tasks is reached, so it does no more for you")
	case sidecar.TeamAgentHeldEnded:
		lines = append(lines, "your access ended while it was working, so it stopped")
	case sidecar.TeamAgentHeldModel:
		lines = append(lines, "it uses an AI model on a plan that may serve only the person it belongs to; ask them to choose another model")
	case sidecar.TeamAgentHeldTool:
		lines = append(lines, "it needed something that it can't do for you, for example a shell command")
	case "":
	default:
		lines = append(lines, "it stopped and does no more for you now")
	}
	if use.Answer == nil {
		return lines
	}
	switch use.Answer.State {
	case sidecar.TeamAgentAnswerWaiting:
		lines = append(lines, "it has an answer, and "+person+" decides whether you get it")
	case sidecar.TeamAgentAnswerSent:
		lines = append(lines, "its answer, which an AI wrote:", urAgentsTeamLines(use.Answer.Text))
	case sidecar.TeamAgentAnswerNotSent:
		lines = append(lines, person+" didn't send its answer")
	case sidecar.TeamAgentAnswerNone:
		lines = append(lines, "it ended without an answer")
	}
	return lines
}

// Another's text, each line set in and safe to print.
func urAgentsTeamLines(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = "    " + urSearchSafe(strings.ReplaceAll(line, "\t", "    "))
	}
	return strings.Join(lines, "\n")
}

// Whether urAgentsTeamLines shows all of text: to the letter, but a tab as the spaces that a terminal makes of it.
func urAgentsTeamShowsAll(text string) bool {
	seen := strings.NewReplacer("\n", "", "\t", "").Replace(text)
	return urSearchSafe(seen) == seen
}

// ur agents answers [<answer>].
func runUrAgentsAnswers(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	send, keep := urOptionBool(options, "--send"), urOptionBool(options, "--keep")
	named := urOptionString(options, "<answer>")
	if named == "" && (send || keep) {
		return &urExitError{code: urExitUsage, err: errors.New("--send and --keep take an answer's id")}
	}
	if !cli.stdoutIsTerminal() {
		return errUrAgentsTeamTerminal
	}
	reply := &sidecar.DaemonTeamAgentAnswersReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTeamAgentAnswers, &sidecar.DaemonTeamAgentParams{Network: network}, false, reply); err != nil {
		return err
	}
	answers := slices.DeleteFunc(reply.Answers, func(answer *sidecar.TeamAgentWaitingAnswer) bool { return answer == nil })
	if named == "" {
		for _, answer := range answers {
			cli.printf("%s  %s has an answer for %s\n    their task:\n%s\n", answer.AnswerId, urSearchSafe(answer.AgentName),
				urAgentsTeamPerson(answer.MemberName, answer.DeviceName), urAgentsTeamLines(answer.Task))
		}
		if len(answers) == 0 {
			cli.printf("no answer waits for you\n")
		} else {
			cli.printf("ur agents answers <answer> shows one whole; with --send it goes out, with --keep it doesn't\n")
		}
		return nil
	}
	answerId, err := urDirectoryIdArgument(options, "<answer>")
	if err != nil {
		return err
	}
	index := slices.IndexFunc(answers, func(answer *sidecar.TeamAgentWaitingAnswer) bool { return answer.AnswerId == answerId })
	if index < 0 {
		return errors.New("no answer with this id waits for you")
	}
	answer := answers[index]
	person := urAgentsTeamPerson(answer.MemberName, answer.DeviceName)
	whole := fmt.Sprintf("%s has an answer for %s.\nTheir task:\n%s\nThe whole answer:\n%s\n", urSearchSafe(answer.AgentName), person,
		urAgentsTeamLines(answer.Task), urAgentsTeamLines(answer.Text))
	blocked := urAgentsAnswerBlocked(answer, time.Now())
	switch {
	case send && blocked != "":
		return errors.New(blocked)
	case !send && !keep && blocked != "":
		cli.printf("%s%s\n", whole, blocked)
		return nil
	case !send && !keep:
		cli.printf("%s", whole)
		if answer.UntilMillis != 0 {
			cli.printf("if you don't send it by %s, they don't get it\n", urAgentsTeamTime(answer.UntilMillis))
		}
		return nil
	}
	question, done := whole+"Send exactly this to "+person+"?", "answer sent to "+person
	if keep {
		question, done = whole+"Keep it from "+person+"? It can't be sent later.", "the answer wasn't sent"
	}
	// the digest is of the text that the question shows: one that grew since is refused
	params := &sidecar.DaemonTeamAgentAnswerParams{Network: network, AnswerId: answerId, Send: send, Digest: answer.Digest}
	if err := urAgentsTeamAct(ctx, cli, sidecar.DaemonMethodTeamAgentAnswer, params, question, nil); err != nil {
		return err
	}
	cli.printf("%s\n", done)
	return nil
}

// Why an answer can't be sent from here, "" for one that can.
func urAgentsAnswerBlocked(answer *sidecar.TeamAgentWaitingAnswer, now time.Time) string {
	switch {
	case answer.Blocked == sidecar.TeamAgentBlockedLong:
		return "this answer is too long to send"
	case answer.Blocked == sidecar.TeamAgentBlockedEnded, answer.UntilMillis != 0 && answer.UntilMillis <= now.UnixMilli():
		return "their access has ended, so it can't be sent any more"
	case answer.Blocked != "", answer.Digest == "":
		return "this answer can't be sent"
	case !urAgentsTeamShowsAll(answer.Text):
		return "this answer has characters that a terminal can't show, so it can't be sent from here"
	}
	return ""
}

// A session of this person's by its name, on this device.
func urAgentsTeamOwn(ctx context.Context, cli *urCli, network string, name string) (*sidecar.TeamAgentPage, error) {
	if !cli.stdoutIsTerminal() {
		return nil, errUrAgentsTeamTerminal
	}
	page := &sidecar.TeamAgentPage{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodTeamAgentPage, &sidecar.DaemonTeamAgentParams{Network: network, Name: name}, false, page); err != nil {
		return nil, err
	}
	if !page.Here {
		where := "another device"
		if page.DeviceName != "" {
			where = urSearchSafe(page.DeviceName)
		}
		return nil, fmt.Errorf("%s runs on %s, which alone decides about it: run this there", urSearchSafe(name), where)
	}
	return page, nil
}

// ur agents share <agent> on|off.
func runUrAgentsShare(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, name := urOptionString(options, "--network"), urOptionString(options, "<agent>")
	shown := false
	switch urOptionString(options, "<setting>") {
	case "on":
		shown = true
	case "off":
	default:
		return &urExitError{code: urExitUsage, err: errors.New("ur agents share <agent> takes on or off")}
	}
	page, err := urAgentsTeamOwn(ctx, cli, network, name)
	if err != nil {
		return err
	}
	if page.Shown == shown {
		cli.printf("nothing to change: your team %s this session\n", map[bool]string{true: "sees", false: "doesn't see"}[shown])
		return nil
	}
	question, done := "Take "+urSearchSafe(name)+" out of what your team sees? Who has access keeps it.", "your team doesn't see this session any more"
	if shown {
		switch {
		case page.NotShown != "":
			return errors.New("this session isn't open now; open it first, then share it")
		case !page.Offered:
			return errors.New("sessions can't be shared from here")
		}
		question = "Show " + urSearchSafe(name) + " to your team? They see its name and the device it runs on, and can ask to use it. You decide."
		done = "your team sees this session now"
		if page.Copied {
			question += "\n" + strings.Join(urAgentsTeamCopied(page), "\n")
		}
	}
	params := &sidecar.DaemonTeamAgentShowParams{Network: network, AgentId: page.AgentId, Shown: shown}
	if err := urAgentsTeamAct(ctx, cli, sidecar.DaemonMethodTeamAgentShow, params, question, nil); err != nil {
		return err
	}
	cli.printf("%s\n", done)
	if !shown || !page.Copied {
		return nil
	}
	if now, err := urAgentsTeamOwn(ctx, cli, network, name); err == nil && now.Copy != nil {
		cli.printf("copied files: %d\n", now.Copy.FileCount)
		if now.Copy.LeftOutCount != 0 {
			cli.printf("files left out because of their size, their number, or a secret in them: %d\n", now.Copy.LeftOutCount)
		}
	}
	return nil
}

// What the team gets of a session in another maker's harness, a line each.
func urAgentsTeamCopied(page *sidecar.TeamAgentPage) []string {
	files := "No files are copied: this device knows no folder of the session."
	if page.Folder != "" {
		files = "Copied too: the files that git tracks in " + urSearchSafe(page.Folder) + "."
	}
	harness := urAgentsTeamHarnessNamed(page.HarnessName)
	return []string{
		"What teammates ask for is worked on by URnetwork's harness, on a copy made now: the conversation so far, which it can quote in an answer.",
		files,
		"It doesn't use " + harness + ", and your session and your files stay as they are.",
	}
}

// ur agents end <agent> [<person>].
func runUrAgentsEnd(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, name, person := urOptionString(options, "--network"), urOptionString(options, "<agent>"), urOptionString(options, "<person>")
	if person == "" {
		return urAgentsGiveUp(ctx, cli, network, name)
	}
	page, err := urAgentsTeamOwn(ctx, cli, network, name)
	if err != nil {
		return err
	}
	theirs := slices.DeleteFunc(slices.Clone(page.Access), func(access *sidecar.TeamAgentAccess) bool {
		return access == nil || access.MemberName != person && access.DeviceName != person
	})
	if len(theirs) == 0 {
		return fmt.Errorf("%s has no access to %s", urSearchSafe(person), urSearchSafe(name))
	}
	lines := []string{fmt.Sprintf("End %s's access to %s?", urSearchSafe(person), urSearchSafe(name))}
	for _, access := range theirs {
		lines = append(lines, fmt.Sprintf("  %s: they may %s, until %s", urAgentsTeamPerson(access.DeviceName, access.MemberName),
			urAgentsTeamLevel(access.Level, access.LimitNanoUsd), urAgentsTeamTime(access.UntilMillis)))
	}
	lines = append(lines, "It stops working for them, and nothing new starts. What is already being paid may still finish.\n")
	yes, err := confirmOnTty(cli, strings.Join(lines, "\n"))
	if err != nil {
		return err
	}
	if !yes {
		return errUrAgentsTeamNothing
	}
	for i, access := range theirs {
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodTeamAgentEnd, &sidecar.DaemonTeamAgentEndParams{Network: network, GrantKey: access.GrantKey}, true, nil); err != nil {
			return fmt.Errorf("%d of %d ended: %w", i, len(theirs), err)
		}
	}
	cli.printf("%s can't use this session any more\n", urSearchSafe(person))
	return nil
}

// Gives up what this person was given of a teammate's session.
func urAgentsGiveUp(ctx context.Context, cli *urCli, network string, name string) error {
	list, err := urAgentsTeamList(ctx, cli, network)
	if err != nil {
		return err
	}
	agent, err := urAgentsTeamOne(list, name)
	if err != nil {
		return fmt.Errorf("%w\nto end a teammate's access to a session of yours, name them: ur agents end <agent> <person>", err)
	}
	given := urAgentsTeamGiven(agent, time.Now())
	if given == nil {
		return fmt.Errorf("you have no access to %s", agent.Name)
	}
	question := fmt.Sprintf("Give up your access to %s (%s)? To use it again, you have to ask again.", agent.Name, urAgentsTeamWhere(agent))
	if err := urAgentsTeamAct(ctx, cli, sidecar.DaemonMethodTeamAgentEnd, &sidecar.DaemonTeamAgentEndParams{Network: network, GrantKey: given.GrantKey}, question, nil); err != nil {
		return err
	}
	cli.printf("you gave up your access\n")
	return nil
}
