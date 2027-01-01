// ur agents (§16.10's CLI block and agents row; owner decision 166; D-MCP-22, D-MCP-23, I-9, FS-80; SEARCH-M10-30;
// DESIGN-COMPUTE §15.1's ur agents rows, §20.8; SKILL-M11-08): the person's agents, and search_agents.
//
//	ur agents [ls]                    the member's agents (agent_list for the person, the daemon's agents.list): each
//	                                  one's state, activity, task, status age and newest summary, printed as prose as
//	                                  ur agents prints search_agents', untrusted writers' text withheld off a terminal
//	                                  unless --untrusted include, which taints first each run whose harness process is
//	                                  an ancestor of this ur process; bare ur agents lists (compute-plan-ur-agents-ls,
//	                                  QD-1380), a change of today's no-task search, which a search flag still asks for
//	ur agents send|broadcast|inbox|reply
//	                                  cmd_agents_send.go
//	ur agents revoke <name>           ends one agent of this device's for good (the root's agents_end.go), once the person
//	                                  confirms it on /dev/tty; never from under a harness
//	ur agents team|ask|asked|answer|answers|use|share|end
//	                                  cmd_agents_team.go: the sessions that people show to their team
//	ur agents <task>                  search_agents through the daemon's control method search.agents, its groups by
//	                                  (network, sidecar, agent label) with their runs and claims, active groups first,
//	                                  in ur search's formats (search_format.go); a subcommand's word is never
//	                                  a task. --scope all asks every network this device is in, each group naming its
//	                                  own, from a person's terminal alone; --more also reads the older index, fetching
//	                                  what this device lacks of it, back to the start or to --since
//
// The search: --since and --until take what ur search's do; the daemon's search_agents looks back 30 d where no
// --since is given. Untrusted text is withheld off a terminal unless --untrusted include is given, and asking for it
// taints first each run whose harness process is an ancestor of this ur process, as ur search's does. The exit codes
// are ur search's. --scope takes network, repo, which names its --repo, or all.

package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	maps.Copy(urAgentsSubcommands, urAgentsTeamSubcommands)
	registerUrCommand(&urCommand{
		name: "agents",
		usage: strings.Join([]string{
			// the subcommands first: docopt takes the first usage a line matches, so ls is ls, never a task
			"  ur agents ls [--retired] [--untrusted=<untrusted>] [--json] [--network=<network>]",
			"  ur agents send <name> <text> [--subject=<subject>] [--json] [--network=<network>]",
			"  ur agents broadcast <text> [--team] [--subject=<subject>] [--json] [--network=<network>]",
			"  ur agents inbox [--thread=<thread>] [--untrusted=<untrusted>] [--json] [--network=<network>]",
			"  ur agents reply <thread> <text> [--to=<name>] [--json] [--network=<network>]",
			"  ur agents revoke <name> [--json] [--network=<network>]",
			strings.Join(urAgentsTeamUsage, "\n"),
			"  ur agents [<task>] [--scope=<scope>] [--repo=<repo>]... [--network=<network>] [--since=<time>] [--until=<time>] [--more] [--untrusted=<untrusted>] [--limit=<n>] [--wait=<duration>] [--format=<format>]",
		}, "\n"),
		summary: "your agents: what they are doing, messages to them and their replies, which agents work on a task, or the end of one; and the sessions your team shares",
		run:     runUrAgents,
	})
}

// The subcommands, by their word; a task argument never takes one (QD-1380).
var urAgentsSubcommands = map[string]func(ctx context.Context, cli *urCli, options docopt.Opts) error{
	"ls":        runUrAgentsLs,
	"send":      runUrAgentsSend,
	"broadcast": runUrAgentsBroadcast,
	"inbox":     runUrAgentsInbox,
	"reply":     runUrAgentsReply,
	"revoke":    runUrAgentsRevoke,
}

// The flags only the search takes: given with no task, they ask for a no-task search, as ur agents did before ls.
var urAgentsSearchFlags = []string{"--scope", "--repo", "--since", "--until", "--more", "--limit", "--wait", "--format"}

// Runs ur agents: a subcommand where its word was given, the list where nothing was, else the search.
func runUrAgents(ctx context.Context, cli *urCli, options docopt.Opts) error {
	for word, run := range urAgentsSubcommands {
		if on, _ := options.Bool(word); on {
			return run(ctx, cli, options)
		}
	}
	task := urOptionString(options, "<task>")
	if run, reserved := urAgentsSubcommands[task]; reserved {
		// a subcommand's word reached the task's line: only one that takes no argument runs from there
		if task != "ls" && task != "inbox" {
			return &urExitError{code: urExitUsage, err: fmt.Errorf("ur agents %s takes its arguments: ur agents --help", task)}
		}
		return run(ctx, cli, options)
	}
	if task == "" && !slices.ContainsFunc(urAgentsSearchFlags, func(flag string) bool {
		value, found := options[flag]
		switch value := value.(type) {
		case nil:
			return false
		case bool:
			return value
		case string:
			return value != ""
		case []string:
			return 0 < len(value)
		}
		return found
	}) {
		return runUrAgentsLs(ctx, cli, options)
	}
	return runUrAgentsSearch(ctx, cli, options)
}

// search.agents' control params.
type urAgentsParams struct {
	sidecar.SearchAgentsToolArgs
	Network string `json:"network,omitempty"`
	// all, or empty for one network.
	Scope string `json:"scope,omitempty"`
}

// Runs ur agents <task>: search_agents.
func runUrAgentsSearch(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params, format, err := urAgentsParamsOf(cli, options)
	if err != nil {
		return &urExitError{code: urSearchExitError, err: err}
	}
	reply := &sidecar.SearchAgentsToolResult{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodSearchAgents, params, false, reply); err != nil {
		return urSearchError(err)
	}
	for _, group := range reply.Groups {
		group.WriteToolIds()
	}
	// written as a search result of groups, so every format reads one way
	result := &sidecar.SearchToolResult{
		Hits: []*sidecar.SearchToolHit{}, Groups: reply.Groups, Coverage: reply.Coverage, Counts: reply.Counts,
		Status: sidecar.SearchToolStatus{Complete: reply.Complete, Tainted: reply.Tainted, Trust: reply.Trust},
	}
	switch format {
	case urSearchFormatJson:
		encoded, err := urSearchJson(reply)
		if err != nil {
			return urSearchError(err)
		}
		if _, err := cli.stdout.Write(encoded); err != nil {
			return urSearchError(err)
		}
	case urSearchFormatJsonl:
		for _, group := range reply.Groups {
			encoded, err := urSearchJson(group)
			if err != nil {
				return urSearchError(err)
			}
			if _, err := cli.stdout.Write(encoded); err != nil {
				return urSearchError(err)
			}
		}
		if err := urSearchWriteSummary(cli.stdout, result); err != nil {
			return urSearchError(err)
		}
	case urSearchFormatIds:
		for _, group := range reply.Groups {
			for _, run := range group.Runs {
				if run.RunId != "" {
					cli.printf("%s\n", urSearchSafe(group.Key+" run "+run.RunId))
				}
			}
		}
	default:
		for _, group := range reply.Groups {
			cli.printf("%s\n", urSearchGroupLine(group))
			for _, run := range group.Runs {
				line := "  run " + run.RunId
				if run.Title != "" {
					line += "  " + run.Title
				}
				if run.LastActivity != "" {
					line += "  last " + run.LastActivity
				}
				cli.printf("%s\n", urSearchSafe(line))
			}
			for _, claim := range group.Claims {
				line := "  claim " + claim.ClaimId
				if claim.State != "" {
					line += "  " + claim.State
				}
				if claim.Text != "" {
					line += "  " + claim.Text
				}
				cli.printf("%s\n", urSearchSafe(line))
			}
		}
		state := "complete"
		if partial := urSearchPartialReasons(result); params.More && !reply.Complete {
			state = urAgentsPartial(params.More)
		} else if 0 < len(partial) {
			state = "partial: " + strings.Join(partial, ", ")
		}
		cli.printf("%s\n", urSearchSafe(fmt.Sprintf("-- %d groups; %d untrusted withheld; %s", len(reply.Groups), reply.Counts.UntrustedWithheld, state)))
	}
	// the summary names a gap beside the groups found; it is no "no match" where nothing was found
	if reply.Complete && 0 < len(reply.Groups) {
		return nil
	}
	return urSearchExit(result, len(reply.Groups))
}

// ur agents' params from its flags.
func urAgentsParamsOf(cli *urCli, options docopt.Opts) (*urAgentsParams, string, error) {
	now := time.Now()
	params := &urAgentsParams{Network: urOptionString(options, "--network")}
	args := &params.SearchAgentsToolArgs
	args.Task = urOptionString(options, "<task>")
	scope, err := urSearchChoice("--scope", urOptionString(options, "--scope"), "network", "repo", "all")
	if err != nil {
		return nil, "", err
	}
	args.Repos = urOptionStrings(options, "--repo")
	if err := urSearchScopeAll(scope, params.Network, args.Repos, ""); err != nil {
		return nil, "", err
	}
	switch {
	case scope == "all":
		params.Scope = scope
	case scope == "repo" && len(args.Repos) == 0:
		return nil, "", errors.New("--scope repo names a --repo")
	}
	args.More = urOptionBool(options, "--more")
	if args.Since, err = urSearchTime("--since", urOptionString(options, "--since"), now); err != nil {
		return nil, "", err
	}
	if args.Until, err = urSearchTime("--until", urOptionString(options, "--until"), now); err != nil {
		return nil, "", err
	}
	if args.Untrusted, err = urSearchUntrusted(cli, urOptionString(options, "--untrusted")); err != nil {
		return nil, "", err
	}
	if limit := urOptionString(options, "--limit"); limit != "" {
		if args.Limit, err = strconv.Atoi(limit); err != nil || args.Limit <= 0 {
			return nil, "", errors.New("--limit takes a positive count")
		}
	}
	if args.WaitMs, err = urAgentsWaitMs(cli, urOptionString(options, "--wait"), args.More); err != nil {
		return nil, "", err
	}
	format, err := urSearchChoice("--format", urOptionString(options, "--format"), urSearchFormatText, urSearchFormatJson, urSearchFormatJsonl, urSearchFormatIds)
	if err != nil {
		return nil, "", err
	}
	return params, format, nil
}

// Runs ur agents ls: the member's agents through the daemon's agents.list, untrusted text withheld off a terminal unless
// --untrusted include.
func runUrAgentsLs(ctx context.Context, cli *urCli, options docopt.Opts) error {
	untrusted, err := urSearchUntrusted(cli, urOptionString(options, "--untrusted"))
	if err != nil {
		return err
	}
	params := &sidecar.DaemonAgentsListParams{Network: urOptionString(options, "--network"), Retired: urOptionBool(options, "--retired"),
		Untrusted: untrusted}
	list := &sidecar.AgentList{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodAgentsList, params, false, list); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		for _, agent := range list.Agents {
			urWriteIds(&agent.AgentRepo, &agent.Run)
			if agent.Stub != nil {
				urWriteIds(&agent.Stub.Run)
			}
		}
		encoded, err := urSearchJson(list)
		if err != nil {
			return err
		}
		_, err = cli.stdout.Write(encoded)
		return err
	}
	if len(list.Agents) == 0 && list.NotRead == 0 {
		cli.printf("no agents are registered in your member's agents repo\n")
		return nil
	}
	for _, agent := range list.Agents {
		for _, line := range urAgentsLsLines(agent) {
			cli.printf("%s\n", urSearchSafe(line))
		}
	}
	if 0 < list.NotRead {
		cli.printf("%s\n", urSearchSafe("-- "+list.NotReadNote()))
	}
	if 0 < list.UntrustedWithheld {
		cli.printf("%s\n", urSearchSafe(fmt.Sprintf("-- %d agents' text withheld: untrusted writers wrote it; --untrusted include shows it", list.UntrustedWithheld)))
	}
	return nil
}

// One agent's lines, as ur agents prints prose: a head line, then its activity, task and summary, indented.
func urAgentsLsLines(agent *sidecar.AgentListEntry) []string {
	if agent.Stub != nil {
		stub := agent.Stub
		return []string{fmt.Sprintf("%s  %s %s  on %s  model %s  [untrusted: withheld; written by %s]", stub.Name, stub.State,
			time.Duration(stub.Age)*time.Second, stub.Host, stub.Model, stub.Writer)}
	}
	head := agent.Name
	if agent.Person {
		head += "  (you)"
	}
	if agent.State != "" {
		head += fmt.Sprintf("  %s %s", agent.State, time.Duration(agent.StatusAge)*time.Second)
	} else if !agent.Person {
		head += "  no status yet"
	}
	if agent.Stopped {
		// until its next prompt
		head += "  stopped"
	}
	if agent.Host != "" {
		head += "  on " + agent.Host
	}
	if agent.Model != "" {
		head += "  model " + agent.Model
	}
	if agent.Parent != "" {
		head += "  launched by " + agent.Parent
	}
	if agent.Retired != "" {
		head += "  retired " + agent.Retired
	}
	if !agent.Trusted {
		head += "  [untrusted]"
	}
	lines := []string{head}
	if agent.Activity != "" {
		lines = append(lines, "  doing: "+agent.Activity)
	}
	if agent.Task != "" {
		lines = append(lines, "  task: "+agent.Task)
	}
	if clock := sidecar.AgentClockText(agent.Deadline, agent.FirstPass, time.Local); clock != "" {
		lines = append(lines, "  "+clock)
	}
	if agent.Check.Told() {
		lines = append(lines, "  "+agent.Check.Text())
	}
	if agent.Summary != "" {
		lines = append(lines, fmt.Sprintf("  summary, %s old:", time.Duration(agent.SummaryAge)*time.Second))
		for _, line := range strings.Split(agent.Summary, "\n") {
			lines = append(lines, "    "+line)
		}
	} else if agent.SummaryNotRead {
		lines = append(lines, "  summary: not found yet under many versions of other writers, the next list reads on")
	}
	return lines
}

// ur agents revoke <name>.
func runUrAgentsRevoke(ctx context.Context, cli *urCli, options docopt.Opts) error {
	name := urOptionString(options, "<name>")
	confirmed, err := confirmOnTty(cli, "End the agent "+urSearchSafe(name)+" on this device for good? What it does in sidecar now stops, its key is "+
		"deleted, its leave to write to support without asking you ends, and messages it has not sent yet are dropped. Its files and its record stay. "+
		"A session that starts under the name later is a new agent.")
	if err != nil {
		return err
	}
	if !confirmed {
		return errors.New("nothing was ended")
	}
	end := &sidecar.AgentEnd{}
	params := &sidecar.DaemonAgentsRevokeParams{Network: urOptionString(options, "--network"), Name: name}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodAgentsRevoke, params, true, end); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		encoded, err := urSearchJson(end)
		if err != nil {
			return err
		}
		_, err = cli.stdout.Write(encoded)
		return err
	}
	line := string(end.Name) + " has ended"
	if 0 < end.Stopped {
		line += ", and what it was doing is stopped"
	}
	if !end.Retired {
		line += "; it leaves your list when the network can be reached"
	}
	cli.printf("%s\n", urSearchSafe(line))
	return nil
}
