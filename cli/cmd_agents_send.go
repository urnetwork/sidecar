// ur agents send, broadcast, reply and inbox (DESIGN-COMPUTE §15.1's ur agents rows, §20.7's person in a thread and
// trust rows, §20.8; SKILL-M11-08): the person's messages to their agents and the threads they come back in, through
// ur daemon's agents methods (the root's agents_daemon.go, registered here with urDaemonMethodExtensions).
//
//	ur agents send <name> <text> [--subject=<subject>]
//	ur agents broadcast <text> [--team] [--subject=<subject>]
//	ur agents reply <thread> <text> [--to=<name>]
//	ur agents inbox [--thread=<thread>] [--untrusted=<untrusted>]
//
// The person's input path: send, broadcast and reply show the message on /dev/tty and ask; a yes is sent confirmed,
// and the daemon writes it as the person's own words (§20.7's kind (a), bound to no run) only when no harness process
// is among this ur's ancestors, which it reads from the peer's pid. Under a harness it is that run's message, its
// session agent's, untrusted, whatever the terminal answered. With no terminal to ask the call goes unconfirmed, and the
// daemon refuses it unless a harness is an ancestor: the person's path is refused, never written down as someone
// else's. A no sends nothing.
//
// Kind 24 (DESIGN-COMPUTE §16.3's 24 row; SKILL-M13-01): under a harness, a send, broadcast or reply that leaves the
// member (to another member's agent, by a thread whose other side is one, or into a thread where another member's
// agents read) is an outward action, filed through this daemon's gate as ur agents send, broadcast or reply, bound to the
// run this ur's ancestry binds and carrying its taint reasons. The call then answers the gate's pending approval, which
// a person decides on another device (ur approve); the same command run again once it is approved spends that approval
// and sends, its action built byte for byte the same.
//
// inbox prints the person's threads, or one: each message with its verified sender and how its trust reads, an
// untrusted writer's text withheld off a terminal unless --untrusted include, which taints first each run this ur's
// ancestry binds, as ur agents ls does. Every text is printed safe: controls and bidi controls dropped.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// What a no on the terminal answers.
var errUrAgentsNotSent = errors.New("not sent")

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAgentsMethods)
}

// The agents methods over target, where it hosts Sidecars: the caller's ancestry and its runs' taint read from the
// peer's pid; a caller the daemon cannot name is under a harness, and has no runs to taint, so it gets no untrusted text.
func urAgentsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	backends := &sidecar.DaemonAgentsBackends{
		UnderHarness: func(ctx context.Context, call *sidecar.DaemonCall) bool {
			pid := urCallPid(call)
			if pid <= 0 || call.Sidecar == nil {
				return true
			}
			return call.Sidecar.HarnessAncestor(ctx, pid)
		},
		TaintAncestors: func(ctx context.Context, call *sidecar.DaemonCall) error {
			pid := urCallPid(call)
			if pid <= 0 || call.Sidecar == nil {
				return errors.New("the caller's process cannot be read, so no untrusted text is returned")
			}
			return call.Sidecar.TaintAncestorRuns(ctx, pid)
		},
		AncestorRun: func(ctx context.Context, call *sidecar.DaemonCall) (*sidecar.AgentsAncestorRun, error) {
			pid := urCallPid(call)
			if pid <= 0 || call.Sidecar == nil {
				// a caller whose ancestry cannot be read: its run cannot be told, the closed reading
				return &sidecar.AgentsAncestorRun{Bound: true, Tainted: true}, nil
			}
			return call.Sidecar.AgentsAncestorRun(ctx, pid)
		},
		Authorize: urAgentsAuthorize,
	}
	return append(sidecar.DaemonAgentsMethods(backends), sidecar.DaemonRunsMethods(backends)...)
}

// Files a kind-24 use for an agents.send call under a harness through its Sidecar's gate, bound to the tainted run its
// ancestry binds where it names one: the effect's outcome, or the gate's pending approval as the call's error.
func urAgentsAuthorize(ctx context.Context, call *sidecar.DaemonCall, run *sidecar.AgentsAncestorRun, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
	if call.Sidecar == nil || request == nil {
		return nil, sidecar.ErrSidecarGateDenied
	}
	var runId *sidecar.Id
	if run != nil && run.Tainted && run.RunId != (sidecar.Id{}) {
		bound := run.RunId
		runId = &bound
	}
	action, err := sidecar.NewSidecarAction(request.Action, request.PolicyRisk, request.AgentAskedRisk, runId, nil)
	if err != nil {
		return nil, err
	}
	action.Summary, action.Effect = request.Summary, request.Effect
	if err := call.Sidecar.Authorize(ctx, action, nil); err != nil {
		return nil, err
	}
	return action.Outcome, nil
}

// ur agents send <name> <text>.
func runUrAgentsSend(ctx context.Context, cli *urCli, options docopt.Opts) error {
	name := urOptionString(options, "<name>")
	params := &sidecar.DaemonAgentsSendParams{Network: urOptionString(options, "--network"), To: name,
		Subject: urOptionString(options, "--subject"), Body: urOptionString(options, "<text>")}
	return urAgentsSendConfirmed(ctx, cli, options, params, "to "+name)
}

// ur agents broadcast <text> [--team].
func runUrAgentsBroadcast(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &sidecar.DaemonAgentsSendParams{Network: urOptionString(options, "--network"), Broadcast: true,
		Subject: urOptionString(options, "--subject"), Body: urOptionString(options, "<text>")}
	where := "to every agent"
	if urOptionBool(options, "--team") {
		params.Scope = sidecar.AgentFindScopeTeam
		where = "to every agent on this Team"
	}
	return urAgentsSendConfirmed(ctx, cli, options, params, where)
}

// ur agents reply <thread> <text>.
func runUrAgentsReply(ctx context.Context, cli *urCli, options docopt.Opts) error {
	thread := urOptionString(options, "<thread>")
	params := &sidecar.DaemonAgentsSendParams{Network: urOptionString(options, "--network"), Thread: thread,
		To: urOptionString(options, "--to"), Body: urOptionString(options, "<text>")}
	return urAgentsSendConfirmed(ctx, cli, options, params, "in thread "+sidecar.ToolIdTextOf(thread))
}

// Shows the message on /dev/tty and sends it confirmed on a yes, unconfirmed where no terminal answers (see the file
// header), and prints what was written.
func urAgentsSendConfirmed(ctx context.Context, cli *urCli, options docopt.Opts, params *sidecar.DaemonAgentsSendParams, where string) error {
	question := "Send this message " + where
	if params.Subject != "" {
		question += ", subject " + urSearchSafe(params.Subject)
	}
	question += ", as you?\n" + urSearchSafe(params.Body) + "\n"
	confirmed, err := confirmOnTty(cli, question)
	switch {
	case errors.Is(err, errUrNoTty):
		// no terminal: the daemon writes it as a harness run's, where one is this ur's ancestor, or refuses it
		confirmed = false
	case err != nil:
		return err
	case !confirmed:
		return errUrAgentsNotSent
	}
	reply := &sidecar.DaemonAgentsSendReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodAgentsSend, params, confirmed, reply); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		if sent := reply.AgentSendToolResult; sent != nil {
			urWriteIds(&sent.Id, &sent.Thread, &sent.Repo)
		}
		encoded, err := urSearchJson(reply)
		if err != nil {
			return err
		}
		_, err = cli.stdout.Write(encoded)
		return err
	}
	if reply.AgentSendToolResult == nil {
		return errors.New("the daemon answered no message")
	}
	as := "as you"
	if !reply.Person {
		as = "as your harness run's agent, which its readers take as untrusted"
	}
	line := fmt.Sprintf("sent %s %d of thread %s to %s, %s", reply.Kind, reply.Seq, sidecar.ToolIdTextOf(reply.Thread), reply.To, as)
	switch {
	case reply.RecipientStopped:
		// no message starts a turn of it, the person's own neither (owner decision 1477)
		line += fmt.Sprintf("; %s was stopped, and reads it at its next prompt", reply.To)
	case reply.RecipientState != "":
		line += fmt.Sprintf("; %s is %s", reply.To, reply.RecipientState)
	}
	cli.printf("%s\n", urSearchSafe(line))
	return nil
}

// ur agents inbox [--thread=<thread>].
func runUrAgentsInbox(ctx context.Context, cli *urCli, options docopt.Opts) error {
	untrusted, err := urSearchUntrusted(cli, urOptionString(options, "--untrusted"))
	if err != nil {
		return err
	}
	params := &sidecar.DaemonAgentsInboxParams{Network: urOptionString(options, "--network"), Thread: urOptionString(options, "--thread"),
		Untrusted: untrusted}
	inbox := &sidecar.AgentPersonInbox{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodAgentsInbox, params, false, inbox); err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		for _, thread := range inbox.Threads {
			urWriteIds(&thread.Thread, &thread.Repo)
			for _, message := range thread.Messages {
				urWriteIds(&message.Id, &message.Thread, &message.Repo)
				for _, ref := range message.Refs {
					urWriteIds(&ref.Repo)
				}
			}
		}
		encoded, err := urSearchJson(inbox)
		if err != nil {
			return err
		}
		_, err = cli.stdout.Write(encoded)
		return err
	}
	if len(inbox.Threads) == 0 {
		cli.printf("no threads\n")
		return nil
	}
	for i, thread := range inbox.Threads {
		if 0 < i {
			cli.printf("\n")
		}
		head := "thread " + sidecar.ToolIdTextOf(thread.Thread)
		if thread.ToAll {
			head += "  to every agent"
		}
		if thread.Closed {
			head += "  closed"
		}
		cli.printf("%s\n", urSearchSafe(head))
		for _, message := range thread.Messages {
			for _, line := range urAgentsInboxLines(message) {
				cli.printf("%s\n", urSearchSafe(line))
			}
		}
	}
	if 0 < inbox.Withheld {
		cli.printf("%s\n", urSearchSafe(fmt.Sprintf("-- %d messages' text withheld: untrusted writers wrote it; --untrusted include shows it", inbox.Withheld)))
	}
	if 0 < inbox.NotRead {
		cli.printf("%s\n", urSearchSafe(fmt.Sprintf("-- %d messages not shown yet: they were written over many times, and the next call reads on", inbox.NotRead)))
	}
	if 0 < inbox.More {
		cli.printf("%s\n", urSearchSafe(fmt.Sprintf("-- %d more messages: --thread shows one thread whole", inbox.More)))
	}
	return nil
}

// One message's lines: its head, then its subject and body indented, or the withheld mark.
func urAgentsInboxLines(message *sidecar.AgentInboxMessage) []string {
	head := fmt.Sprintf("  %d %s from %s (%s) to %s, %s", message.Seq, message.Kind, message.From, message.Trust, message.To, message.Created)
	lines := []string{head}
	if message.Withheld {
		return append(lines, "    [untrusted: withheld]")
	}
	if message.Subject != "" {
		lines = append(lines, "    subject: "+message.Subject)
	}
	for _, line := range strings.Split(message.Body, "\n") {
		if line != "" {
			lines = append(lines, "    "+line)
		}
	}
	return lines
}
