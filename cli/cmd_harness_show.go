// ur harness show (DESIGN-COMPUTE §24.6, CTXH-M11-04; D-CTXH-4):
//
//	ur harness show <run> [--call=<n>] [--network=<net>]
//
// A run's session tree from the member's vault, or with --call the context the run's nth model call saw, rebuilt by the
// renderer its CallContext names and checked against its request_sha256 (session_rebuild.go): verified, unverifiable at
// a node, inexact, or an alarm. The daemon taints each run whose harness process is among this process's ancestors
// before it reads anything (DESIGN §16.10's cli rule, Sidecar.TaintAncestorRuns), and a refused taint reads nothing. A
// run's text goes only to a terminal: off one, the daemon answers stubs alone, each node's place, type and size with
// no text, so an agent's shell that runs ur reads none of it.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The same explanation accompanies the model list and the run's recorded strength (§42.5).
const urHarnessStrengthExplanation = "More structure for smaller models, less for strong ones."

// The control method ur harness show calls.
const urMethodHarnessShow = sidecar.HarnessDaemonMethodShow

func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "show",
		usage: "  ur harness show <run> [--call=<n>] [--network=<net>]",
		run:   runUrHarnessShow,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urHarnessShowMethods)
}

// The method's wire, the library's.
type (
	urHarnessShowParams  = sidecar.HarnessShowParams
	urHarnessShowNode    = sidecar.HarnessShowNode
	urHarnessShowMessage = sidecar.HarnessShowMessage
	urHarnessShowCall    = sidecar.HarnessShowCall
	urHarnessShowReply   = sidecar.HarnessShowReply
)

// What the show method acts on: a daemon target that runs a Sidecar's record. pid is the caller's, as the daemon read
// it; taint runs before show, and a taint that fails stops the call.
type urHarnessShowTarget interface {
	harnessShowTaint(ctx context.Context, network string, pid int) error
	harnessShow(ctx context.Context, params *urHarnessShowParams) (*urHarnessShowReply, error)
}

// The show method over target, when it runs a Sidecar's record.
func urHarnessShowMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	shows, ok := target.(urHarnessShowTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMethodHarnessShow,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urHarnessShowParams{}
			if err := decodeUrParams(call, params); err != nil || params.Run == "" || params.Call < 0 {
				return nil, errors.New("ur harness show takes a run and a call from 1")
			}
			// the caller's ancestry first, before anything of the run is read
			if err := shows.harnessShowTaint(ctx, params.Network, urCallPid(call)); err != nil {
				return nil, err
			}
			return shows.harnessShow(ctx, params)
		},
	}}
}

// Taints each run of the network the call names, of the only one hosted where it names none, whose harness process is
// among pid's ancestors.
func (self *urDaemonNetwork) harnessShowTaint(ctx context.Context, network string, pid int) error {
	running, err := self.mailSidecar(network)
	if err != nil {
		return err
	}
	return urHarnessTaintError(running.TaintAncestorRuns(ctx, pid))
}

// What ur harness show and export say where the daemon can't tell what runs them: its process has ended or is not named,
// or a program above it does not read, so a run may be above it that nobody would taint.
var errUrHarnessCallerUntold = errors.New("ur can't tell which program started this command, so it gives out nothing of a session: run it in a terminal window you opened yourself")

// A taint's err as the two commands say it, nil for none.
func urHarnessTaintError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sidecar.ErrProcessUnknown) || errors.Is(err, sidecar.ErrProcessAncestryUntold):
		return errUrHarnessCallerUntold
	default:
		return fmt.Errorf("the runs of the harness this command runs under could not be tainted: %w", err)
	}
}

// The run's tree, or a call's rebuilt context, from the member's vault.
func (self *urDaemonNetwork) harnessShow(ctx context.Context, params *urHarnessShowParams) (*urHarnessShowReply, error) {
	// as every command that reads the record waits: before the log is read this member has no vault here
	running, _, err := self.standingRecordOf(ctx, params.Network)
	if err != nil {
		return nil, err
	}
	return running.HarnessShow(ctx, params)
}

// A 16-byte id's first 8 hex characters, as the tree names a node; "-" for none.
func urHarnessShowShort(idHex string) string {
	if idHex == "" {
		return "-"
	}
	return idHex[:min(8, len(idHex))]
}

// The model that answered a call and the effort it was asked for, empty where the record holds neither.
func urHarnessShowModel(model string, effort sidecar.InferEffort) string {
	switch {
	case model == "":
		return ""
	case effort == "":
		return model
	}
	return model + ", effort " + string(effort)
}

// Runs ur harness show.
func runUrHarnessShow(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urHarnessShowParams{Run: urOptionString(options, "<run>"), Network: urOptionString(options, "--network"), Terminal: cli.stdoutIsTerminal()}
	if text := urOptionString(options, "--call"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 {
			return fmt.Errorf("--call takes a call's number from 1, not %q", text)
		}
		params.Call = n
	}
	reply := &urHarnessShowReply{}
	if err := cli.callDaemon(ctx, urMethodHarnessShow, params, false, reply); err != nil {
		return err
	}
	printUrHarnessShow(cli, reply)
	return nil
}

// The reply as a person reads it: on a terminal, each node or message with its text; off one, each as a stub.
func printUrHarnessShow(cli *urCli, reply *urHarnessShowReply) {
	switch reply.Strength {
	case sidecar.HarnessStrengthStrong:
		cli.printf("Strong harness\n%s\n", urHarnessStrengthExplanation)
	case sidecar.HarnessStrengthWeak:
		cli.printf("Weak harness\n%s\n", urHarnessStrengthExplanation)
	}
	if line := urHarnessSettingsLine(reply.Settings); line != "" {
		cli.printf("%s\n", line)
	}
	if reply.Personal != nil {
		names := []string{}
		for _, name := range reply.Personal.Fields() {
			names = append(names, urHarnessSettingName(name))
		}
		cli.printf("yours of these: %s\n", strings.Join(names, ", "))
	}
	if reply.Call == nil {
		cli.printf("run %s: %d nodes, %d model calls\n", reply.RunId, len(reply.Nodes), reply.CallCount)
		for _, node := range reply.Nodes {
			flags := []string{node.State}
			if node.Untrusted {
				flags = append(flags, "untrusted")
			}
			if node.Invalid != "" {
				flags = append(flags, "invalid: "+node.Invalid)
			}
			cli.printf("%s <- %s %s, %d bytes (%s)\n", urHarnessShowShort(node.NodeId), urHarnessShowShort(node.ParentNodeId), node.Type,
				node.ByteCount, strings.Join(flags, ", "))
			if reply.Stubbed {
				continue
			}
			if node.Item != "" {
				cli.printf("  %s\n", node.Item)
			}
		}
		for _, call := range reply.Calls {
			if line := urHarnessShowModel(call.Model, call.Effort); line != "" {
				cli.printf("call %d: %s\n", call.N, line)
			}
		}
		if reply.Stubbed {
			cli.printf("[the run's text prints only to a terminal]\n")
		}
		return
	}
	call := reply.Call
	cli.printf("run %s, call %d of %d: %s, renderer %s", reply.RunId, call.N, reply.CallCount, call.Check, call.Renderer)
	if call.Fault != "" {
		cli.printf(", %s fault", call.Fault)
	}
	if call.Why != "" {
		cli.printf(" (%s)", call.Why)
	}
	if !call.Exact {
		cli.printf(", sent with %d redactions, %d stubs, %d omitted parts and %d mail references", call.Redactions, call.Stubs,
			call.Omitted, call.MailReferences)
	}
	cli.printf("\n")
	if line := urHarnessShowModel(call.Model, call.Effort); line != "" {
		cli.printf("%s\n", line)
	}
	for _, row := range call.Path {
		if row.Check != string(sidecar.SessionCheckVerified) {
			cli.printf("  node %s: %s, %s\n", urHarnessShowShort(row.NodeId), row.Check, row.Why)
		}
	}
	for _, message := range call.Messages {
		if reply.Stubbed {
			cli.printf("[%s: %d bytes; printed only to a terminal]\n", message.Role, message.ByteCount)
			continue
		}
		cli.printf("== %s ==\n%s\n", message.Role, message.Text)
		for _, toolCall := range message.ToolCalls {
			cli.printf("-> %s\n", toolCall)
		}
	}
}
