// ur harness continue and ur harness export (DESIGN-COMPUTE §24.6, §24.7, §24.9; CTXH-M11-05; D-CTXH-5, D-CTXH-11):
//
//	ur harness continue <run> [--enclave=<name> | --device=<device>] [--at=<node>] [--model=<name>] [--name=<name>] [--network=<net>]
//	ur harness export <run> [--out=<path>] [--network=<net>]
//
// continue reads the run from the member's vault and starts a new run in the daemon's Harness that hangs from it
// (the root's session_continue.go): from its tip, refused while the run is live, or with --at a fork at that node, any
// node of it this device holds, named by its id or by its first hex characters as `ur harness show` prints them. It
// prints what the new run takes first: the node, the model and the one it replaces, the taint and the private mark it
// carries, and what this device does not hold; then it asks on the terminal, and the daemon takes the continuation as
// the person's act alone. The new agent's name and run follow, and `ur harness --agent=<name>` talks to it. An enclave preview
// pins the incarnation and egress for the person to review before anything reaches that Harness.
//
// export writes the run as Pi's v3 JSONL, every node and part, which Pi and PiG open (the root's session_export_pi.go).
// It asks on the terminal before anything is read; the daemon then taints the runs of a harness among this process's
// ancestors, files the export's disclosure entry in the vault and answers the lines once it lands, with email
// addresses and phone numbers hashed under record.redact.pii. The lines go to stdout, or with --out to a new file.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "continue",
		usage: "  ur harness continue <run> [--enclave=<name> | --device=<device>] [--at=<node>] [--model=<name>] [--name=<name>] [--network=<net>]",
		run:   runUrHarnessContinue,
	})
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "export",
		usage: "  ur harness export <run> [--out=<path>] [--network=<net>]",
		run:   runUrHarnessExport,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urHarnessHistoryMethods)
}

// What the history methods act on: a daemon target that runs a Sidecar's record and Harness. pid is the caller's, as
// the daemon read it.
type urHarnessHistoryTarget interface {
	harnessContinuePlan(ctx context.Context, params *sidecar.HarnessContinueParams) (*sidecar.SessionContinuePlan, error)
	harnessContinue(ctx context.Context, params *sidecar.HarnessContinueParams, pid int, confirmed bool) (*sidecar.SessionContinued, error)
	harnessExport(ctx context.Context, params *sidecar.HarnessExportParams, pid int, confirmed bool) (*sidecar.HarnessExportReply, error)
}

// The continuer of the network a call names, of the only one hosted where it names none, once that network's log stands:
// before that the vault a run is read from has no name.
func (self *urDaemonNetwork) sessionContinue(ctx context.Context, network string) (*sidecar.Sidecar, *sidecar.SessionContinue, error) {
	running, _, err := self.standingRecordOf(ctx, network)
	if err != nil {
		return nil, nil, err
	}
	continues, err := running.SessionContinue()
	if err != nil {
		return nil, nil, err
	}
	return running, continues, nil
}

func (self *urDaemonNetwork) harnessContinuePlan(ctx context.Context, params *sidecar.HarnessContinueParams) (*sidecar.SessionContinuePlan, error) {
	_, continues, err := self.sessionContinue(ctx, params.Network)
	if err != nil {
		return nil, err
	}
	return continues.Plan(ctx, &params.SessionContinueSpec)
}

// The person's act alone: confirmed, with no harness process among the caller's ancestors.
func (self *urDaemonNetwork) harnessContinue(ctx context.Context, params *sidecar.HarnessContinueParams, pid int, confirmed bool) (*sidecar.SessionContinued, error) {
	running, continues, err := self.sessionContinue(ctx, params.Network)
	if err != nil {
		return nil, err
	}
	if !confirmed || pid <= 0 || running.HarnessAncestor(ctx, pid) {
		return nil, sidecar.ErrHarnessPersonOnly
	}
	continued, err := continues.ContinueConfirmed(ctx, &params.SessionContinueSpec, sidecar.SidecarActConfirmed)
	if err != nil {
		return nil, err
	}
	if params.Enclave != "" {
		return continued, nil
	}
	if harness, err := running.Harness(); err == nil {
		harness.OpenView(continued.AgentId)
	}
	return continued, nil
}

// A harness ancestor's runs tainted first, then the run exported under the network's capture redactor.
func (self *urDaemonNetwork) harnessExport(ctx context.Context, params *sidecar.HarnessExportParams, pid int, confirmed bool) (*sidecar.HarnessExportReply, error) {
	running, record, err := self.standingRecordOf(ctx, params.Network)
	if err != nil {
		return nil, err
	}
	if err := running.TaintAncestorRuns(ctx, pid); err != nil {
		return nil, fmt.Errorf("the runs of the harness this command runs under could not be tainted: %w", err)
	}
	args := &sidecar.SessionPiExportArgs{RunId: params.Run, Confirmed: confirmed}
	if spool, err := running.Spool(); err == nil {
		args.Redactor = spool.Redactor()
	}
	exported, err := record.SessionPiExport().Export(ctx, args)
	if err != nil {
		return nil, err
	}
	return sidecar.HarnessExportReplyOf(exported), nil
}

// The history methods over target, when it runs a Sidecar's record and Harness.
func urHarnessHistoryMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	history, ok := target.(urHarnessHistoryTarget)
	if !ok {
		return nil
	}
	continueParams := func(call *sidecar.DaemonCall) (*sidecar.HarnessContinueParams, error) {
		params := &sidecar.HarnessContinueParams{}
		if err := decodeUrParams(call, params); err != nil || params.RunId == (sidecar.Id{}) {
			return nil, errors.New("a continuation takes a run")
		}
		return params, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: sidecar.HarnessDaemonMethodContinuePlan,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := continueParams(call)
				if err != nil {
					return nil, err
				}
				return history.harnessContinuePlan(ctx, params)
			},
		},
		{
			Name:    sidecar.HarnessDaemonMethodContinue,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, err := continueParams(call)
				if err != nil {
					return nil, err
				}
				return history.harnessContinue(ctx, params, urCallPid(call), call.Confirmed)
			},
		},
		{
			Name:    sidecar.HarnessDaemonMethodExport,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.HarnessExportParams{}
				if err := decodeUrParams(call, params); err != nil || params.Run == (sidecar.Id{}) {
					return nil, errors.New("an export takes a run")
				}
				return history.harnessExport(ctx, params, urCallPid(call), call.Confirmed)
			},
		},
	}
}

// What a continuation takes, as the person reads it before the question.
func printUrHarnessContinuePlan(out interface{ Write([]byte) (int, error) }, plan *sidecar.SessionContinuePlan) {
	fmt.Fprintf(out, "%s run %s from node %s (last on device %s)\n", plan.Act, plan.RunId, plan.NodeId, plan.WriterSidecarId)
	if review := plan.Enclave; review != nil {
		target := review.Target
		fmt.Fprintf(out, "  enclave %q (%s), incarnation %d, egress %q\n", target.Name, target.EnclaveId, target.Incarnation, target.Egress)
		if target.ReachesListeners {
			fmt.Fprintln(out, "  listener rules allow access to other devices")
		}
		if plan.Private {
			fmt.Fprintln(out, "  this context includes private data such as mail, calendars, account results or vault files")
		}
	}
	model := plan.Model
	if plan.PreviousModel != "" {
		model += " in place of " + plan.PreviousModel
		if !plan.PreviousModelHere {
			model += ", which this device cannot run"
		}
	}
	fmt.Fprintf(out, "  model: %s\n", model)
	fmt.Fprintf(out, "  context: %d nodes, %d flagged, %d untrusted\n", plan.NodeCount, plan.FlaggedCount, plan.UntrustedCount)
	carries := []string{}
	if plan.Tainted {
		carries = append(carries, "taint: its sends wait for you")
	}
	if plan.Private {
		carries = append(carries, "the private mark")
	}
	if plan.LimitedUse {
		carries = append(carries, "the limited_use mark")
	}
	if 0 < len(carries) {
		fmt.Fprintf(out, "  carries: %s\n", strings.Join(carries, "; "))
	}
	if plan.Cut {
		fmt.Fprintf(out, "  earlier nodes are not held here (erased, withheld or dropped): the context starts after them\n")
	}
	if 0 < plan.PrunedPartCount {
		fmt.Fprintf(out, "  %d parts not held here read as their markers\n", plan.PrunedPartCount)
	}
	fmt.Fprintf(out, "  it gets the context, not the workspace; web search results stay stubs, so it searches again\n")
}

// Prints the plan, asks on the terminal, then has the daemon start the new run.
func runUrHarnessContinue(ctx context.Context, cli *urCli, options docopt.Opts) error {
	runId, err := parseUrRecordId(urOptionString(options, "<run>"))
	if err != nil {
		return err
	}
	params := &sidecar.HarnessContinueParams{Network: urOptionString(options, "--network"), SessionContinueSpec: sidecar.SessionContinueSpec{
		RunId: runId, Enclave: urOptionString(options, "--enclave"), At: urOptionString(options, "--at"), Model: urOptionString(options, "--model"), Name: urOptionString(options, "--name"),
	}}
	if params.At != "" {
		params.Act = sidecar.SessionContinueActFork
	}
	device, err := urHarnessDeviceSelector(options)
	if err != nil {
		return err
	}
	if device != "" {
		return cli.continueHarnessDevice(ctx, params.Network, device, &params.SessionContinueSpec)
	}
	plan := &sidecar.SessionContinuePlan{}
	if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodContinuePlan, params, false, plan); err != nil {
		return err
	}
	where := "here"
	if params.Enclave != "" {
		if plan.RunId != runId || plan.Enclave == nil || plan.Enclave.Target.Name != params.Enclave ||
			plan.Enclave.ConfirmationId == (sidecar.Id{}) || plan.NodeId == (sidecar.Id{}) {
			return sidecar.ErrSessionEnclaveConfirm
		}
		where = fmt.Sprintf("in enclave %q", params.Enclave)
	}
	switch {
	case plan.Live && plan.HeldBy != "":
		return fmt.Errorf("run %s is live: %s holds it; fork it with --at, or continue once that device is done", plan.RunId, plan.HeldBy)
	case plan.Live:
		return fmt.Errorf("run %s is live: its agent is %s; fork it with --at, or continue once it is idle", plan.RunId, plan.LiveState)
	case plan.LiveUnknown != "":
		return fmt.Errorf("whether run %s is live could not be read (%s); fork it with --at instead", plan.RunId, plan.LiveUnknown)
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	printUrHarnessContinuePlan(tty, plan)
	tty.Close()
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Start a new run %s that %ss run %s on %s?", where, plan.Act, plan.RunId, plan.Model))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing was started\n")
		return nil
	}
	if params.Enclave != "" {
		params.Confirmed = plan
	}
	continued := &sidecar.SessionContinued{}
	if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodContinue, params, true, continued); err != nil {
		return err
	}
	if params.Enclave != "" {
		cli.printf("agent %q (%s) runs %s in enclave %q, continuing run %s\n", continued.Name, continued.AgentId, continued.NewRunId, params.Enclave, plan.RunId)
		return nil
	}
	cli.printf("agent %s (%s) runs %s, continuing run %s; ur harness --agent=%s talks to it\n", continued.Name, continued.AgentId,
		continued.NewRunId, plan.RunId, continued.Name)
	return nil
}

// Asks on the terminal before anything is read, then writes the lines the daemon answers.
func runUrHarnessExport(ctx context.Context, cli *urCli, options docopt.Opts) error {
	runId, err := parseUrRecordId(urOptionString(options, "<run>"))
	if err != nil {
		return err
	}
	params := &sidecar.HarnessExportParams{Network: urOptionString(options, "--network"), Run: runId}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("Export run %s as a Pi session: every node and part of its context leaves the vault, "+
		"email addresses and phone numbers hashed, the export recorded in your vault. A copy that leaves is beyond recall. Go on?", runId))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing was exported\n")
		return nil
	}
	out := urOptionString(options, "--out")
	var file *os.File
	if out != "" {
		if file, err = createUrRecordOut(out); err != nil {
			return err
		}
	}
	reply := &sidecar.HarnessExportReply{}
	if err := cli.callDaemon(ctx, sidecar.HarnessDaemonMethodExport, params, true, reply); err != nil {
		if file != nil {
			file.Close()
			os.Remove(file.Name())
		}
		return err
	}
	text := ""
	if 0 < len(reply.Lines) {
		text = strings.Join(reply.Lines, "\n") + "\n"
	}
	notes := fmt.Sprintf("%d nodes, %d addresses and numbers hashed", reply.NodeCount, reply.PiiCount)
	if 0 < reply.UnheldCount {
		notes += fmt.Sprintf(", %d nodes not held here left out", reply.UnheldCount)
	}
	if 0 < reply.PrunedPartCount {
		notes += fmt.Sprintf(", %d parts as their markers", reply.PrunedPartCount)
	}
	if file == nil {
		cli.printf("%s", text)
		fmt.Fprintf(cli.stderr, "exported run %s: %s\n", runId, notes)
		return nil
	}
	if err := writeUrRecordOut(file, []byte(text)); err != nil {
		return err
	}
	fmt.Fprintf(cli.stderr, "wrote run %s to %s: %s\n", runId, file.Name(), notes)
	return nil
}
