// ur calendar proposed (DESIGN-COMPUTE §23.11): the events that a session's agent proposed and no calendar took, and the
// person's answer to each:
//
//	ur calendar proposed <run>                      the events, numbered from 1, with what the person answered
//	ur calendar proposed <run> <event> --add        opens it in the person's calendar app, where they save it
//	ur calendar proposed <run> <event> --out=<file> writes it as an .ics file, - for the output
//	ur calendar proposed <run> <event> --no         the person doesn't want it
//	ur calendar proposed <run> <event> --undo       takes the answer back
//
// The events are text of a session: the daemon taints the runs above this process before it reads any, as for ur harness
// show, and takes an answer from no agent's shell. Every string reaches the terminal through HarnessSanitizeLine.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var (
	errUrCalendarProposedArgs = errors.New("ur calendar proposed takes a session's id, and an event's number with one of --add, --no, --undo or --out")
	errUrCalendarProposedNone = errors.New("the session proposed no event of that number: ur calendar proposed <run> lists them")
)

// Opens a file in the program that the system has for it. A test puts its own.
var urCalendarOpenFile = openUrcliBrowser

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urCalendarProposedMethods)
}

// The methods over target, where it hosts Sidecars. An answer is refused under a harness before its handler runs.
func urCalendarProposedMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	methods := []*sidecar.DaemonMethod{}
	for _, method := range sidecar.DaemonCalendarProposedMethods(func(ctx context.Context, call *sidecar.DaemonCall) error {
		// the network whose session is read, which the call names
		return urHarnessTaintError(call.Sidecar.TaintAncestorRuns(ctx, urCallPid(call)))
	}) {
		copied := *method
		if method.Confirm {
			copied.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if urCalendarUnderHarness(ctx, call) {
					return nil, errUrCalendarUnderHarness
				}
				return method.Handler(ctx, call)
			}
		}
		methods = append(methods, &copied)
	}
	return methods
}

func runUrCalendarProposed(ctx context.Context, cli *urCli, options docopt.Opts) error {
	runId, network := urOptionString(options, "<run>"), urOptionString(options, "--network")
	if _, err := sidecar.ParseId(runId); err != nil {
		return errUrCalendarProposedArgs
	}
	reply := &sidecar.DaemonCalendarProposedReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodCalendarProposed, &sidecar.DaemonCalendarProposedParams{Network: network, Run: runId}, false, reply); err != nil {
		return err
	}
	text := urOptionString(options, "<event>")
	if text == "" {
		return printUrCalendarProposed(cli, reply, urOptionBool(options, "--json"))
	}
	number, err := strconv.Atoi(text)
	if err != nil || number < 1 {
		return errUrCalendarProposedArgs
	}
	if len(reply.Events) < number {
		return errUrCalendarProposedNone
	}
	event := reply.Events[number-1]
	answer := func(state string) error {
		var answered json.RawMessage
		return cli.callDaemon(ctx, sidecar.DaemonMethodCalendarProposedAnswer,
			&sidecar.DaemonCalendarProposedAnswerParams{Network: network, Uid: event.Uid, State: state}, true, &answered)
	}
	switch out := urOptionString(options, "--out"); {
	case urOptionBool(options, "--no"):
		if err := answer(sidecar.CalendarOfferDeclined); err != nil {
			return err
		}
		cli.printf("not added: ur calendar proposed %s %d --undo takes that back\n", sidecar.ToolIdTextOf(runId), number)
		return nil
	case urOptionBool(options, "--undo"):
		if err := answer(""); err != nil {
			return err
		}
		cli.printf("taken back: the event is open again\n")
		return nil
	case out == "-":
		cli.stdout.Write(event.Ics)
	case out != "":
		// a file that is there already is somebody's
		file, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = file.Write(event.Ics)
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
		cli.printf("written: open it with your calendar app to add the event\n")
	default:
		directory, err := os.MkdirTemp("", "ur-event-")
		if err != nil {
			return err
		}
		// the calendar app reads it after ur has ended, so it stays there
		name := filepath.Join(directory, "event.ics")
		if err := os.WriteFile(name, event.Ics, 0o600); err != nil {
			return err
		}
		if err := urCalendarOpenFile(name); err != nil {
			return fmt.Errorf("no calendar app opened it (%w): use --out=<file>", err)
		}
		cli.printf("opened in your calendar app: save the event there\n")
	}
	return answer(sidecar.CalendarOfferOpened)
}

// The events as a person reads them, or as JSON.
func printUrCalendarProposed(cli *urCli, reply *sidecar.DaemonCalendarProposedReply, asJson bool) error {
	if asJson {
		data, err := json.Marshal(reply)
		if err != nil {
			return err
		}
		cli.stdout.Write(append(sidecar.HarnessJsonTerminalSafe(data), '\n'))
		return nil
	}
	if len(reply.Events) == 0 {
		cli.printf("this session proposed no event\n")
		return nil
	}
	for i, event := range reply.Events {
		when := event.Event.Start + " to " + event.Event.End
		if event.Event.Zone != "" {
			when += " " + event.Event.Zone
		}
		state := ""
		switch event.State {
		case sidecar.CalendarOfferOpened:
			state = "   opened in your calendar app"
		case sidecar.CalendarOfferAdded:
			state = "   added"
		case sidecar.CalendarOfferDeclined:
			state = "   not wanted"
		}
		cli.printf("%d   %s   %s%s\n", i+1, sidecar.HarnessSanitizeLine(event.Event.Title), sidecar.HarnessSanitizeLine(when), state)
		for _, detail := range []struct{ name, text string }{
			{name: "place", text: event.Event.Location}, {name: "repeats", text: event.Event.Recurrence},
			{name: "people", text: strings.Join(event.Event.Attendees, ", ")}, {name: "text", text: event.Event.Description},
		} {
			if detail.text != "" {
				cli.printf("    %s: %s\n", detail.name, sidecar.HarnessSanitizeLine(detail.text))
			}
		}
	}
	return nil
}
