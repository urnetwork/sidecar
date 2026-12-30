// An agent's private question, answered on a terminal's own lines by ur secrets answer (DESIGN-COMPUTE §37.15, T42). The
// console answers it under Needs you (harness_console_human.go). The daemon keeps the request (the root's
// human_dialog_daemon.go), and this computer's own presence check follows the answer, or its unlock, for one value and one
// call, where the person has no presence key here (human_unlock.go). A value is read with the echo off,
// sent over the control socket alone, and cleared.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// Why an answer wasn't taken, as a person reads it.
func urHumanAnswerError(err error) string {
	rpcErr := (*sidecar.DaemonRpcError)(nil)
	switch {
	case !errors.As(err, &rpcErr):
		return "ur isn't answering on this computer."
	case rpcErr.Message == sidecar.ErrHumanInputField.Error():
		return "The answer doesn't fit what was asked."
	}
	return sidecar.HarnessSanitizeLine(rpcErr.Message)
}

// What the person reads before this computer asks for its unlock.
const urHumanUnlocking = "Unlock this computer to send it, for this one use."

// Whether now holds a request that before didn't.
func urHumanAsksAnew(before []*sidecar.DaemonHumanRequest, now []*sidecar.DaemonHumanRequest) bool {
	return slices.ContainsFunc(now, func(request *sidecar.DaemonHumanRequest) bool {
		return !slices.ContainsFunc(before, func(known *sidecar.DaemonHumanRequest) bool {
			return known.Request.RequestId == request.Request.RequestId
		})
	})
}

// ur secrets answer: each question that waits, read and answered on the terminal. A blank answer leaves it waiting. As in
// the console, a terminal over SSH takes no answer: the presence check asks at the device itself.
func urSecretAnswer(ctx context.Context, cli *urCli, network string, decline bool) error {
	waiting := &sidecar.DaemonHumanPending{}
	if err := cli.callDaemon(ctx, sidecar.HumanInputsMethodPending, &sidecar.DaemonHumanPendingParams{Network: network}, false, waiting); err != nil {
		return err
	}
	if len(waiting.Requests) == 0 {
		cli.printf("No agent waits for private input.\n")
		return nil
	}
	if !decline && cli.overSsh() {
		device := waiting.Requests[0].DeviceName
		if device == "" {
			device = "the device that asked, at its own screen"
		}
		return fmt.Errorf("presence required: run ur secrets answer on %s", sidecar.HarnessSanitizeLine(device))
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	for _, request := range waiting.Requests {
		if request.Answering {
			cli.printf("%s\n", urHarnessHumanAnswering)
			continue
		}
		answer := &sidecar.DaemonHumanSubmitParams{Network: network, Shown: *request.Shown()}
		ready, err := readUrHumanAnswer(tty, answer, decline)
		switch {
		case err != nil || !ready:
		case decline:
			err = declineUrHuman(ctx, cli, network, request.Request.RequestId)
		default:
			if answer.Shown.Once {
				cli.printf("%s\n", urHumanUnlocking)
			} else {
				cli.printf("%s\n", urHarnessHumanChecking)
			}
			err = sendUrHumanAnswer(ctx, cli, answer)
		}
		for _, value := range answer.Values {
			clear(value)
		}
		switch {
		case err != nil:
			return err
		case !ready:
			cli.printf("The request still waits.\n")
		case decline:
			cli.printf("Declined.\n")
		default:
			cli.printf("%s\n", urHarnessHumanSubmitted)
		}
	}
	if 0 < waiting.MoreCount {
		cli.printf("%d more wait. Run ur secrets answer again.\n", waiting.MoreCount)
	}
	return nil
}

// Hands the answer to the daemon, and waits until the person's presence verified or did not.
func sendUrHumanAnswer(ctx context.Context, cli *urCli, answer *sidecar.DaemonHumanSubmitParams) error {
	reply := &sidecar.DaemonHumanSubmitted{}
	call := cli.awaitDaemon
	if answer.Shown.Once {
		call = cli.awaitDaemonUnlocking
	}
	if err := call(ctx, sidecar.HumanInputsMethodSubmit, answer, true, reply); err != nil {
		return fmt.Errorf("nothing was sent. %s", urHumanAnswerError(err))
	}
	switch reply.Outcome {
	case sidecar.HumanInputSubmitted:
		return nil
	case sidecar.HumanInputUnverified:
		if words := urUnlockReasonWords[reply.Refused]; words != "" {
			return fmt.Errorf("nothing was sent: %s. The request still waits%s", words, urUnlockWaysHere(reply.Refused))
		}
		return errors.New("nothing was sent: presence was not verified. The request still waits")
	case sidecar.HumanInputAnswering:
		return errors.New("nothing was sent: the request is being answered on another terminal")
	}
	return errors.New("nothing was sent. This request no longer waits")
}

func declineUrHuman(ctx context.Context, cli *urCli, network string, requestId sidecar.Id) error {
	reply := &sidecar.DaemonHumanDeclined{}
	params := &sidecar.DaemonHumanDeclineParams{Network: network, RequestId: requestId}
	if err := cli.callDaemon(ctx, sidecar.HumanInputsMethodDecline, params, true, reply); err != nil {
		return fmt.Errorf("nothing was declined. %s", urHumanAnswerError(err))
	}
	if !reply.Declined {
		return errors.New("this request no longer waits")
	}
	return nil
}

// Fills params with what the person types for each field of the request it shows, false where they leave it waiting. With
// decline it shows the request and asks whether to cancel it.
func readUrHumanAnswer(tty urTty, params *sidecar.DaemonHumanSubmitParams, decline bool) (bool, error) {
	request := &params.Shown
	ask := func(question string) (string, error) {
		fmt.Fprint(tty, question)
		line, err := tty.readLine()
		return strings.ToLower(strings.TrimSpace(line)), err
	}
	yes := func(question string) (bool, error) {
		answer, err := ask(question + " [y/N] ")
		return answer == "y" || answer == "yes", err
	}
	for _, field := range request.Fields {
		fmt.Fprintf(tty, "%s\n", sidecar.HarnessSanitize(urHumanRequestText(request, field)))
		if decline {
			continue
		}
		label := sidecar.HarnessSanitizeLine(field.Label)
		if field.Saved {
			use := "Use your saved %q in this run?"
			if request.Once {
				use = "Use your saved %q once?"
			}
			if use, err := yes(fmt.Sprintf(use, label)); err != nil || !use {
				return false, err
			}
			params.Values, params.Uses = append(params.Values, nil), append(params.Uses, "")
			continue
		}
		value, err := tty.readSecretLine(fmt.Sprintf("%q, hidden. Leave it blank to answer later: ", label))
		fmt.Fprint(tty, "\n")
		params.Values, params.Uses = append(params.Values, value), append(params.Uses, "")
		if err != nil || len(value) == 0 {
			return false, err
		}
		// as in the console: a code works once, and a run that read outside content keeps nothing for its next calls
		question, choices, uses := "Use it once", "once", map[string]string{"": "", "once": ""}
		if request.CanUseForRun(field) {
			question, choices, uses["run"] = question+", or for this run", choices+"/run", sidecar.HumanInputUseRun
		}
		if request.CanSave(field) {
			question, choices, uses["save"] = question+", or save it to your vault for this destination", choices+"/save", sidecar.HumanInputSave
		}
		for 2 < len(uses) {
			answer, err := ask(question + "? [" + choices + "] ")
			if err != nil {
				return false, err
			}
			if use, known := uses[answer]; known {
				params.Uses[len(params.Uses)-1] = use
				break
			}
		}
	}
	if decline {
		return yes("Decline this?")
	}
	return true, nil
}
