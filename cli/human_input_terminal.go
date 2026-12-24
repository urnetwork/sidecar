// An agent's private question, answered at the person's terminal (DESIGN-COMPUTE §37.15, T42): in the console under Needs
// you, or by ur secrets answer. The daemon keeps the request (the root's human_input_queue.go), and this computer's own
// presence check follows the answer. A value is read with the echo off, sent over the control socket alone, and cleared.

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// The subject of the console's Needs you while a private question is what waits.
const urHarnessHumanSubject = "human:"

// Why an answer wasn't taken, as a person reads it.
func urHumanAnswerError(err error) string {
	rpcErr := (*sidecar.DaemonRpcError)(nil)
	switch {
	case !errors.As(err, &rpcErr):
		return "ur isn't answering on this computer."
	case rpcErr.Message == sidecar.ErrHumanInputNotWaiting.Error():
		return "This request no longer waits."
	case rpcErr.Message == sidecar.ErrHumanInputField.Error():
		return "The answer doesn't fit what was asked."
	}
	return sidecar.HarnessSanitizeLine(rpcErr.Message)
}

// The private questions that wait on this device, each time they change. Nil for a view that isn't the person's.
func (self *urHarnessView) humanFeed(ctx context.Context) <-chan []*sidecar.HumanInputRequest {
	if !self.person || self.json || self.cli == nil {
		return nil
	}
	out := make(chan []*sidecar.HumanInputRequest)
	go func() {
		defer close(out)
		version := uint64(0)
		for ctx.Err() == nil {
			reply := &sidecar.HumanInputWaiting{}
			err := self.cli.callDaemon(ctx, sidecar.HumanInputMethodWaiting, &sidecar.HumanInputWaitingParams{Network: self.network, After: version}, false, reply)
			if err != nil {
				select {
				case <-ctx.Done():
				case <-time.After(defaultUrHarnessConsoleSettings().threadRetry):
				}
				reply = &sidecar.HumanInputWaiting{}
			}
			if version == reply.Version {
				continue
			}
			version = reply.Version
			select {
			case out <- reply.Requests:
			case <-ctx.Done():
			}
		}
	}()
	return out
}

func urHumanWaits(requests []*sidecar.HumanInputRequest, id sidecar.Id) bool {
	return slices.ContainsFunc(requests, func(request *sidecar.HumanInputRequest) bool { return request.RequestId == id })
}

// Whether now holds a request that before didn't.
func urHumanAsksAnew(before []*sidecar.HumanInputRequest, now []*sidecar.HumanInputRequest) bool {
	return slices.ContainsFunc(now, func(request *sidecar.HumanInputRequest) bool { return !urHumanWaits(before, request.RequestId) })
}

// Puts the oldest question under Needs you, this run's first. One that was open and no longer waits closes, and what was
// typed for it is cleared.
func (self *urHarnessLiveScreen) humanSnapshot(ctx context.Context, requests []*sidecar.HumanInputRequest) {
	input := &self.input
	owner := input.privacy
	if owner == nil {
		return
	}
	before := owner.human
	owner.human = nil
	if len(requests) != 0 {
		at := slices.IndexFunc(requests, func(request *sidecar.HumanInputRequest) bool { return request.RunId.String() == self.view.agent.Run })
		owner.human = requests[max(0, at)]
	}
	owner.submit, owner.decline = owner.sendHuman, owner.declineHuman
	if input.lifetime != nil && input.lifetime.private != nil {
		if open := input.lifetime.private.request; open != nil {
			if urHumanWaits(requests, open.RequestId) {
				// the one that is open stays the one that is answered
				owner.human = before
			} else {
				input.endPrivate("This request no longer waits.")
			}
		}
	} else if owner.human != nil && (before == nil || before.RequestId != owner.human.RequestId) {
		input.frame.hint = "An agent asks for private input. Open Needs you."
	}
	self.refreshPills(ctx)
}

// See urHarnessConsolePrivacy.submit.
func (self *urHarnessConsolePrivacy) sendHuman(ctx context.Context, request *sidecar.HumanInputRequest, values [][]byte, uses []string) error {
	return sendUrHumanAnswer(ctx, self.cli, &sidecar.HumanInputAnswerParams{Network: self.network, RequestId: request.RequestId, Values: values, Uses: uses})
}

// See urHarnessConsolePrivacy.decline. A refusal that doesn't arrive leaves the request waiting, where it is seen again.
func (self *urHarnessConsolePrivacy) declineHuman(requestId sidecar.Id) {
	sendUrHumanAnswer(self.ctx, self.cli, &sidecar.HumanInputAnswerParams{Network: self.network, RequestId: requestId, Decline: true})
}

func sendUrHumanAnswer(ctx context.Context, cli *urCli, params *sidecar.HumanInputAnswerParams) error {
	return cli.callDaemon(ctx, sidecar.HumanInputMethodAnswer, params, true, &struct{}{})
}

// ur secrets answer: each question that waits, read and answered on the terminal. A blank answer leaves it waiting.
func urSecretAnswer(ctx context.Context, cli *urCli, network string, decline bool) error {
	waiting := &sidecar.HumanInputWaiting{}
	if err := cli.callDaemon(ctx, sidecar.HumanInputMethodWaiting, &sidecar.HumanInputWaitingParams{Network: network}, false, waiting); err != nil {
		return err
	}
	if len(waiting.Requests) == 0 {
		cli.printf("No agent waits for private input.\n")
		return nil
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	for _, request := range waiting.Requests {
		params := &sidecar.HumanInputAnswerParams{Network: network, RequestId: request.RequestId, Decline: decline}
		ready, err := readUrHumanAnswer(tty, request, params)
		if err == nil && ready {
			if err = sendUrHumanAnswer(ctx, cli, params); err != nil {
				err = fmt.Errorf("nothing was sent. %s", urHumanAnswerError(err))
			}
		}
		for _, value := range params.Values {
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
			cli.printf("Submitted. This computer asks you to confirm it.\n")
		}
	}
	return nil
}

// Fills params with what the person types for each field of request, false where they leave it waiting.
func readUrHumanAnswer(tty urTty, request *sidecar.HumanInputRequest, params *sidecar.HumanInputAnswerParams) (bool, error) {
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
		if params.Decline {
			continue
		}
		label := sidecar.HarnessSanitizeLine(field.Label)
		if field.Saved {
			if use, err := yes(fmt.Sprintf("Use your saved %q in this run?", label)); err != nil || !use {
				return false, err
			}
			params.Values, params.Uses = append(params.Values, nil), append(params.Uses, "")
			continue
		}
		fmt.Fprintf(tty, "%q, hidden. Leave it blank to answer later: ", label)
		value, err := tty.readSecretLine()
		fmt.Fprint(tty, "\n")
		params.Values, params.Uses = append(params.Values, value), append(params.Uses, "")
		if err != nil || len(value) == 0 {
			return false, err
		}
		// a code works once
		for asking := field.Kind != "code"; asking; {
			answer, err := ask("Use it once, for this run, or save it to your vault for this destination? [once/run/save] ")
			if err != nil {
				return false, err
			}
			asking = false
			switch answer {
			case "", "once":
			case "run":
				params.Uses[len(params.Uses)-1] = sidecar.HumanInputUseRun
			case "save":
				params.Uses[len(params.Uses)-1] = sidecar.HumanInputSave
			default:
				asking = true
			}
		}
	}
	if params.Decline {
		return yes("Decline this?")
	}
	return true, nil
}
