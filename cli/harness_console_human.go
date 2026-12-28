// The private inputs that wait for the person, in the console's Needs you pill, and the takeover that answers one
// (DESIGN-UI.md CN11, T42; DESIGN-COMPUTE §37.15). The daemon lists them for the person alone (its human methods), so
// one from any of the network's runs on this device shows here, an attached harness's among them. One that comes in
// counts in the pill and takes over nothing. Enter on its row opens the takeover (harness_console_privacy.go); Submit
// hands the value to the daemon, which asks for the person's presence on this device before the call has it; Escape
// leaves the call parked and its row in the pill. Over SSH the person is not at this device, so no field opens and the
// console names the device to answer at.
package cli

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	// What names the private inputs among the pill's subjects, before the first one's id.
	urHarnessHumanSubject = "private:"
	// What a private input's row is, before its id: it stands under any other subject's rows as well.
	urHarnessHumanRow = "private-input:"
)

// What the person reads once a private input's takeover ended.
const (
	urHarnessHumanChecking   = "Confirm with this device's presence check."
	urHarnessHumanSubmitted  = "Submitted."
	urHarnessHumanUnverified = "Presence was not verified. Open Needs you to try again."
	urHarnessHumanElsewhere  = "Nothing here can ask for your password. Run ur secrets answer in another terminal."
	urHarnessHumanClosed     = "That request closed. Nothing was sent."
	urHarnessHumanAnswering  = "That request is being answered on another terminal."
	urHarnessHumanLost       = "Lost the daemon. Nothing was sent."
	urHarnessHumanFailed     = "That did not reach the daemon. Open Needs you to try again."
)

// The private inputs of one network, which the console and ur secrets answer show, and the desktop app beside them
// (DESIGN-COMPUTE §37.15). This computer's presence key confirms each answer, or its own unlock where the person has no
// key here.
func newUrHumanInputs(daemon *sidecar.Daemon, clock sidecar.Clock) *sidecar.DaemonHumanInputs {
	return sidecar.NewDaemonHumanInputs(&sidecar.DaemonHumanInputsArgs{Provider: daemon.PresenceProvider, Unlock: daemon.UnlockDesk, Clock: clock})
}

// The daemon's side: each network's own queue, for the person alone.
func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urHumanInputMethods)
}

// The private input methods over target, where it hosts networks.
func urHumanInputMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	person, ok := target.(urRedactionsTarget)
	if !ok {
		return nil
	}
	return sidecar.DaemonHumanInputMethods(person.redactionsUnderHarness)
}

// Whether this terminal reaches the device over SSH, as sshd says in the environment. A stale answer only refuses a
// field: the daemon asks for the person's presence whatever a terminal says.
func (self *urCli) overSsh() bool {
	return self.getenv("SSH_CONNECTION") != "" || self.getenv("SSH_CLIENT") != "" || self.getenv("SSH_TTY") != ""
}

// The private inputs as they change, nil where the daemon does not answer: an older one lists none, and one that ended
// takes back what this terminal showed.
func (self *urHarnessView) humanFeed(ctx context.Context) <-chan *sidecar.DaemonHumanPending {
	if !self.person || self.json || self.cli == nil {
		return nil
	}
	out := make(chan *sidecar.DaemonHumanPending)
	go func() {
		defer close(out)
		settings := defaultUrHarnessConsoleSettings()
		cursor := ""
		for ctx.Err() == nil {
			view := &sidecar.DaemonHumanPending{}
			params := &sidecar.DaemonHumanPendingParams{Network: self.network, After: cursor, WaitMs: self.cli.settings.HarnessEventsWait.Milliseconds()}
			err := self.cli.callDaemon(ctx, sidecar.HumanInputsMethodPending, params, false, view)
			if err != nil {
				view = nil
			} else if view.Cursor == cursor {
				continue
			}
			select {
			case out <- view:
			case <-ctx.Done():
				return
			}
			cursor = ""
			if view != nil {
				cursor = view.Cursor
				continue
			}
			timer := time.NewTimer(settings.humanRetry)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
			}
		}
	}()
	return out
}

// Takes a fresh list. A field open on a request that closed, or on one another terminal answers, is discarded with what
// was typed in it.
func (self *urHarnessLiveScreen) humanSnapshot(ctx context.Context, view *sidecar.DaemonHumanPending) {
	self.humans = view
	input := &self.input
	if edit := input.lifetime.private; edit != nil && edit.request != nil {
		waiting := self.human(edit.request.RequestId)
		switch {
		case view == nil:
			input.endPrivate(urHarnessHumanLost)
		case waiting == nil:
			input.endPrivate(urHarnessHumanClosed)
		case waiting.Answering:
			input.endPrivate(urHarnessHumanAnswering)
		}
	}
	self.refreshPills(ctx)
}

// The private inputs that wait, oldest first.
func (self *urHarnessLiveScreen) humansWaiting() []*sidecar.DaemonHumanRequest {
	if self.humans == nil {
		return nil
	}
	return self.humans.Requests
}

// The waiting private input of id, nil once it is not listed.
func (self *urHarnessLiveScreen) human(id sidecar.Id) *sidecar.DaemonHumanRequest {
	waiting := self.humansWaiting()
	index := slices.IndexFunc(waiting, func(request *sidecar.DaemonHumanRequest) bool { return request.Request.RequestId == id })
	if index < 0 {
		return nil
	}
	return waiting[index]
}

// The pill's subject where private inputs are what waits, empty for none.
func (self *urHarnessLiveScreen) humanSubject() string {
	waiting := self.humansWaiting()
	if len(waiting) == 0 {
		return ""
	}
	return urHarnessHumanSubject + waiting[0].Request.RequestId.String()
}

// One row for each private input, by the agent that asks and its own label, then how many more wait past the list.
func (self *urHarnessLiveScreen) humanRows(add func(key, text string, enabled bool)) {
	for _, waiting := range self.humansWaiting() {
		labels := []string{}
		for _, field := range waiting.Request.Fields {
			labels = append(labels, fmt.Sprintf("%q", field.Label))
		}
		text := "Private input · " + strings.Join(labels, ", ") + " · for "
		switch {
		case waiting.AgentName != "":
			text += fmt.Sprintf("your agent %q", waiting.AgentName)
		case waiting.Request.AgentId != (sidecar.Id{}):
			text += "your agent " + waiting.Request.AgentId.String()
		case waiting.Request.Tool == sidecar.HumanBashOwnTool:
			text += sidecar.HumanBashOwnTool
		default:
			text += "an agent ur can't name"
		}
		if waiting.Answering {
			text += " · being answered"
		}
		add(urHarnessHumanRow+waiting.Request.RequestId.String(), text, !waiting.Answering)
	}
	if self.humans != nil && 0 < self.humans.MoreCount {
		add(urHarnessHumanRow+"more", fmt.Sprintf("%d more private inputs wait", self.humans.MoreCount), false)
	}
}

// Who asks, first in the takeover: an agent, which writes the label itself and which ur says it is not (DESIGN-COMPUTE
// §37.20's origin), or an ur bash the daemon found no agent's run over.
func urHarnessHumanAsker(request *sidecar.HumanInputRequest) string {
	switch {
	case request.AgentName != "":
		return fmt.Sprintf("Your agent %q (%s), not ur,", request.AgentName, request.AgentId)
	case request.AgentId != (sidecar.Id{}):
		return fmt.Sprintf("Your agent %s, not ur,", request.AgentId)
	case request.Tool == sidecar.HumanBashOwnTool:
		return sidecar.HumanBashOwnTool + ", run by no agent ur knows,"
	}
	return "An agent ur can't name"
}

// What the agent says the call is for, which an ur bash of no run has none of.
func urHarnessHumanTask(request *sidecar.HumanInputRequest) string {
	if request.Task == "" {
		return "No task is known for this call"
	}
	return fmt.Sprintf("Task %q", request.Task)
}

// Opens the takeover of the row the person chose, while its request still waits.
func (self *urHarnessLiveScreen) humanOpen(ctx context.Context, row string) error {
	id, err := sidecar.ParseId(strings.TrimPrefix(row, urHarnessHumanRow))
	if err != nil {
		return nil
	}
	waiting := self.human(id)
	if waiting == nil {
		self.input.frame.hint = urHarnessHumanClosed
		return nil
	}
	if waiting.Answering {
		self.input.frame.hint = urHarnessHumanAnswering
		return nil
	}
	owner := &urHarnessConsolePrivacy{ctx: ctx, cli: self.view.cli, network: self.view.network, human: waiting.Shown(), otherDevice: waiting.DeviceName}
	if owner.otherDevice == "" {
		owner.otherDevice = "the device that asked, at its own screen"
	}
	if !self.view.cli.overSsh() {
		owner.submit, owner.decline, owner.submitted = self.humanSubmit, self.humanDecline, urHarnessHumanChecking
	}
	self.input.beginHuman(owner)
	return nil
}

// Sends the person's answer to the daemon, which returns once their presence verified or did not. The screen goes on
// meanwhile, and leaving it takes the answer back.
func (self *urHarnessLiveScreen) humanSubmit(ctx context.Context, shown *sidecar.HumanInputRequest, values [][]byte, uses []string) error {
	params := &sidecar.DaemonHumanSubmitParams{Network: self.view.network, Shown: *shown, Uses: uses}
	for _, value := range values {
		// the takeover erases its own buffers as this returns
		params.Values = append(params.Values, bytes.Clone(value))
	}
	go func() {
		reply := &sidecar.DaemonHumanSubmitted{}
		err := self.view.cli.awaitDaemon(ctx, sidecar.HumanInputsMethodSubmit, params, true, reply)
		for _, value := range params.Values {
			clear(value)
		}
		self.humanTell(ctx, urHarnessHumanOutcome(reply, err))
	}()
	return nil
}

// Cancels the one call. The run goes on.
func (self *urHarnessLiveScreen) humanDecline(id sidecar.Id) {
	ctx, params := self.humanCtx, &sidecar.DaemonHumanDeclineParams{Network: self.view.network, RequestId: id}
	go func() {
		if err := self.view.cli.callDaemon(ctx, sidecar.HumanInputsMethodDecline, params, true, &sidecar.DaemonHumanDeclined{}); err != nil {
			self.humanTell(ctx, urHarnessHumanFailed)
		}
	}()
}

// How a submit ended, in words.
func urHarnessHumanOutcome(reply *sidecar.DaemonHumanSubmitted, err error) string {
	if err != nil {
		return urHarnessHumanFailed
	}
	switch reply.Outcome {
	case sidecar.HumanInputSubmitted:
		return urHarnessHumanSubmitted
	case sidecar.HumanInputUnverified:
		if reply.Refused == sidecar.PersonUnlockNoAgent {
			// this screen can't hold the system's own question
			return urHarnessHumanElsewhere
		}
		return urHarnessHumanUnverified
	case sidecar.HumanInputAnswering:
		return urHarnessHumanAnswering
	}
	return urHarnessHumanClosed
}

// Hands an outcome to the screen's own loop, unless the person left.
func (self *urHarnessLiveScreen) humanTell(ctx context.Context, outcome string) {
	select {
	case self.humanOutcomes <- outcome:
	case <-ctx.Done():
	}
}

// Shows an outcome in the hint line, or in the transcript where the person has another private field open.
func (self *urHarnessLiveScreen) humanOutcome(outcome string) {
	if self.input.lifetime.private != nil {
		self.view.notice(outcome)
		return
	}
	self.input.frame.hint = outcome
}
