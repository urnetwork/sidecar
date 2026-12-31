// Local attached tasks (§15.1). A session name is display data. The
// selection and every answer use the daemon's current opaque identifiers.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

var errUrRunCanceled = errors.New("the request was canceled")
var errUrRunMissing = errors.New("no current run matches this id on this device")
var errUrRunPrompt = errors.New("no current local permission request matches this prompt")

// Register the positionals before the free-form task.
func init() {
	registerUrCommand(&urCommand{name: "run", summary: "send a task to your own open session, follow it or answer a prompt", usage: strings.Join([]string{
		"  ur run ls [--json] [--network=<network>]",
		"  ur run show <run> [--network=<network>]",
		"  ur run steer <run> <text> [--follow-up] [--network=<network>]",
		"  ur run stop <run> [--network=<network>]",
		"  ur run answer <run> <prompt> (allow | deny) [--network=<network>]",
		"  ur run --model=<model> [--effort=<effort>] [--on=<target>] [--when-busy=<choice>] [--dir=<path>] [--read-only] [--network=<network>] <task>",
	}, "\n"), run: runUrRun})
}

// A command stays on the selected network throughout its interaction.
type urRunCommand struct {
	cli     *urCli
	network string
}

// Send the minimum operation-specific object. Confirmation is a fact of
// this particular input, never a flag inherited from a previous call.
func (self *urRunCommand) call(ctx context.Context, method string, request any, confirmed bool, result any) error {
	p := &sidecar.DaemonRunsParams{Network: self.network}
	if request != nil {
		data, err := json.Marshal(request)
		if err != nil {
			return err
		}
		p.Request = data
	}
	return self.cli.callDaemon(ctx, method, p, confirmed, result)
}

// A model's text may include line breaks but never terminal controls.
func urRunDisplay(text string) string {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = urSearchSafe(line)
	}
	return strings.Join(lines, "\n")
}

// Only a control terminal can certify a personal task. With no terminal
// the daemon may identify and authorize a bound agent's own request.
func (self *urRunCommand) confirm(question string) (bool, error) {
	yes, err := confirmOnTty(self.cli, question)
	if errors.Is(err, errUrNoTty) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !yes {
		return false, errUrRunCanceled
	}
	return true, nil
}

// The chooser never accepts a free-form session id from stdin. With no
// controlling terminal return the list, and send nothing.
func (self *urRunCommand) choose(offers []*sidecar.AttachedModelChoice) (*sidecar.AttachedModelChoice, error) {
	if len(offers) == 0 {
		return nil, errors.New("no matching session of a connected harness is open")
	}
	labels := []string{}
	for i, choice := range offers {
		if choice == nil || choice.Closed || choice.Id == "" {
			return nil, errors.New("stale")
		}
		labels = append(labels, fmt.Sprintf("%d  %s", i+1, sidecar.HarnessSanitizeLine(choice.Display()+" · "+choice.Effort+" · "+choice.Permission+" · "+choice.Session)))
	}
	if len(offers) == 1 {
		return offers[0], nil
	}
	tty, err := self.cli.openTty()
	if err != nil {
		self.cli.printf("%s\n", strings.Join(labels, "\n"))
		return nil, nil
	}
	defer tty.Close()
	fmt.Fprintf(tty, "%s\nChoose one session by number  ", strings.Join(labels, "\n"))
	line, err := tty.readLine()
	if err != nil {
		return nil, err
	}
	index, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || index < 1 || index > len(offers) {
		return nil, errUrRunCanceled
	}
	return offers[index-1], nil
}

// The person first accepts who can read their work, once for every model, and
// then this task. Neither answer stands for the other.
func (self *urRunCommand) start(ctx context.Context, options docopt.Opts) error {
	search := &sidecar.DaemonRunSearch{Model: urOptionString(options, "--model"), Effort: urOptionString(options, "--effort"), On: urOptionString(options, "--on")}
	input := &sidecar.DaemonRunStart{Task: urOptionString(options, "<task>"), Dir: urOptionString(options, "--dir"), ReadOnly: urOptionBool(options, "--read-only"), WhenBusy: urOptionString(options, "--when-busy")}
	if input.WhenBusy != "" {
		choice, err := sidecar.ParseHarnessWhenBusy(input.WhenBusy)
		if err != nil {
			return err
		}
		input.WhenBusy = string(choice)
	}
	var offers []*sidecar.AttachedModelChoice
	if err := self.call(ctx, "runs.offers", search, false, &offers); err != nil {
		return err
	}
	selected, err := self.choose(offers)
	if err != nil || selected == nil {
		return err
	}
	input.Offer = selected.Id
	if input.WhenBusy == "" {
		input.WhenBusy = selected.WhenBusy
	}
	name := sidecar.HarnessSanitizeLine(selected.Display())
	if page, pageErr := urModelTiersPage(ctx, self.cli, self.network); pageErr != nil && !errors.Is(pageErr, errUrModelTiersNone) {
		return pageErr
	} else if pageErr != nil {
		// this daemon still asks for each harness by itself
		if err := self.accept(selected, input); err != nil {
			return err
		}
	} else {
		if err := urAcceptModelTiers(ctx, self.cli, self.network); err != nil {
			return err
		}
		if tier := urModelTierWords(urModelTierOfCompany(page, "harness:"+selected.Binary)); tier != "" {
			name += " · " + tier
		}
	}
	question := fmt.Sprintf("Send a task to %s?\nSession %s  effort %s  permissions %s  when busy %s  directory %s  read only %t\n%s\n",
		name, urSearchSafe(selected.Session), urSearchSafe(selected.Effort), urSearchSafe(selected.Permission),
		urSearchSafe(input.WhenBusy), urSearchSafe(input.Dir), input.ReadOnly, urRunDisplay(input.Task))
	yes, err := self.confirm(question)
	if err != nil {
		return err
	}
	if input.Disclosure != nil && !yes {
		return errUrRunCanceled
	}
	reply := &sidecar.DaemonRunStarted{}
	if err := self.call(ctx, "runs.start", input, yes, reply); err != nil {
		return err
	}
	// the start of a run that an agent sent is its tool's answer, whose id has dashes
	id, err := urRunId(reply.Run)
	if err != nil {
		return err
	}
	self.cli.printf("run %s\n", sidecar.ToolIdTextOf(id))
	return self.follow(ctx, id)
}

// A run's id as its card has it, from any form that a tool or a person writes it in (DESIGN-COMPUTE §31.5).
func urRunId(text string) (string, error) {
	id := sidecar.ToolIdDigits(text)
	if _, err := sidecar.ParseAgentThreadId(id); err != nil {
		return "", errUrRunMissing
	}
	return id, nil
}

// The harness's own notice, of a daemon that has no page of the privacy tiers.
// Only the current session's complete signed notice may be accepted.
func (self *urRunCommand) accept(selected *sidecar.AttachedModelChoice, input *sidecar.DaemonRunStart) error {
	notice := selected.Disclosure
	if notice == nil || notice.Id != "harness:"+selected.Binary || notice.Version == 0 || notice.Text == "" {
		return errors.New("disclosure_required")
	}
	if !notice.Acknowledged {
		question := fmt.Sprintf("%s  v%d  %s  revision %d\n%s\nAccept this disclosure for your account?", urSearchSafe(notice.Id), notice.Version, urSearchSafe(notice.Locale), notice.Revision, urRunDisplay(notice.Text))
		yes, err := confirmOnTty(self.cli, question)
		if err != nil && !errors.Is(err, errUrNoTty) {
			return err
		}
		if !yes {
			return errors.New("disclosure_required")
		}
		input.Disclosure = &sidecar.DaemonRunDisclosure{Id: notice.Id, Version: notice.Version}
	}
	return nil
}

// Read by the exact run id. A missing receipt cannot authorize a retry.
func (self *urRunCommand) read(ctx context.Context, id string) (*sidecar.DaemonRunCard, error) {
	var cards []*sidecar.DaemonRunCard
	if err := self.call(ctx, "runs.list", nil, false, &cards); err != nil {
		return nil, err
	}
	var found *sidecar.DaemonRunCard
	for _, card := range cards {
		if card != nil && card.Id == id {
			if found != nil {
				return nil, errUrRunMissing
			}
			found = card
		}
	}
	if found == nil {
		return nil, errUrRunMissing
	}
	return found, nil
}

// Include only the session's last words and status. Tool output is never
// part of a progress message. The card's ids have no dashes, and what a person reads has them (DESIGN-COMPUTE §31.5).
func urRunSummary(card *sidecar.DaemonRunCard) string {
	fields := []string{sidecar.ToolIdTextOf(card.Id), card.State, card.Harness, card.Device, card.Session, card.Project}
	if card.State == "queued" && card.Position > 0 {
		fields = append(fields, fmt.Sprintf("place %d", card.Position))
	}
	for _, field := range []string{card.Reason, card.Tool, card.LastWords, card.Stopped} {
		if field != "" {
			fields = append(fields, field)
		}
	}
	if card.Waits != "" && card.Prompt == nil {
		fields = append(fields, "waits for "+card.Waits)
	}
	text := urSearchSafe(strings.Join(fields, "  "))
	if card.Result != "" {
		text += "\n" + sidecar.HarnessUntrustedText("connected harness", urRunDisplay(card.Result))
	}
	if card.Prompt != nil && card.Prompt.Relayed {
		text += "\nPrompt " + urSearchSafe(sidecar.ToolIdTextOf(card.Prompt.Id)) + "\n" + urRunDisplay(card.Prompt.Text)
	} else if card.Prompt != nil {
		// no answer reaches this harness from here, so the id would only invite one
		text += "\nIt waits for your answer at " + urSearchSafe(card.Prompt.Device) + "\n" + urRunDisplay(card.Prompt.Text)
	}
	return text
}

// Answer once, from the actual local terminal. The daemon independently
// checks that the message id, origin, enrollment and deadline still match.
func (self *urRunCommand) answer(ctx context.Context, card *sidecar.DaemonRunCard, prompt, decision string) error {
	p := card.Prompt
	prompt = sidecar.ToolIdDigits(prompt)
	if card.State != "waiting" || p == nil || p.Id != prompt || !p.Local || !p.Personal || !p.Relayed || time.Now().UnixMilli() >= p.DeadlineMs {
		return errUrRunPrompt
	}
	if _, err := sidecar.ParseAgentMessageId(prompt); err != nil {
		return errUrRunPrompt
	}
	tty, err := self.cli.openTty()
	if err != nil {
		return errUrNoTty
	}
	defer tty.Close()
	fmt.Fprintf(tty, "%s\n", urRunSummary(card))
	if decision == "" {
		fmt.Fprint(tty, "Type allow or deny for this prompt only  ")
		line, err := tty.readLine()
		if err != nil {
			return err
		}
		decision = strings.TrimSpace(line)
	} else {
		fmt.Fprintf(tty, "Confirm %s for this prompt only [y/N] ", decision)
		line, err := tty.readLine()
		if err != nil {
			return err
		}
		if value := strings.ToLower(strings.TrimSpace(line)); value != "y" && value != "yes" {
			return errUrRunCanceled
		}
	}
	if decision != "allow" && decision != "deny" {
		return errUrRunCanceled
	}
	if time.Now().UnixMilli() >= p.DeadlineMs {
		return errUrRunPrompt
	}
	allow := decision == "allow"
	input := &sidecar.DaemonRunAnswer{Run: card.Id, Prompt: p.Id, Allow: &allow}
	var sent bool
	if err := self.call(ctx, "runs.answer", input, true, &sent); err != nil {
		return err
	}
	if !sent {
		return errUrRunPrompt
	}
	return nil
}

// Keep reporting a single task. Interrupting this command never sends a
// stop, and a missing watch never repeats the initial send or a decision.
func (self *urRunCommand) follow(ctx context.Context, id string) error {
	settings := sidecar.DefaultSkillSettings()
	previous, lastPrompt := "", ""
	for {
		card, err := self.read(ctx, id)
		if err != nil {
			return err
		}
		if text := urRunSummary(card); text != previous {
			self.cli.printf("%s\n", text)
			previous = text
		}
		switch card.State {
		case "finished", "stopped":
			return nil
		case "failed":
			return errors.New("the connected harness refused the task")
		}
		if p := card.Prompt; p != nil && p.Local && p.Personal && p.Relayed && p.Id != lastPrompt {
			lastPrompt = p.Id
			if err := self.answer(ctx, card, p.Id, ""); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(settings.WatchPassMinInterval):
		}
	}
}

// Every mutating operation except an answer is also available to a
// verified agent through its own operation-specific daemon path.
func runUrRun(ctx context.Context, cli *urCli, options docopt.Opts) error {
	command := &urRunCommand{cli: cli, network: urOptionString(options, "--network")}
	if urOptionBool(options, "ls") {
		var cards []*sidecar.DaemonRunCard
		if err := command.call(ctx, "runs.list", nil, false, &cards); err != nil {
			return err
		}
		if urOptionBool(options, "--json") {
			for _, card := range cards {
				if card == nil {
					continue
				}
				urWriteIds(&card.Id)
				if card.Prompt != nil {
					urWriteIds(&card.Prompt.Id)
				}
			}
			data, err := urSearchJson(cards)
			if err != nil {
				return err
			}
			_, err = cli.stdout.Write(data)
			return err
		}
		for _, card := range cards {
			if card != nil {
				cli.printf("%s\n", urRunSummary(card))
			}
		}
		return nil
	}
	if urOptionString(options, "--model") != "" {
		return command.start(ctx, options)
	}
	id, err := urRunId(urOptionString(options, "<run>"))
	if err != nil {
		return err
	}
	if urOptionBool(options, "show") || urOptionBool(options, "answer") {
		card, err := command.read(ctx, id)
		if err != nil {
			return err
		}
		if urOptionBool(options, "show") {
			cli.printf("%s\n", urRunSummary(card))
			return nil
		}
		decision := "deny"
		if urOptionBool(options, "allow") {
			decision = "allow"
		}
		return command.answer(ctx, card, urOptionString(options, "<prompt>"), decision)
	}
	method, question := "runs.stop", "Stop or withdraw run "+sidecar.ToolIdTextOf(id)+"?"
	var input any = &sidecar.AttachedTaskStop{Run: id}
	if urOptionBool(options, "steer") {
		method = "runs.steer"
		mode := "steer"
		if urOptionBool(options, "--follow-up") {
			mode = "follow_up"
		}
		text := urOptionString(options, "<text>")
		input = &sidecar.AttachedTaskSteer{Run: id, Text: text, Mode: mode}
		question = "Send " + mode + " to run " + sidecar.ToolIdTextOf(id) + "?\n" + urRunDisplay(text) + "\n"
	} else if !urOptionBool(options, "stop") {
		return errUrRunMissing
	}
	yes, err := command.confirm(question)
	if err != nil {
		return err
	}
	var sent bool
	if err := command.call(ctx, method, input, yes, &sent); err != nil {
		return err
	}
	if !sent {
		return errUrRunMissing
	}
	return nil
}
