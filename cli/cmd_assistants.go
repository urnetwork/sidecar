package cli

// ur assistants (DESIGN-MCP.md §51.30; owner decisions 1593, 1596 and 1597): the assistants outside URnetwork, such as Claude or
// ChatGPT, that this computer serves its private tools to, as the page Assistants shows them in every app. Turning it on
// and off, taking asks and removing an assistant are the person's acts: each is asked on /dev/tty, but for connect, which
// opens nothing by itself, and the daemon refuses all of them to a process under an agent. Letting an assistant in is an
// approval like any other (ur approve).

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urAssistantsUsage = "  ur assistants [--enclave=<name>] [--json] [--network=<net>]\n" +
	"  ur assistants (on | off | connect) [--enclave=<name>] [--network=<net>]\n" +
	"  ur assistants remove <n> [--network=<net>]"

func init() {
	registerUrCommand(&urCommand{
		name:    "assistants",
		usage:   urAssistantsUsage,
		summary: "let Claude, ChatGPT and other assistants use your private tools through this computer, and remove them",
		run:     runUrAssistants,
	})
}

// Why this computer can't serve, by the core's one rule.
var urAssistantsRefusedWords = map[sidecar.AssistantServeRefusal]string{
	sidecar.AssistantServeRefusedEnclave:     "This is a cloud computer. Turn this on from one of your devices: ur assistants on --enclave=<name>",
	sidecar.AssistantServeRefusedGrant:       "You haven't approved assistants on this cloud computer: ur assistants on --enclave=<name>",
	sidecar.AssistantServeRefusedInternet:    "This cloud computer has no internet access, so no assistant can reach it.",
	sidecar.AssistantServeRefusedUnreachable: "This cloud computer can't be reached now.",
	sidecar.AssistantServeRefusedDevice:      "This computer can't serve assistants. It can only read your network, or your Team gives it no address.",
	sidecar.AssistantServeRefusedNetwork:     "Sign in on this computer first: ur login",
	sidecar.AssistantServeRefusedPhone:       "A phone or tablet can't serve assistants. Turn this on at your computer.",
	sidecar.AssistantServeRefusedPage:        "A browser can't serve assistants. Turn this on at your computer.",
}

const (
	urAssistantsAwake  = "Assistants reach a computer only while it's awake and online."
	urAssistantsUnread = "This computer can't read what it saved about its assistants, so none of them gets in. To start again: ur assistants on. Then connect each assistant again."
	urAssistantsOnAsks = "Assistants such as Claude or ChatGPT can then ask to read your files, mail, sessions or devices through this computer.\n" +
		"You approve each one by itself, and choose what it reads and until when. What it reads goes to the company that runs it.\n"
	urAssistantsConnectHint = "Add this address to your assistant as a connector, also called an MCP server, and sign in there. Then approve it: ur approve\n"
)

func urAssistantsRefused(refusal sidecar.AssistantServeRefusal) error {
	if words, ok := urAssistantsRefusedWords[refusal]; ok {
		return errors.New(words)
	}
	return errors.New(urAssistantsRefusedWords[sidecar.AssistantServeRefusedDevice])
}

func urAssistantsCall(ctx context.Context, cli *urCli, network string, method string, confirmed bool) (*sidecar.DaemonAssistantsReply, error) {
	reply := &sidecar.DaemonAssistantsReply{}
	if err := cli.callDaemon(ctx, method, &sidecar.DaemonAssistantsParams{Network: network}, confirmed, reply); err != nil {
		if isUrPersonOnly(err) {
			return nil, sidecar.ErrHarnessPersonOnly
		}
		return nil, err
	}
	if reply.View == nil || reply.View.Here == nil {
		return nil, errors.New("the daemon returned an incomplete answer: try again")
	}
	return reply, nil
}

func runUrAssistants(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	if name := urOptionString(options, "--enclave"); name != "" {
		act := ""
		for _, word := range []string{"on", "off", "connect"} {
			if urOptionBool(options, word) {
				act = word
			}
		}
		return runUrAssistantsCloud(ctx, cli, network, name, act, urOptionBool(options, "--json"))
	}
	switch {
	case urOptionBool(options, "on"):
		return runUrAssistantsOn(ctx, cli, network)
	case urOptionBool(options, "off"):
		return runUrAssistantsOff(ctx, cli, network)
	case urOptionBool(options, "connect"):
		return runUrAssistantsConnect(ctx, cli, network)
	case urOptionBool(options, "remove"):
		return runUrAssistantsRemove(ctx, cli, network, urOptionString(options, "<n>"))
	}
	reply, err := urAssistantsCall(ctx, cli, network, sidecar.DaemonMethodAssistantsStatus, false)
	if err != nil {
		return err
	}
	reading, readErr := urApprovalsLastingReading(ctx, cli, network)
	assistants := urAssistantsOf(reading)
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, &struct {
			*sidecar.AssistantsView
			Assistants       []*sidecar.StandingApproval `json:"assistants"`
			AssistantsUnread bool                        `json:"assistants_unread,omitempty"`
		}{reply.View, assistants, readErr != nil || 0 < len(reading.Unread)})
	}
	urAssistantsPrintHere(cli, reply.View.Here)
	for _, computer := range reply.View.Computers {
		if !computer.Here {
			cli.printf("On another computer, %s: %s\n", urLastingDevice(computer.Name, &computer.SidecarId), urLastingName(computer.Address))
		}
	}
	if reply.View.Unread {
		cli.printf("Your other computers can't be read now.\n")
	}
	if clouds, err := urAssistantsClouds(ctx, cli, network); err == nil {
		urAssistantsPrintClouds(cli, clouds)
	}
	cli.printf("\n")
	for i, approval := range assistants {
		cli.printf("%d  %s\n", i+1, urLastingName(approval.Name))
		for _, line := range urAssistantLines(approval) {
			cli.printf("   %s\n", line)
		}
	}
	switch {
	case readErr != nil || 0 < len(reading.Unread):
		cli.printf("Your assistants can't all be read now, so this list isn't complete.\n")
	case len(assistants) == 0:
		cli.printf("No assistant is connected.\n")
	default:
		cli.printf("To remove one: ur assistants remove <n>\n")
	}
	return nil
}

// This computer's own standing.
func urAssistantsPrintHere(cli *urCli, here *sidecar.AssistantServerStatus) {
	switch {
	case here.Refusal != sidecar.AssistantServes:
		cli.printf("%s\n", urAssistantsRefused(here.Refusal))
		return
	case here.Unread:
		cli.printf("%s\n", urAssistantsUnread)
		return
	case !here.On:
		cli.printf("Off. No assistant from outside reaches this computer. To turn it on: ur assistants on\n")
		return
	case !here.Reachable:
		cli.printf("On, but not reachable now. This computer is connecting.\n")
	case here.WindowEndMs != 0:
		cli.printf("On. Taking new assistants until %s.\n", time.UnixMilli(here.WindowEndMs).Local().Format("15:04"))
	default:
		cli.printf("On. To let in another assistant: ur assistants connect\n")
	}
	if here.Address != "" {
		cli.printf("Address: %s\n%s\n", urLastingName(here.Address), urAssistantsAwake)
	}
	if 0 < here.Waiting {
		cli.printf("Requests that wait for you: %d. To answer them: ur approve\n", here.Waiting)
	}
}

// The assistants among what lasts, in its order.
func urAssistantsOf(reading *sidecar.StandingApprovalsReading) []*sidecar.StandingApproval {
	assistants := []*sidecar.StandingApproval{}
	if reading == nil {
		return assistants
	}
	for _, approval := range reading.Approvals {
		if approval.Kind == sidecar.StandingApprovalAssistant {
			assistants = append(assistants, approval)
		}
	}
	return assistants
}

var urAssistantAreaWords = map[sidecar.AssistantArea]string{
	sidecar.AssistantAreaFiles:    "files and repositories",
	sidecar.AssistantAreaMail:     "mail and calendar",
	sidecar.AssistantAreaSessions: "sessions and agents",
	sidecar.AssistantAreaNetwork:  "devices and network",
}

// What one may do, through which computer, and until when.
func urAssistantLines(approval *sidecar.StandingApproval) []string {
	lines := []string{}
	if use := approval.Assistant; use != nil {
		reads := []string{}
		for _, area := range use.Areas {
			reads = append(reads, urAssistantAreaWords[area])
		}
		line := "reads " + strings.Join(reads, ", ")
		if use.Change {
			line += ", and also changes things"
		}
		lines = append(lines, line, "returns to "+urLastingName(use.Site))
	}
	return append(lines, urLastingLines(approval)...)
}

// ur assistants on: what it allows on /dev/tty, a yes there, then the Confirm method.
func runUrAssistantsOn(ctx context.Context, cli *urCli, network string) error {
	now, err := urAssistantsCall(ctx, cli, network, sidecar.DaemonMethodAssistantsStatus, false)
	if err != nil {
		return err
	}
	if here := now.View.Here; here.Refusal != sidecar.AssistantServes {
		return urAssistantsRefused(here.Refusal)
	} else if here.On && !here.Unread {
		urAssistantsPrintHere(cli, here)
		return nil
	}
	confirmed, err := urAssistantsAsk(cli, urAssistantsOnAsks, "let assistants use this computer?")
	if err != nil || !confirmed {
		return err
	}
	return urAssistantsAct(ctx, cli, network, sidecar.DaemonMethodAssistantsTurnOn, "")
}

func runUrAssistantsOff(ctx context.Context, cli *urCli, network string) error {
	confirmed, err := urAssistantsAsk(cli, "Every assistant of this computer is removed at once. To use them again, connect them again.\n", "turn this off?")
	if err != nil || !confirmed {
		return err
	}
	return urAssistantsAct(ctx, cli, network, sidecar.DaemonMethodAssistantsTurnOff, "Off. Every assistant of this computer was removed.")
}

// ur assistants connect: takes asks for a while, each of which waits for the person's approval.
func runUrAssistantsConnect(ctx context.Context, cli *urCli, network string) error {
	return urAssistantsAct(ctx, cli, network, sidecar.DaemonMethodAssistantsConnect, "")
}

// Shows text on /dev/tty and asks there. No answer but yes changes anything.
func urAssistantsAsk(cli *urCli, text string, question string) (bool, error) {
	tty, err := cli.openTty()
	if err != nil {
		return false, fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	_, err = fmt.Fprint(tty, text)
	tty.Close()
	if err != nil {
		return false, err
	}
	confirmed, err := confirmOnTty(cli, question)
	if err == nil && !confirmed {
		cli.printf("nothing changed\n")
	}
	return confirmed, err
}

// One act of the person's, and how it is after it: done, or the standing where that says more.
func urAssistantsAct(ctx context.Context, cli *urCli, network string, method string, done string) error {
	reply, err := urAssistantsCall(ctx, cli, network, method, true)
	if err != nil {
		return err
	}
	here := reply.View.Here
	switch reply.Refused {
	case "":
	case sidecar.AssistantsRefusedDevice:
		return urAssistantsRefused(here.Refusal)
	case sidecar.AssistantsRefusedOff:
		return errors.New("this computer serves no assistants: turn it on first with ur assistants on")
	case sidecar.AssistantsRefusedNotKept:
		return errors.New("it is off now, but this computer couldn't save that, so it would be on again after a restart: run ur assistants off again")
	default:
		return errors.New("nothing changed: try again")
	}
	if done != "" {
		cli.printf("%s\n", done)
		return nil
	}
	urAssistantsPrintHere(cli, here)
	if here.WindowEndMs != 0 {
		cli.printf("%s", urAssistantsConnectHint)
	}
	return nil
}

// ur assistants remove <n>: one of the list, by the way every lasting approval is taken back.
func runUrAssistantsRemove(ctx context.Context, cli *urCli, network string, number string) error {
	reading, err := urApprovalsLastingReading(ctx, cli, network)
	if err != nil {
		return err
	}
	assistants := urAssistantsOf(reading)
	index, err := strconv.Atoi(number)
	if err != nil || index < 1 || len(assistants) < index {
		return errors.New("no assistant has this number: ur assistants lists them")
	}
	return urApprovalsTakeBack(ctx, cli, network, reading, assistants[index-1])
}
