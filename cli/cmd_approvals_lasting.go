package cli

// ur approvals lasting and ur approvals take-back (§16.6; owner decision 1277): everything the person approved for longer
// than one time, on any of their devices, each with the command that takes it back, as the page Lasting approvals shows
// it in every app. The daemon reads the list from what enforces each approval (sidecar's standing_approvals_list.go), and
// refuses both methods to a process under an agent. A take-back shows what it ends on /dev/tty and is sent on a yes
// there. A name in a row was written by somebody else, so it prints sanitized and on one line.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The apps' words of an approval's kind and of what taking it back does.
type urLastingKind struct {
	what string
	ends string
}

const (
	urLastingAsksAgain = "From now on, your agent asks you again. What it already did stays as it is."
	// takes the device that had the access
	urLastingLosesAccess = "%s loses this access. To get it again, it has to ask you."
)

var urLastingKinds = map[sidecar.StandingApprovalKind]urLastingKind{
	sidecar.StandingApprovalProgramShare:    {what: "Share a program", ends: "Its link stops serving it. Copies already imported stay."},
	sidecar.StandingApprovalProgramSchedule: {what: "Schedule a program", ends: "It won't start by itself any more. Its runs and its files stay."},
	sidecar.StandingApprovalRepository: {what: "Use a git repository", ends: "It stays at its host. An agent asks you again before it uses it.\n" +
		"A copy in an open session stays there until you close or delete the session."},
	sidecar.StandingApprovalFinish:      {what: "Finish without asking", ends: urLastingAsksAgain},
	sidecar.StandingApprovalTemplate:    {what: "Several uses", ends: urLastingAsksAgain},
	sidecar.StandingApprovalMailSession: {what: "Mail in this session", ends: urLastingAsksAgain},
	sidecar.StandingApprovalListen:      {what: "Open a port", ends: urLastingLosesAccess},
	sidecar.StandingApprovalPublish:     {what: "Publish a site", ends: urLastingLosesAccess},
	sidecar.StandingApprovalForward:     {what: "Forward a port", ends: urLastingLosesAccess},
	sidecar.StandingApprovalRoute:       {what: "Reach a private network", ends: urLastingLosesAccess},
	sidecar.StandingApprovalDevice:      {what: "Open a shell", ends: urLastingLosesAccess},
	sidecar.StandingApprovalNetwork:     {what: "Share access", ends: "The other network and yours can't reach each other this way any more."},
	sidecar.StandingApprovalAccess:      {what: "Access request", ends: urLastingLosesAccess},

	sidecar.StandingApprovalAssistant: {what: "Assistant outside URnetwork", ends: "It is signed out at once and reads nothing more. What it read stays with its company."},

	sidecar.StandingApprovalExpose:        {what: "Let your network in", ends: "Your network's devices can't reach this any more."},
	sidecar.StandingApprovalEgress:        {what: "The way to the internet", ends: "It goes back to automatic. This asks you to approve it once more."},
	sidecar.StandingApprovalGroupAddress:  {what: "A group's mail address", ends: "The address is deleted. This asks you to approve it once more."},
	sidecar.StandingApprovalSpendingLimit: {what: "A higher spending limit", ends: "The limit from before counts again. What was spent stays spent."},
	sidecar.StandingApprovalMailServer: {what: "Send mail to an unverified server",
		ends: "Mail to this domain goes out only while its mail server can be authenticated."},
}

// Why nothing was taken back, by the daemon's refusal. One that ended before is no failure (urApprovalsTakeBackGone).
var urLastingRefusedWords = map[string]string{
	sidecar.StandingApprovalRefusedElsewhere: "this can't be taken back here: ur approvals lasting says where it can",
	sidecar.StandingApprovalRefusedDevice:    urLastingOtherDevice,
	sidecar.StandingApprovalRefusedUnread:    "this can't be read right now, so nothing was taken back: try again",
}

const (
	urLastingOtherDevice     = "take this back on another of your devices: this one can't"
	urApprovalsTakeBackGone  = "this had already ended"
	urApprovalsLastingUnread = "some approvals can't be read right now, so this list isn't complete"
)

// The kind's words, those of an access for a kind this version doesn't know.
func urLastingKindOf(kind sidecar.StandingApprovalKind) urLastingKind {
	if words, ok := urLastingKinds[kind]; ok {
		return words
	}
	return urLastingKinds[sidecar.StandingApprovalAccess]
}

// A name somebody else wrote, on one line.
func urLastingName(name string) string {
	oneLine := func(text string) string { return strings.Join(strings.Fields(text), " ") }
	// again after the marks that don't print are gone, which leave the spaces around them
	return oneLine(sidecar.ApprovalPrintable(oneLine(name)))
}

// A device by its name, or its id where this device knows none.
func urLastingDevice(name string, sidecarId *sidecar.Id) string {
	if name := urLastingName(name); name != "" {
		return name
	}
	if sidecarId == nil || *sidecarId == (sidecar.Id{}) {
		return ""
	}
	return sidecarId.String()
}

func urLastingTime(millis int64) string {
	return time.UnixMilli(millis).UTC().Format(time.RFC3339)
}

// What an approval is: its kind, what it is for and a shared link's host.
func urLastingTitle(approval *sidecar.StandingApproval) string {
	what := urLastingKindOf(approval.Kind).what
	if approval.Kind == sidecar.StandingApprovalTemplate && approval.Action != "" {
		what += " of " + urLastingName(approval.Action)
	}
	name := urLastingName(approval.Name)
	switch {
	case approval.Kind == sidecar.StandingApprovalEgress:
		name = map[string]string{"none": "none", "exits": "through your own devices"}[approval.EgressMode]
	case approval.Period != "":
		name += " a " + urLastingName(approval.Period)
	}
	parts := []string{what}
	for _, part := range []string{name, urLastingName(approval.Host)} {
		if part != "" && !slices.Contains(parts, part) {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, "  ")
}

// What the list says of an approval under its title.
func urLastingLines(approval *sidecar.StandingApproval) []string {
	lines := []string{}
	device := urLastingDevice(approval.SidecarName, &approval.SidecarId)
	target := urLastingDevice(approval.TargetName, approval.TargetId)
	switch {
	case device != "" && target != "" && target != device:
		lines = append(lines, fmt.Sprintf("for %s, to %s", device, target))
	case device != "":
		lines = append(lines, "for "+device)
	case target != "":
		lines = append(lines, "to "+target)
	}
	if approval.NetworkId != nil {
		lines = append(lines, "with network "+approval.NetworkId.String())
	}
	if approval.ForAgentId != nil {
		lines = append(lines, "for the agent "+approval.ForAgentId.String())
	}

	approvedOn := urLastingDevice(approval.ApprovedOnName, approval.ApprovedOn)
	approved := "you set this up yourself"
	switch {
	case approvedOn == "" && 0 < len(approval.ApprovalIds):
		approved = "approved"
	case approvedOn == "":
	case approval.Channel == "presence" && approval.ApprovedOn != nil && *approval.ApprovedOn == approval.SidecarId:
		approved = "approved with the key on " + approvedOn
	default:
		approved = "approved on " + approvedOn
	}
	if approval.ApprovedMs != 0 {
		approved += ", " + urLastingTime(approval.ApprovedMs)
	}
	lines = append(lines, approved)

	ends := "until you take it back"
	switch {
	case approval.ExpiresMs != 0:
		ends = "until " + urLastingTime(approval.ExpiresMs)
	case approval.AdminEnds || approval.ApproverEnds:
		ends = "until it is taken back"
	}
	if 0 < approval.Uses {
		ends += fmt.Sprintf(", uses left: %d of %d", approval.UsesLeft, approval.Uses)
	}
	lines = append(lines, ends)
	if approval.CloudComputers {
		lines = append(lines, "agents on your cloud computers can use it too")
	}
	if approval.Tainted {
		lines = append(lines, "the agent read content from outside before it asked, and that content may have told it to ask")
	}
	return lines
}

// Why this device can't take approval back, "" where it can.
func urLastingBlocked(reading *sidecar.StandingApprovalsReading, approval *sidecar.StandingApproval) string {
	switch {
	case !reading.CanTakeBack:
		return urLastingOtherDevice
	case approval.AdminEnds:
		return "an admin of the network can take this back"
	case approval.ApproverEnds:
		return "the person who approved this can take it back"
	case approval.EndsOn != nil:
		return "take this back on " + urLastingDevice(approval.EndsOnName, approval.EndsOn)
	}
	return ""
}

func urApprovalsLastingReading(ctx context.Context, cli *urCli, network string) (*sidecar.StandingApprovalsReading, error) {
	reply := &sidecar.DaemonStandingApprovalsReply{}
	params := &sidecar.DaemonStandingApprovalsParams{Network: network}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsStanding, params, false, reply); err != nil {
		if isUrPersonOnly(err) {
			return nil, sidecar.ErrHarnessPersonOnly
		}
		return nil, err
	}
	if reply.Refused != "" || reply.Reading == nil {
		return nil, errors.New("your lasting approvals can't be read right now: try again")
	}
	return reply.Reading, nil
}

// ur approvals lasting: the list, the newest first, and those that were taken back.
func runUrApprovalsLasting(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	reading, err := urApprovalsLastingReading(ctx, cli, network)
	if err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrProgramJson(cli, reading)
	}
	command := []string{"ur", "approvals", "take-back"}
	if network != "" {
		command = append(command, "--network="+network)
	}
	for _, approval := range reading.Approvals {
		cli.printf("%s\n", urLastingTitle(approval))
		for _, line := range urLastingLines(approval) {
			cli.printf("  %s\n", line)
		}
		if blocked := urLastingBlocked(reading, approval); blocked != "" {
			cli.printf("  %s\n", blocked)
			continue
		}
		// an id can hold a name somebody else wrote, so it goes to the shell as one word
		cli.printf("  %s\n", urUpdateQuote(append(slices.Clone(command), urLastingName(approval.Id))))
	}
	switch {
	case 0 < len(reading.Unread):
		cli.printf("%s\n", urApprovalsLastingUnread)
	case len(reading.Approvals) == 0:
		cli.printf("nothing is allowed for longer than one time\n")
	}
	if reading.More {
		cli.printf("you have older approvals that aren't shown here\n")
	}
	if 0 < len(reading.Ended) {
		cli.printf("\nNo longer allowed\n")
	}
	for _, ended := range reading.Ended {
		if ended.Approval == nil {
			continue
		}
		cli.printf("%s\n  taken back on %s, %s\n", urLastingTitle(ended.Approval), urLastingDevice(ended.EndedOnName, &ended.EndedOn), urLastingTime(ended.EndedMs))
	}
	return nil
}

// ur approvals take-back <id>: what it ends on /dev/tty, a yes there, then the Confirm method. Without a terminal it
// refuses.
func runUrApprovalsTakeBack(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	id := urOptionString(options, "<id>")
	reading, err := urApprovalsLastingReading(ctx, cli, network)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(reading.Approvals, func(approval *sidecar.StandingApproval) bool { return sidecar.ToolKindIdSame(approval.Id, id) })
	if index < 0 {
		// one that the list leaves out can stand all the same
		if reading.More || 0 < len(reading.Unread) {
			return errors.New("no approval with this id is in the list now, and the list isn't complete: nothing was taken back")
		}
		return errors.New("no lasting approval has this id: it ended, or ur approvals lasting lists it under another")
	}
	return urApprovalsTakeBack(ctx, cli, network, reading, reading.Approvals[index])
}

// Takes one approval of the list back, as the file header says.
func urApprovalsTakeBack(ctx context.Context, cli *urCli, network string, reading *sidecar.StandingApprovalsReading, approval *sidecar.StandingApproval) error {
	if blocked := urLastingBlocked(reading, approval); blocked != "" {
		return errors.New(blocked)
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "%s\n", urLastingTitle(approval))
	for _, line := range urLastingLines(approval) {
		fmt.Fprintf(tty, "  %s\n", line)
	}
	ends := urLastingKindOf(approval.Kind).ends
	if ends == urLastingLosesAccess {
		device := urLastingDevice(approval.SidecarName, &approval.SidecarId)
		if device == "" {
			device = "The device"
		}
		ends = fmt.Sprintf(ends, device)
	}
	fmt.Fprintf(tty, "%s\n", ends)
	tty.Close()
	confirmed, err := confirmOnTty(cli, "take this approval back?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &sidecar.DaemonStandingApprovalsReply{}
	params := &sidecar.DaemonStandingApprovalsParams{Network: network, Id: approval.Id}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodApprovalsTakeBack, params, true, reply); err != nil {
		return err
	}
	switch {
	case reply.Refused == sidecar.StandingApprovalRefusedGone:
		cli.printf("%s\n", urApprovalsTakeBackGone)
	case reply.Refused != "":
		words, ok := urLastingRefusedWords[reply.Refused]
		if !ok {
			words = "this wasn't taken back: try again"
		}
		return errors.New(words)
	case reply.TakenBack == nil:
		return errors.New("no answer came: this may or may not have ended, and ur approvals lasting says which")
	case reply.TakenBack.AsksId != nil:
		cli.printf("it stands until you approve this: ur approve %s\n", reply.TakenBack.AsksId)
	case reply.TakenBack.Untold:
		cli.printf("taken back, though your other devices don't show it yet\n")
	default:
		cli.printf("taken back\n")
	}
	return nil
}
