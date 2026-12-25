// ur approve for §16's requests (MCP-M3-07; §16.6, D-CORE-13, D-MCP-14, D-MCP-17): beside CORE-M2-04's authority kinds,
// whose path ur approve keeps for them, dispatching by kind, ur approve lists the requests waiting for this device;
// ur approve <id> prints one request's render, the daemon-built action apart from the agent's untrusted text, and signs
// a decision only after the person's yes on /dev/tty, through a Confirm method that no mcp or hook session reaches; and
// ur approve cancel <id> signs an approval's cancel the same way. Every line the daemon sends is printed through
// ApprovalPrintable once more here, so no control character reaches the terminal whatever a daemon answers.
//
//	approvals.requests   the requests and what this device may answer each, with the uses each request names
//	approvals.request    Confirm: a decision, approve or deny, with the person's uses for a template, none for the
//	                     count the request names
//	approvals.file       one file of a waiting message to support, whole, where this device holds it
//	approvals.cancel     Confirm: a cancel
//
// A request this sidecar made itself signs on channel presence, through the daemon's presence prompt, never device
// (§16.6's host table); a daemon with no presence prompt refuses it.
//
// Uses (QD-1010; §16.6's multi-use row): a request names the uses its agent asks, 1 for any action but a template, and
// ur approve <id> without --uses approves that count, as the render shows it; --uses=<n> narrows a template's to n, 2
// or more. A count above the request's, or a version-1 template, whose request names none, approved with no --uses,
// is refused before the person is asked, as the daemon refuses it too (ErrApprovalUses).
//
// Events (DESIGN-COMPUTE §15.1, §23.9; MAILCAL-M13-06): a calendar write shows one card per event, each with its
// switch, every switch on, and ur approve <id> approves every event; --events=0,2 approves the events of those indexes
// alone, as the cards number them, the rest answered declined. --events on any other kind, on a deny, naming no event
// or an index past the batch's, is refused before the person is asked, as the daemon refuses it too
// (ErrApprovalSelected).
//
// Files (DESIGN-COMPUTE §28.7, §28.8): a message to URnetwork's support that names files is approved only on the device
// that holds them, where ur approve <id> prints each text file whole on /dev/tty, line by line and escaped, before it
// asks. A terminal shows no image, so it approves no message naming one: an app on the device that holds it does, and
// a deny stands anywhere. The daemon reads each file again and holds it to the hash the request signed.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The kind ur approve --events takes: a calendar write's.
const urApproveEventsKind = "calendar_write"

// The control methods ur approve calls for requests.
const (
	urMethodApprovalsRequests = sidecar.DaemonMethodApprovalsRequests
	urMethodApprovalsRequest  = sidecar.DaemonMethodApprovalsRequest
	urMethodApprovalsFile     = sidecar.DaemonMethodApprovalsFile
	urMethodApprovalsCancel   = sidecar.DaemonMethodApprovalsCancel
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urApproveRequestMethods)
}

// What the request methods act on: a daemon target that runs a Sidecar. network is the one a call names (namedSidecar).
type urRequestsTarget interface {
	pendingRequests(ctx context.Context, network string) ([]*sidecar.SidecarRequestItem, error)
	decideRequest(ctx context.Context, network string, approvalId sidecar.Id, decision *sidecar.SidecarRequestDecision) error
	cancelApproval(ctx context.Context, network string, approvalId sidecar.Id) error
	requestFile(ctx context.Context, network string, approvalId sidecar.Id, index int) (*sidecar.SupportFileShown, error)
	requestUnderHarness(ctx context.Context, call *sidecar.DaemonCall) bool
}

func (self *urDaemonNetwork) pendingRequests(ctx context.Context, network string) ([]*sidecar.SidecarRequestItem, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	approver, err := running.ApprovalApprover()
	if err != nil {
		return nil, err
	}
	return approver.Pending(ctx)
}

// A confirmed control call, the person having answered on /dev/tty; an own request takes the daemon's presence prompt.
func (self *urDaemonNetwork) decideRequest(ctx context.Context, network string, approvalId sidecar.Id, decision *sidecar.SidecarRequestDecision) error {
	running, err := self.namedSidecar(network)
	if err != nil {
		return err
	}
	approver, err := running.ApprovalApprover()
	if err != nil {
		return err
	}
	return approver.Decide(ctx, approvalId, decision, sidecar.SidecarActConfirmed, self.presenceCheck(running))
}

// The presence check this host's own requests take: the daemon's presence prompt over its authenticator, nil where none
// is set, which refuses an own request.
func (self *urDaemonNetwork) presenceCheck(running *sidecar.Sidecar) sidecar.SidecarPresenceCheck {
	if self.daemon == nil {
		return nil
	}
	return self.daemon.PresencePrompt(running)
}

// A confirmed control call.
func (self *urDaemonNetwork) cancelApproval(ctx context.Context, network string, approvalId sidecar.Id) error {
	running, err := self.namedSidecar(network)
	if err != nil {
		return err
	}
	approver, err := running.ApprovalApprover()
	if err != nil {
		return err
	}
	return approver.Cancel(ctx, approvalId, sidecar.SidecarActConfirmed)
}

// One file of the message approvalId's request names, read whole and checked on this device.
func (self *urDaemonNetwork) requestFile(ctx context.Context, network string, approvalId sidecar.Id, index int) (*sidecar.SupportFileShown, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	approver, err := running.ApprovalApprover()
	if err != nil {
		return nil, err
	}
	return approver.File(ctx, approvalId, index)
}

// Whether call's process has a harness process among its ancestors, true where the daemon cannot name it.
func (self *urDaemonNetwork) requestUnderHarness(ctx context.Context, call *sidecar.DaemonCall) bool {
	return self.daemon == nil || sidecar.DaemonSupportUnderHarness(ctx, self.daemon, call)
}

// The daemon's wire types (daemon_approval_requests.go), by the names ur uses.
type (
	urApprovalFileParams   = sidecar.DaemonApprovalFileParams
	urApprovalFileReply    = sidecar.DaemonApprovalFileReply
	urRequestItem          = sidecar.DaemonRequestItem
	urRequestsReply        = sidecar.DaemonRequestsReply
	urRequestDecideParams  = sidecar.DaemonRequestDecideParams
	urApprovalCancelParams = sidecar.DaemonApprovalCancelParams
)

// The request methods over target, when it runs a Sidecar.
func urApproveRequestMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	requests, ok := target.(urRequestsTarget)
	if !ok {
		return nil
	}
	return sidecar.DaemonApprovalRequestMethods(&sidecar.DaemonApprovalRequests{
		Pending:      requests.pendingRequests,
		Decide:       requests.decideRequest,
		Cancel:       requests.cancelApproval,
		File:         requests.requestFile,
		UnderHarness: requests.requestUnderHarness,
	})
}

// The requests waiting for this device, or an error a daemon without the methods answers.
func urPendingRequests(ctx context.Context, cli *urCli, network string) ([]*urRequestItem, error) {
	reply := &urRequestsReply{}
	if err := cli.callDaemon(ctx, urMethodApprovalsRequests, &sidecar.DaemonApprovalsParams{Network: network}, false, reply); err != nil {
		return nil, err
	}
	return reply.Items, nil
}

// Prints one line per request to stdout for ur approve's list: printable, what this device may answer last.
func urPrintRequests(cli *urCli, items []*urRequestItem) {
	for _, item := range items {
		if item.ApprovalId == nil {
			cli.printf("refused  entry %s: %s\n", item.EntryId, sidecar.ApprovalPrintable(item.Refused))
			continue
		}
		kind := sidecar.ApprovalPrintable(item.Kind)
		switch {
		case item.Template && 0 < item.Uses:
			kind += fmt.Sprintf(", template for %d uses", item.Uses)
		case item.Template:
			kind += ", template"
		}
		answers := strings.Join(item.Decisions, "|")
		if item.AnswerUnsent {
			answers = "answered here, not sent yet"
		} else if answers == "" {
			answers = "not this device's to decide"
		}
		cli.printf("%s  request %s  %s\n", item.ApprovalId, kind, answers)
	}
}

// ur approve <id> on a request: its render on /dev/tty, then the person's yes, then the decision, signed by the
// daemon. Without a terminal it refuses, never reading stdin.
func runUrApproveRequest(ctx context.Context, cli *urCli, approvalId sidecar.Id, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	items, err := urPendingRequests(ctx, cli, network)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(items, func(item *urRequestItem) bool { return item.ApprovalId != nil && *item.ApprovalId == approvalId })
	if index < 0 {
		return errors.New("no such approval waits for this device")
	}
	item := items[index]
	decision := sidecar.SidecarDecisionApprove
	if urOptionBool(options, "--deny") {
		decision = sidecar.SidecarDecisionDeny
	}
	if urOptionBool(options, "--revoke") {
		return errors.New("a request takes approve or deny")
	}
	uses := uint32(0)
	if usesText, _ := options.String("--uses"); usesText != "" {
		parsed, err := strconv.ParseUint(usesText, 10, 32)
		if err != nil || parsed == 0 {
			return fmt.Errorf("%q is not a count of uses", usesText)
		}
		uses = uint32(parsed)
	}
	var events *[]uint32
	if eventsText, named := options["--events"].(string); named {
		selected, err := urApproveEvents(item, decision, eventsText)
		if err != nil {
			return err
		}
		events = &selected
	}
	if !slices.Contains(item.Decisions, decision) {
		if item.AnswerUnsent {
			return sidecar.ErrSidecarApprovalAnswered
		}
		if len(item.Decisions) == 0 {
			return errors.New("this request is not this device's to decide")
		}
		if item.Uncounted {
			// refused before the person is asked, as the daemon refuses it too (ErrApprovalUncounted)
			return errors.New(urApproveElsewhere(item))
		}
		return fmt.Errorf("this device may answer the request only with %s", strings.Join(item.Decisions, " or "))
	}
	// what an approval signs: the count the request names, or the person's narrower one (the file's uses paragraph)
	covered := uses
	if decision == sidecar.SidecarDecisionApprove {
		switch {
		case item.Uses == 1 && 1 < uses:
			return errors.New("the request is for one action, and only a template's approval covers more than one use")
		case 0 < item.Uses && item.Uses < uses:
			return fmt.Errorf("the request asks for %d uses, and an approval covers no more than it asks", item.Uses)
		case item.Template && item.Uses == 0 && uses == 0:
			return errors.New("this template's request names no count of uses: give one of 2 or more with --uses")
		case uses == 0:
			covered = item.Uses
		}
	}

	approving := decision == sidecar.SidecarDecisionApprove
	if approving && item.Files != nil {
		// refused before the person is asked, since what they were not shown they do not approve
		if index := slices.IndexFunc(item.Files.Files, func(file *sidecar.SupportFileCard) bool { return file.Type != sidecar.ApprovalFileText }); 0 <= index {
			return fmt.Errorf("file %d is an image, which a terminal cannot show, so ur approves no message naming it: approve it in an app on the device that holds it, or deny it", index+1)
		}
	}

	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	for _, line := range strings.Split(item.Text, "\n") {
		fmt.Fprintln(tty, sidecar.ApprovalPrintable(line))
	}
	var filesShown []string
	if approving && item.Files != nil {
		if filesShown, err = urShowRequestFiles(ctx, cli, tty, network, approvalId, item.Files.Files); err != nil {
			tty.Close()
			return err
		}
	}
	if item.Channel == "presence" {
		fmt.Fprintln(tty, "This is this sidecar's own request: your presence key signs it, never this device alone.")
	}
	if decision == sidecar.SidecarDecisionApprove && 1 < covered {
		fmt.Fprintf(tty, "The approval covers up to %d actions, each matching the template.\n", covered)
	}
	if decision == sidecar.SidecarDecisionApprove && item.Kind == urApproveEventsKind {
		if events == nil {
			fmt.Fprintf(tty, "The approval writes every one of the %d events, each card's switch on; --events=<i,...> approves some alone.\n", item.EventCount)
		} else {
			named := []string{}
			for _, index := range *events {
				named = append(named, strconv.FormatUint(uint64(index), 10))
			}
			fmt.Fprintf(tty, "The approval writes events %s alone; the rest are answered declined.\n", strings.Join(named, ", "))
		}
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, decision+" it?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	params := &urRequestDecideParams{Network: network, ApprovalId: approvalId, Decision: decision, Uses: uses, Events: events, FilesShown: filesShown}
	if err := cli.callDaemon(ctx, urMethodApprovalsRequest, params, true, nil); err != nil {
		return err
	}
	cli.printf("%s: %s\n", approvalId, decision)
	return nil
}

// Prints each text file of a message whole on tty, under a bar as untrusted text is, and answers the hashes of what it
// printed.
func urShowRequestFiles(ctx context.Context, cli *urCli, tty io.Writer, network string, approvalId sidecar.Id, files []*sidecar.SupportFileCard) ([]string, error) {
	shown := []string{}
	for _, file := range files {
		reply := &urApprovalFileReply{}
		if err := cli.callDaemon(ctx, urMethodApprovalsFile, &urApprovalFileParams{Network: network, ApprovalId: approvalId, Index: file.Index}, false, reply); err != nil {
			return nil, err
		}
		if reply.SupportFileCard == nil || reply.Type != sidecar.ApprovalFileText || reply.Sha256 != file.Sha256 {
			return nil, fmt.Errorf("file %d did not read as the request names it, so it is not approved here", file.Index+1)
		}
		fmt.Fprintf(tty, "file %d of %d, %s, %d bytes, untrusted text, each line after a bar:\n", file.Index+1, len(files),
			sidecar.ApprovalPrintable(file.Name), reply.Bytes)
		for _, line := range reply.Lines {
			fmt.Fprintf(tty, "  | %s\n", sidecar.ApprovalPrintable(line))
		}
		shown = append(shown, reply.Sha256)
	}
	return shown, nil
}

// Where item's approval counts, when it does not count from this device.
func urApproveElsewhere(item *urRequestItem) string {
	if len(item.Elsewhere) == 0 {
		return "The network's rules count no approval of this from this device."
	}
	return "The network's rules count no approval of this from this device. Approve it on " + sidecar.ApprovalPrintable(strings.Join(item.Elsewhere, ", ")) + "."
}

// The events --events=<i,...> leaves on for item, ascending and each once (the file's events paragraph): refused on
// any kind but a calendar write's, on a deny, naming no event, or naming one past the batch's.
func urApproveEvents(item *urRequestItem, decision string, text string) ([]uint32, error) {
	if item.Kind != urApproveEventsKind {
		return nil, errors.New("--events selects a calendar write's events, and this request is no calendar write")
	}
	if decision != sidecar.SidecarDecisionApprove {
		return nil, errors.New("--events selects the events an approval writes, and a deny writes none")
	}
	selected := []uint32{}
	for _, part := range strings.Split(text, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		index, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%q is not an event's index", part)
		}
		if item.EventCount <= int(index) {
			return nil, fmt.Errorf("event %d is past the request's %d events, numbered from 0", index, item.EventCount)
		}
		selected = append(selected, uint32(index))
	}
	slices.Sort(selected)
	selected = slices.Compact(selected)
	if len(selected) == 0 {
		return nil, errors.New("--events names no event: to write none, deny the request")
	}
	return selected, nil
}

// ur approve cancel <id>: after the person's yes on /dev/tty, the approval's cancel. A use already reserved still
// completes.
func runUrApproveCancel(ctx context.Context, cli *urCli, options docopt.Opts) error {
	approvalIdText, _ := options.String("<approval_id>")
	approvalId, err := sidecar.ParseId(approvalIdText)
	if err != nil {
		return fmt.Errorf("%q is not an approval id", approvalIdText)
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	fmt.Fprintf(tty, "Cancel approval %s? A use already reserved still completes, and no new use is taken.\n", approvalId)
	tty.Close()
	confirmed, err := confirmOnTty(cli, "cancel it?")
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := cli.callDaemon(ctx, urMethodApprovalsCancel, &urApprovalCancelParams{Network: urOptionString(options, "--network"), ApprovalId: approvalId}, true, nil); err != nil {
		return err
	}
	cli.printf("%s: cancelled\n", approvalId)
	return nil
}
