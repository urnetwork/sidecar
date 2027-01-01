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
//	approvals.unlock     Confirm: an approval by the computer's own unlock (approvals_unlock_daemon.go in the root)
//	approvals.file       one file of a waiting message to support, whole, where this device holds it
//	approvals.cancel     Confirm: a cancel
//
// The decision names the request it printed by the hash of its stored bytes, so that a yes never signs another request
// that took the same id while the person read: the daemon refuses that one (ErrApprovalNotShown).
//
// A request this sidecar made itself never signs on channel device (§16.6's host table). Where the person registered a
// presence key it signs on channel presence, through the daemon's presence prompt; elsewhere on channel unlock, one
// request at a time, once the computer's own unlock let the person through (owner decision 1151): ur approve prints the
// request with its code, the daemon's prompt shows the same code, and that unlock is the person's yes, so ur approve
// asks for no other. Such a request may be denied without either.
//
// Uses (QD-1010; §16.6's multi-use row): a request names the uses its agent asks, 1 for any action but a template, and
// ur approve <id> without --uses approves that count, as the render shows it; --uses=<n> narrows a template's to n, 2
// or more. A count above the request's, or a version-1 template, whose request names none, approved with no --uses,
// is refused before the person is asked, as the daemon refuses it too (ErrApprovalUses).
//
// Events (DESIGN-COMPUTE §15.1, §23.9; MAILCAL-M13-06): a calendar write shows one card per event, each with its
// switch, every switch on, and ur approve <id> approves every event; --events=1,3 approves the events of those
// numbers alone, counted from 1 as the cards number them, the rest answered declined. --events on any other kind, on a
// deny, naming no event, event 0 or one past the batch's, is refused before the person is asked, as the daemon refuses
// it too (ErrApprovalSelected).
//
// Disclosures (DESIGN-COMPUTE §5.4, §16.3): a request that a disclosure opens, such as a cloud computer's, takes no yes
// before this device holds the policy that has the disclosure's line. ur approve <id> waits ApprovalSeenWait for it, prints
// the request with the line, and says that the text is not here yet where it did not come.
//
// A teammate's request for a session of this person's (owner decision 1490) comes with its facts, and says who asks for
// which session by name before the render, and right above the question what a yes to tasks gives: ur approve <id> and
// ur agents answer say the same, since both end here.
//
// Files (DESIGN-COMPUTE §28.7, §28.8): a message to URnetwork's support that names files is approved only on the device
// that holds them, where ur approve <id> prints each text file whole on /dev/tty, line by line and escaped, before it
// asks. A terminal shows no image, so it approves no message naming one: an app on the device that holds it does, and
// a deny stands anywhere. The daemon reads each file again and holds it to the hash the request signed.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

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
	return approver.Decide(ctx, approvalId, decision, sidecar.SidecarActConfirmed, self.presenceCheck(ctx, running))
}

// The presence check this host's own requests take: the daemon's presence prompt over its authenticator, nil where none
// is set, which refuses an own request. ctx is the control call's: the person's time is outside its bound.
func (self *urDaemonNetwork) presenceCheck(ctx context.Context, running *sidecar.Sidecar) sidecar.SidecarPresenceCheck {
	if self.daemon == nil {
		return nil
	}
	return self.daemon.PresencePromptWithin(ctx, running)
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
	return urApproveNetworkMethods(sidecar.DaemonApprovalRequestMethods(&sidecar.DaemonApprovalRequests{
		Pending:      requests.pendingRequests,
		Decide:       requests.decideRequest,
		Cancel:       requests.cancelApproval,
		File:         requests.requestFile,
		UnderHarness: requests.requestUnderHarness,
	}))
}

// The requests waiting for this device in networks, beside an error where one can't be asked or the daemon has not the
// methods.
func urPendingRequests(ctx context.Context, cli *urCli, networks []string) ([]*urRequestItem, error) {
	return urOfEachNetwork(networks, func(network string) ([]*urRequestItem, error) {
		reply := &urRequestsReply{}
		if err := cli.callDaemon(ctx, urMethodApprovalsRequests, &sidecar.DaemonApprovalsParams{Network: network}, false, reply); err != nil {
			return nil, err
		}
		for _, item := range reply.Items {
			item.Network = network
		}
		return reply.Items, nil
	})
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
		answers := strings.Join(urRequestAnswers(item), "|")
		if item.AnswerUnsent {
			answers = "answered here, not sent yet"
		} else if answers == "" {
			answers = "not this device's to decide"
		}
		if item.Retired {
			answers += ", no longer waited for"
		}
		cli.printf("%s  request %s  %s\n", item.ApprovalId, kind, answers)
	}
}

// ur approve <id> on a request: its render on /dev/tty, then the person's yes, then the decision, signed by the
// daemon. Without a terminal it refuses, never reading stdin.
func runUrApproveRequest(ctx context.Context, cli *urCli, approvalId sidecar.Id, options docopt.Opts) error {
	err := decideUrRequest(ctx, cli, approvalId, options)
	if errors.Is(err, errUrRequestLeft) {
		cli.printf("nothing changed\n")
		return nil
	}
	return err
}

// The person answered no, and the request waits on.
var errUrRequestLeft = errors.New("nothing was approved")

// The line that opens the request's card has not reached this device, which takes a no to it alone meanwhile.
var errUrRequestUndisclosed = errors.New("this device does not have the text yet that says what the request lets others see, so it can only deny it. It is asking for that text: try again in a moment")

// The request approvalId among those that wait for this device in networks. One that approving asks for and that lacks the
// line of a disclosure alone is looked for again for ApprovalSeenWait: the daemon asked for the policy that has the line
// as it read the request, and offers an approval once that is here.
func urRequestToDecide(ctx context.Context, cli *urCli, networks []string, approvalId sidecar.Id, approving bool) (*urRequestItem, error) {
	waitCtx, cancel := context.WithTimeout(ctx, cli.settings.ApprovalSeenWait)
	defer cancel()
	for {
		items, err := urPendingRequests(ctx, cli, networks)
		index := slices.IndexFunc(items, func(item *urRequestItem) bool { return item.ApprovalId != nil && *item.ApprovalId == approvalId })
		if index < 0 {
			if err != nil {
				return nil, err
			}
			return nil, errors.New("no such approval waits for this device")
		}
		if !approving || !items[index].AwaitsDisclosure || items[index].KeyMissing {
			// a presence key that the person has not here comes with no text
			return items[index], nil
		}
		select {
		case <-waitCtx.Done():
			return items[index], ctx.Err()
		case <-time.After(cli.settings.ApprovalSeenInterval):
		}
	}
}

func decideUrRequest(ctx context.Context, cli *urCli, approvalId sidecar.Id, options docopt.Opts) error {
	decision := sidecar.SidecarDecisionApprove
	if urOptionBool(options, "--deny") {
		decision = sidecar.SidecarDecisionDeny
	}
	item, err := urRequestToDecide(ctx, cli, urApproveNetworksOf(ctx, cli, options), approvalId, decision == sidecar.SidecarDecisionApprove)
	if err != nil {
		return err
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
	if answers := urRequestAnswers(item); !slices.Contains(answers, decision) {
		if item.AnswerUnsent {
			return sidecar.ErrSidecarApprovalAnswered
		}
		if len(item.Decisions) == 0 {
			return errors.New("this request is not this device's to decide")
		}
		if item.Uncounted {
			// refused before the person is asked, as the daemon refuses it too (ErrApprovalUncounted)
			return errors.New(urApproveCountedOn(item))
		}
		if item.KeyMissing {
			// and here before the person says yes to what no key can sign (ErrPresenceNoKey)
			return errors.New(urApproveKeyedOn(item))
		}
		if item.AwaitsDisclosure {
			return errUrRequestUndisclosed
		}
		return fmt.Errorf("this device may answer the request only with %s", strings.Join(answers, " or "))
	}
	if item.Retired && decision == sidecar.SidecarDecisionApprove {
		return sidecar.ErrApprovalRetired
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
	printUrApproveNetwork(tty, item.Network)
	if item.TeamAgent != nil {
		for _, line := range urAgentsTeamAsks(item.TeamAgent) {
			fmt.Fprintln(tty, sidecar.ApprovalPrintable(line))
		}
	}
	for _, line := range strings.Split(item.Text, "\n") {
		fmt.Fprintln(tty, sidecar.ApprovalPrintable(line))
	}
	var filesShown []string
	if approving && item.Files != nil {
		if filesShown, err = urShowRequestFiles(ctx, cli, tty, item.Network, approvalId, item.Files.Files); err != nil {
			tty.Close()
			return err
		}
	}
	switch {
	case item.Channel == "presence" && decision == sidecar.SidecarDecisionApprove:
		fmt.Fprintln(tty, "This is this sidecar's own request: your presence key signs it, never this device alone.")
		if item.Instead != "" {
			fmt.Fprintln(tty, sidecar.ApprovalPrintable(item.Instead))
		}
	case item.Channel == "unlock" && decision == sidecar.SidecarDecisionApprove:
		fmt.Fprintf(tty, "This is this computer's own request, code %s. Unlock only if the prompt shows that code.\n", sidecar.ApprovalPrintable(item.Code))
	}
	if decision == sidecar.SidecarDecisionApprove && 1 < covered {
		fmt.Fprintf(tty, "The approval covers up to %d actions, each matching the template.\n", covered)
	}
	if decision == sidecar.SidecarDecisionApprove && item.Kind == urApproveEventsKind {
		if events == nil {
			fmt.Fprintf(tty, "The approval writes every one of the %d events, each card's switch on; --events=<n,...> approves some alone.\n", item.EventCount)
		} else {
			named := []string{}
			for _, index := range *events {
				named = append(named, strconv.FormatUint(uint64(index)+1, 10))
			}
			fmt.Fprintf(tty, "The approval writes events %s alone; the rest are answered declined.\n", strings.Join(named, ", "))
		}
	}
	if approving && item.MailSession {
		fmt.Fprint(tty, "Allow later mail to members and approved recipients in this session too? [y/N] ")
		answer, err := tty.readLine()
		if err != nil {
			tty.Close()
			return err
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "yes", "y":
			events = &[]uint32{0}
			fmt.Fprintln(tty, "Send and allow later mail in this session.")
		case "", "no", "n":
			fmt.Fprintln(tty, "Send only this one.")
		default:
			tty.Close()
			return errUrRequestLeft
		}
	}
	if decision == sidecar.SidecarDecisionApprove && item.TeamAgent != nil && item.TeamAgent.Level == sidecar.TeamAgentLevelPrompt {
		fmt.Fprintln(tty, urAgentsCantYours)
	}
	if item.Channel == "unlock" && decision == sidecar.SidecarDecisionApprove {
		defer tty.Close()
		if err := urApproveWithUnlock(ctx, cli, item, events, filesShown); err != nil {
			return err
		}
		cli.printf("%s: %s\n", approvalId, decision)
		return nil
	}
	tty.Close()
	confirmed, err := confirmOnTty(cli, decision+" it?")
	if err != nil {
		return err
	}
	if !confirmed {
		return errUrRequestLeft
	}
	params := &urRequestDecideParams{Network: item.Network, ApprovalId: approvalId, RequestSha256: item.RequestSha256, Decision: decision, Uses: uses, Events: events, FilesShown: filesShown}
	if err := cli.callDaemonPresence(ctx, urMethodApprovalsRequest, params, nil); err != nil {
		return err
	}
	cli.printf("%s: %s\n", approvalId, decision)
	return nil
}

// Approves item, which the terminal shows, once the person unlocked this computer for it. filesShown are its files that the
// terminal printed whole.
func urApproveWithUnlock(ctx context.Context, cli *urCli, item *urRequestItem, events *[]uint32, filesShown []string) error {
	reply := &sidecar.DaemonApprovalsUnlockReply{}
	params := &sidecar.DaemonApprovalsUnlockParams{Network: item.Network, ApprovalId: *item.ApprovalId, Review: item.Review, Selected: events, FilesShown: filesShown}
	if err := cli.callDaemonUnlocking(ctx, sidecar.DaemonMethodApprovalsUnlock, params, reply); err != nil {
		return err
	}
	if !reply.Approved {
		return &urExitError{code: urExitFailed, err: &urUnlockRefusedError{reason: reply.Refused, words: urApproveRefusalWords(reply)}}
	}
	return nil
}

// approvals.unlock approved nothing, and why.
type urUnlockRefusedError struct {
	reason sidecar.PersonUnlockReason
	// the reason for the person
	words string
}

// What the person reads.
func (self *urUnlockRefusedError) Error() string {
	return "nothing was approved: " + self.words + urUnlockWaysHere(self.reason)
}

// Whether err is the person's own no, to the unlock or to the question before a presence key. Every other failure is
// this computer's, and the request can still be approved elsewhere.
func urPersonSaidNo(err error) bool {
	var refused *urUnlockRefusedError
	return errors.Is(err, errUrRequestLeft) || errors.As(err, &refused) && refused.reason == sidecar.PersonUnlockDeclined
}

// Why approvals.unlock approved nothing, for the person, where the words for a login (urUnlockReasonWords) do not fit.
var urApproveReasonWords = map[sidecar.PersonUnlockReason]string{
	sidecar.ApprovalsUnlockGone:      "the request waits no more",
	sidecar.ApprovalsUnlockNotOwn:    "it is not a request of this computer's own",
	sidecar.ApprovalsUnlockNotSingle: "it lasts or allows more than one act, and this computer's unlock approves that only where you started it yourself: do it yourself, or approve it on another device or with a presence key",
	sidecar.ApprovalsUnlockPolicy:    "your network's policy takes no approval by this computer's unlock: approve it on another device",
	sidecar.ApprovalsUnlockUnshown:   "this computer can't show the whole request",
	sidecar.PersonUnlockChanged:      "the request changed after it was shown: read it again",
	sidecar.PersonUnlockOtherAsked:   "another program asked for an unlock at the same moment, so ur took neither",
	sidecar.PersonUnlockNeverAsks:    "this computer is set to allow it without asking you, so ur approves nothing here",
	sidecar.PersonUnlockKeysLost:     "a network has lost its keys on this computer, and nothing is approved here until it is opened again or started new",
}

// The person's words for a refused reply.
func urApproveRefusalWords(reply *sidecar.DaemonApprovalsUnlockReply) string {
	if reply.Refused == sidecar.PersonUnlockKeysLost && reply.LostNetworkId != nil {
		return fmt.Sprintf("network %s has lost its keys on this computer, and nothing is approved here until it is opened again or started new", reply.LostNetworkId)
	}
	if words, ok := urApproveReasonWords[reply.Refused]; ok {
		return words
	}
	if words, ok := urUnlockReasonWords[reply.Refused]; ok {
		return words
	}
	return string(reply.Refused)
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

// What this device can answer item with: a denial alone where an approval takes a presence key and the person has none here.
func urRequestAnswers(item *urRequestItem) []string {
	if !item.KeyMissing {
		return item.Decisions
	}
	return slices.DeleteFunc(slices.Clone(item.Decisions), func(decision string) bool { return decision == sidecar.SidecarDecisionApprove })
}

// Where item can be approved, when this device has no presence key that would approve it.
func urApproveKeyedOn(item *urRequestItem) string {
	if len(item.Elsewhere) == 0 {
		return "Approving this on this device takes a presence key, and you have none here."
	}
	return "Approving this on this device takes a presence key, and you have none here. Approve it on " + sidecar.ApprovalPrintable(strings.Join(item.Elsewhere, ", ")) + "."
}

// Where item's approval counts, when it does not count from this device.
func urApproveCountedOn(item *urRequestItem) string {
	if len(item.Elsewhere) == 0 {
		return "The network's rules count no approval of this from this device."
	}
	return "The network's rules count no approval of this from this device. Approve it on " + sidecar.ApprovalPrintable(strings.Join(item.Elsewhere, ", ")) + "."
}

// Event 0, which no calendar write holds: a person's events count from 1, in ur approve --events and ur calendar
// reconcile alike.
var errUrEventNumberZero = errors.New("Events are numbered from 1.")

// The indexes of the events --events=<n,...> leaves on for item, ascending and each once (the file's events paragraph):
// refused on any kind but a calendar write's, on a deny, naming no event, event 0, or one past the batch's.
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
		number, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%q is not an event's number", part)
		}
		if number == 0 {
			return nil, errUrEventNumberZero
		}
		if uint64(item.EventCount) < number {
			return nil, fmt.Errorf("event %d is past the request's %d events", number, item.EventCount)
		}
		selected = append(selected, uint32(number-1))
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
	errs := []error{}
	for _, network := range urApproveNetworksOf(ctx, cli, options) {
		// one that doesn't hold the approval refuses, and changes nothing
		err := cli.callDaemon(ctx, urMethodApprovalsCancel, &urApprovalCancelParams{Network: network, ApprovalId: approvalId}, true, nil)
		if err == nil {
			cli.printf("%s: cancelled\n", approvalId)
			return nil
		}
		errs = append(errs, urApproveNetworkError(network, err))
	}
	return errors.Join(errs...)
}
