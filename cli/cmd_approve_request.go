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
// A teammate's request for a session of this person's (owner decision 1490) comes with its facts, and says who asks for
// which session by name before the render, and right above the question what a yes to tasks gives: ur approve <id> and
// ur agents answer say the same, since both end here.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The kind ur approve --events takes: a calendar write's.
const urApproveEventsKind = "calendar_write"

// The control methods ur approve calls for requests.
const (
	urMethodApprovalsRequests = "approvals.requests"
	urMethodApprovalsRequest  = "approvals.request"
	urMethodApprovalsCancel   = "approvals.cancel"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urApproveRequestMethods)
}

// What the request methods act on: a daemon target that runs a Sidecar.
type urRequestsTarget interface {
	pendingRequests(ctx context.Context) ([]*sidecar.SidecarRequestItem, error)
	decideRequest(ctx context.Context, approvalId sidecar.Id, decision *sidecar.SidecarRequestDecision) error
	cancelApproval(ctx context.Context, approvalId sidecar.Id) error
}

func (self *urDaemonNetwork) pendingRequests(ctx context.Context) ([]*sidecar.SidecarRequestItem, error) {
	running, err := self.approveSidecar(ctx)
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
func (self *urDaemonNetwork) decideRequest(ctx context.Context, approvalId sidecar.Id, decision *sidecar.SidecarRequestDecision) error {
	running, err := self.approveSidecar(ctx)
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
func (self *urDaemonNetwork) cancelApproval(ctx context.Context, approvalId sidecar.Id) error {
	running, err := self.approveSidecar(ctx)
	if err != nil {
		return err
	}
	approver, err := running.ApprovalApprover()
	if err != nil {
		return err
	}
	return approver.Cancel(ctx, approvalId, sidecar.SidecarActConfirmed)
}

// One request as approvals.requests answers it: ids, the render's printable text and what this device may answer.
type urRequestItem struct {
	// nil for a request shown refused
	ApprovalId *sidecar.Id `json:"approval_id,omitempty"`
	// the hash of the stored request, in hex, which the decision names
	RequestSha256 string     `json:"request_sha256,omitempty"`
	EntryId       sidecar.Id `json:"entry_id"`
	Kind          string     `json:"kind,omitempty"`
	Template      bool       `json:"template,omitempty"`
	// The uses the request names, which an approval with no --uses signs (QD-1010): 1 for any action but a template;
	// 0, left out, for a version-1 template, whose request names none, and a request shown refused.
	Uses    uint32 `json:"uses,omitempty"`
	Text    string `json:"text,omitempty"`
	Refused string `json:"refused,omitempty"`
	// device, presence or unlock, empty where this device signs none
	Channel string `json:"channel,omitempty"`
	// On channel unlock, what approvals.unlock takes back, and the code that its prompt shows too
	Review    string   `json:"review,omitempty"`
	Code      string   `json:"code,omitempty"`
	Decisions []string `json:"decisions"`
	// The device that asked no longer waits for it: approving it does nothing, and is refused.
	Retired bool `json:"retired,omitempty"`
	// A calendar write's event count, the indexes its cards number from 0; 0 for every other kind.
	EventCount int `json:"event_count,omitempty"`
	// A teammate's request for one of this person's sessions; nil for every other.
	TeamAgent *sidecar.TeamAgentRequestFacts `json:"team_agent,omitempty"`
	// ur approve's own: the network it was read from, "" where the call named none (approve_networks.go)
	network string
}

// approvals.requests' reply.
type urRequestsReply struct {
	Items []*urRequestItem `json:"items"`
}

// approvals.request's params.
type urRequestDecideParams struct {
	Network    string     `json:"network,omitempty"`
	ApprovalId sidecar.Id `json:"approval_id"`
	// the item's, for the request that was printed
	RequestSha256 string `json:"request_sha256"`
	Decision      string `json:"decision"`
	Uses          uint32 `json:"uses,omitempty"`
	// A calendar write's events left on, by index; absent approves every event as shown, and a list naming none is
	// refused (the file's events paragraph).
	Events *[]uint32 `json:"events,omitempty"`
}

// approvals.cancel's params.
type urApprovalCancelParams struct {
	Network    string     `json:"network,omitempty"`
	ApprovalId sidecar.Id `json:"approval_id"`
}

// A channel's name as ur prints it.
func urApprovalChannelName(channel protocol.ApprovalChannel) string {
	switch channel {
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE:
		return "device"
	case protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE:
		return "presence"
	case sidecar.ApprovalChannelUnlock:
		return "unlock"
	}
	return ""
}

// The request methods over target, when it runs a Sidecar.
func urApproveRequestMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	requests, ok := target.(urRequestsTarget)
	if !ok {
		return nil
	}
	return urApproveNetworkMethods([]*sidecar.DaemonMethod{
		{
			Name: urMethodApprovalsRequests,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				items, err := requests.pendingRequests(ctx)
				if err != nil {
					return nil, err
				}
				reply := &urRequestsReply{Items: []*urRequestItem{}}
				for _, item := range items {
					replyItem := &urRequestItem{
						EntryId:   item.EntryId,
						Refused:   item.Refused,
						Channel:   urApprovalChannelName(item.Channel),
						Decisions: item.Decisions,
						Review:    item.Review,
						Code:      item.Code,
						Retired:   item.Retired,
					}
					if item.Render != nil {
						approvalId := item.ApprovalId
						replyItem.ApprovalId = &approvalId
						replyItem.RequestSha256 = item.RequestSha256
						replyItem.Kind = item.Render.KindName
						replyItem.Template = item.Render.Template
						replyItem.Uses = item.Render.Uses
						replyItem.Text = item.Render.Text()
						replyItem.TeamAgent = item.TeamAgent
					}
					if item.Calendar != nil {
						replyItem.EventCount = len(item.Calendar.Events)
					}
					reply.Items = append(reply.Items, replyItem)
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodApprovalsRequest,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urRequestDecideParams{}
				if err := decodeUrParams(call, params); err != nil || params.Decision == "" {
					return nil, errors.New("a decision takes an approval id and a decision")
				}
				decision := &sidecar.SidecarRequestDecision{Decision: params.Decision, RequestSha256: params.RequestSha256, Uses: params.Uses}
				if params.Events != nil {
					// an empty list stays a list, which the core refuses: it never reads as every event
					decision.Selected = append([]uint32{}, *params.Events...)
				}
				return nil, requests.decideRequest(ctx, params.ApprovalId, decision)
			},
		},
		{
			Name:    urMethodApprovalsCancel,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urApprovalCancelParams{}
				if err := decodeUrParams(call, params); err != nil || params.ApprovalId == (sidecar.Id{}) {
					return nil, errors.New("a cancel takes an approval id")
				}
				return nil, requests.cancelApproval(ctx, params.ApprovalId)
			},
		},
	})
}

// The requests waiting for this device in networks, beside an error where one can't be asked or the daemon has not the
// methods.
func urPendingRequests(ctx context.Context, cli *urCli, networks []string) ([]*urRequestItem, error) {
	return urOfEachNetwork(networks, func(network string) ([]*urRequestItem, error) {
		reply := &urRequestsReply{}
		if err := cli.callDaemon(ctx, urMethodApprovalsRequests, &urApprovalsListParams{Network: network}, false, reply); err != nil {
			return nil, err
		}
		for _, item := range reply.Items {
			item.network = network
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
		answers := strings.Join(item.Decisions, "|")
		if answers == "" {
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

func decideUrRequest(ctx context.Context, cli *urCli, approvalId sidecar.Id, options docopt.Opts) error {
	items, err := urPendingRequests(ctx, cli, urApproveNetworks(ctx, cli))
	index := slices.IndexFunc(items, func(item *urRequestItem) bool { return item.ApprovalId != nil && *item.ApprovalId == approvalId })
	if index < 0 {
		if err != nil {
			return err
		}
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
		if len(item.Decisions) == 0 {
			return errors.New("this request is not this device's to decide")
		}
		return fmt.Errorf("this device may answer the request only with %s", strings.Join(item.Decisions, " or "))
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

	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	printUrApproveNetwork(tty, item.network)
	if item.TeamAgent != nil {
		for _, line := range urAgentsTeamAsks(item.TeamAgent) {
			fmt.Fprintln(tty, sidecar.ApprovalPrintable(line))
		}
	}
	for _, line := range strings.Split(item.Text, "\n") {
		fmt.Fprintln(tty, sidecar.ApprovalPrintable(line))
	}
	switch {
	case item.Channel == "presence" && decision == sidecar.SidecarDecisionApprove:
		fmt.Fprintln(tty, "This is this sidecar's own request: your presence key signs it, never this device alone.")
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
	if decision == sidecar.SidecarDecisionApprove && item.TeamAgent != nil && item.TeamAgent.Level == sidecar.TeamAgentLevelPrompt {
		fmt.Fprintln(tty, urAgentsCantYours)
	}
	if item.Channel == "unlock" && decision == sidecar.SidecarDecisionApprove {
		defer tty.Close()
		if err := urApproveWithUnlock(ctx, cli, item, events); err != nil {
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
	params := &urRequestDecideParams{Network: item.network, ApprovalId: approvalId, RequestSha256: item.RequestSha256, Decision: decision, Uses: uses, Events: events}
	if err := cli.callDaemonPresence(ctx, urMethodApprovalsRequest, params, nil); err != nil {
		return err
	}
	cli.printf("%s: %s\n", approvalId, decision)
	return nil
}

// Approves item, which the terminal shows, once the person unlocked this computer for it.
func urApproveWithUnlock(ctx context.Context, cli *urCli, item *urRequestItem, events *[]uint32) error {
	reply := &sidecar.DaemonApprovalsUnlockReply{}
	params := &sidecar.DaemonApprovalsUnlockParams{Network: item.network, ApprovalId: *item.ApprovalId, Review: item.Review, Selected: events}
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

// The events --events=<i,...> leaves on for item, ascending and each once (the file's events paragraph): refused on
// any kind but a calendar write's, on a deny, naming no event, or naming one past the batch's.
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
	for _, network := range urApproveNetworks(ctx, cli) {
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
