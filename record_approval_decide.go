//go:build !ios_extension

// §16.6's approver side for requests (MCP-M3-07; R-MCP-7, D-MCP-6, D-MCP-14, D-MCP-17, Q-MCP-5, I-8), for a daemon
// approving another host's request through ur approve <id> and, from M8, an app: the request kind beside CORE-M2-04's
// authority kinds, whose path ur approve keeps for them, dispatching by kind.
//
//	list     RecordApprovals.Pending's requests, and those another member approved whose rule still wants this one's
//	         approval (record_approval_quorum.go), each rendered (ApprovalRender) or shown refused where its stored bytes
//	         do not check; on a device that is no consented, approval-capable device, nothing: a read_only, ephemeral,
//	         tagged or unconsented device gives no device evidence and shows nothing to sign (D-MCP-14)
//	decide   after the person's confirmation alone (SidecarActConfirmed: a Confirm method answered on /dev/tty, never
//	         mcp or hook), an ApprovalDecision under purpose approval, a denial of another sidecar's request too, so the
//	         requester stops waiting, while the no to this sidecar's own is kept in its ledger and needs no evidence
//	         (refuseOwn):
//	         channel device by the identity key, for another sidecar's request whose approvers name this device's
//	         member; for this sidecar's own request channel presence, never device, since §16.6's host table gives a
//	         daemon its own agents' requests by presence or harness alone: the identity key's double signature with
//	         the countersignature beside it of a presence key, over the decision's act of one, from the presence
//	         check the caller passes (the daemon's prompt, MCP-M3-09; an app's signer), the presence key never
//	         signing alone (D-MCP-43; owner decision 821's answer 2); then FileDecision in the request's log
//	fields   requester_sidecar_id the request's, auth_pin the pin the device's state stands at, request_sha256 and
//	         payload_sha256 over the stored bytes, not_after the request's, uses as below, evidence_sha256 empty (QD-261)
//	shown    a decision names the request the person was shown by the hash of its stored bytes, which every host takes
//	         from the item it listed: another request under the same id, or a decision that names none, is refused
//	         (ErrApprovalNotShown) and the host lists again, so nothing is signed that nobody saw, however long the
//	         person took and whatever a run's own transcript says of the request
//	uses     the count the request names (QD-1010; ApprovalRequest.uses, which the render shows): 1 for any action but
//	         a template, a template's 2 or more, signed as shown where the person gives no count; a count the person
//	         gives (ur approve --uses) narrows a template's to 2 or more, and one above the request's, above 1 for an
//	         action that is no template, or below 2 for a template is refused (ErrApprovalUses). A version-1 template
//	         names no count, so its approval takes the person's, 2 or more, as before the field, and none is refused
//	away     while the store gives no answer this device's own requests alone are listed and decided (record_approval_away.go)
//	cancel   ApprovalCancel{approval_id} by the identity key, after the same confirmation, filed in the request's log
//	host     the row of §16.6's host table the approver side decides as (ApprovalApprover.ForHost,
//	         record_approval_app.go): the daemon's by default, as above; an app in local mode's alike; a remote-mode
//	         app's signs no decision on this sidecar's own request (D-SDK-9); an app host, whose Decide carries no
//	         count, approves a template as its request names it, and one whose request names none takes deny alone
//	sealed   a request whose action carries a sealed_detail, a dial or route grant's prefixes and ports (QD-740), is
//	         rendered with what the detail opens to on this device: Sidecar.OpenActionDetail, with the config repo's
//	         keys under the context the action's own clear fields derive (QD-771), never one a caller makes; where the
//	         device has no opener or the detail does not open, the render says so, the request lists deny alone, and
//	         an approval is refused, so no prefix or port is approved unseen (D-MCP-17)
//	version5 an action at version 5 (DESIGN-COMPUTE §16.3) renders through RenderApprovalRequestCompute, its sealed
//	         detail opened by Sidecar.OpenActionDetail5 and kind 19's disclosure line from CTRUST's registry; what that
//	         render could not show whole or check (ApprovalComputeRender.Withheld) lists deny alone and takes no
//	         approval, a detail that did not open as version 4's (ErrApprovalDetailSealed), the rest ErrApprovalUnshown
//	listen   a listen's request names its socket in socket_name (QD-772), which the render shows from the opened
//	         request, and which this device reads against the action's grant_dst before it approves: a tls/ or smtp/
//	         name is its sock: entry itself, an application name its token path under the network's K_sock as this
//	         device holds it (ApprovalSocketKeys: Sidecar.SocketKeyRing, where the device runs sockets); a name it holds
//	         no K_sock to read, or one naming another socket than grant_dst does, renders so, lists deny alone and
//	         takes no approval
//	calendar a calendar write (kind 25, DESIGN-COMPUTE §23.9; MAILCAL-M13-06) renders as one card per event, each with
//	         its switch, every switch on (CalendarActionCards, approval_compute_calendar.go), the link field 54 names read from
//	         this device's own copy (ApprovalCalendarTargets: CalendarLinkStore where the leg keeps links) and its
//	         target recomputed: a link gone or pointed elsewhere renders so, lists deny alone and takes no approval
//	         (ErrApprovalCalendarLinkChanged); an approval signs at decision version 2 the indexes the person left on,
//	         every event where they turned none off, never none (ErrApprovalSelected), and a selection on any other
//	         kind is refused
//
// The pass approves nothing (§5.9): only a confirmed call reaches here. A presence check that fails, is refused or whose
// countersignature does not verify against a live presence key this device registered for its member signs nothing.
//
// Nothing here creates, derives or unwraps a key: Sidecar.Sign holds the identity key, a presence key never leaves
// its authenticator, the opener derives a detail's key (Sidecar.OpenActionDetail, through EvsRepoKey.DeriveKey's
// testHookSecret), and a token path comes from a ring its keys were derived for (NewSocketKeys' testHookSecret). Safe
// for concurrent use. On every leg but the ios_extension legs.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The approval item kind of §16's requests, beside CORE-M2-04's authority kinds.
const SidecarApprovalRequest = "request"

var (
	// This sidecar's own request takes presence evidence, never device (§16.6's host table), and no presence check
	// was given.
	ErrApprovalOwnRequest = errors.New("this sidecar's own request takes a presence key's evidence, never device")
	// The request that waits under the id is not the one the decision names, or it names none: the person is shown the
	// request as it is now, and decides again.
	ErrApprovalNotShown = errors.New("this is not the request that was shown, so nothing was decided: look at it again")
	// uses above 1 is for a template alone, a template takes 2 or more, and no approval covers more uses than its
	// request asks for (QD-1010).
	ErrApprovalUses = errors.New("uses above 1 only for a template, a template takes 2 or more, and never more than the request asks for")
	// The action's sealed_detail did not open on this device, so it approves nothing it could not show (D-MCP-17).
	ErrApprovalDetailSealed = errors.New("the action's sealed detail does not open on this device, so it is not approved here")
	// A listen's socket_name did not read as its action's grant_dst on this device, which holds no K_sock to derive an
	// application name's token path or finds the name naming another socket, so it approves nothing it could not
	// check (QD-772).
	ErrApprovalListenName = errors.New("the listen's socket name does not read as its action's grant_dst on this device, so it is not approved here")
)

// What reads a listen request's application name on an approver's device (QD-772): the network's K_sock ring as the
// device holds it from its verified config head, nil while it holds none. Sidecar is the device's on the legs that run
// sockets (socket_component.go); a device with none reads tls/ and smtp/ names alone, which need no key. Safe for
// concurrent use.
type ApprovalSocketKeys interface {
	SocketKeyRing() *SocketKeyRing
}

// The approval family's log as an approver's device uses it: RecordApprovals (RECORD-M3-07), or a test's.
type ApproverLog interface {
	// Each request waiting in the logs this device reads, parsed and checked, or refused.
	Pending(ctx context.Context) ([]*RecordPendingApproval, error)
	// Files a decision, its Signed as stored, beside its request in logId.
	FileDecision(ctx context.Context, logId Id, storedSigned []byte, runId *Id) (*RecordEntryRef, error)
	// Files a cancel, its Signed as stored, beside its request in logId.
	FileCancel(ctx context.Context, logId Id, storedSigned []byte) (*RecordEntryRef, error)
	// The request of approvalId in this member's own vault, answered or not, and that log.
	VaultRequest(ctx context.Context, approvalId Id) (Id, *StoredApprovalRequest, error)
	// The logs this device reads approvals in.
	approvalLogs() ([]Id, error)
}

var _ ApproverLog = (*RecordApprovals)(nil)

// One request as an approver's device lists it.
type SidecarRequestItem struct {
	// App-only equality evidence. The paired control method carries it separately.
	ReviewBinding string `json:"-"`
	// The zero Id for a request shown refused, whose bytes did not check.
	ApprovalId Id
	// The hash of the stored request Render shows, in hex, which the decision on it names; empty for one shown refused.
	RequestSha256 string
	LogId         Id
	EntryId       Id
	// When its requester filed it, by that device's clock; zero for none known.
	RaisedAt time.Time
	// Nil when Refused is set.
	Render *ApprovalRender
	// Why this device will not render it, printable; empty for none. Shown refused, never approved unseen (D-MCP-17).
	Refused string
	// The channel this device signs it on: device, or for its own request presence or unlock; unspecified where it signs
	// none.
	Channel protocol.ApprovalChannel
	// Where Channel is unlock, or presence for this computer's own in a desktop app, what the unlock's prompt approves
	// (ApprovalUnlockAsk): the review the app gives back, and the code the person finds in the prompt. Empty for every other.
	Review string
	Code   string
	// For this computer's own request that the computer's unlock doesn't approve in its app: why not, said before anybody
	// tries. Where a key held here approves it (Channel presence) that is all, for the app to say that it is the key which
	// does; where nothing here does, Instead is what the network's rule takes in its place, device and presence. Empty for
	// every other.
	UnlockRefused PersonUnlockReason
	Instead       []string
	// The device that asked no longer waits for it, as after its run ended: an approval does nothing, and is refused
	// (ErrApprovalRetired). Decisions are as for any other.
	Retired bool
	// approve and deny where this device may answer, empty where it may not.
	Decisions []string
	// This device's person answered it and the answer has not gone out yet (RecordPendingApproval.AnswerUnsent): it is
	// listed so that the person sees that, and takes no other decision.
	AnswerUnsent bool
	// The rule that governs the action counts no approval on Channel, so Decide signs none here; a denial counts. Read
	// on a daemon's host alone, as Elsewhere is.
	Uncounted bool
	// Channel is presence and no presence key of the person's is registered on this device, so nothing here can sign an
	// approval. Read on a daemon's host alone.
	KeyMissing bool
	// The member's other devices whose approval the rule counts, by name.
	Elsewhere []string
	// A calendar write's cards, one per event with its switch, and the link as this device read it (§23.9); nil for
	// every other kind and a request shown refused.
	Calendar *CalendarActionCards
	// A held delivery's verdict, action and expiry as fields (T71), beside ReviewBinding; nil without one, and where
	// Render's text alone shows it whole.
	Delivery *DeliveryReviewCard
	// A teammate's request for one of this person's sessions, with the names it is told by (team_agents_request.go); nil for
	// every other.
	TeamAgent *TeamAgentRequestFacts
	// The files a message to support names, as this device can show them (approval_compute_support_files.go); nil for a
	// message that names none, every other kind and a request shown refused.
	Files *SupportFileCards
}

// What a person decided on a request.
type SidecarRequestDecision struct {
	// The exact pending delivery the person reviewed in the app. Never signed itself.
	ReviewBinding string `json:"-"`
	// SidecarDecisionApprove or SidecarDecisionDeny.
	Decision string
	// The request the person was shown: its item's RequestSha256. Required, and refused where another one waits
	// (ErrApprovalNotShown).
	RequestSha256 string
	// How many distinct actions an approval covers (D-MCP-11): 0 approves the request as shown, the count it names
	// (QD-1010); a count narrows a template's to 2 or more, never above the request's, and above 1 only for a template.
	Uses uint32
	// A calendar write's events the person left on, by their indexes in the call as made (DESIGN-COMPUTE §23.9): nil
	// approves every event as shown, every switch on; a list approves those alone, and an empty one, which approves
	// none, is refused. Any other kind, and a denial, take none (ErrApprovalSelected).
	Selected []uint32
	// Decides only a request that this device filed itself: any other is refused (ErrSidecarApprovalNotEligible), as
	// this device's own key would answer it, and the caller's page asks for the presence that an own one takes.
	OwnRequest bool
	// The files of a message to support that the person's surface showed them whole, each by its hex SHA-256, in the
	// message's order: an approval of a message that names files names every one, and any other decision none
	// (ErrApprovalFilesUnshown).
	FilesShown []string
	// The verified request entry an open page showed, when the caller is the page.
	pageEntry *pageApprovalEntryRef
}

// The approval log, the entry and the stored bytes' hash of the request card an open page showed.
type pageApprovalEntryRef struct {
	LogId         Id
	EntryId       Id
	RequestSha256 string
}

// The uses an approval of request signs, asked being the count the person gave, 0 for none (the file's uses row):
// the request's count, or asked where it narrows a template's; a version-1 template, whose request names none, takes
// asked alone. ErrApprovalUses for a count the request's action cannot take or one above what the request asks.
func approvalDecisionUses(request *StoredApprovalRequest, asked uint32) (uint32, error) {
	template := request.Action.Action.GetScope()
	requested, named := request.Uses()
	uses := asked
	if uses == 0 {
		if !named {
			// a version-1 template: the person gives the count
			return 0, fmt.Errorf("%w: the template's request names no count of uses, so its approval needs one", ErrApprovalUses)
		}
		uses = requested
	}
	if (1 < uses) != template {
		return 0, fmt.Errorf("%w: uses %d, template %t", ErrApprovalUses, uses, template)
	}
	if named && requested < uses {
		return 0, fmt.Errorf("%w: uses %d on a request for %d", ErrApprovalUses, uses, requested)
	}
	return uses, nil
}

// An approver's device's side of §16.6's requests: its sidecar, for its standing and keys, its approval log, what
// opens an action's sealed_detail, nil where the device opens none, what reads a listen's application name, nil
// where the device holds no K_sock, and the row of §16.6's host table it decides as (record_approval_app.go).
type ApprovalApprover struct {
	sidecar *Sidecar
	log     ApproverLog
	details CanonicalActionDetailOpener
	// a version-5 action's sealed detail's opener, and kind 19's disclosure lines (approval_compute_render.go)
	details5    CanonicalActionDetail5Opener
	disclosures ApprovalComputeDisclosureLines
	sockets     ApprovalSocketKeys
	// this device's own copy of the member's calendar links, which kind 25's cards check (approval_compute_calendar.go)
	calendars ApprovalCalendarTargets
	// and of their mail, which the cards read a cited message from
	sources ApprovalCalendarSources
	// this device's outbox, which kind 27's cards read a waiting message's files from, and whether a card's own text
	// holds its text files (approval_compute_support_files.go)
	supportFiles ApprovalSupportFiles
	fileText     bool
	host         ApprovalHost
	// the reason this device's check journaled for a request it sent to the person (safety_history.go), where its leg
	// runs the check
	asks ApprovalAutoAskReasons
	// what an unlock's approval reads (record_approval_unlock.go): the policy that governs an action, and the domain of
	// a mail receiver's socket
	unlockStates approvalUnlockStates
	unlockDomain approvalUnlockDomain
	// whether this computer's person started what a request of its own asks (record_approval_start.go), nil where nobody
	// can tell
	startedHere func(request *StoredApprovalRequest) bool
	// whether a presence key that this device registered for its member is held on it now, nil for a host that asks no key
	// for its app (WithPresence, record_approval_key.go)
	keyHeld func() bool
	// what an import's model costs, where the device's leg reads the catalog
	importPrices ApprovalImportPrices
	// the import an enclave belongs to, where the device's leg reads the person's imports
	importNames ApprovalImportNames
	// what the config calls the member's other devices, where this build reads its names
	deviceNames ApprovalDeviceNames
	// where the key an answer is sealed to is read; nil for gkm (record_approval_deliver.go)
	deliveryKeys approvalDeliveryKeys
}

// The reason this device's check journaled for an approval's ask: §27.6's number, false where it journaled none, so the
// card shows the reason on the device that runs the run alone (DESIGN-COMPUTE §27.9).
type ApprovalAutoAskReasons interface {
	SafetyAskReason(approvalId Id) (uint32, bool)
}

// What an import's model costs by this device's own catalog, in the words its card shows (DESIGN-COMPUTE §43.13).
type ApprovalImportPrices interface {
	ApprovalImportPrice(ctx context.Context, model string) (string, error)
}

// The name of the installed import whose enclave this is, from the person's own vault, or empty: what the card of a
// removal says goes and stays then (DESIGN-COMPUTE §43.16).
type ApprovalImportNames interface {
	ApprovalImportName(ctx context.Context, enclaveId Id) string
}

// The approver side of sidecar over log, opening each action's sealed_detail on sidecar (Sidecar.OpenActionDetail,
// and Sidecar.OpenActionDetail5 at version 5), rendering kind 19's disclosure line from the registry CTRUST registers,
// reading a listen's application name with its K_sock ring where its leg runs sockets (Sidecar.SocketKeyRing), and a
// calendar write's link from its own copy of the member's links, and the messages it cites from their mail, where its
// leg keeps them (Sidecar.CalendarLinkStore, Sidecar.Mail), and a waiting support message's files from its own outbox.
func NewApprovalApprover(sidecar *Sidecar, log ApproverLog) *ApprovalApprover {
	approver := &ApprovalApprover{sidecar: sidecar, log: log}
	if sidecar != nil {
		approver.details = sidecar
		approver.details5 = sidecar
		approver.disclosures = sidecar.approvalComputeDisclosureLines()
		approver.calendars = sidecar.approvalCalendarTargets()
		approver.sources = sidecar.approvalCalendarSources()
		approver.supportFiles = sidecar.approvalSupportFiles()
		if sockets, ok := any(sidecar).(ApprovalSocketKeys); ok {
			approver.sockets = sockets
		}
		if asks, ok := any(sidecar).(ApprovalAutoAskReasons); ok {
			approver.asks = asks
		}
		approver.unlockStates = sidecar.approvalUnlockStates
		approver.unlockDomain = sidecar.approvalUnlockDomain
		approver.startedHere = sidecar.approvalStartedHere
		if prices, ok := any(sidecar).(ApprovalImportPrices); ok {
			approver.importPrices = prices
		}
		if names, ok := any(sidecar).(ApprovalImportNames); ok {
			approver.importNames = names
		}
		if names, ok := any(sidecar).(ApprovalDeviceNames); ok {
			approver.deviceNames = names
		}
	}
	return approver
}

// A copy of the approver side, sharing everything.
func (self *ApprovalApprover) clone() *ApprovalApprover {
	clone := *self
	return &clone
}

// The same approver side, opening each action's sealed_detail with opener before it renders or approves it, nil
// opening none. The receiver is not changed.
func (self *ApprovalApprover) WithDetailOpener(opener CanonicalActionDetailOpener) *ApprovalApprover {
	clone := self.clone()
	clone.details = opener
	return clone
}

// The same approver side, opening a version-5 action's sealed_detail with opener, nil opening none. The receiver is
// not changed.
func (self *ApprovalApprover) WithDetailOpener5(opener CanonicalActionDetail5Opener) *ApprovalApprover {
	clone := self.clone()
	clone.details5 = opener
	return clone
}

// The same approver side, rendering kind 19's disclosure line from lines, nil rendering none. The receiver is not
// changed.
func (self *ApprovalApprover) WithDisclosureLines(lines ApprovalComputeDisclosureLines) *ApprovalApprover {
	clone := self.clone()
	clone.disclosures = lines
	return clone
}

// The same approver side, reading a listen's application name with sockets' K_sock ring before it approves it, nil
// reading none. The receiver is not changed.
func (self *ApprovalApprover) WithSocketKeys(sockets ApprovalSocketKeys) *ApprovalApprover {
	clone := self.clone()
	clone.sockets = sockets
	return clone
}

// The same approver side, reading the link a calendar write names from calendars, this device's own copy of the
// member's links, before it shows or approves it; nil reads none, so a calendar write lists deny alone. The receiver
// is not changed.
func (self *ApprovalApprover) WithCalendarTargets(calendars ApprovalCalendarTargets) *ApprovalApprover {
	clone := self.clone()
	clone.calendars = calendars
	return clone
}

// The same approver side, reading the messages a calendar write's events cite from sources, this device's own copy of
// the member's mail; nil reads none, so each card says its message was not read. The receiver is not changed.
func (self *ApprovalApprover) WithCalendarSources(sources ApprovalCalendarSources) *ApprovalApprover {
	clone := self.clone()
	clone.sources = sources
	return clone
}

// Whether request's socket_name reads as its action's grant_dst on this device (QD-772): nil for a request of a kind
// that names no socket; for a listen, its name agreeing with grant_dst's sock: entry, an application name's token path
// derived under this device's K_sock ring (checkSocketListenName). ErrApprovalListenName for a listen that names no
// socket, an application name this device holds no ring to read, or a name naming another socket.
func (self *ApprovalApprover) readListenName(request *StoredApprovalRequest) error {
	name := request.Request.GetSocketName()
	if name == "" {
		row, _ := CanonicalActionFields(SidecarActionKind(request.Action.Action.GetKind()))
		if row != nil && slices.Contains(row.RequestRequired, approvalRequestFieldSocketName) {
			return fmt.Errorf("%w: a listen whose request names no socket", ErrApprovalListenName)
		}
		return nil
	}
	var ring *SocketKeyRing
	if _, namespace, err := ParseSocketName(name); err == nil && namespace.blinded() {
		if self.sockets != nil {
			ring = self.sockets.SocketKeyRing()
		}
		if ring == nil {
			return fmt.Errorf("%w: this device holds no K_sock to derive the name's token path under", ErrApprovalListenName)
		}
	}
	if err := checkSocketListenName(request.Action.Action, name, ring); err != nil {
		return fmt.Errorf("%w: %w", ErrApprovalListenName, err)
	}
	return nil
}

// What a version-5 request's action's sealed_detail opens to on this device: nil with no error for an action that
// carries none or is at another version, and ErrApprovalDetailSealed for one this device has no opener for or cannot
// open.
func (self *ApprovalApprover) openDetail5(request *StoredApprovalRequest) (*protocol.CanonicalActionDetail5, error) {
	action := request.Action.Action
	if action.GetVersion() != canonicalActionVersionCompute || len(action.GetSealedDetail()) == 0 {
		return nil, nil
	}
	if self.details5 == nil {
		return nil, ErrApprovalDetailSealed
	}
	detail, err := self.details5.OpenActionDetail5(request.Action)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrApprovalDetailSealed, err)
	}
	if detail == nil {
		return nil, ErrApprovalDetailSealed
	}
	return detail, nil
}

// The render of request on this device, a calendar write's cards with the link checked, nil for any other kind, and
// why its sealed detail did not open, nil where it opened or there is none: a version-5 action's through
// RenderApprovalRequestCompute, a calendar write's then through its cards (approvalCalendarRender), every other
// through RenderApprovalRequestDetail.
func (self *ApprovalApprover) render(ctx context.Context, request *StoredApprovalRequest) (*ApprovalRender, *CalendarActionCards, error) {
	if request.Action.Action.GetVersion() == canonicalActionVersionCompute {
		detail, err := self.openDetail5(request)
		args := &ApprovalComputeRenderArgs{Request: request, Detail: detail, Disclosures: self.disclosures}
		if self.asks != nil {
			args.AutoReason, args.RunningDevice = self.asks.SafetyAskReason(recordIdOf(request.Request.GetApprovalId()))
		}
		if fields := detail.GetImport(); fields != nil && self.importPrices != nil {
			// a device that lists no such model says so on the card
			args.ImportPrice, _ = self.importPrices.ApprovalImportPrice(ctx, fields.Model)
		}
		if action := request.Action.Action; action.GetKind() == uint32(SidecarActionEnclaveDelete) && self.importNames != nil {
			if enclaveId, err := IdFromBytes(action.GetEnclave().GetEnclaveId()); err == nil {
				args.ImportName = self.importNames.ApprovalImportName(ctx, enclaveId)
			}
		}
		render := RenderApprovalRequestCompute(args)
		return render, approvalCalendarRender(ctx, self.calendars, self.sources, request, render), err
	}
	detail, err := self.openDetail(request)
	return RenderApprovalRequestDetail(request, detail), nil, err
}

// What request's action's sealed_detail opens to on this device: nil with no error for an action that carries none,
// and ErrApprovalDetailSealed for one this device has no opener for or cannot open. A version-5 action's detail is
// openDetail5's.
func (self *ApprovalApprover) openDetail(request *StoredApprovalRequest) (*protocol.CanonicalActionDetail, error) {
	if len(request.Action.Action.GetSealedDetail()) == 0 || request.Action.Action.GetVersion() == canonicalActionVersionCompute {
		return nil, nil
	}
	if self.details == nil {
		return nil, ErrApprovalDetailSealed
	}
	detail, err := self.details.OpenActionDetail(request.Action)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrApprovalDetailSealed, err)
	}
	if detail == nil {
		return nil, ErrApprovalDetailSealed
	}
	return detail, nil
}

// The approver side over this sidecar's record (Sidecar.Record's approvals), or over the log InstallApproverLog
// installed in their place (record_approval_app.go).
func (self *Sidecar) ApprovalApprover() (*ApprovalApprover, error) {
	if log := self.installedApproverLog(); log != nil {
		return NewApprovalApprover(self, log), nil
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	return NewApprovalApprover(self, record.Approvals()), nil
}

// This device's standing to approve: the verified state, its identity and its admission, which must be a consented,
// approval-capable device of its member (§16.6's approval_capable). False where it is not.
func (self *ApprovalApprover) standing() (SidecarAuthority, *SidecarIdentity, *AclSidecar, error) {
	authority := self.sidecar.authority()
	if authority == nil {
		return nil, nil, nil, ErrSidecarActNoAuthority
	}
	// a reader whose log stopped, at a fork or held at a feature its release lacks (DESIGN-COMPUTE §16.6), approves
	// nothing until it follows again
	if stop := sidecarAuthorityStop(authority); stop != nil {
		if stop.Held() {
			self.sidecar.noteUpgradeWait()
		}
		return nil, nil, nil, stop
	}
	identity := self.sidecar.currentIdentity()
	if identity == nil {
		return nil, nil, nil, ErrSidecarNoIdentity
	}
	own, ok := self.sidecar.approvalCapableAdmission(authority)
	if !ok || !authority.Consented(identity.SidecarId, own.MemberId) {
		return authority, identity, nil, ErrSidecarApprovalNotEligible
	}
	return authority, identity, own, nil
}

// Whether request asks memberId.
func approvalRequestNames(request *StoredApprovalRequest, memberId Id) bool {
	return slices.ContainsFunc(request.Request.GetApprovers(), func(approver []byte) bool {
		return bytes.Equal(approver, memberId.Bytes())
	})
}

// What request shows on this device where decision may sign it, a calendar write's cards with it: an approval signs
// only what this device opened and showed whole, a calendar write whose link it read as the action names it, and a
// listen whose name it read as the socket grant_dst names. decision is an approval, which names the files of a message to
// support that the person was shown whole. An error that says which of them fails.
func (self *ApprovalApprover) approvableWith(ctx context.Context, request *StoredApprovalRequest, decision *SidecarRequestDecision) (*ApprovalRender, *CalendarActionCards, error) {
	render, calendar, err := self.render(ctx, request)
	if err != nil {
		return nil, nil, err
	}
	if calendar != nil && calendar.Changed != "" {
		return nil, nil, fmt.Errorf("%w: %s", ErrApprovalCalendarLinkChanged, calendar.Changed)
	}
	if err := checkApprovalFilesShown(self.supportFileCards(ctx, request, render), decision); err != nil {
		// only a message whose every file this device holds as the action names it and its person was shown
		return nil, nil, err
	}
	if !render.Whole() || (render.Compute == nil && !approvalRenderShowsWhole(request.Action.Action)) {
		return nil, nil, ErrApprovalUnshown
	}
	if err := self.readListenName(request); err != nil {
		return nil, nil, err
	}
	if approvalSessionUnnamed(request, self.sidecar.TeamAgentRequestFacts(ctx, request)) {
		return nil, nil, fmt.Errorf("%w: this device can't name the session it is for", ErrApprovalUnshown)
	}
	return render, calendar, nil
}

// Whether request is for one session and facts, what this device says of it, don't name it: nobody says yes to what they
// aren't told.
func approvalSessionUnnamed(request *StoredApprovalRequest, facts *TeamAgentRequestFacts) bool {
	return aclAgentRequestTerms(request.Action.Action) != nil && (facts == nil || facts.AgentName == "")
}

// The channel this device signs request on as host, and what it may answer: none where its approvers do not name this
// device's member, or where host signs none of this sidecar's own requests; else host's channel for it, presence for
// this sidecar's own, device for another's (ApprovalHostChannel), with host's answers (approvalHostDecisions).
func approverChannel(host ApprovalHost, request *StoredApprovalRequest, identity *SidecarIdentity, own *AclSidecar) (protocol.ApprovalChannel, []string) {
	if !approvalRequestNames(request, own.MemberId) {
		return protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED, []string{}
	}
	channel := ApprovalHostChannel(host, recordIdOf(request.Request.GetRequesterSidecarId()) == identity.SidecarId)
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED {
		return channel, []string{}
	}
	return channel, approvalHostDecisions(host, request)
}

// The requests waiting for this device's decision, each rendered, or shown refused. Empty on a device that is no
// consented, approval-capable device of its member, which shows nothing to sign (D-MCP-14).
func (self *ApprovalApprover) Pending(ctx context.Context) ([]*SidecarRequestItem, error) {
	authority, identity, own, err := self.standing()
	if errors.Is(err, ErrSidecarApprovalNotEligible) {
		return []*SidecarRequestItem{}, nil
	}
	if err != nil {
		return nil, err
	}
	apps := self.sidecar.approvalAppsState()
	coded := apps.coded()
	pending, err := self.waiting(ctx)
	if err != nil {
		return nil, err
	}
	items := []*SidecarRequestItem{}
	counts := map[Id]int{}
	for _, waiting := range pending {
		if waiting.Request != nil {
			counts[waiting.Request.ApprovalId()]++
		}
	}
	apps.forgetCodes(coded, counts)
	for _, waiting := range pending {
		item := &SidecarRequestItem{LogId: waiting.LogId, EntryId: waiting.EntryId, RaisedAt: waiting.RaisedAt, Retired: waiting.Retired, Decisions: []string{}}
		if waiting.Refused != nil || waiting.Request == nil {
			item.Refused = "this device will not render it"
			if waiting.Refused != nil {
				item.Refused = ApprovalPrintable(waiting.Refused.Error())
			}
			items = append(items, item)
			continue
		}
		item.ApprovalId, item.AnswerUnsent = waiting.Request.ApprovalId(), waiting.AnswerUnsent
		item.RequestSha256 = waiting.Request.Sha256Hex()
		render, calendar, detailErr := self.render(ctx, waiting.Request)
		nameErr := self.readListenName(waiting.Request)
		item.Render = render
		item.TeamAgent = self.sidecar.TeamAgentRequestFacts(ctx, waiting.Request)
		item.Calendar = calendar
		item.Files = self.supportFileCards(ctx, waiting.Request, render)
		item.Render.Flagged = waiting.Flagged
		item.Render.NameUnread = nameErr != nil
		item.Channel, item.Decisions = self.channel(waiting, identity, own)
		if (detailErr != nil || nameErr != nil || item.Render.Unshown || approvalSessionUnnamed(waiting.Request, item.TeamAgent)) && 0 < len(item.Decisions) {
			// what it could not show or check it may only refuse
			item.Decisions = []string{SidecarDecisionDeny}
		}
		if self.host == ApprovalHostDaemon {
			self.readWhere(ctx, item, waiting.Request, identity.SidecarId, own.MemberId)
			item.KeyMissing = item.Channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE && !approvalHoldsPresenceKey(authority, identity, own)
		}
		if item.Channel == ApprovalChannelUnlock || self.asksKey(item.Channel) && render.RequesterSidecarId == identity.SidecarId {
			if asked, err := self.unlockAsk(ctx, waiting, identity, own, approvalFilesNamed(waiting.Request)); err == nil && counts[item.ApprovalId] == 1 {
				item.Review, item.Code = asked.Review, asked.Code
			} else {
				item.Channel, item.Decisions = protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED, []string{SidecarDecisionDeny}
			}
		}
		if self.host == ApprovalHostAppRemote && render.RequesterSidecarId == identity.SidecarId {
			switch {
			case item.Channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED:
				item.UnlockRefused, item.Instead = self.unlockRefused(ctx, waiting, identity, own)
			case self.asksKey(item.Channel):
				// for the app to say that it is the key that approves this, and why the unlock doesn't
				item.UnlockRefused, _ = approvalsUnlockReason(self.unlockTakes(waiting, identity, own))
			}
		}
		if render.Kind == SidecarActionDeliveryReview && approvalHostApp(self.host) && item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED {
			if counts[item.ApprovalId] == 1 && detailErr == nil && nameErr == nil && len(item.Decisions) != 0 {
				item.ReviewBinding = self.deliveryBinding(waiting, render, identity, own, item.Channel)
			}
			if item.ReviewBinding == "" {
				item.Decisions = []string{}
			} else if review, err := parseDeliveryReviewAction(waiting.Request.Action.Action.GetDeviceAction()); err == nil {
				// the binding proved it is the signed payload
				item.Delivery = review.card()
			}
		}
		if item.AnswerUnsent {
			item.Decisions = []string{}
		}
		items = append(items, item)
	}
	return items, nil
}

// The waiting request of approvalId, with the log it is in.
func (self *ApprovalApprover) find(ctx context.Context, approvalId Id) (*RecordPendingApproval, error) {
	pending, err := self.waiting(ctx)
	if err != nil {
		return nil, err
	}
	var found *RecordPendingApproval
	for _, waiting := range pending {
		if waiting.Request != nil && waiting.Request.ApprovalId() == approvalId {
			if !approvalHostApp(self.host) {
				return waiting, nil
			}
			if found != nil {
				return nil, ErrSidecarApprovalUnknown
			}
			found = waiting
		}
	}
	if found != nil {
		return found, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrSidecarApprovalUnknown, approvalId)
}

// Signs and files a person's decision on the request approvalId, as the file header says. origin must be the
// person's confirmation; check is the presence check this sidecar's own request takes, asked over the countersigned
// bytes of the decision's act of one, nil where the host holds no presence key, which refuses an own request.
func (self *ApprovalApprover) Decide(ctx context.Context, approvalId Id, decision *SidecarRequestDecision, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if origin != SidecarActConfirmed || SidecarProgramCalls(ctx) {
		return ErrSidecarActMode
	}
	if decision == nil || (decision.Decision != SidecarDecisionApprove && decision.Decision != SidecarDecisionDeny) {
		return ErrSidecarApprovalDecision
	}
	authority, identity, own, err := self.standing()
	if err != nil {
		return err
	}
	waiting, err := self.find(ctx, approvalId)
	if err != nil {
		return err
	}
	if expected := decision.pageEntry; expected != nil && (waiting.LogId != expected.LogId || waiting.EntryId != expected.EntryId) {
		return ErrSidecarApprovalUnknown
	}
	if waiting.AnswerUnsent {
		return ErrSidecarApprovalAnswered
	}
	request := waiting.Request
	if decision.RequestSha256 != request.Sha256Hex() {
		return ErrApprovalNotShown
	}
	if decision.OwnRequest && recordIdOf(request.Request.GetRequesterSidecarId()) != identity.SidecarId {
		return fmt.Errorf("%w: another device filed the request", ErrSidecarApprovalNotEligible)
	}
	if decision.Decision == SidecarDecisionApprove {
		if waiting.Retired {
			return ErrApprovalRetired
		}
		if err := approvalAwayRefusal(waiting); err != nil {
			return err
		}
	}
	if decision.Decision == SidecarDecisionDeny {
		// no denial names a file as shown, and neither does the no to this sidecar's own request below
		if err := checkApprovalFilesShown(nil, decision); err != nil {
			return err
		}
	}
	channel, decisions := self.channel(waiting, identity, own)
	if decision.Decision == SidecarDecisionDeny && decision.Selected == nil && slices.Contains(decisions, SidecarDecisionDeny) &&
		recordIdOf(request.Request.GetRequesterSidecarId()) == identity.SidecarId {
		return self.refuseOwn(ctx, waiting)
	}
	if channel == ApprovalChannelUnlock || self.asksKey(channel) {
		// also where a key does: no caller brings its signature here
		return ErrApprovalTakesUnlock
	}
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED {
		if self.host == ApprovalHostAppRemote && recordIdOf(request.Request.GetRequesterSidecarId()) == identity.SidecarId {
			return ErrApprovalRemoteOwnRequest
		}
		return fmt.Errorf("%w: the request's approvers do not name this device's member", ErrSidecarApprovalNotEligible)
	}
	if !slices.Contains(decisions, decision.Decision) {
		// an app host takes deny alone for a template whose request names no count
		return fmt.Errorf("%w: this host answers the request only with %v", ErrSidecarApprovalDecision, decisions)
	}
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE && check == nil {
		return ErrApprovalOwnRequest
	}
	if decision.Decision == SidecarDecisionApprove {
		if err := self.checkCounted(request, channel); err != nil {
			return err
		}
	}

	delivery := approvalHostApp(self.host) && SidecarActionKind(request.Action.Action.GetKind()) == SidecarActionDeliveryReview
	if delivery || decision.ReviewBinding != "" {
		if !delivery || decision.ReviewBinding == "" || decision.Selected != nil || decision.Uses != 0 {
			return ErrSidecarApprovalDecision
		}
		render, _, err := self.render(ctx, request)
		if err != nil || self.deliveryBinding(waiting, render, identity, own, channel) != decision.ReviewBinding {
			return ErrSidecarApprovalUnknown
		}
	}

	// a calendar write's events the person left on (§23.9), none for any other kind or a denial
	selected, err := approvalDecisionSelected(request, decision)
	if err != nil {
		return err
	}
	verdict := protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE
	uses := uint32(0)
	if decision.Decision == SidecarDecisionDeny {
		verdict = protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY
	} else if uses, err = approvalDecisionUses(request, decision.Uses); err != nil {
		return err
	} else if _, _, err := self.approvableWith(ctx, request, decision); err != nil {
		return err
	}
	pin := authority.Pin()
	body, err := approvalDecisionBody(request, pin, own.MemberId, channel, verdict, uses, selected)
	if err != nil {
		return err
	}
	facts := []*ApprovalLine(nil)
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE && decision.OwnRequest {
		// any other was decided on a page that shows it
		facts = self.ownRequestFacts(ctx, request)
	}
	storedSigned, err := self.signDecisionBody(authority, identity, own, channel, body, presenceCheckWithin(ctx, check), facts)
	if err != nil {
		return err
	}
	if delivery {
		// A presence prompt can outlast the request or its authority.
		still, _, _, err := self.standing()
		if err != nil || !proto.Equal(pin, still.Pin()) || ctx.Err() != nil {
			return ErrSidecarApprovalNotEligible
		}
		items, err := self.Pending(ctx)
		if err != nil {
			return err
		}
		found := false
		for _, item := range items {
			if item.ApprovalId == approvalId {
				if found || item.ReviewBinding != decision.ReviewBinding || !slices.Contains(item.Decisions, decision.Decision) {
					return ErrSidecarApprovalUnknown
				}
				found = true
			}
		}
		if !found || ctx.Err() != nil {
			return ErrSidecarApprovalUnknown
		}
	}
	return self.fileDecision(ctx, waiting, storedSigned)
}

// Files the person's decision on waiting where its request is, tells this device's own gate which request it was, nothing
// else, since the gate reads the log for itself, and brings the answer to a requester that reads no log of its member's
// (record_approval_deliver.go). An approval that gives a grant puts it into force then.
func (self *ApprovalApprover) fileDecision(ctx context.Context, waiting *RecordPendingApproval, storedSigned []byte) error {
	request := waiting.Request
	decision, err := ParseStoredApprovalDecision(storedSigned)
	if err != nil {
		return err
	}
	if waiting.isAway {
		return self.fileAway(ctx, waiting, storedSigned)
	}
	ref, err := self.log.FileDecision(ctx, waiting.LogId, storedSigned, nil)
	if err != nil {
		return err
	}
	if gate, err := self.sidecar.ApprovalGate(); err == nil {
		gate.inbox.decidedOnThisDevice(request.ApprovalId())
	}
	authority := self.sidecar.authority()
	if authority == nil {
		return ErrSidecarActNoAuthority
	}
	self.deliverFiled(ctx, authority, ref, request, storedSigned)
	if protocol.ApprovalVerdict(decision.Decision.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
		return nil
	}
	approvals := [][]byte{}
	if log, ok := self.log.(approverApprovals); ok {
		approvals = log.approvals(waiting.LogId, request.ApprovalId())
	}
	if !slices.ContainsFunc(approvals, func(approval []byte) bool { return bytes.Equal(approval, storedSigned) }) {
		// this device's own, which its reader finds in the log only once it has gone out
		approvals = append(approvals, storedSigned)
	}
	return self.activateGrant(ctx, authority, waiting.LogId, request, approvals)
}

// The bytes of memberId's decision on request as stored, which it names by their hashes: at version 5 for an unlock's, at
// version 2 where it names a calendar write's events (§23.9), else at 1.
func approvalDecisionBody(request *StoredApprovalRequest, pin *bridge.AuthPin, memberId Id, channel protocol.ApprovalChannel,
	verdict protocol.ApprovalVerdict, uses uint32, selected []uint32) ([]byte, error) {
	if pin == nil {
		return nil, ErrSidecarActNoAuthority
	}
	version := approvalDecisionVersion1
	switch {
	case channel == ApprovalChannelUnlock:
		version = approvalDecisionVersionUnlock
	case selected != nil:
		version = approvalDecisionVersionSelected
	}
	requestSha256 := request.Sha256()
	payloadSha256 := request.Action.PayloadSha256()
	return proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.ApprovalDecision{
		ApprovalId:         request.Request.GetApprovalId(),
		RequestSha256:      requestSha256[:],
		PayloadSha256:      payloadSha256[:],
		Decision:           uint32(verdict),
		Uses:               uses,
		NotAfterMillis:     request.Request.GetNotAfterMillis(),
		ApproverMemberId:   memberId.Bytes(),
		Channel:            uint32(channel),
		RequesterSidecarId: bytes.Clone(request.Request.GetRequesterSidecarId()),
		AuthPin:            &bridge.AuthPin{Version: pin.GetVersion(), Chain: bytes.Clone(pin.GetChain())},
		Version:            version,
		Selected:           selected,
	})
}

// Signs terms, a decision's verdict, uses, channel and selection, as this device's answer to request at pin, and answers
// its Signed as stored. Files nothing.
func (self *ApprovalApprover) signDecision(authority SidecarAuthority, identity *SidecarIdentity, own *AclSidecar, pin *bridge.AuthPin,
	request *StoredApprovalRequest, terms *protocol.ApprovalDecision, check SidecarPresenceCheck) ([]byte, error) {
	channel := protocol.ApprovalChannel(terms.GetChannel())
	body, err := approvalDecisionBody(request, pin, own.MemberId, channel, protocol.ApprovalVerdict(terms.GetDecision()), terms.GetUses(), terms.GetSelected())
	if err != nil {
		return nil, err
	}
	return self.signDecisionBody(authority, identity, own, channel, body, check, nil)
}

// Signs body, a decision on channel, and answers its Signed as stored: under the identity key, and on channel presence
// with the countersignature check gives beside it, which the person is asked for with facts.
func (self *ApprovalApprover) signDecisionBody(authority SidecarAuthority, identity *SidecarIdentity, own *AclSidecar,
	channel protocol.ApprovalChannel, body []byte, check SidecarPresenceCheck, facts []*ApprovalLine) ([]byte, error) {
	var signed *bridge.Signed
	var err error
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE {
		signed, err = self.sidecar.signPresenceCountersigned(
			ApprovalPurpose,
			bridge.SignedType_SIGNED_APPROVAL_DECISION,
			body,
			check,
			approverPresenceKey(authority, identity, own),
			facts,
		)
	} else {
		signed, err = self.sidecar.Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, nil)
	}
	if err != nil {
		return nil, err
	}
	return proto.Marshal(signed)
}

// The presence keys a presence decision's countersignature may name: one this device registered for its member, live at
// the state, as §16.6's presence channel takes a key registered to the approver, which this device's member is. nil for
// a key_id no such key has.
func approverPresenceKey(authority SidecarAuthority, identity *SidecarIdentity, own *AclSidecar) func(keyId []byte) *bridge.KeyRow {
	return func(keyId []byte) *bridge.KeyRow {
		for _, liveKey := range authority.LiveKeys(identity.SidecarId) {
			if bytes.Equal(liveKey.GetKeyId(), keyId) && bytes.Equal(liveKey.GetMemberId(), own.MemberId.Bytes()) {
				return liveKey
			}
		}
		return nil
	}
}

// Signs ApprovalCancel{approvalId} by the identity key and files it beside its request, in whichever of this device's
// approval logs holds it, after the person's confirmation alone. A use reserved before it still completes (§16.6's
// cancel row). ErrSidecarApprovalNotEligible for a request that neither asks this device's member nor was asked by a
// sidecar of theirs, whose cancel would close nothing.
func (self *ApprovalApprover) Cancel(ctx context.Context, approvalId Id, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed || SidecarProgramCalls(ctx) {
		return ErrSidecarActMode
	}
	if _, _, _, err := self.standing(); err != nil {
		return err
	}
	logIds, err := self.log.approvalLogs()
	if err != nil {
		return err
	}
	_, err = self.cancelIn(ctx, approvalId, logIds)
	return err
}

// The person's no to what this sidecar itself asks, which opens nothing and so takes neither an unlock nor a key: its own
// ledger keeps it as a refusal (record_approval_withdraw.go), and a cancel takes the request off every device's list.
// Where this process holds no such request, there is nothing here that asks again, and the cancel alone is filed.
func (self *ApprovalApprover) refuseOwn(ctx context.Context, waiting *RecordPendingApproval) error {
	approvalId := waiting.Request.ApprovalId()
	gate, gateErr := self.sidecar.ApprovalGate()
	kept := false
	if gateErr == nil {
		var err error
		if kept, err = gate.inbox.refuse(waiting.Request); errors.Is(err, ErrApprovalUsed) && waiting.Request.Action.Action.GetScope() {
			// the uses that a template has left end here, as with any cancel
			_, cancelErr := self.cancelIn(ctx, approvalId, []Id{waiting.LogId})
			return errors.Join(err, cancelErr)
		} else if err != nil {
			return err
		}
	}
	// in the log it was shown from, as a decision is filed
	ref, err := self.cancelIn(ctx, approvalId, []Id{waiting.LogId})
	if !kept {
		return err
	}
	if err == nil {
		err = gate.inbox.told(approvalId, ref)
	}
	if err != nil {
		// the no stands, and the inbox's poll files its cancel until the log took it
		self.sidecar.log.Warningf("[approval]the refusal of approval %s is kept here, and its cancel is not filed yet: %s", approvalId, err)
	}
	return nil
}

// Signs the cancel of approvalId and files it in the first of logIds that holds its request, and answers where. The
// caller has judged who asks and this device's standing.
func (self *ApprovalApprover) cancelIn(ctx context.Context, approvalId Id, logIds []Id) (*RecordEntryRef, error) {
	storedSigned, err := self.sidecar.signApprovalCancel(approvalId)
	if err != nil {
		return nil, err
	}
	// refused by a log whose request of that id isn't this member's to cancel, while another log may hold theirs
	var notAsked error
	for _, logId := range logIds {
		ref, err := self.log.FileCancel(ctx, logId, storedSigned)
		switch {
		case err == nil:
			self.deliverCancel(ctx, self.sidecar.authority(), ref, approvalId, storedSigned)
			return ref, nil
		case errors.Is(err, ErrRecordApprovalUnknown), errors.Is(err, ErrRecordApprovalTeamRoute):
			continue
		case errors.Is(err, ErrRecordApprovalNotAsked):
			notAsked = fmt.Errorf("%w: %w", ErrSidecarApprovalNotEligible, err)
			continue
		}
		return nil, err
	}
	if notAsked != nil {
		return nil, notAsked
	}
	return nil, fmt.Errorf("%w: %s", ErrSidecarApprovalUnknown, approvalId)
}
