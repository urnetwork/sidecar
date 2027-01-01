//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Bounds on each wait the key origin's Worker makes for the page's approvals.
type PageApprovalSettings struct {
	// The API's usual long-poll hold. A completed wait always rereads the signed logs.
	WatchTimeout time.Duration
	// The number of recent decisions retained while their record entries become readable.
	DecidedCount int
	// The browser presence ceremonies of the page's own requests (page_member_presence.go).
	Presence PagePresenceSettings
}

// A 25 s wait, the API's long-poll hold, the last 1,024 decisions remembered, and DefaultPagePresenceSettings.
func DefaultPageApprovalSettings() *PageApprovalSettings {
	return &PageApprovalSettings{WatchTimeout: 25 * time.Second, DecidedCount: 1024, Presence: *DefaultPagePresenceSettings()}
}

// A card is the information presented to the person before a decision. It has
// display fields and a confirmation digest, but no stored statement or credential.
type PageApprovalItem struct {
	Id           string `json:"approval_id"`
	Kind         string `json:"kind"`
	SidecarId    string `json:"sidecar_id,omitempty"`
	MemberId     string `json:"member_id,omitempty"`
	RaisedMillis int64  `json:"raised_millis,omitempty"`
	Position     string `json:"position,omitempty"`
	SafetyNumber string `json:"safety_number,omitempty"`
	Action       string `json:"action,omitempty"`
	Channel      string `json:"channel,omitempty"`
	Text         string `json:"text,omitempty"`
	// What approving allows, in one sentence, which Text holds too (ApprovalRender.Meaning). "" where a kind has none.
	Meaning string        `json:"meaning,omitempty"`
	Page    *ApprovalPage `json:"page,omitempty"`
	// Page and Calendar say all that Text does, with words in this build: the card draws no Text.
	Worded bool `json:"worded,omitempty"`
	// A request that the device which asked no longer waits for: approving it does nothing, and is refused.
	Retired      bool                 `json:"retired,omitempty"`
	Decisions    []string             `json:"decisions"`
	Confirmation string               `json:"confirmation"`
	Calendar     *CalendarActionCards `json:"calendar,omitempty"`
	// The card offers this browser a separate choice for the rest of the session.
	MailSession bool `json:"mail_session,omitempty"`
	// A teammate's request for a repo (SidecarApprovalAccessRequest); nil for any other kind.
	Access *PageApprovalAccess `json:"access,omitempty"`
	// Such a request in the lines that the key origin's sheet says (harness_save_facts.go), whom the signed policy names among
	// them. They are part of Confirmation, so what a person approves is what they read.
	Facts []*ApprovalLine `json:"facts,omitempty"`
	// What is said of a recovery, on its alarms and on the admission that it began (page_approval_recovery.go); nil for
	// any other card.
	Recovery *PageApprovalRecovery `json:"recovery,omitempty"`
	// What the request for a new device says of it, on any other admission and on the alarm of one; nil on every other card.
	// It is no part of Confirmation: a name that came later changes nothing that is decided.
	Claims *PageApprovalClaims `json:"claims,omitempty"`
	// An invited person's first device: whom approving it lets in, by this browser's own record of the invite; nil on every
	// other card. It is part of Confirmation, so what a person approves is what they read.
	Invited *PageApprovalInvited `json:"invited,omitempty"`
	// Which browsers letting this one in signs out, said before the yes; nil on every other card and where it signs out
	// nobody. It is part of Confirmation but for the names, and approving signs out exactly these.
	SignsOut *PageApprovalSignsOut `json:"signs_out,omitempty"`
	entry    *pageApprovalEntryRef
	// A request on the presence channel, this sidecar's own, a teammate's request for a repo, whose approval takes the
	// key too, or a recovery that the browser's key alone lets on: whether this browser can decide it (PagePresenceReady),
	// may enroll a key first (PagePresenceEnroll) or has no presence (PagePresenceUnavailable).
	Presence string `json:"presence,omitempty"`
	// The person answered it in this browser and the signed answer has not reached the record yet: the card says so and
	// takes no second answer.
	AnswerUnsent bool `json:"answer_unsent,omitempty"`
}

// The browsers that letting one in signs out, with the sentence that says so (approval_signs_out.go).
type PageApprovalSignsOut struct {
	*SidecarSignsOut
	Note *ApprovalNote `json:"note"`
}

// What the page is told about the browsers that a yes would sign out, or nil where it would sign out none.
func pageApprovalSignsOutOf(signsOut *SidecarSignsOut) *PageApprovalSignsOut {
	if note := signsOut.Note(); note != nil {
		return &PageApprovalSignsOut{SidecarSignsOut: signsOut, Note: note}
	}
	return nil
}

// The ids of those browsers, none where there is nothing to sign out.
func (self *PageApprovalSignsOut) ids() []Id {
	if self == nil {
		return nil
	}
	return self.Ids()
}

// It as a confirmation takes it: a name that came later changes nothing that is decided.
func (self *PageApprovalSignsOut) unnamed() *PageApprovalSignsOut {
	if self == nil {
		return nil
	}
	browsers := slices.Clone(self.Browsers)
	for index := range browsers {
		browsers[index].Name = ""
	}
	return &PageApprovalSignsOut{SidecarSignsOut: &SidecarSignsOut{Browsers: browsers, Days: self.Days, Mine: self.Mine}}
}

// What a request to let a device in says of the device, which nobody checked (SidecarAdmissionClaims).
type PageApprovalClaims struct {
	// The name that the device gives itself.
	DeviceName string `json:"device_name,omitempty"`
	// Whose it is said to be: this person's own, or the address of whom, "" where none is known.
	Mine        bool   `json:"mine,omitempty"`
	MemberEmail string `json:"member_email,omitempty"`
}

// Whom approving an invited person's first device lets into the Team, and as what (SidecarApprovalItem.Invite).
type PageApprovalInvited struct {
	// As the inviting person typed it.
	Email string `json:"email"`
	// The role that approving gives, as TeamAccess names one.
	Role string `json:"role"`
	// The person is in the network already: approving lets the device in and changes no role.
	InTeam bool `json:"in_team,omitempty"`
}

// A snapshot of pending cards, with the revision that the next watch waits on.
type PageApprovalView struct {
	Items    []PageApprovalItem `json:"items"`
	Revision string             `json:"revision"`
}

// One explicit decision in the page's approval UI.
type PageApprovalDecision struct {
	ApprovalId   Id
	Decision     string
	Confirmation string
	SafetyNumber string
	Selected     []uint32
	// An approved request for access: for how many hours it is given, 0 for as long as was asked.
	AccessHours int64
}

// The approvals and admissions an open page shows and decides (DESIGN §16.6's channels while a page is open), owned
// by the open browser Worker, so it never wakes a closed page. It signs through the native approver and checked config
// acts. Safe for concurrent use.
type PageApprovalChannel struct {
	ctx          context.Context
	cancel       context.CancelFunc
	replica      *MemberReplica
	sidecar      *Sidecar
	sessionId    Id
	settings     PageApprovalSettings
	standing     func() error
	approver     func() (*ApprovalApprover, error)
	access       pageAccessHost
	stateLock    sync.Mutex
	changed      chan struct{}
	deciding     map[Id]bool
	decided      []Id
	pollCursor   []byte
	removeEvents func()
	closeOnce    sync.Once
	leaseLock    sync.Mutex
	leases       map[Id]*EvsSubscription
	// the browser presence EnablePresence set, nil for none, and its one running session, both under stateLock
	presence pagePresenceHost
	session  *pagePresenceSession
}

// Opens the page's approval channel once the replica's admission makes the page a full member device.
func (self *MemberReplica) OpenPageApprovals(ctx context.Context, settings *PageApprovalSettings) (*PageApprovalChannel, error) {
	if err := self.pageMemberStanding(); err != nil {
		return nil, err
	}
	channel, err := newPageApprovalChannel(ctx, self.running, self.pageMemberStanding, settings)
	if err != nil {
		return nil, err
	}
	channel.replica = self
	channel.leases = map[Id]*EvsSubscription{}
	return channel, nil
}

// A channel over running's approvals that checks standing before each read and decision.
func newPageApprovalChannel(ctx context.Context, running *Sidecar, standing func() error, settings *PageApprovalSettings) (*PageApprovalChannel, error) {
	if settings == nil {
		settings = DefaultPageApprovalSettings()
	}
	if settings.WatchTimeout <= 0 || settings.DecidedCount <= 0 || !settings.Presence.valid() {
		return nil, errInvalidSettings
	}
	ctx, cancel := context.WithCancel(ctx)
	channel := &PageApprovalChannel{ctx: ctx, cancel: cancel, sidecar: running, sessionId: NewId(), settings: *settings, standing: standing,
		approver: running.ApprovalApprover, access: newPageAccessHost(running),
		changed: make(chan struct{}), deciding: map[Id]bool{}}
	channel.removeEvents = running.AddEventCallback(func(event SidecarEvent) {
		switch event.Kind {
		case SidecarEventState, SidecarEventApprovalPending, SidecarEventAdmissionAlarm, SidecarEventUpgradeRequired, SidecarEventPresenceKeys,
			SidecarEventAccessRequest, SidecarEventAccessDecided, SidecarEventComputePolicyChanged:
			channel.notify()
		}
	})
	return channel, nil
}

// Wakes every waiting Pending to read the cards again.
func (self *PageApprovalChannel) notify() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	close(self.changed)
	self.changed = make(chan struct{})
}

// Ends the channel's waits and its log leases.
func (self *PageApprovalChannel) Close() {
	self.closeOnce.Do(func() {
		self.cancel()
		self.removeEvents()
		self.leaseLock.Lock()
		defer self.leaseLock.Unlock()
		for _, lease := range self.leases {
			lease.Close()
		}
		clear(self.leases)
	})
}

// Nil while the caller's context, the channel and the page's standing all hold.
func (self *PageApprovalChannel) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := self.ctx.Err(); err != nil {
		return err
	}
	return self.standing()
}

// The verified cards this page may decide, each with its confirmation digest, and the approver that read them.
func (self *PageApprovalChannel) pending(ctx context.Context) (*PageApprovalView, *ApprovalApprover, error) {
	if err := self.ready(ctx); err != nil {
		return nil, nil, err
	}
	pending, err := self.sidecar.PendingApprovals()
	if err != nil {
		return nil, nil, err
	}
	items := []PageApprovalItem{}
	// all of them at once, since a device that is left out is asked for again
	claims := self.deviceClaims(ctx, pending)
	recoveries := self.pageRecoveries(pending, claims)
	signsOut := self.sidecar.AdmissionSignsOut(ctx, pending)
	for _, item := range pending {
		recovery := recoveries[item.ApprovalId]
		// an act the person signed here that waits for others is a card without a decision, which says for whom
		waits := item.Kind == SidecarApprovalProposal && item.Proposal != nil
		if !waits && ((item.Kind != SidecarApprovalAdmission && item.Kind != SidecarApprovalAdmissionAlarm && recovery == nil) || len(item.Decisions) == 0) {
			continue
		}
		view := PageApprovalItem{Id: item.ApprovalId.String(), Kind: item.Kind, RaisedMillis: item.RaisedAt.UnixMilli(),
			Position: strconv.FormatUint(item.Position, 10), SafetyNumber: FormatSafetyNumber(item.SafetyNumber),
			Decisions: slices.Clone(item.Decisions)}
		if item.SidecarId != nil {
			view.SidecarId = item.SidecarId.String()
		}
		if item.MemberId != nil {
			view.MemberId = item.MemberId.String()
		}
		view.Invited = pageApprovalInvitedOf(item)
		view.SignsOut = pageApprovalSignsOutOf(signsOut[item.ApprovalId])
		if item.SafetyNumber == "" && !pageApprovalLetsRun(item.Kind) {
			view.Decisions = slices.DeleteFunc(view.Decisions, func(decision string) bool { return decision == SidecarDecisionApprove })
		}
		if recovery == nil {
			view.Claims = self.claimsOf(item, claims)
		} else if !self.recoveryCard(&view, recovery) {
			continue
		}
		if waits {
			view.Text = item.Proposal.Text
		}
		items = append(items, view)
	}
	approver, err := self.approver()
	if err != nil {
		return nil, nil, err
	}
	approver = approver.ForHost(ApprovalHostAppLocal)
	requests, err := approver.Pending(ctx)
	if err != nil && !errors.Is(err, ErrRecordNotReader) {
		return nil, nil, err
	}
	_, presenceState := self.presenceState()
	for _, item := range requests {
		if item.Render == nil || item.ApprovalId == (Id{}) || len(item.Decisions) == 0 && !item.AnswerUnsent {
			continue
		}
		view := PageApprovalItem{Id: item.ApprovalId.String(), Kind: SidecarApprovalRequest,
			SidecarId: item.Render.RequesterSidecarId.String(), Action: item.Render.KindName, Channel: approvalChannelName(item.Channel),
			Text: item.Render.Text(), Meaning: item.Render.Meaning, Page: item.Render.Page(), Decisions: append([]string{}, item.Decisions...),
			Calendar: item.Calendar, MailSession: item.Render.MailSession, Retired: item.Retired, AnswerUnsent: item.AnswerUnsent,
			entry: &pageApprovalEntryRef{LogId: item.LogId, EntryId: item.EntryId, RequestSha256: item.RequestSha256}}
		view.Worded = view.Page.Worded(view.Calendar)
		if !item.RaisedAt.IsZero() {
			view.RaisedMillis = item.RaisedAt.UnixMilli()
		}
		if item.Files != nil && item.Files.Withheld == "" {
			// a page shows no file, so it approves no message naming one (DESIGN-COMPUTE §28.8)
			view.Text += "\nIts files are not shown in a browser, so it takes no approval here: approve it with ur or an app on the device that holds them."
			view.Decisions = slices.DeleteFunc(view.Decisions, func(decision string) bool { return decision == SidecarDecisionApprove })
		}
		switch item.Channel {
		case protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE:
			// another sidecar's request for this member, signed by this device's identity
		case protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE:
			// this sidecar's own request takes a live presence key of this device held in this browser (§16.6's host
			// table, CO-48), never device: until one is held the card shows why and takes the person's no alone
			if !item.AnswerUnsent {
				view.Presence = presenceState
			}
			if presenceState != PagePresenceReady {
				view.Decisions = slices.DeleteFunc(view.Decisions, func(decision string) bool { return decision != SidecarDecisionDeny })
			}
		default:
			continue
		}
		if item.AnswerUnsent {
			view.Text += "\nYou answered this here. The answer is signed and not sent yet: it goes out once this browser is online."
		}
		items = append(items, view)
	}
	items = append(items, self.accessItems(ctx)...)
	if err := self.ready(ctx); err != nil {
		return nil, nil, err
	}
	decided := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.decided)
	}()
	items = slices.DeleteFunc(items, func(item PageApprovalItem) bool {
		return !item.AnswerUnsent && slices.ContainsFunc(decided, func(id Id) bool { return item.Id == id.String() })
	})
	for i := range items {
		card := items[i]
		card.Claims = nil
		card.SignsOut = card.SignsOut.unnamed()
		items[i].Confirmation = self.confirmation(struct {
			Card  PageApprovalItem
			Entry *pageApprovalEntryRef
		}{Card: card, Entry: card.entry})
	}
	return &PageApprovalView{Items: items, Revision: pageApprovalDigest(items)}, approver, nil
}

// Whom approving item lets in, nil for a device of nobody that this browser invited.
func pageApprovalInvitedOf(item *SidecarApprovalItem) *PageApprovalInvited {
	if item.Invite == nil {
		return nil
	}
	return &PageApprovalInvited{Email: item.Invite.Email, Role: teamAccessRoleName(item.Invite.AdmitRole), InTeam: item.Invite.MemberStands}
}

// What item's card says of its device, nil for nothing. The person whom this browser invited is named by its own record where
// the network has no address for them.
func (self *PageApprovalChannel) claimsOf(item *SidecarApprovalItem, claims *pageDeviceClaims) *PageApprovalClaims {
	says := PageApprovalClaims{DeviceName: claims.deviceNames[item.ApprovalId]}
	if item.MemberId != nil && *item.MemberId != (Id{}) {
		says.Mine = *item.MemberId == self.ownMemberId()
		if !says.Mine {
			says.MemberEmail = claims.email(*item.MemberId)
		}
	}
	if says.MemberEmail == "" && !says.Mine && item.Invite != nil {
		says.MemberEmail = item.Invite.Email
	}
	if says == (PageApprovalClaims{}) {
		return nil
	}
	return &says
}

// The hex SHA-256 of value's JSON.
func pageApprovalDigest(value any) string {
	wire, _ := json.Marshal(value)
	digest := sha256.Sum256(wire)
	return hex.EncodeToString(digest[:])
}

// A card's confirmation digest, bound to this channel's session so no other page's digest is taken.
func (self *PageApprovalChannel) confirmation(value any) string {
	return pageApprovalDigest(struct {
		Session Id
		Card    any
	}{Session: self.sessionId, Card: value})
}

// The cards at once when their revision differs from after, else once it changes or WatchTimeout passes. API poll
// results are hints to refresh, never authority.
func (self *PageApprovalChannel) Pending(ctx context.Context, after string) (*PageApprovalView, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	changed := func() <-chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.changed
	}()
	view, approver, err := self.pending(ctx)
	if err != nil || view.Revision != after {
		return view, err
	}
	wait, cancelWait := context.WithTimeout(ctx, self.settings.WatchTimeout)
	defer cancelWait()
	if self.replica != nil {
		self.refreshLeases(wait, approver)
		self.poll(wait, changed)
	} else {
		select {
		case <-wait.Done():
		case <-changed:
		}
	}
	view, _, err = self.pending(ctx)
	return view, err
}

// The same vault notice prefix and team-record lease as a local app. Changes
// are hints and are never displayed until the approval logs verify them.
func (self *PageApprovalChannel) refreshLeases(ctx context.Context, approver *ApprovalApprover) {
	source, ok := approver.log.(approvalPhoneLogSource)
	if !ok || !self.leaseLock.TryLock() {
		return
	}
	defer self.leaseLock.Unlock()
	evs := self.replica.Evs()
	if evs == nil || self.ctx.Err() != nil {
		return
	}
	logs, err := source.approvalPhoneLogs()
	if err != nil || evs.StartSubscriptions() != nil {
		return
	}
	for id, lease := range self.leases {
		if !slices.ContainsFunc(logs, func(log ApprovalPhoneLog) bool { return log.LogId == id }) {
			lease.Close()
			delete(self.leases, id)
		}
	}
	for _, log := range logs {
		if self.leases[log.LogId] != nil {
			continue
		}
		args := &EvsSubscribeArgs{Changes: func(*EvsRepoChange) { self.notify() }}
		if log.Vault {
			args.RefName = EvsMainRefName
			args.Paths = []string{approvalNoticeDirectory}
		}
		lease, err := evs.Repo(log.LogId).Subscribe(ctx, args)
		if err == nil {
			self.leases[log.LogId] = lease
		}
	}
}

// Waits on the established HTTPS hint route while a page is waiting. The cursor stays in the key origin and each
// result is checked against the logs.
func (self *PageApprovalChannel) poll(ctx context.Context, changed <-chan struct{}) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
		case <-changed:
			cancel()
		}
	}()
	defer func() {
		cancel()
		<-done
	}()
	cursor := func() []byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return bytes.Clone(self.pollCursor)
	}()
	response, err := self.sidecar.sidecarApi.SyncPoll(ctx, cursor)
	if err == nil {
		if len(response.GetCursor()) != 0 {
			self.stateLock.Lock()
			if bytes.Equal(self.pollCursor, cursor) {
				self.pollCursor = bytes.Clone(response.GetCursor())
			}
			self.stateLock.Unlock()
		}
		if follower := self.sidecar.ConfigFollower(); follower != nil {
			for _, hint := range response.GetHints() {
				if hint.GetTopic() == PushTopicTeam {
					follower.receiveNotice(PushNotice{Topic: PushTopicTeam, Version: hint.GetVersion(), Kind: hint.GetKind(), Hint: hint.GetHint()})
				}
			}
			for _, version := range response.GetReset_().GetVersions() {
				if version.GetTopic() == PushTopicTeam {
					follower.receiveNotice(PushNotice{Topic: PushTopicTeam, Version: version.GetVersion(), Resync: true})
				}
			}
		}
		if len(response.GetCursor()) != 0 || len(response.GetHints()) != 0 {
			return
		}
	}
	select {
	case <-ctx.Done():
	case <-changed:
	}
}

// Decides a card shown by the page. The signer rereads standing and the exact
// card before using the same native decision paths as a local app. A card that
// takes this device's presence is refused here: DecideWithPresence decides it.
func (self *PageApprovalChannel) Decide(ctx context.Context, decision PageApprovalDecision) error {
	_, err := self.decide(ctx, decision, false)
	return err
}

// Decides a card as Decide does, and a card that takes this device's presence through a session
// (page_member_presence.go): this sidecar's own request, on the presence channel, an approval of a teammate's request
// for a repo, and while a live key of this device is held here an admission or alarm, whose act the key may cover. The
// step names the session's first ceremony; nil where the card was decided at once.
func (self *PageApprovalChannel) DecideWithPresence(ctx context.Context, decision PageApprovalDecision) (*PagePresenceStep, error) {
	return self.decide(ctx, decision, true)
}

// Decide's and DecideWithPresence's checks, deciding at once or, withPresence, through a session where the card
// takes this device's presence.
func (self *PageApprovalChannel) decide(ctx context.Context, decision PageApprovalDecision, withPresence bool) (step *PagePresenceStep, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	// a session logs its own end
	session := false
	defer func() {
		if !session {
			self.sidecar.logPageApprovalDecision(err, ctx.Err() != nil || self.ctx.Err() != nil)
		}
	}()
	if err := self.ready(ctx); err != nil {
		return nil, err
	}
	if decision.ApprovalId == (Id{}) || decision.Confirmation == "" {
		return nil, ErrSidecarApprovalDecision
	}
	if !func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.deciding[decision.ApprovalId] || slices.Contains(self.decided, decision.ApprovalId) {
			return false
		}
		self.deciding[decision.ApprovalId] = true
		return true
	}() {
		return nil, ErrSidecarApprovalUnknown
	}
	// the card stays deciding until a session it started ends
	release := func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.deciding, decision.ApprovalId)
	}
	defer func() {
		if !session {
			release()
		}
	}()
	view, approver, err := self.pending(ctx)
	if err != nil {
		return nil, err
	}
	for _, item := range view.Items {
		if item.Id != decision.ApprovalId.String() {
			continue
		}
		if item.Confirmation != decision.Confirmation || !slices.Contains(item.Decisions, decision.Decision) || !pageAccessHoursValid(item, decision) {
			return nil, ErrSidecarApprovalDecision
		}
		if item.Calendar != nil && decision.Decision == SidecarDecisionApprove {
			if len(decision.Selected) == 0 {
				return nil, ErrApprovalSelected
			}
			for _, index := range decision.Selected {
				if !slices.ContainsFunc(item.Calendar.Events, func(event *CalendarActionCard) bool { return event.Index == index }) {
					return nil, ErrApprovalSelected
				}
			}
		} else if decision.Selected != nil && !(item.MailSession && decision.Decision == SidecarDecisionApprove &&
			len(decision.Selected) == 1 && decision.Selected[0] == 0) {
			return nil, ErrApprovalSelected
		}
		var run func(ctx context.Context, check SidecarPresenceCheck) error
		var recheck func(ctx context.Context) error
		presence := false
		// the device leaves the network's list, and may ask again under the same id
		refuses := false
		if item.Kind == SidecarApprovalAccessRequest {
			run, recheck = self.accessRun(item, decision)
			presence = decision.Decision == SidecarDecisionApprove
		} else if item.Kind == SidecarApprovalRequest {
			request := &SidecarRequestDecision{Decision: decision.Decision, RequestSha256: item.entry.RequestSha256, Selected: decision.Selected, pageEntry: item.entry}
			run = func(ctx context.Context, check SidecarPresenceCheck) error {
				return approver.Decide(ctx, decision.ApprovalId, request, SidecarActConfirmed, check)
			}
			// after the prompt: the same entry still waits for this device's decision
			recheck = func(ctx context.Context) error {
				waiting, err := approver.find(ctx, decision.ApprovalId)
				if err != nil {
					return err
				}
				if waiting.LogId != item.entry.LogId || waiting.EntryId != item.entry.EntryId {
					return ErrSidecarApprovalUnknown
				}
				return nil
			}
			// a no to its own request opens nothing (ApprovalApprover.refuseOwn)
			presence = item.Presence != "" && decision.Decision != SidecarDecisionDeny
		} else {
			if decision.Decision == SidecarDecisionApprove && !pageApprovalLetsRun(item.Kind) && (item.SafetyNumber == "" || decision.SafetyNumber != item.SafetyNumber) {
				return nil, ErrBrowserAdmissionConfirmation
			}
			keyed := item.recoveryKeyed(decision.Decision)
			// a recovery is stopped as the person's other devices stop one, and not by the network's list
			refuses = item.Kind == SidecarApprovalAdmission && item.Recovery == nil && decision.Decision == SidecarDecisionDeny
			run = func(ctx context.Context, check SidecarPresenceCheck) error {
				if refuses {
					return self.sidecar.refuseOnPage(ctx, decision.ApprovalId, item.SidecarId)
				}
				if keyed {
					if err := self.recoveryMayGoOn(item.Kind, check); err != nil {
						return err
					}
				}
				return self.sidecar.DecideApproval(WithSignsOutShown(ctx, item.SignsOut.ids()), decision.ApprovalId, decision.Decision, SidecarActConfirmed, check)
			}
			recheck = func(ctx context.Context) error { return nil }
			_, state := self.presenceState()
			// refusing signs nothing and asks for no key, so a key that is busy elsewhere holds it up no more, and taking a
			// notice away signs nothing either
			presence = !refuses && (keyed || state == PagePresenceReady) && item.Kind != SidecarApprovalProposal
		}
		decided := func(err error) {
			if err == nil || errors.Is(err, ErrSidecarActPending) {
				self.stateLock.Lock()
				if !refuses {
					self.decided = append(self.decided, decision.ApprovalId)
				}
				if len(self.decided) > self.settings.DecidedCount {
					self.decided = slices.Delete(self.decided, 0, 1)
				}
				self.stateLock.Unlock()
				self.notify()
			}
		}
		if !withPresence || !presence {
			err = run(ctx, nil)
			decided(err)
			return nil, err
		}
		// from here the session's finish, which runs exactly once, releases the card and logs the decision
		session = true
		return self.presenceRun(ctx, run, recheck, func(err error) {
			decided(err)
			release()
			self.sidecar.logPageApprovalDecision(err, self.ctx.Err() != nil)
		})
	}
	return nil, ErrSidecarApprovalUnknown
}

// Deny of a waiting device on ur.io refuses it (DESIGN-UI.md's D-UI-69), and this browser's own question closes with it.
// A browser that only reads refuses nothing for its person, so there it closes the question alone. One that belongs to
// somebody whom another admin has to answer is not eligible, and the page says who can.
func (self *Sidecar) refuseOnPage(ctx context.Context, approvalId Id, sidecarId string) error {
	waitingId, err := ParseId(sidecarId)
	if err != nil {
		return ErrSidecarApprovalUnknown
	}
	var refusal *SidecarRefuseError
	switch err := self.RefuseWaitingDevice(ctx, waitingId, SidecarActConfirmed); {
	case errors.As(err, &refusal) && refusal.Code == SidecarRefuseForbidden:
		return ErrSidecarApprovalNotEligible
	case errors.As(err, &refusal) && refusal.Code == SidecarRefuseSettled:
		return ErrSidecarApprovalUnknown
	case err != nil && refusal == nil && !errors.Is(err, ErrSidecarApprovalAuthority):
		return err
	}
	// the item is gone with the device, and one that other admins signed closes here
	if err := self.DecideApproval(ctx, approvalId, SidecarDecisionDeny, SidecarActConfirmed, nil); err != nil && !errors.Is(err, ErrSidecarApprovalUnknown) {
		return err
	}
	return nil
}

// Runs run as a presence session over the held key's check, rechecking the page's standing and recheck after each
// prompt and before anything is signed; finish sees how it ended, exactly once.
func (self *PageApprovalChannel) presenceRun(
	ctx context.Context,
	run func(ctx context.Context, check SidecarPresenceCheck) error,
	recheck func(ctx context.Context) error,
	finish func(err error),
) (*PagePresenceStep, error) {
	host, state := self.presenceState()
	if state != PagePresenceReady {
		finish(ErrSidecarApprovalNotEligible)
		return nil, ErrSidecarApprovalNotEligible
	}
	return self.beginPresence(ctx, func(ctx context.Context, session *pagePresenceSession) error {
		check := host.check(session)
		return run(ctx, func(message []byte) (*bridge.WebAuthnEvidence, error) {
			evidence, err := check(message)
			if err != nil {
				return nil, err
			}
			if err := self.ready(ctx); err != nil {
				return nil, err
			}
			if err := recheck(ctx); err != nil {
				return nil, err
			}
			return evidence, nil
		})
	}, finish)
}

// The browser admission the verified device would sign on confirmation, with the number the person must compare.
type PageBrowserAdmission struct {
	SidecarId    string `json:"sidecar_id"`
	MemberId     string `json:"member_id"`
	Mode         string `json:"mode"`
	SafetyNumber string `json:"safety_number"`
	Confirmation string `json:"confirmation"`
	// As PageApprovalItem.SignsOut.
	SignsOut *PageApprovalSignsOut `json:"signs_out,omitempty"`
}

// Previews target's admission as a full member device or read-only, with this channel's confirmation digest.
func (self *PageApprovalChannel) browserAdmission(ctx context.Context, target Id, full bool) (*PageBrowserAdmission, *BrowserAdmissionPreview, error) {
	if err := self.ready(ctx); err != nil {
		return nil, nil, err
	}
	terms := BrowserAdmissionTerms{Mode: BrowserAdmissionPage}
	if full {
		terms.Mode = BrowserAdmissionMemberPage
	}
	preview, err := self.sidecar.PreviewBrowserAdmission(ctx, target, terms)
	if err != nil {
		return nil, nil, err
	}
	if err := self.ready(ctx); err != nil {
		return nil, nil, err
	}
	signsOut := pageApprovalSignsOutOf(preview.SignsOut)
	view := &PageBrowserAdmission{SidecarId: target.String(), MemberId: preview.MemberId.String(), Mode: preview.Terms.Mode,
		SafetyNumber: FormatSafetyNumber(preview.SafetyNumber), SignsOut: signsOut.unnamed()}
	view.Confirmation = self.confirmation(view)
	view.SignsOut = signsOut
	return view, preview, nil
}

// The admission of target the person would confirm on this page.
func (self *PageApprovalChannel) PreviewBrowserAdmission(ctx context.Context, target Id, full bool) (*PageBrowserAdmission, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	view, _, err := self.browserAdmission(ctx, target, full)
	return view, err
}

// Admits the browser only after the person compared its displayed number and
// confirmed the same mode on this open page.
func (self *PageApprovalChannel) ConfirmBrowserAdmission(ctx context.Context, target Id, full bool, safetyNumber string, confirmation string) error {
	_, err := self.confirmBrowserAdmission(ctx, target, full, safetyNumber, confirmation, false)
	return err
}

// Admits the browser as ConfirmBrowserAdmission does, through a presence session while a live key of this device
// is held here, whose act the key may cover; nil where it was signed at once.
func (self *PageApprovalChannel) ConfirmBrowserAdmissionWithPresence(
	ctx context.Context,
	target Id,
	full bool,
	safetyNumber string,
	confirmation string,
) (*PagePresenceStep, error) {
	return self.confirmBrowserAdmission(ctx, target, full, safetyNumber, confirmation, true)
}

// ConfirmBrowserAdmission's checks, signing at once or, withPresence and a key held, through a session.
func (self *PageApprovalChannel) confirmBrowserAdmission(
	ctx context.Context,
	target Id,
	full bool,
	safetyNumber string,
	confirmation string,
	withPresence bool,
) (*PagePresenceStep, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(self.ctx, cancel)
	defer stop()
	view, preview, err := self.browserAdmission(ctx, target, full)
	if err == nil && (view.SafetyNumber != safetyNumber || view.Confirmation != confirmation) {
		err = ErrBrowserAdmissionConfirmation
	}
	if err != nil {
		if full {
			self.sidecar.logMemberPageAdmission(err, ctx.Err() != nil || self.ctx.Err() != nil)
		}
		return nil, err
	}
	if _, state := self.presenceState(); !withPresence || state != PagePresenceReady {
		return nil, self.sidecar.ConfirmBrowserAdmission(ctx, target, *preview, nil)
	}
	return self.presenceRun(ctx, func(ctx context.Context, check SidecarPresenceCheck) error {
		return self.sidecar.ConfirmBrowserAdmission(ctx, target, *preview, check)
	}, func(ctx context.Context) error {
		// after the prompt: the person's number and mode still name the admission about to be signed
		again, _, err := self.browserAdmission(ctx, target, full)
		if err != nil {
			return err
		}
		if again.SafetyNumber != safetyNumber || again.Confirmation != confirmation {
			return ErrBrowserAdmissionConfirmation
		}
		return nil
	}, func(err error) {
		if err == nil || errors.Is(err, ErrSidecarActPending) {
			self.notify()
		}
	})
}
