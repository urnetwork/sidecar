//go:build !ios_extension

// What a person approves with the computer's own unlock (§16.6; owner decisions 1151 and 1472), on the side that shows the
// request and signs: one waiting request of this computer's own, and the approval the unlock stands for. ur daemon asks for the
// unlock between the two (approvals_unlock_daemon.go):
//
//	ask     the request as this device's log holds it, whole or not at all, with review, a hash of its stored bytes and
//	        of the text it shows as. The app sends back the review of what it showed, and one that is not this one ends
//	        before a prompt appears: the words of the prompt are this device's own copy's, never the caller's
//	code    six characters that the app and the prompt both show, so that a person sees whether they belong together.
//	        They come from a secret drawn for the request once it is stored here, so nobody who writes a request can
//	        choose or foresee its code. Kept in memory while the request waits
//	files   a message to support that names files is asked with the hash of each that the person was shown whole
//	        (ApprovalApprover.File), as every approval of one is (approval_compute_support_files.go): with one missing no
//	        prompt appears. The review holds the files by those hashes and not by their lines, which one list may show
//	sign    after the unlock the request is read once more, and unless all of it stands as it was asked, nothing is
//	        signed. The decision names the stored bytes by their hashes, so it approves no other request
//
// A denial needs no unlock: this computer withdraws its own request (ApprovalApprover.Cancel).
//
// Safe for concurrent use. Nothing here creates, derives or unwraps a key; Sidecar.Sign holds the identity key.

package sidecar

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The request is not this computer's own, or not one its person may approve here at all.
	ErrApprovalUnlockNotOwn = errors.New("the computer's own unlock approves this computer's own requests, for a person they ask")
	// The network's policy leaves the unlock out where this action is governed.
	ErrApprovalUnlockPolicy = errors.New("the network's policy takes no approval by the computer's own unlock for this action")
	// What was asked is no longer what waits.
	ErrApprovalUnlockChanged = errors.New("the request changed since it was shown")
)

// A review's domain, so that no other hash of this network's is one.
const approvalReviewDomain = "urnetwork/sidecar/approval-review/1"

// The code's characters: none that reads as another.
const (
	approvalCodeCharacters = "23456789ABCDEFGHJKMNPQRSTVWXYZ"
	approvalCodeCount      = 6
)

// How long a name in a prompt is, in characters: its first ones and its last, since a host says whose it is at its end.
const (
	approvalUnlockNameHead = 30
	approvalUnlockNameTail = 48
)

// What a tainted send's fields say apart from their text: the tools that run a command on a cloud computer, the one that
// starts an agent there (HarnessToolAgentLaunch), the one that prompts one (HarnessToolAgentPrompt), and the target that is
// every agent (agentMessageToAll).
const (
	approvalUnlockSshTools   = "ssh_"
	approvalUnlockLaunchTool = "agent_launch"
	approvalUnlockPromptTool = "agent_prompt"
	approvalUnlockToAll      = "*"
)

// One waiting request of this computer's own as an unlock would approve it.
type ApprovalUnlockAsk struct {
	ApprovalId Id
	// What the app showed must be this.
	Review string
	Code   string
	// What the action does and to what, for the prompt: "send mail to dana@example.com and 2 more". Built from the
	// action's own fields, never from an agent's words.
	Act string
	// The agent that asks, or whose limit the person raises, zero for none.
	AgentId Id
	// Filed in a run that had read content from outside, or in a flagged entry.
	Outside bool
	// The addresses' domain of the one request that lasts, a computer's receiving of its person's mail (owner decision
	// 1152); empty for every other.
	MailDomain string
	// The unlock alone doesn't approve it, and a key held here signs it after the unlock (record_approval_key.go): its
	// yes lasts, which is Lasts, and an agent asked, or this network doesn't take the unlock for it.
	Key   bool
	Lasts bool
	// The person started it themselves at this computer (owner decision 1472): Act says how long it lasts, and Lasts stands
	// without Key where the unlock alone approves it.
	Started bool
	// The files of a message to support that the person was shown whole, as SidecarRequestDecision.FilesShown has them; nil
	// for a request that names none.
	FilesShown []string

	waiting *RecordPendingApproval
}

// What reads the policy that governs an action on this device: its follower's, or a test's.
type approvalUnlockStates func() (ApprovalStates, error)

// The name of a mail receiver's socket as a domain, false where this device can't tell it.
type approvalUnlockDomain func(socketName string) (string, bool)

// The domain of the mail that a receiver on socketName takes, from this device's own mail.
func (self *Sidecar) approvalUnlockDomain(socketName string) (string, bool) {
	client, err := self.Mail()
	if err != nil {
		return "", false
	}
	mail, ok := any(client).(interface {
		ReceiverDomain(socketName string) (string, bool)
	})
	if !ok {
		return "", false
	}
	return mail.ReceiverDomain(socketName)
}

// Whether the governing rule at states takes one unlock of memberId, whose computer requesterId is, for action.
func approvalUnlockAdmitted(states ApprovalStates, action *StoredCanonicalAction, requesterId Id, memberId Id, now time.Time) error {
	rule, err := states.Govern(action, requesterId, now)
	if err != nil {
		return err
	}
	if !approvalUnlockWhole(states, action, rule, memberId) {
		return ErrApprovalUnlockPolicy
	}
	return nil
}

// Whether an unlock could approve waiting for the member of this device: nil, or why not. Everything of it but whether
// this device can show the request.
func (self *ApprovalApprover) unlockTakes(waiting *RecordPendingApproval, identity *SidecarIdentity, own *AclSidecar) error {
	request := waiting.Request
	if recordIdOf(request.Request.GetRequesterSidecarId()) != identity.SidecarId || !approvalRequestNames(request, own.MemberId) {
		return ErrApprovalUnlockNotOwn
	}
	if err := approvalUnlockHere(request.Action, identity.SidecarId, self.started(request, identity.SidecarId)); err != nil {
		return err
	}
	if request.Request.GetEarlier() != nil {
		// the prompt doesn't say it, and an unlock is refused as the decision too (ApprovalInbox.intake)
		return fmt.Errorf("%w: it may already have been done", ErrApprovalUnlockLasting)
	}
	if uses, named := request.Uses(); !named || uses != 1 {
		return fmt.Errorf("%w: a request for %d uses", ErrApprovalUnlockLasting, uses)
	}
	if self.unlockStates == nil {
		return ErrApprovalNoState
	}
	states, err := self.unlockStates()
	if err != nil {
		return err
	}
	return approvalUnlockAdmitted(states, request.Action, identity.SidecarId, own.MemberId, self.sidecar.clock.Now())
}

// Why no unlock approves waiting, this computer's own request, and the channels that the rule which governs it takes in
// the unlock's place, by their names: another device of the person's, or a presence key.
func (self *ApprovalApprover) unlockRefused(ctx context.Context, waiting *RecordPendingApproval, identity *SidecarIdentity, own *AclSidecar) (PersonUnlockReason, []string) {
	_, err := self.unlockAsk(ctx, waiting, identity, own, approvalFilesNamed(waiting.Request))
	reason, ok := approvalsUnlockReason(err)
	switch {
	case err == nil:
		// an id that two entries have: nobody can say which of them the person means
		reason = ApprovalsUnlockUnshown
	case !ok:
		reason = ApprovalsUnlockPolicyUnread
	}
	if reason == ApprovalsUnlockNotOwn || self.unlockStates == nil {
		// it asks somebody else, or no rule reads
		return reason, nil
	}
	states, err := self.unlockStates()
	if err != nil {
		return reason, nil
	}
	rule, err := states.Govern(waiting.Request.Action, identity.SidecarId, self.sidecar.clock.Now())
	if err != nil {
		return reason, nil
	}
	instead := []string{}
	for _, channel := range []protocol.ApprovalChannel{protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE} {
		if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE && approvalFilesNamed(waiting.Request) != nil {
			// a message's files are on this device alone, so no other one approves it
			continue
		}
		if slices.Contains(rule.Evidence(), channel) {
			instead = append(instead, approvalChannelName(channel))
		}
	}
	return reason, instead
}

// The one waiting request of approvalId as an unlock would approve it: see the file header. ErrSidecarApprovalUnknown
// where none waits, and the reason where an unlock can't approve it or this device can't show it whole. filesShown is as
// SidecarRequestDecision.FilesShown has it: ErrApprovalFilesUnshown where the request names a file it doesn't.
func (self *ApprovalApprover) UnlockAsk(ctx context.Context, approvalId Id, filesShown []string) (*ApprovalUnlockAsk, error) {
	_, identity, own, err := self.standing()
	if err != nil {
		return nil, err
	}
	waiting, err := self.find(ctx, approvalId)
	if err != nil {
		return nil, err
	}
	if waiting.Retired {
		return nil, ErrApprovalRetired
	}
	if err := approvalAwayRefusal(waiting); err != nil {
		return nil, err
	}
	return self.unlockAsk(ctx, waiting, identity, own, filesShown)
}

// waiting as an unlock would approve it once the person was shown filesShown, or why it can't.
func (self *ApprovalApprover) unlockAsk(ctx context.Context, waiting *RecordPendingApproval, identity *SidecarIdentity, own *AclSidecar, filesShown []string) (*ApprovalUnlockAsk, error) {
	started := self.started(waiting.Request, identity.SidecarId)
	key, lasts := false, started && approvalStartLasts(waiting.Request.Action.Action)
	if err := self.unlockTakes(waiting, identity, own); err != nil {
		if key = self.host == ApprovalHostAppRemote && self.keyTakes(waiting, identity, own) == nil; !key {
			return nil, err
		}
		if !started {
			_, lasts = StandingApprovalKindOf(waiting.Request.Action.Action)
		}
	}
	card := self.clone()
	// one review for every surface, whether or not its card shows the files' lines too
	card.fileText = false
	render, calendar, err := card.approvableWith(ctx, waiting.Request, &SidecarRequestDecision{Decision: SidecarDecisionApprove, FilesShown: filesShown})
	if err != nil {
		return nil, err
	}
	render.Flagged = waiting.Flagged
	if render.Kind == SidecarActionDeliveryReview &&
		self.ForHost(ApprovalHostAppRemote).deliveryBinding(waiting, render, identity, own, ApprovalChannelUnlock) == "" {
		// a review whose time is over, or whose stored request is not the one it shows, has no card to approve either
		return nil, ErrApprovalUnshown
	}
	act, domain, agentId := "", "", render.AgentId
	switch {
	case started:
		// the person asks: the prompt names an agent only where the act is about one
		if act, agentId = self.startAct(waiting.Request, identity.SidecarId), approvalStartAgent(waiting.Request.Action.Action); act == "" {
			err = ErrApprovalUnshown
		}
	case lasts:
		if act = approvalKeyAct(waiting.Request.Action.Action); act == "" {
			err = ErrApprovalUnshown
		}
	default:
		act, domain, err = self.unlockAct(waiting.Request, identity.SidecarId)
	}
	if err != nil {
		return nil, err
	}
	review, err := approvalReview(waiting, render, calendar)
	if err != nil {
		return nil, err
	}
	return &ApprovalUnlockAsk{
		ApprovalId: waiting.Request.ApprovalId(),
		Review:     review,
		Code:       self.sidecar.approvalAppsState().code(waiting),
		Act:        act,
		AgentId:    agentId,
		Outside:    render.Tainted || render.Flagged,
		MailDomain: domain,
		Key:        key,
		Lasts:      lasts,
		Started:    started,
		FilesShown: slices.Clone(filesShown),
		waiting:    waiting,
	}, nil
}

// asked as this device holds it now, or why it is not what was asked any more.
func (self *ApprovalApprover) unlockStill(ctx context.Context, asked *ApprovalUnlockAsk) (*ApprovalUnlockAsk, error) {
	now, err := self.UnlockAsk(ctx, asked.ApprovalId, asked.FilesShown)
	switch {
	case errors.Is(err, ErrApprovalUnshown) || errors.Is(err, ErrApprovalCalendarLinkChanged) || errors.Is(err, ErrApprovalListenName):
		// it showed whole when it was asked
		return nil, fmt.Errorf("%w: %w", ErrApprovalUnlockChanged, err)
	case err != nil:
		return nil, err
	}
	if now.Review != asked.Review || now.Code != asked.Code || now.Act != asked.Act || now.AgentId != asked.AgentId ||
		now.Outside != asked.Outside || now.MailDomain != asked.MailDomain || now.Key != asked.Key || now.Lasts != asked.Lasts || now.Started != asked.Started {
		return nil, ErrApprovalUnlockChanged
	}
	return now, nil
}

// Signs and files the approval that an unlock stands for, on what asked says and nothing else: the person's one yes, just
// now, to a prompt that said what asked holds. selected is as SidecarRequestDecision has it.
func (self *ApprovalApprover) ApproveUnlocked(ctx context.Context, asked *ApprovalUnlockAsk, selected []uint32) error {
	if asked == nil || asked.waiting == nil || asked.Key {
		// what a key signs, no unlock approves
		return ErrSidecarApprovalDecision
	}
	now, err := self.unlockStill(ctx, asked)
	if err != nil {
		return err
	}
	authority, _, own, err := self.standing()
	if err != nil {
		return err
	}
	request := now.waiting.Request
	selected, err = approvalDecisionSelected(request, &SidecarRequestDecision{Decision: SidecarDecisionApprove, Selected: selected})
	if err != nil {
		return err
	}
	body, err := approvalDecisionBody(request, authority.Pin(), own.MemberId, ApprovalChannelUnlock, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, 1, selected)
	if err != nil {
		return err
	}
	signed, err := self.sidecar.Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, nil)
	if err != nil {
		return err
	}
	storedSigned, err := proto.Marshal(signed)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return self.fileDecision(ctx, now.waiting, storedSigned)
}

// The review of a request as this device shows it: over the log and the entry it lies in, its stored bytes, and the
// text and cards it renders as. A calendar card's cited mail is left out, which a list may withhold.
func approvalReview(waiting *RecordPendingApproval, render *ApprovalRender, calendar *CalendarActionCards) (string, error) {
	cards, err := json.Marshal(calendar.withoutSources())
	if err != nil {
		return "", err
	}
	digest := sha256.New()
	for _, part := range [][]byte{[]byte(approvalReviewDomain), waiting.LogId.Bytes(), waiting.EntryId.Bytes(), waiting.Request.Bytes, []byte(render.Text()), cards} {
		binary.Write(digest, binary.BigEndian, uint64(len(part)))
		digest.Write(part)
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// The secrets of the requests that wait, by approval id: each drawn when the request is first listed here.
type approvalCodes map[Id][]byte

// The code of waiting's stored request (the file header's code row).
func (self *sidecarApprovalApps) code(waiting *RecordPendingApproval) string {
	secret := func() []byte {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.codes == nil {
			self.codes = approvalCodes{}
		}
		secret := self.codes[waiting.Request.ApprovalId()]
		if secret == nil {
			secret = make([]byte, sha256.Size)
			// never fails (crypto/rand)
			rand.Read(secret)
			self.codes[waiting.Request.ApprovalId()] = secret
		}
		return secret
	}()
	mac := hmac.New(sha256.New, secret)
	mac.Write(waiting.EntryId.Bytes())
	mac.Write(waiting.Request.Bytes)
	sum := mac.Sum(nil)
	code := make([]byte, approvalCodeCount)
	for i := range code {
		code[i] = approvalCodeCharacters[int(sum[i])%len(approvalCodeCharacters)]
	}
	return string(code)
}

// The requests that have a code now.
func (self *sidecarApprovalApps) coded() []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Collect(maps.Keys(self.codes))
}

// Forgets the codes of approvalIds, a request's that waits no more. The caller read what waits after it read them with
// coded, so that a request listed meanwhile keeps its code.
func (self *sidecarApprovalApps) forgetCodes(approvalIds []Id, waiting map[Id]int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, approvalId := range approvalIds {
		if waiting[approvalId] == 0 {
			delete(self.codes, approvalId)
		}
	}
}

// What a prompt says of request's action, and for a listen that receives mail the domain it receives for.
func (self *ApprovalApprover) unlockAct(request *StoredApprovalRequest, requesterId Id) (act string, domain string, err error) {
	action := request.Action.Action
	if SidecarActionKind(action.GetKind()) == SidecarActionListen {
		name, ok := approvalMailListen(action, requesterId)
		if !ok || self.unlockDomain == nil {
			return "", "", ErrApprovalUnshown
		}
		if domain, ok = self.unlockDomain(name); !ok || domain == "" {
			return "", "", fmt.Errorf("%w: this device can't tell which addresses the mail is for", ErrApprovalUnshown)
		}
		return "receive mail sent to addresses at " + approvalUnlockName(domain) + " or at this network's own domains", domain, nil
	}
	if act = approvalUnlockAct(action); act == "" {
		return "", "", ErrApprovalUnshown
	}
	return act, "", nil
}

// What action does and to what, in words that begin small and hold no text but the action's own names; empty for a kind
// approvalUnlockKinds does not name.
func approvalUnlockAct(action *protocol.CanonicalAction) string {
	name := approvalUnlockName
	enclave := action.GetEnclave()
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionAliasCreate:
		act := "make the mail address " + name(action.GetAlias())
		switch {
		case action.GetCategorySite() != "":
			act += " for " + name(action.GetCategorySite())
		case action.GetFollowsLabel() != "":
			act += " in place of the one at " + name(action.GetFollowsLabel())
		}
		return act
	case SidecarActionAliasDelete:
		return "delete the mail address " + name(action.GetAlias())
	case SidecarActionDnsSet:
		return "set the DNS record " + name(action.GetDnsName()) + " " + name(action.GetDnsType())
	case SidecarActionDnsDelete:
		return "delete the DNS record " + name(action.GetDnsName()) + " " + name(action.GetDnsType())
	case SidecarActionMail:
		if len(action.GetRecipients()) == 0 {
			return ""
		}
		act := "send mail to " + name(action.GetRecipients()[0])
		if more := len(action.GetRecipients()) - 1; 0 < more {
			act += " and " + strconv.Itoa(more) + " more"
		}
		return act
	case SidecarActionRestore:
		return "put back " + approvalUnlockCount(len(action.GetRestorePaths()), "file") + " as an earlier run left them"
	case SidecarActionEnclaveCreate:
		price := "at " + approvalUnlockUsd(enclave.GetPricePerHour()) + " an hour"
		if enclave.GetRegion() != "" && enclave.GetPricePerHour() == 0 {
			price = "at a price that is not known"
		}
		return "make a cloud computer on " + name(enclave.GetProvider()) + ", " + price
	case SidecarActionEnclaveDelete:
		if enclave.GetName() != "" {
			return "delete the cloud computer " + name(enclave.GetName()) + " and everything on it"
		}
		return "delete the cloud computer " + hex.EncodeToString(enclave.GetEnclaveId()) + " and everything on it"
	case SidecarActionFetchUnlistedUrl:
		return "open a page at " + name(action.GetHost())
	case SidecarActionTaintedSend:
		return approvalUnlockSend(action)
	case SidecarActionCalendarWrite:
		return "write " + approvalUnlockCount(len(action.GetCalendarEvents()), "event") + " to the calendar " +
			name(action.GetCalendarName()) + " at " + name(action.GetCalendarHost())
	case SidecarActionServiceWrite:
		call := action.GetServiceCall()
		if call.GetClass() == approvalComputeServiceClassSend {
			return "send something to other people with " + name(call.GetService()) + ", account " + name(call.GetAccount())
		}
		return "change data at " + name(call.GetService()) + ", account " + name(call.GetAccount())
	case SidecarActionSupportSend:
		act := "send a message to URnetwork's support"
		if files := len(action.GetSupport().GetFiles()); 0 < files {
			act += " with " + approvalUnlockCount(files, "file")
		}
		return act
	case SidecarActionMailUnsubscribe:
		return "unsubscribe from a mail list at " + name(action.GetHost())
	case SidecarActionDeliveryReview:
		return "send what an agent made, though its review failed"
	case SidecarActionThreadsFinish:
		return "finish the open work that one plan shows"
	case SidecarActionGitPush:
		push, err := parseGitPush(action.GetDeviceAction())
		if err != nil {
			return ""
		}
		return approvalUnlockPush(push)
	case SidecarActionGivenFolderChange:
		change, err := parseGivenFolderChange(action.GetDeviceAction())
		if err != nil {
			return ""
		}
		act := "replace the file "
		if change.Deletes {
			act = "delete the file "
		}
		return act + name(change.Path) + " in the folder " + name(change.folderText())
	case SidecarActionRepositoryCreate:
		create, err := parseRepositoryCreate(action.GetDeviceAction())
		if err != nil {
			return ""
		}
		return "make a new repository named " + name(create.Name)
	case SidecarActionGitRepositoryUse:
		use, err := parseGitRepositoryUse(action.GetDeviceAction())
		if err != nil {
			return ""
		}
		switch use.Reason {
		case GitHostAskAgain:
			return "let one session use the git repository " + name(use.Repository)
		case GitHostAskScheduled:
			return "let one run of a scheduled program use the git repository " + name(use.Repository)
		case GitHostAskAway:
			return "let a cloud computer use the git repository " + name(use.Repository) + " with your SSH key"
		}
	}
	return ""
}

// What a push does at its worst, to which branch or tag of which repository on which host, and how many more refs it
// changes there: a deletion before a replaced commit, that before a moved tag, and what only adds last.
func approvalUnlockPush(push *GitHostPush) string {
	var worst *GitHostRefUpdate
	act := ""
	for _, does := range []struct{ change, act string }{
		{change: ApprovalWordRefDeletes, act: "delete"}, {change: ApprovalWordRefReplaces, act: "replace commits on"}, {change: ApprovalWordRefMoves, act: "move"},
		{change: ApprovalWordRefAdds, act: "push to"}, {change: ApprovalWordRefNew, act: "push"},
	} {
		if i := slices.IndexFunc(push.Updates, func(update GitHostRefUpdate) bool { return update.change() == does.change }); worst == nil && 0 <= i {
			worst, act = &push.Updates[i], does.act
		}
	}
	if worst == nil {
		return ""
	}
	ref := ""
	if tag, ok := strings.CutPrefix(worst.Ref, gitHostTagPrefix); ok {
		ref = "the tag " + approvalUnlockName(tag)
	} else {
		ref = "the branch " + approvalUnlockName(strings.TrimPrefix(worst.Ref, gitHostBranchPrefix))
	}
	if more := len(push.Updates) - 1; 0 < more {
		ref += " and change " + strconv.Itoa(more) + " more"
	}
	return act + " " + ref + " at " + approvalUnlockName(push.Repository)
}

// approvalUnlockAct of a send that a tainted run asks for.
func approvalUnlockSend(action *protocol.CanonicalAction) string {
	if action.GetDeviceAction() != nil {
		return "send a task to another agent session"
	}
	send := action.GetSend()
	what := "a message"
	switch {
	case strings.HasPrefix(action.GetTool(), approvalUnlockSshTools) || send.GetStdin() != "" || send.GetCwd() != "":
		what = "a command"
	case action.GetTool() == approvalUnlockLaunchTool:
		what = "the task of a new agent"
	case action.GetContext() != nil:
		what = "a run's context"
	case 0 < len(send.GetRefs()) && send.GetText() == "":
		what = approvalUnlockCount(len(send.GetRefs()), "file")
	}
	enclave := action.GetEnclave()
	switch {
	case enclave.GetName() != "":
		return "send " + what + " to the cloud computer " + approvalUnlockName(enclave.GetName())
	case enclave != nil:
		return "send " + what + " to the cloud computer " + hex.EncodeToString(enclave.GetEnclaveId())
	case send.GetTargetAgent() == approvalUnlockToAll:
		return "send " + what + " to every agent it can reach"
	case send.GetTargetAgent() != "":
		return "send " + what + " to the agent " + approvalUnlockName(send.GetTargetAgent())
	case len(send.GetTargetAgentId()) != 0:
		return "send " + what + " to agent " + hex.EncodeToString(send.GetTargetAgentId())
	}
	return "send " + what + " to device " + hex.EncodeToString(action.GetSubject())
}

// "1 file", "3 files".
func approvalUnlockCount(count int, one string) string {
	if count == 1 {
		return "1 " + one
	}
	return strconv.Itoa(count) + " " + one + "s"
}

// A name out of an action as a prompt shows it: as it is where it holds nothing but what an address, a host or an id is
// made of, else in quotes with none inside, so that no name passes for the prompt's own words. A long one keeps its
// beginning and its end.
func approvalUnlockName(text string) string {
	line := approvalUnlockLine(text)
	if line != "" && strings.Trim(line, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._+-/:") == "" {
		return line
	}
	return "\"" + strings.ReplaceAll(line, "\"", "?") + "\""
}

// An amount in a prompt: "5.00 US dollars". The Linux prompt shows no "$" (cli/ur-unlock's clean).
func approvalUnlockUsd(nanoUsd uint64) string {
	return strings.TrimPrefix(approvalComputeUsd(nanoUsd), "$") + " US dollars"
}

// promptLine, a long one cut in its middle.
func approvalUnlockLine(text string) string {
	line := []rune(promptLine(text))
	if approvalUnlockNameHead+approvalUnlockNameTail < len(line) {
		return string(line[:approvalUnlockNameHead]) + "…" + string(line[len(line)-approvalUnlockNameTail:])
	}
	return string(line)
}
