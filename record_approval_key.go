//go:build !ios_extension

// What a person approves in a desktop app with a presence key held on this computer (§16.6, D-SDK-9; owner decisions 1272,
// 1277, 1288): a request of this computer's own that its unlock alone doesn't approve (approval_unlock.go). The decision is
// channel presence's, as the key's countersignature makes it, and no gate reads it otherwise than one that ur's terminal or
// a phone made.
//
//	what      only where the governing rule takes presence, a key that this device registered for its member is held here
//	          now, and the request asks for one use:
//	            lasting   an action that is listed on every device with a way to take it back (StandingApprovalKindOf), and
//	                      one that the person at this computer started themselves where the policy takes no unlock for it
//	                      (owner decision 1472): the key is enough by itself
//	            single    an act that is over once it ran and that the unlock would approve, where the network's policy
//	                      takes no unlock for it: an admin turned it off (evidenceUnlock) or left it out of the proofs
//	          Everything else is another device's: templates, access, shares with a network, a repository for one session,
//	          the computer's own mail listen, a rule that wants more people
//	order     the computer's unlock first, whose prompt says what is approved, the code the app shows and that it is the
//	          key that approves it, then the key, whose own prompt says none of it on Windows and Linux. Both belong to one
//	          call for one request (approvals_unlock.go), and nothing is kept between them that another call could use.
//	          The app never asks for the key itself, and its word alone approves nothing (ApprovalApprover.Decide). Where
//	          the key's own prompt shows the words (PresenceWordsProvider), it is the only one
//	said      the app's list gives the request channel presence and why the unlock doesn't approve it (UnlockRefused), so
//	          that nobody takes the key for the unlock that an admin turned off
//	sign      the request is read again before the key signs and again before the decision is filed: a prompt may stand
//	          for minutes
//
// What it holds against a program of the same person: such a program can bring up the unlock's prompt for a request that
// really waits, and can ask the system for a signature under ur.io itself, whose prompt names no act. That signature is
// worth nothing alone: a decision is the identity key's too, over the same bytes, and only the process that holds ur's keys
// makes that. What it doesn't hold: on Windows and Linux a program that reads ur's key store has the identity key, and
// needs then but one yes of the person to a prompt that names ur.io.
//
// Safe for concurrent use. Nothing here creates, derives or unwraps a key.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The request's yes lasts, and no list shows it with a way to take it back.
	ErrApprovalKeyNotListed = errors.New("a key on this computer approves only what is listed and can be taken back: approve it on another device")
	// No key that this device registered for its person is held here.
	ErrApprovalKeyNone = errors.New("this computer holds no key of its person's that is registered here")
)

// Whether a key held here could approve waiting for the member of this device: nil, or why not. Everything of it but
// whether this device can show the request.
func (self *ApprovalApprover) keyTakes(waiting *RecordPendingApproval, identity *SidecarIdentity, own *AclSidecar) error {
	request := waiting.Request
	if recordIdOf(request.Request.GetRequesterSidecarId()) != identity.SidecarId || !approvalRequestNames(request, own.MemberId) {
		return ErrApprovalUnlockNotOwn
	}
	_, lasts := StandingApprovalKindOf(request.Action.Action)
	lasts = lasts || self.started(request, identity.SidecarId)
	if !lasts && !approvalKeySingle(request.Action, identity.SidecarId) || request.Request.GetEarlier() != nil {
		return ErrApprovalKeyNotListed
	}
	if uses, named := request.Uses(); !named || uses != 1 {
		return fmt.Errorf("%w: a request for %d uses", ErrApprovalKeyNotListed, uses)
	}
	if self.keyHeld == nil || !self.keyHeld() {
		return ErrApprovalKeyNone
	}
	if self.unlockStates == nil {
		return ErrApprovalNoState
	}
	states, err := self.unlockStates()
	if err != nil {
		return err
	}
	rule, err := states.Govern(request.Action, identity.SidecarId, self.sidecar.clock.Now())
	if err != nil {
		return err
	}
	if !slices.Contains(rule.Evidence(), protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE) {
		return ErrApprovalUnlockPolicy
	}
	if lasts {
		return nil
	}
	if 1 < rule.ApproverCount() || !rule.AdminClauseMet([]Id{own.MemberId}) {
		return ErrApprovalUnlockPolicy
	}
	if spendUnlockEvidence(states, request.Action, rule) {
		// no way around the unlock where the unlock approves
		return ErrApprovalTakesUnlock
	}
	return nil
}

// Whether action is over once it ran, and one that this computer's unlock approves where the policy takes it. What lasts
// as long as a session, a run or the mail receiver isn't.
func approvalKeySingle(action *StoredCanonicalAction, requester Id) bool {
	if approvalUnlockSingle(action, requester) != nil {
		return false
	}
	switch SidecarActionKind(action.Action.GetKind()) {
	case SidecarActionListen, SidecarActionGitRepositoryUse:
		return false
	}
	return true
}

// Signs and files the approval that the unlock and then the key stand for, on what asked says and nothing else. The caller
// has the person's unlock for asked, just now, or check's own prompt shows its words. check asks the key once. selected is
// ApproveUnlocked's.
func (self *ApprovalApprover) ApproveKeyed(ctx context.Context, asked *ApprovalUnlockAsk, selected []uint32, check SidecarPresenceCheck) error {
	if asked == nil || asked.waiting == nil || !asked.Key || check == nil {
		return ErrSidecarApprovalDecision
	}
	now, err := self.unlockStill(ctx, asked)
	if err != nil {
		return err
	}
	authority, identity, own, err := self.standing()
	if err != nil {
		return err
	}
	pin := authority.Pin()
	uses, err := approvalDecisionUses(now.waiting.Request, 0)
	if err != nil {
		return err
	}
	selected, err = approvalDecisionSelected(now.waiting.Request, &SidecarRequestDecision{Decision: SidecarDecisionApprove, Selected: selected})
	if err != nil {
		return err
	}
	body, err := approvalDecisionBody(now.waiting.Request, pin, own.MemberId, protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE,
		protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, uses, selected)
	if err != nil {
		return err
	}
	signed, err := self.sidecar.signPresenceCountersigned(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, body, check,
		approverPresenceKey(authority, identity, own), nil)
	if err != nil {
		return err
	}
	storedSigned, err := proto.Marshal(signed)
	if err != nil {
		return err
	}
	still, _, _, err := self.standing()
	if err != nil {
		return err
	}
	if !proto.Equal(pin, still.Pin()) {
		return ErrApprovalUnlockChanged
	}
	if _, err := self.unlockStill(ctx, asked); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return self.fileDecision(ctx, now.waiting, storedSigned)
}

// The longest words of a lasting act, in characters: what the Linux prompt shows (cli/ur-unlock's actMaxCount), which cuts
// longer ones at their end.
const approvalKeyActMaxCount = 400

// What action lets happen from now on and to what, for the prompt: from the action's own fields, as approvalUnlockAct
// builds the words of an act that is over once it ran. Empty for an action whose words nobody wrote, or whose words a
// prompt could not show whole, which no key here approves.
func approvalKeyAct(action *protocol.CanonicalAction) string {
	act := approvalKeyWords(action)
	if approvalKeyActMaxCount < utf8.RuneCountInString(act) {
		return ""
	}
	return act
}

// approvalKeyAct's words, however long.
func approvalKeyWords(action *protocol.CanonicalAction) string {
	name := approvalUnlockName
	device := action.GetDeviceAction()
	switch kind, _ := StandingApprovalKindOf(action); kind {
	case StandingApprovalProgramShare:
		share, err := ParseProgramShareBody(device.GetBody(), DefaultProgramActionSettings())
		if err != nil || device.GetTool() != ProgramShareTool {
			return ""
		}
		act := "share the program " + name(share.Name)
		if share.Piece == ProgramSharePieceGoal {
			act = "share the part of the program " + name(share.Name) + " for the goal " + name(share.Goal)
		}
		if share.History {
			act += " and its history"
		}
		if share.Audience == ProgramShareAudienceTeam {
			return act + " with this network's members at " + name(share.Link)
		}
		return act + " with anyone who has a URnetwork account at " + name(share.Link)
	case StandingApprovalProgramSchedule:
		standing, err := ParseProgramStandingBody(device.GetBody(), DefaultProgramActionSettings())
		if err != nil || device.GetTool() != ProgramScheduleTool {
			return ""
		}
		schedule := &standing.Schedule
		act := "let the program " + name(schedule.Name) + " run by itself on " + name(schedule.RunnerName) + ", " + name(schedule.Trigger) +
			", for up to " + approvalUnlockUsd(standing.RunBudget.Amount) + " a run and " +
			approvalUnlockUsd(standing.MonthBudget.Amount) + " a month"
		if template := standing.Template; template != nil {
			act += ", with the template " + name(template.Id) + " in the repository " + name(template.Repository)
		}
		if may := approvalKeyReach(standing); len(may) != 0 {
			last := may[len(may)-1]
			if 1 < len(may) {
				last = strings.Join(may[:len(may)-1], ", ") + " and " + last
			}
			act += ", where it may " + last + " without asking"
		}
		return act
	case StandingApprovalAssistant:
		use, err := parseAssistantUse(device)
		if err != nil {
			return ""
		}
		act := "let the assistant that calls itself " + name(use.Name) + " and returns to " + name(use.Site) + " read " + strings.ToLower(use.areaWords())
		if use.Change {
			act += " and change things there"
		}
		if use.Relay {
			act += ", also through URnetwork's server, which could read it"
		}
		return act + ", for " + strconv.Itoa(use.Days) + " days, with the code " + use.Code
	case StandingApprovalRepository:
		use, err := parseGitRepositoryUse(device)
		if err != nil {
			return ""
		}
		repository := name(use.Repository)
		if use.Path != "" {
			repository += " (path " + name(use.Path) + ")"
		}
		switch use.Reason {
		case GitHostAskFirst:
			return "let all your agents read the git repository " + repository
		case GitHostAskCloud:
			return "let agents on your cloud computers read the git repository " + repository
		}
	}
	return ""
}

// Everything that standing lets its program do outside this computer without a question, a few words for each: the whole
// list, since the prompt's words read as one. TestTheWordsNameAllThatAScheduleReaches holds it to every field.
func approvalKeyReach(standing *ProgramStandingApproval) []string {
	scope, may := &standing.Scope, []string{}
	for _, reach := range []struct {
		count int
		words string
	}{
		{count: len(scope.MailRecipients) + len(scope.MailDomains), words: "send mail"},
		{count: len(scope.Calendars), words: "write to calendars"},
		{count: len(scope.Connections), words: "use connected services"},
		{count: len(scope.FetchHosts), words: "send requests to websites"},
		{count: len(scope.GitRepositories), words: "read outside git repositories"},
		{count: len(scope.FinishThreads), words: "finish work in repositories"},
	} {
		if 0 < reach.count {
			may = append(may, reach.words)
		}
	}
	if slices.ContainsFunc(standing.Agents, func(agent *ProgramStandingAgent) bool { return programKeyModel(agent.Model) }) {
		// beside the budget, which the network's money alone counts against
		may = append(may, "spend from your own provider keys")
	}
	return may
}
