//go:build !ios_extension

// §5.4's real gate, which replaces sidecarGateDeny behind Sidecar.Authorize (MCP-M3-06; R-MCP-9, D-MCP-4, D-MCP-11,
// D-MCP-12, I-8, I-9, TS1, AU1-AU4, FI-2, FI-7, R-TRUST-6). Under §16.6 Authorize runs the whole spend, so the effect
// comes in with the action (plan-MCP-effect-seam), in this order:
//
//	1  tainted, from the run file now: true for a run file that does not read (D-MCP-16); no run, an app's or a
//	   typed ur command's action, is untainted
//	2  untainted and a standing grant covers it (ACL-M4-02's AclEngine.ActiveGrant, and for a bridge exposure, whose
//	   action names no grant, the rule its effect files under AclEngine.StandingRule: record_gate_standing.go): the
//	   effect under an empty key, no ledger row and nothing filed; in a tainted run no standing grant passes (TS1)
//	3  the decisions: the one passed, kept first through the inbox's intake, else an approval of this action, its
//	   detail (the socket name, local port, weight and ALPNs its request binds, QD-740, QD-772), run and agent the
//	   inbox holds: one whose
//	   use of this action is reserved, the retry path, else the newest approved, one filed in a tainted run first
//	   where this run is tainted
//	4  none: the request found or filed (ApprovalRouter), the template's in the action's place where the action asks
//	   one (SidecarAction.Template; owner decision 613), then ApprovalHarnessEvidence asked for a harness decision on
//	   it (MCP-M3-10); none answers *ApprovalPendingError with the request's id. Before a taint-driven request whose
//	   action asks auto is filed, ApprovalAutoEvidence decides it (DESIGN-COMPUTE §27.9; SAFE-M13-09,
//	   record_gate_auto.go): an allow keeps the channel-4 decision and files request and decision together, which the
//	   spend then takes; an ask files the request for the person as before
//	5  §16.6's spend steps (record_gate_spend.go): the approval's mutex, spendable, the step 3 refusals, the Reserve's
//	   fsync, the effect under effect_key, the Outcome, the use's approval_use entry; for kinds 23 to 27 a channel-4
//	   decision the ledger keeps spends only once the log holds it and its request (IC-22's record before the effect)
//
// A request whose newest decision for this action denies, or that an approver cancelled, refuses rather than filing
// again, so a person's no stops the agent instead of asking again, and so does one for the template an action asks. What
// the person pressed themselves is the exception (owner decision 1482; person_start.go): their no ends that request, it
// answers the press that waited on it, and their next press files a new request. An act that the person took back passes
// 2 to 4 only by a yes to it alone given since (owner decision 1562; record_gate_taken_back.go).
// An action whose request expired with no use reserved files a new one. A retry of an action whose use is done or
// not_done answers that outcome, the effect not run again (AU4).
//
// A template is filed, never spent (§16.6's multi-use row): each use is a full action that falls inside it, which
// D-MCP-11 hashes, so a template presented as the action takes no standing grant and, once a decision covers it,
// refuses (ErrApprovalTemplateUse) rather than spend a use on no action. mail_send's uses asks for one beside its mail
// (owner decision 613): the mail spends a decision that covers it, the template's among them, and with none the
// template's request is filed for the uses asked, so the agent's call answers pending with the template's id and its
// first mail, sent again once the template is approved, spends the first use.
//
// The gate holds no lock of its own across a step: the ledger's per-approval mutex covers steps 1 to 4 of the spend
// and nothing else, the router's filing lock a filing, the inbox's intake lock an intake. Safe for concurrent use. On
// every leg but the ios_extension legs, whose forwarding role spends nothing.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The newest decision on this action's request denies it.
	ErrApprovalDenied = errors.New("approval denied")
	// The approval's use of this action would come past its not_after (§16.6's spend step 3).
	ErrApprovalExpired = errors.New("approval expired")
	// The action's kind has no registered Lookup, so no use of it is reserved (plan-MCP-effect-seam).
	ErrApprovalNoLookup = errors.New("the action's kind registers no lookup")
	// The action is a template a decision covers, which only the actions that fall inside it spend (§16.6's multi-use
	// row): presented as itself, it spends nothing.
	ErrApprovalTemplateUse = errors.New("a template's approval is spent by the actions that fall inside it, never by the template")

	// The action's request was approved since the caller looked for a decision, so nothing is filed.
	errApprovalAnswered = errors.New("the action's request was approved meanwhile")
)

// ACL-M4-02's standing grants as the gate asks them, faked until M4: whether an active approved grant covers the
// action for the spender at now. The gate never asks in a tainted run (TS1).
type ApprovalStandingGrants interface {
	ActiveGrant(action *StoredCanonicalAction, spender Id, now time.Time) bool
}

// MCP-M3-10's harness evidence as the gate asks it: a harness decision this sidecar signed on request under §16.6's
// harness_ok, its Signed as stored, or nil where no evidence counts. An error counts as none.
type ApprovalHarnessEvidence interface {
	HarnessDecision(ctx context.Context, action *SidecarAction, request *StoredApprovalRequest) ([]byte, error)
}

// What the gate asks beyond the requester's approval state.
type ApprovalGateArgs struct {
	// nil: no standing grant passes, so every action takes a decision; one that also implements ApprovalStandingRules
	// passes the bridge exposures a standing grant covers
	Grants ApprovalStandingGrants
	// nil: no harness evidence, so a member with no other device or presence key waits for one
	Harness ApprovalHarnessEvidence
	// nil: no automatic decision, so every taint-driven request is filed for the person, as before DESIGN-COMPUTE's
	// CO-40 (SAFE-M13-09)
	Auto ApprovalAutoEvidence
	// Each kind's registered Lookup (Sidecar.RegisterEffectLookup); nil, or nil for a kind, refuses it before its
	// Reserve.
	Lookups func(kind SidecarActionKind) SidecarEffectLookup
}

// §16.6's gate for one sidecar. Safe for concurrent use.
type ApprovalGate struct {
	args              *ApprovalArgs
	inbox             *ApprovalInbox
	router            *ApprovalRouter
	grants            ApprovalStandingGrants
	harness           ApprovalHarnessEvidence
	auto              ApprovalAutoEvidence
	lookups           func(kind SidecarActionKind) SidecarEffectLookup
	cloudCreateLookup SidecarEffectLookup
	log               Logger
	// the ledger's, which every gate over it shares
	flights *approvalFlights
	// one automatic decision per request at a time (record_gate_auto.go)
	autoFlights *approvalAutoFlights
}

var _ SidecarGate = (*ApprovalGate)(nil)

// A gate over args, its inbox and router, and gateArgs.
func NewApprovalGate(args *ApprovalArgs, inbox *ApprovalInbox, router *ApprovalRouter, gateArgs *ApprovalGateArgs) (*ApprovalGate, error) {
	if err := args.check(); err != nil {
		return nil, err
	}
	if inbox == nil || router == nil {
		return nil, fmt.Errorf("%w: a gate needs its inbox and router", errInvalidSettings)
	}
	if gateArgs == nil {
		gateArgs = &ApprovalGateArgs{}
	}
	gate := &ApprovalGate{
		args:        args,
		inbox:       inbox,
		router:      router,
		grants:      gateArgs.Grants,
		harness:     gateArgs.Harness,
		auto:        gateArgs.Auto,
		lookups:     gateArgs.Lookups,
		log:         loggerOrDefault(args.Log),
		flights:     args.Ledger.flights,
		autoFlights: newApprovalAutoFlights(),
	}
	if gate.auto != nil {
		// a person's decline ends auto in its run (§27.8); the inbox is the gate's own, so the callback lives as long
		inbox.AddUpdateCallback(gate.autoNoteDecline)
	}
	return gate, nil
}

// The gate's inbox, whose Receive and ReceiveCancel take what the record's hints deliver.
func (self *ApprovalGate) Inbox() *ApprovalInbox {
	return self.inbox
}

// The gate's router.
func (self *ApprovalGate) Router() *ApprovalRouter {
	return self.router
}

// Own-cloud approvals spend a device-local instruction. They never reach
// the broker's kind 19 lookup, including on restart.
func (self *ApprovalGate) lookup(kind SidecarActionKind, canonical []byte) SidecarEffectLookup {
	if kind == SidecarActionEnclaveCreate {
		stored, err := ParseStoredCanonicalAction(canonical)
		if err != nil {
			return nil
		}
		if stored.Action.GetEnclave().GetRegion() != "" {
			return self.cloudCreateLookup
		}
	}
	if self.lookups == nil {
		return nil
	}
	return self.lookups(kind)
}

// §5.4's gate as §16.6 runs it: nil once the action's effect has an outcome, set in action.Outcome;
// *ApprovalPendingError while it waits for a person; any other error refuses, the effect not run. See the file
// header for the steps.
func (self *ApprovalGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if action == nil || action.Effect == nil {
		return fmt.Errorf("%w: an action with no effect", ErrSidecarActionInvalid)
	}
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSidecarActionInvalid, err)
	}
	if SidecarActionKind(stored.Action.GetKind()) != action.Kind {
		return fmt.Errorf("%w: kind %d for an action of kind %d", ErrSidecarActionInvalid, action.Kind, stored.Action.GetKind())
	}
	template, err := approvalActionTemplate(action, stored)
	if err != nil {
		// before any decision is looked for, so a count its action cannot take never rides a decision already kept, nor
		// a template the action does not fall inside
		return fmt.Errorf("%w: %w", ErrSidecarActionInvalid, err)
	}
	if err := self.inbox.ensureLoaded(); err != nil {
		return err
	}
	if outsideAssistantAsks(ctx) {
		action.asksPerson = true
	}
	if approvalAsksSessionYes(stored.Action) || agentMailAction(stored.Action) {
		// a yes that holds for the rest of the session is the person's own (record_approval_session.go)
		action.asksPerson = true
	}
	now := self.args.Clock.Now()
	// a template presented as the action, which is filed and never spent (the file header)
	isTemplate := stored.Action.GetScope()

	// 1: the run's taint, now
	tainted := action.readerTarget || action.RunId != nil && self.args.Runs.RunTainted(*action.RunId)

	// The one unsubscribe that its person just confirmed on this device, with the login it ends (mail_login_end.go): it
	// runs once and leaves no decision behind. Anything beside that very action is refused.
	if end := mailLoginEndActionOf(ctx); end != nil {
		if end != action || action.Kind != SidecarActionMailUnsubscribe || decision != nil || template != nil || isTemplate ||
			tainted || action.RunId != nil || action.AgentId != nil {
			return ErrApprovalRefused
		}
		effectRef, runErr := action.Effect.Run(ctx, nil)
		action.Outcome = approvalOutcomeOfRun(effectRef, runErr, false)
		return nil
	}
	// A rule of the person's spends the approval they gave as they turned it on, and never asks for another.
	if covers := approvalPersonRule(action); covers != nil {
		if isTemplate {
			return ErrApprovalRefused
		}
		return self.authorizePersonRule(ctx, action, decision, tainted, covers)
	}

	// Validate the live opt-in even when a standing grant may make a decision unnecessary.
	completion := mailCompletionOf(ctx)
	if completion != nil {
		if completion.gate != self || completion.action != nil || decision != nil || template != nil || tainted || action.RunId != nil || action.AgentId != nil {
			return ErrApprovalRefused
		}
		if err := completion.current(ctx, action); err != nil {
			return err
		}
		completion.action = action
	}

	// A tool's machine launch must present its own single-use private
	// request. No standing grant, similar action or template can replace it.
	if launch, ok := action.Effect.(approvalToolLaunch); ok {
		if action.Kind != SidecarActionEnclaveCreate || action.Risk != SidecarRiskHigh ||
			action.Uses != 1 || isTemplate || template != nil || decision != nil || action.Detail != nil {
			return ErrApprovalRefused
		}
		return launch.withLaunchReview(ctx, self, action, stored, tainted, func(id Id) error {
			return self.spend(ctx, action, stored, id, tainted)
		})
	}

	// what the person took back is done again only by a yes to this very act given since (record_gate_taken_back.go)
	action.takenBack = nil
	if !isTemplate && completion == nil {
		if action.takenBack = approvalTakenBackOf(ctx, action, now); action.takenBack != nil {
			template = nil
		}
	}

	// 2: a standing grant, in an untainted run alone, for an action that is no template and may repeat nothing
	if action.earlier == nil && !action.asksPerson && action.takenBack == nil && !tainted && !isTemplate && !self.scheduled(ctx, action) && self.standingCovers(action, stored, now) {
		if action.mayReserve != nil && !action.mayReserve(Id{}) {
			return ErrApprovalRefused
		}
		effectRef, runErr := action.Effect.Run(ctx, nil)
		action.Outcome = approvalOutcomeOfRun(effectRef, runErr, false)
		return nil
	}

	// A person's opt-in waits only on its own new request, never on a matching old action or harness.
	if completion != nil {
		if action.mayAsk != nil {
			if err := action.mayAsk(ctx); err != nil {
				return err
			}
		}
		return completion.authorize(ctx, self, action, stored)
	}

	// 3: the decisions
	var approvalId Id
	found := false
	// the approvals whose use of this action answers no more, which the search for its template passes over too
	over := map[Id]bool{}
	if decision != nil {
		storedSigned, err := proto.Marshal(decision)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrApprovalRefused, err)
		}
		approvalId, err = self.inbox.Receive(ctx, storedSigned)
		if err != nil {
			return err
		}
		if self.inbox.completionOnly(approvalId) {
			return ErrApprovalRefused
		}
		// one in hand from before the person took the act back leaves it to a newer one
		found = self.inbox.letsGo(action.takenBack, stored, approvalId)
	}
	if !found {
		approvalId, found, err = self.candidate(ctx, stored, action, tainted, now, over)
		if err != nil {
			return err
		}
	}

	// 4: no decision yet: the request, the template's where the action asks one, and the harness's evidence on it
	if !found {
		if action.mayAsk != nil {
			if err := action.mayAsk(ctx); err != nil {
				return err
			}
		}
		approvalId, err = self.request(ctx, action, stored, template, tainted, now, over)
		if err != nil {
			return err
		}
	}
	if isTemplate {
		// its uses are the actions that fall inside it: spent here, it would take a use for no action
		return fmt.Errorf("%w: approval %s", ErrApprovalTemplateUse, approvalId)
	}
	if approvalAutoKind(action.Kind) {
		// a channel-4 decision spends only once the log holds it and its request (record_gate_auto.go)
		if err := self.fileAutoOwed(approvalId); err != nil {
			return err
		}
	}

	// 5: the spend
	resumed := false
	if found && decision == nil {
		state, err := self.args.Ledger.State(approvalId)
		if err != nil {
			return err
		}
		actionId := ApprovalActionId(approvalId, stored.Bytes)
		resumed = state.FindReserve(actionId[:]) != nil
	}
	if err := self.spend(ctx, action, stored, approvalId, tainted); err != nil || !resumed || action.Outcome == nil {
		return err
	}
	outcome := &ApprovalOutcome{State: action.Outcome.State, EffectRef: action.Outcome.EffectRef, Millis: now.UnixMilli()}
	if !approvalUseEnded(ctx, action.Effect, outcome) {
		return nil
	}
	// a use that was uncertain until now, whose result a person has ended meanwhile: this call is a new act, for which
	// candidate now passes that use over
	action.Outcome = nil
	return self.Authorize(ctx, action, nil)
}

// The template action asks for in its place (SidecarAction.Template; owner decision 613), held to it: one of the
// action's kind, which the action, no template itself, falls inside, asked for the 2 or more uses a template takes.
// Nil where it asks none, the action's own uses held as ever (approvalActionUses).
func approvalActionTemplate(action *SidecarAction, stored *StoredCanonicalAction) (*StoredCanonicalAction, error) {
	if len(action.Template) == 0 {
		_, err := approvalActionUses(action, stored)
		return nil, err
	}
	template, err := ParseStoredCanonicalAction(action.Template)
	if err != nil {
		return nil, err
	}
	// a template of another kind or version, or none, and an action that is a template itself, fall inside nothing
	if !ActionMatchesTemplate(template, stored) {
		return nil, errors.New("a template the action does not fall inside")
	}
	if _, err := approvalActionUses(action, template); err != nil {
		return nil, err
	}
	return template, nil
}

// What step 4 files for action: the template it asks for in its place, a copy of it naming the template, which the
// router holds to the uses asked; else the action itself.
func approvalFiledAction(action *SidecarAction, stored *StoredCanonicalAction, template *StoredCanonicalAction) (*SidecarAction, *StoredCanonicalAction) {
	if action.takenBack != nil {
		// asked for alone, whatever template the action names beside it
		filed := *action
		filed.Template, filed.Uses, filed.Outcome = nil, 0, nil
		return &filed, stored
	}
	if template == nil {
		return action, stored
	}
	filed := *action
	filed.Canonical = template.Bytes
	filed.Template = nil
	filed.Outcome = nil
	if action.earlier != nil {
		// a template stands for many acts, none of which is the earlier one to the byte
		earlier := *action.earlier
		earlier.Same = false
		filed.earlier = &earlier
	}
	return &filed, template
}

// Step 4: the request for action found or filed, the template's in its place where it asks one, and the harness's
// evidence on it. Answers the approval the action spends, a harness decision on that request's, else
// *ApprovalPendingError with the request's id. The template's own requests speak as an action's do at step 3: the newest
// decided one a person denied or cancelled refuses rather than filing again, and one approved since step 3 looked is
// spent by the action, which falls inside it. So does the action's own, decided since step 3 looked.
func (self *ApprovalGate) request(ctx context.Context, action *SidecarAction, stored *StoredCanonicalAction, template *StoredCanonicalAction, tainted bool, now time.Time,
	over map[Id]bool) (Id, error) {
	filed, filedStored := approvalFiledAction(action, stored, template)
	// looked at again once nothing waits, under the filing lock: a person who answered since step 3 looked left no request
	// waiting, and filing another would ask them again for what they approved
	answeredId := Id{}
	answered := func() error {
		approvalId, found, err := self.candidate(ctx, filedStored, filed, tainted, now, over)
		if err == nil && found {
			answeredId = approvalId
			err = errApprovalAnswered
		}
		if err == nil {
			err = self.inbox.sessionYesStands(action, filedStored)
		}
		return err
	}
	if template != nil {
		approvalId, found, err := self.candidate(ctx, template, filed, tainted, now, over)
		if err != nil {
			return Id{}, err
		}
		if found {
			return approvalId, nil
		}
	}
	scheduled := self.scheduled(ctx, action)
	// what may already have been done is the person's to decide
	asksPerson := action.earlier != nil || action.asksPerson || action.takenBack != nil || action.readerTarget
	if scheduled && !asksPerson && !tainted && template == nil {
		if id, decided, err := self.standingRequest(ctx, action, stored, answered); errors.Is(err, errApprovalAnswered) {
			return answeredId, nil
		} else if err != nil || decided {
			return id, err
		}
	}
	if !scheduled && !asksPerson && self.auto != nil && template == nil && approvalAsksAuto(filedStored, tainted) {
		// DESIGN-COMPUTE §27.9: the device's classifier decides first; an ask files below for the person
		approvalId, decided, err := self.autoRequest(ctx, filed, filedStored, tainted, answered)
		if errors.Is(err, errApprovalAnswered) {
			return answeredId, nil
		}
		if err != nil {
			return Id{}, err
		}
		if decided {
			return approvalId, nil
		}
	}
	request, err := self.router.findOrFile(ctx, filed, filedStored, tainted, answered)
	if errors.Is(err, errApprovalAnswered) {
		return answeredId, nil
	}
	if err != nil {
		return Id{}, err
	}
	if scheduled || asksPerson {
		return Id{}, &ApprovalPendingError{ApprovalId: request.ApprovalId()}
	}
	if storedSigned := self.harnessDecision(ctx, filed, request); storedSigned != nil {
		harnessApprovalId, err := self.inbox.Receive(ctx, storedSigned)
		if err == nil && harnessApprovalId == request.ApprovalId() {
			return harnessApprovalId, nil
		}
		if err != nil {
			self.log.Warningf("[approval]a harness decision on approval %s was not kept: %s", request.ApprovalId(), err)
		}
	}
	return Id{}, &ApprovalPendingError{ApprovalId: request.ApprovalId()}
}

// The harness decision MCP-M3-10's evidence signs on request, its Signed as stored, nil for none.
func (self *ApprovalGate) harnessDecision(ctx context.Context, action *SidecarAction, request *StoredApprovalRequest) []byte {
	if approvalPersonAlone(action.Kind) || self.harness == nil {
		return nil
	}
	storedSigned, err := self.harness.HarnessDecision(ctx, action, request)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[approval]no harness evidence for approval %s: %s", request.ApprovalId(), err)
		}
		return nil
	}
	return storedSigned
}

// Step 3 without a decision passed: the approval the inbox holds for this action, run and agent that the spend takes,
// and false for none, where step 4 files. An approval whose use of this action is reserved comes first, the retry
// path, while that use still answers (answersAgain); one whose use does not is added to over, and none of over counts as
// usable, since the spend would answer that very use. Then the newest whose decisions approve it, filed tainted first
// where this run is tainted, so the spend's stale refusal meets only an untainted request the run has no tainted one
// beside, and none that lapsed in use, which refuses every other (ApprovalInbox.lapsedInUse). A newest decided approval
// that denies or was cancelled refuses, but for the person's own next press, which nothing older answers either.
func (self *ApprovalGate) candidate(ctx context.Context, action *StoredCanonicalAction, sidecarAction *SidecarAction, tainted bool, now time.Time,
	over map[Id]bool) (Id, bool, error) {
	candidates := self.inbox.candidates(action, sidecarAction.Detail, sidecarAction.RunId, sidecarAction.AgentId)
	approved := []Id{}
	approvedTaintMatch := []Id{}
	// the newest decided request for exactly this action, of the run's taint and of the other: a denial or a cancel
	// there refuses ahead of an approval of the other taint, which would only be stale and ask again
	var refusal, refusalTaintMatch error
	var refusalId, refusalTaintMatchId Id
	// whether a request of the run's taint is newer than the newest decided one
	passed := false
	decidedTaintMatch := false
	decidedOther := false
	for _, candidate := range candidates {
		approvalId := candidate.request.ApprovalId()
		actionId := ApprovalActionId(approvalId, action.Bytes)
		state, err := self.args.Ledger.State(approvalId)
		if err != nil {
			// a file that does not read spends nothing (D-CORE-15)
			self.log.Warningf("[approval]approval %s does not read: %s", approvalId, err)
			continue
		}
		// an approval given without a word of what may already have been done spends nothing here, while a refusal still counts
		answersEarlier := approvalAnswersEarlier(sidecarAction, candidate.request, self.args.SidecarId)
		letsGo := sidecarAction.takenBack.letsGo(action, candidate.request, state)
		if answersEarlier && state.FindReserve(actionId[:]) != nil {
			// an older use of what the person took back only says what it did, and is not completed any more
			outcome := state.Outcome(actionId[:])
			if (letsGo || outcome != nil && outcome.State.final()) && self.answersAgain(ctx, sidecarAction, approvalId, actionId, state, now) {
				return approvalId, true, nil
			}
			over[approvalId] = true
		}
		taintMatch := candidate.request.Request.GetTainted() == tainted
		// a person's cancel of a request still waiting is their no as well: it has no decision, and refuses
		logCancelled := self.inbox.logCancelled(approvalId)
		if candidate.withdrawn || !candidate.decided && !logCancelled {
			// one its requester took back says nothing of what is asked now
			passed = passed || taintMatch && !decidedTaintMatch && bytesEqualAction(candidate.request.Action, action)
			continue
		}
		if answersEarlier && letsGo && !over[approvalId] && approvalUsable(state, logCancelled, now) && !self.inbox.lapsedInUse(state, candidate.request, now) {
			approved = append(approved, approvalId)
			if taintMatch {
				approvedTaintMatch = append(approvedTaintMatch, approvalId)
			}
		}
		if !bytesEqualAction(candidate.request.Action, action) {
			continue
		}
		var answer error
		switch approvalStatusOf(state, candidate.request, logCancelled, now).State {
		case ApprovalStatusDenied:
			answer = fmt.Errorf("%w: approval %s", ErrApprovalDenied, approvalId)
		case ApprovalStatusCancelled:
			answer = fmt.Errorf("%w: approval %s", ErrApprovalCancelled, approvalId)
		}
		// only the newest decided request of each taint speaks for it
		if taintMatch && !decidedTaintMatch {
			decidedTaintMatch = true
			refusalTaintMatch, refusalTaintMatchId = answer, approvalId
		} else if !taintMatch && !decidedOther {
			decidedOther = true
			refusal, refusalId = answer, approvalId
		}
	}
	refused := func(answer error, approvalId Id) (Id, bool, error) {
		if personPresses(ctx, sidecarAction, tainted) && !self.inbox.answersPress(ctx, approvalId, passed) {
			return Id{}, false, nil
		}
		return Id{}, false, answer
	}
	switch {
	case 0 < len(approvedTaintMatch):
		return approvedTaintMatch[0], true, nil
	case refusalTaintMatch != nil:
		return refused(refusalTaintMatch, refusalTaintMatchId)
	case 0 < len(approved):
		return approved[0], true, nil
	case refusal != nil:
		return refused(refusal, refusalId)
	}
	return Id{}, false, nil
}

// Whether the use of action reserved under approvalId still answers it (owner decision 1461): one with no final outcome
// always, since only a retry completes it; one that did nothing for ApprovalNotDoneAnswerTimeout, but not where its effect
// may be asked for again at once (SidecarReaskedEffect); one that is done while what it did stands (SidecarEffectStanding)
// and nothing ended it (SidecarEndedEffect), and always where its effect has no such question. What is not known asks.
func (self *ApprovalGate) answersAgain(ctx context.Context, action *SidecarAction, approvalId Id, actionId [sha256.Size]byte,
	state *ApprovalLedgerState, now time.Time) bool {
	outcome := state.Outcome(actionId[:])
	if outcome == nil || !outcome.State.final() {
		return true
	}
	if approvalUseEnded(ctx, action.Effect, outcome) {
		return false
	}
	if outcome.State == ApprovalOutcomeNotDone {
		return now.Sub(time.UnixMilli(outcome.Millis)).Abs() < self.args.Settings.ApprovalNotDoneAnswerTimeout
	}
	effect, ok := action.Effect.(SidecarEffectStanding)
	if !ok {
		return true
	}
	effectKey := ApprovalEffectKey(approvalId, actionId)
	stands, err := effect.Stands(ctx, effectKey[:], bytes.Clone(outcome.EffectRef))
	if err != nil {
		self.log.Infof("[approval]whether the use of approval %s still stands is not known, so its action asks: %s", approvalId, err)
		return false
	}
	return stands
}

// Whether a use is done and what effect filed under it has ended since, or did nothing and may be asked for again, so
// the use speaks for no call made now.
func approvalUseEnded(ctx context.Context, effect SidecarEffect, outcome *ApprovalOutcome) bool {
	if again, ok := effect.(SidecarReaskedEffect); ok && outcome != nil && outcome.State == ApprovalOutcomeNotDone && again.AsksAgain() {
		return true
	}
	ended, ok := effect.(SidecarEndedEffect)
	return ok && outcome != nil && outcome.State == ApprovalOutcomeDone && ended.Ended(ctx, bytes.Clone(outcome.EffectRef), time.UnixMilli(outcome.Millis))
}

// Whether a request's action is exactly this one, not a template it falls inside.
func bytesEqualAction(requested *StoredCanonicalAction, action *StoredCanonicalAction) bool {
	return bytes.Equal(requested.Bytes, action.Bytes)
}

// What a host gives §16.6's gate beyond the sidecar's own ledger, run store, record and effect lookups.
type ApprovalGateSources struct {
	// P now: NewConfigApprovalStates over the ConfigClient's verified state and the compiled policy. Nil files no
	// request and keeps no decision, so every action is refused.
	States func() (ApprovalStates, error)
	// ACL-M4-02's standing grants, an exposure's standing rules too where it implements ApprovalStandingRules, as
	// AclEngine does; nil for none.
	Grants ApprovalStandingGrants
	// The approvals of requested grants in the network's log (AclGrantActivations), which a requester that reads no vault
	// takes; nil for none.
	Activations ApprovalActivations
	// MCP-M3-10's harness evidence; nil for none.
	Harness ApprovalHarnessEvidence
	// SAFE-M13-09's automatic decision (SafetyAutoApprover); nil files every taint-driven request for the person.
	Auto ApprovalAutoEvidence
}

// The requester's approval arguments over this sidecar's own state: its identity, its network's ledger and record and
// its run store, with states for P. ErrSidecarStoreLocked before enrollment and ErrSidecarNoIdentity before an
// identity.
func (self *Sidecar) ApprovalArgs(states func() (ApprovalStates, error)) (*ApprovalArgs, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	ledger, err := self.ApprovalLedger()
	if err != nil {
		return nil, err
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	return &ApprovalArgs{
		SidecarId: identity.SidecarId,
		Ledger:    ledger,
		Approvals: record.Approvals(),
		Runs:      self,
		States:    states,
		Clock:     self.settings.ClockOrReal(),
		Settings:  self.settings.Mcp,
		Spend:     DefaultSpendSettings(),
		Log:       self.log,

		SignCancel: self.signApprovalCancel,
	}, nil
}

// Builds §16.6's gate over this sidecar's ledger, record, run store and registered lookups, with sources for the rest,
// and installs it behind Authorize in place of whatever gate stood (InstallGate). Answers the gate and its removal. The
// host runs the gate's Reconcile once before it serves, and its inbox's Run for the poll.
func (self *Sidecar) InstallApprovalGate(sources *ApprovalGateSources) (*ApprovalGate, func(), error) {
	return self.installApprovalGate(sources, false)
}

// Installs the native gate only while the network has no gate. A host that already
// installed its own gate retains it and receives nil for both the gate and its removal.
func (self *Sidecar) InstallApprovalGateIfAbsent(sources *ApprovalGateSources) (*ApprovalGate, func(), error) {
	return self.installApprovalGate(sources, true)
}

// Told of each gate that a Sidecar installs, once it stands. They must return promptly. The owning files register them
// during package initialization.
var approvalGateListeners = []func(sidecar *Sidecar){}

// Wires the inbox and router to the gate, checking for a concurrent installation when the caller requires an empty slot.
func (self *Sidecar) installApprovalGate(sources *ApprovalGateSources, onlyIfAbsent bool) (*ApprovalGate, func(), error) {
	if onlyIfAbsent {
		self.gates.stateLock.Lock()
		installed := self.gates.gate != nil
		self.gates.stateLock.Unlock()
		if installed {
			return nil, nil, nil
		}
	}
	gate, err := self.newApprovalGate(sources)
	if err != nil {
		return nil, nil, err
	}
	gate.cloudCreateLookup = self.cloudCreateLookup
	remove := self.installGate(gate, onlyIfAbsent)
	if remove == nil {
		return nil, nil, nil
	}
	for _, listener := range approvalGateListeners {
		listener(self)
	}
	return gate, remove, nil
}

// Constructs the same gate for a host installation and the native SDK's private single-action route.
// Construction alone grants no caller access and never changes the host's gate.
func (self *Sidecar) newApprovalGate(sources *ApprovalGateSources) (*ApprovalGate, error) {
	if sources == nil {
		sources = &ApprovalGateSources{}
	}
	args, err := self.ApprovalArgs(sources.States)
	if err != nil {
		return nil, err
	}
	args.Activations = sources.Activations
	args.Deliveries = self.approvalDeliveries()
	inbox, err := NewApprovalInbox(args)
	if err != nil {
		return nil, err
	}
	router, err := NewApprovalRouter(args, inbox)
	if err != nil {
		return nil, err
	}
	gate, err := NewApprovalGate(args, inbox, router, &ApprovalGateArgs{
		Grants:  sources.Grants,
		Harness: sources.Harness,
		Auto:    sources.Auto,
		Lookups: self.effectLookup,
	})
	if err != nil {
		return nil, err
	}
	return gate, nil
}

// The installed §16.6 gate, or ErrApprovalNoState where another gate, or none, stands.
func (self *Sidecar) ApprovalGate() (*ApprovalGate, error) {
	gate, ok := self.gate().(*ApprovalGate)
	if !ok {
		return nil, fmt.Errorf("%w: no approval gate is installed", ErrApprovalNoState)
	}
	return gate, nil
}

// P as the installed gate's spend check reads it, for a check of a person's kept decision outside a spend
// (mail_approved.go). ErrApprovalNoState with no approval gate installed.
func (self *Sidecar) approvalSpendState() (SpendState, error) {
	gate, err := self.ApprovalGate()
	if err != nil {
		return nil, err
	}
	return gate.args.states()
}

// Whether the installed gate holds a use of exactly this action by the run and agent, whose outcome Authorize answers
// when the action comes again. False where no approval gate is installed or its ledger does not read.
func (self *Sidecar) approvalReserved(action *StoredCanonicalAction, runId *Id, agentId *Id) bool {
	gate, err := self.ApprovalGate()
	if err != nil || gate.inbox.ensureLoaded() != nil {
		return false
	}
	for _, candidate := range gate.inbox.candidates(action, nil, runId, agentId) {
		approvalId := candidate.request.ApprovalId()
		actionId := ApprovalActionId(approvalId, action.Bytes)
		if state, err := gate.args.Ledger.State(approvalId); err == nil && state.FindReserve(actionId[:]) != nil {
			return true
		}
	}
	return false
}

// Where one of this sidecar's approvals stands, the data behind ur://approval/{id} and RECORD-M3-09's approval_status:
// its log asked first for a decision while it waits, so the answer is the newest the log holds. ErrApprovalUnknown for
// a request this sidecar never filed, ErrApprovalNoState with no approval gate installed.
func (self *Sidecar) ApprovalStatus(ctx context.Context, approvalId Id) (*ApprovalStatus, error) {
	gate, err := self.ApprovalGate()
	if err != nil {
		return nil, err
	}
	return gate.inbox.freshStatus(ctx, approvalId)
}

// Status after a poll of the approval's log while the request waits; a failed poll leaves the ledger's answer.
func (self *ApprovalInbox) freshStatus(ctx context.Context, approvalId Id) (*ApprovalStatus, error) {
	if err := self.ensureLoaded(); err != nil {
		return nil, err
	}
	waiting, decided := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		indexed, ok := self.approvalIdRequests[approvalId]
		if !ok || self.logCancelledApprovalIds[approvalId] {
			return false, false
		}
		return !indexed.decided || indexed.lacking, indexed.decided
	}()
	if waiting {
		var err error
		if decided {
			err = self.pollDecided(ctx, approvalId, self.args.Clock.Now())
		} else {
			err = self.pollOne(ctx, approvalId)
		}
		if err != nil && ctx.Err() != nil {
			return nil, err
		}
	}
	return self.Status(approvalId)
}

// Only the local scheduler installs this marker. Its only effect at the
// ordinary gate is to prohibit a general grant or an automated decision.
type approvalScheduleContextKey struct{}

// The current launch and its durable run file both carry the restriction.
// A resumed call may have a new context. It still waits for a person.
func (self *ApprovalGate) scheduled(ctx context.Context, action *SidecarAction) bool {
	if ctx.Value(approvalScheduleContextKey{}) != nil {
		return true
	}
	if action == nil || action.RunId == nil {
		return false
	}
	view, ok := self.args.Runs.(interface{ RunScheduled(Id) bool })
	return ok && view.RunScheduled(*action.RunId)
}

// Native launch continuation may only narrow the spender to the one
// privately filed request for this invocation (QD-2120).
type approvalToolLaunch interface {
	withLaunchReview(context.Context, *ApprovalGate, *SidecarAction, *StoredCanonicalAction, bool, func(Id) error) error
}
