//go:build !js && !android && !sidecar_http && !ios_extension && (!ios || macos) && (!sdk_mobile_bind || macos || (darwin && !ios))

// Approving one request of this computer's own with the computer's own unlock (§16.6; owner decisions 1151, 1269), by
// whatever holds the network's keys: ur daemon, which judges its caller first (approvals_unlock_daemon.go), or a Mac app,
// which runs its Sidecar in its own process with no daemon and no socket (Sidecar.ApproveWithUnlock).
//
//	who       in an app its own page alone. Nothing an agent runs in the same process reaches it: no tool, no method of a
//	          program and no hook calls it, and a call that a program made as itself is refused. No other program can,
//	          since the app listens nowhere
//	what      one waiting request, by its id and the review of what was shown. It is read again from this device's own
//	          log (ApprovalApprover.UnlockAsk), and where the review is another one no prompt appears. The prompt's words
//	          are made here: what is done and to what, which agent asks, and the code the app shows
//	then      once the person unlocked, it is all read and compared once more, and signed over the stored bytes
//	          (ApproveUnlocked). One unlock is one approval of one request: nothing is kept that a later call could use
//	a key     a request whose yes lasts, or one act where the network's policy takes no unlock, and a key held here
//	          approves it (record_approval_key.go; owner decisions 1272, 1277, 1288):
//	          in the same call the key is asked for right after the unlock, and never without it (ApproveKeyed). A key
//	          whose own prompt shows the words is asked alone. Both are prompts of the one desk
//	an end    a page that closes, a lock, a sign-out and the Sidecar's end take the prompt back
//	limits    the process's one desk (person_unlock.go)

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How long the prompt waits for the agent's name, which it does without where the name does not come.
const approvalsUnlockNameTimeout = 2 * time.Second

// An approver side as an unlock uses it: *ApprovalApprover is one, and a test stands a fake in.
type DaemonApprovalsUnlockClient interface {
	UnlockAsk(ctx context.Context, approvalId Id, filesShown []string) (*ApprovalUnlockAsk, error)
	ApproveUnlocked(ctx context.Context, asked *ApprovalUnlockAsk, selected []uint32) error
	ApproveKeyed(ctx context.Context, asked *ApprovalUnlockAsk, selected []uint32, check SidecarPresenceCheck) error
}

var _ DaemonApprovalsUnlockClient = (*ApprovalApprover)(nil)

// Asks the person at this computer for its unlock and approves the one request that params name with it: what
// approvals.unlock is on ur daemon, for an app that runs this Sidecar in its own process. desk is the app's one desk, nil
// for a computer that has no unlock. The Sidecar is the network's, so params name none. ctx ends the prompt, so it is one
// that ends with the page. The reply says why nothing was approved; an error is a failure, or params that are none.
func (self *Sidecar) ApproveWithUnlock(ctx context.Context, desk *PersonUnlockDesk, params *DaemonApprovalsUnlockParams) (*DaemonApprovalsUnlockReply, error) {
	return self.ApproveWithUnlockAndKey(ctx, desk, nil, params)
}

// ApproveWithUnlock, for an app whose computer may hold a presence key of its person's too, in presence, nil for none. What
// the list gives channel presence it approves with that key. The list is ApprovalApprover.WithPresence(presence)'s.
func (self *Sidecar) ApproveWithUnlockAndKey(ctx context.Context, desk *PersonUnlockDesk, presence PresenceProvider, params *DaemonApprovalsUnlockParams) (*DaemonApprovalsUnlockReply, error) {
	if SidecarProgramCalls(ctx) {
		return nil, ErrApprovalsUnlockPersonOnly
	}
	if params == nil || params.Network != "" || params.ApprovalId == (Id{}) || params.Review == "" {
		return nil, ErrApprovalsUnlockInvalid
	}
	if desk == nil {
		return &DaemonApprovalsUnlockReply{Refused: PersonUnlockUnsupported}, nil
	}
	approver, err := self.ApprovalApprover()
	if err != nil {
		return nil, err
	}
	return self.approveWithUnlock(ctx, approver.ForHost(ApprovalHostAppRemote).WithPresence(presence), desk, presence, params)
}

// ApproveWithUnlockAndKey over approver, once its params and its caller are judged.
func (self *Sidecar) approveWithUnlock(ctx context.Context, approver DaemonApprovalsUnlockClient, desk *PersonUnlockDesk, presence PresenceProvider,
	params *DaemonApprovalsUnlockParams) (*DaemonApprovalsUnlockReply, error) {
	ctx, end := personUnlockWhileOpen(ctx, self, nil)
	defer end()
	defer func() {
		// a daemon's desk does so itself, an app's knows no Sidecar
		if desk.hasAsked() {
			self.keepUnlockAsked()
		}
	}()
	asking := &approvalsUnlockAsking{
		approver:  approver,
		desk:      desk,
		log:       self.log,
		agentName: func(ctx context.Context, agentId Id) string { return approvalsUnlockAgentName(ctx, self, agentId) },
		stands:    func() bool { return personUnlockStands(self) },
		key:       newApprovalsUnlockKey(self, presence),
	}
	return asking.approve(ctx, params)
}

// The key that a computer holds, as an asking uses it.
type approvalsUnlockKey struct {
	// one assertion over message, the key's own prompt showing words where it shows any
	assert func(ctx context.Context, message []byte, words string) (*bridge.WebAuthnEvidence, error)
	// whether that prompt shows words, so that it is the only one
	showsWords bool
}

// The key of sidecar's that presence holds, nil for a computer that has none.
func newApprovalsUnlockKey(sidecar *Sidecar, presence PresenceProvider) *approvalsUnlockKey {
	if presence == nil {
		return nil
	}
	_, showsWords := presence.(PresenceWordsProvider)
	return &approvalsUnlockKey{
		assert: func(ctx context.Context, message []byte, words string) (*bridge.WebAuthnEvidence, error) {
			return sidecar.assertHeldPresence(ctx, presence, message, words)
		},
		showsWords: showsWords,
	}
}

// A PersonUnlock that is a key's prompt, so that it stands at the desk as every other does.
type personUnlockFunc func(ctx context.Context, prompt *PersonUnlockPrompt) error

// Shows the prompt by calling the function.
func (self personUnlockFunc) Unlock(ctx context.Context, prompt *PersonUnlockPrompt) error {
	return self(ctx, prompt)
}

// One asking for one request, by a caller who has been judged.
type approvalsUnlockAsking struct {
	approver DaemonApprovalsUnlockClient
	desk     *PersonUnlockDesk
	log      Logger
	// the name of an agent, empty where none reads
	agentName func(ctx context.Context, agentId Id) string
	// whether what was asked for may still be done, once the person answered
	stands func() bool
	// nil for a computer that has none
	key *approvalsUnlockKey
}

// Asks and approves, or says why nothing was approved.
func (self *approvalsUnlockAsking) approve(ctx context.Context, params *DaemonApprovalsUnlockParams) (*DaemonApprovalsUnlockReply, error) {
	if err := self.unlocked(ctx, params); err != nil {
		reason, ok := approvalsUnlockReason(err)
		if !ok {
			return nil, err
		}
		return &DaemonApprovalsUnlockReply{Refused: reason}, nil
	}
	self.log.Infof("[approval]the person unlocked this computer to approve request %s", params.ApprovalId)
	return &DaemonApprovalsUnlockReply{Approved: true}, nil
}

// Reads the request, asks the person and approves it, or says why not.
func (self *approvalsUnlockAsking) unlocked(ctx context.Context, params *DaemonApprovalsUnlockParams) error {
	asked, err := self.approver.UnlockAsk(ctx, params.ApprovalId, params.FilesShown)
	if err != nil {
		return err
	}
	if asked.Review != params.Review {
		return ErrApprovalUnlockChanged
	}
	var selected []uint32
	if params.Selected != nil {
		// an empty list stays one, which is refused and never read as every event
		selected = append([]uint32{}, *params.Selected...)
	}
	if asked.Key && self.key == nil {
		return ErrApprovalsUnlockInvalid
	}
	prompt := self.prompt(ctx, asked)
	if !asked.Key || !self.key.showsWords {
		if err := self.desk.ask(ctx, prompt); err != nil {
			return err
		}
		if !self.stands() {
			// the prompt may have stood for minutes
			return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
		}
	}
	if asked.Key {
		err = self.approver.ApproveKeyed(ctx, asked, selected, self.keyCheck(ctx, prompt))
	} else {
		err = self.approver.ApproveUnlocked(ctx, asked, selected)
	}
	if err != nil {
		if ctx.Err() != nil {
			return &PersonUnlockRefusal{Reason: PersonUnlockEnded}
		}
		return err
	}
	return nil
}

// err as the page says it: a key that isn't here, though it was when the request was read, is no change of the request. An
// error that gives no reason stays, and is a prompt that failed.
func approvalsUnlockKeyRefused(err error) error {
	refused := func(reason PersonUnlockReason) error { return &PersonUnlockRefusal{Reason: reason, Err: err} }
	var refusal PresenceRefusal
	if errors.As(err, &refusal) {
		switch refusal.PresenceRefused() {
		case PresenceRefused:
			return refused(PersonUnlockDeclined)
		case PresenceLockedOut:
			return refused(PersonUnlockKeyLocked)
		case PresenceUnsupported:
			return refused(PersonUnlockNoKey)
		}
	}
	if errors.Is(err, ErrPresenceNoKey) || errors.Is(err, ErrPresenceUnavailable) {
		return refused(PersonUnlockNoKey)
	}
	return err
}

// The key's signature for prompt's request, asked for at the desk.
func (self *approvalsUnlockAsking) keyCheck(ctx context.Context, prompt *PersonUnlockPrompt) SidecarPresenceCheck {
	return func(message []byte) (*bridge.WebAuthnEvidence, error) {
		var evidence *bridge.WebAuthnEvidence
		if err := self.desk.askBy(ctx, prompt, personUnlockFunc(func(ctx context.Context, prompt *PersonUnlockPrompt) (err error) {
			evidence, err = self.key.assert(ctx, message, prompt.Words())
			return approvalsUnlockKeyRefused(err)
		})); err != nil {
			return nil, err
		}
		if !self.stands() {
			return nil, &PersonUnlockRefusal{Reason: PersonUnlockEnded}
		}
		return evidence, nil
	}
}

// What the person is asked to allow.
func (self *approvalsUnlockAsking) prompt(ctx context.Context, asked *ApprovalUnlockAsk) *PersonUnlockPrompt {
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockApprove, Act: asked.Act, Code: asked.Code}
	switch {
	case asked.MailDomain != "":
		prompt.Purpose = PersonUnlockMailReceive
	case asked.Lasts && !asked.Key && asked.Outside:
		prompt.Purpose = PersonUnlockApproveStartOutside
	case asked.Lasts && !asked.Key:
		// the unlock alone approves what lasts only where the person started it
		prompt.Purpose = PersonUnlockApproveStart
	case asked.Lasts && asked.Outside:
		prompt.Purpose = PersonUnlockApproveLastingOutside
	case asked.Lasts:
		prompt.Purpose = PersonUnlockApproveLasting
	case asked.Key && asked.Outside:
		prompt.Purpose = PersonUnlockApproveKeyOutside
	case asked.Key:
		prompt.Purpose = PersonUnlockApproveKey
	case asked.Outside:
		prompt.Purpose = PersonUnlockApproveOutside
	}
	if asked.AgentId != (Id{}) {
		nameCtx, cancel := context.WithTimeout(ctx, approvalsUnlockNameTimeout)
		prompt.Agent = self.agentName(nameCtx, asked.AgentId)
		cancel()
		if promptLine(prompt.Agent) == "" {
			prompt.Agent = hex.EncodeToString(asked.AgentId[:4])
		}
	}
	return prompt
}

// The name on the card of the member's agent agentId, empty where none reads.
func approvalsUnlockAgentName(ctx context.Context, sidecar *Sidecar, agentId Id) string {
	client, err := sidecar.AgentsClient()
	if err != nil {
		return ""
	}
	read, err := client.ReadAgents(ctx, &AgentsReadArgs{IncludeRetired: true})
	if err != nil {
		return ""
	}
	for _, agent := range read.Agents {
		if agent != nil && agent.Card != nil && agent.Card.AgentCardRead != nil && agent.Card.Card != nil && agent.Card.Card.AgentId == agentId {
			return string(agent.Card.Card.Name)
		}
	}
	return ""
}
