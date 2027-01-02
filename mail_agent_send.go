//go:build !ios_extension

// An agent's complete mail and the session choice on it (third pass §18).
// The device keeps drafts. The approval ledger alone holds a person's
// decision. Restarting a run or losing the ledger never grants a send.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// One presentation of a draft. All fields are fixed before the gate sees it.
type mailAgentSend struct {
	draft     *MailDraft
	digest    [sha256.Size]byte
	session   Id
	sessionOf func(Id) (Id, error)
	offer     bool
	// The card says that a yes approves the mail's recipients outside the network from now on.
	keeps    bool
	contents [][]byte
}

// Match a pending card of this session, including one requested through
// the other transport. A resumed or forked top-level run gets its own id.
func (self *mailAgentSend) AsksSame(runId Id, action *protocol.CanonicalAction) bool {
	if runId == (Id{}) || !agentMailAction(action) {
		return false
	}
	if self.sessionOf == nil {
		return runId == self.session
	}
	session, err := self.sessionOf(runId)
	return err == nil && session == self.session
}

// The digest binds the separate address lists, exact text, thread, sender,
// attachment ids, names, lengths, types and content digests. The local
// time at which a device saved its copy has no bearing on delivery.
func agentMailDigest(draft *MailDraft) ([sha256.Size]byte, error) {
	copyDraft := *draft
	copyDraft.UpdatedMillis = 0
	data, err := json.Marshal(&copyDraft)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(data), nil
}

// A card must fit in full. No omitted recipients, clipped text or
// unnamed attachments can be approved by a press on this card.
func (self *mailAgentSend) action(args *MailSendArgs, plan *mailSendPlan, settings *MailSendSettings) (*StoredCanonicalAction, error) {
	var preview strings.Builder
	if self.offer {
		preview.WriteString(agentMailSessionHeading)
	} else {
		preview.WriteString(agentMailOnceHeading)
		if self.keeps {
			preview.WriteString(agentMailKeepsLine)
		}
	}
	fmt.Fprintf(&preview, "From: %s\nTo: %s\nCc: %s\nBcc: %s\nSubject: %s\n", plan.fromAddress,
		strings.Join(args.To, ", "), strings.Join(args.Cc, ", "), strings.Join(args.Bcc, ", "), args.Subject)
	if args.InReplyTo != "" {
		fmt.Fprintf(&preview, "Reply to: %s\n", args.InReplyTo)
	}
	for _, file := range args.Files {
		fmt.Fprintf(&preview, "File: %s (%d bytes)\n", file.Name, file.ByteCount)
	}
	preview.WriteByte('\n')
	if min(settings.PreviewMaxByteCount, DefaultCanonicalActionSettings().PreviewMaxByteCount)-preview.Len() < len(args.Text) {
		return nil, fmt.Errorf("%w: the whole message must fit on the card. Attach longer text as a file", ErrMailSendInvalid)
	}
	preview.WriteString(args.Text)
	return NewCanonicalAction(&protocol.CanonicalAction{
		Version: canonicalActionVersionAgentMail, Kind: uint32(SidecarActionMail),
		Recipients: slices.Clone(plan.recipients), Alias: plan.fromAddress,
		BodySha256: self.digest[:], Preview: preview.String(),
	})
}

// Check the immutable snapshot against the person's copy. Never
// recreate a removed draft to spend a decision made before its removal.
func (self *mailAgentSend) check(ctx context.Context, client *MailClient, create bool) error {
	name := mailDraftName(self.draft.Id)
	release, err := client.lockSendUse(ctx, name)
	if err != nil {
		return err
	}
	defer release()
	return self.checkHeld(ctx, client, create)
}

// Read or create one draft while other saves and removals wait their turn.
func (self *mailAgentSend) checkHeld(ctx context.Context, client *MailClient, create bool) error {
	held, err := client.readDraft(mailDraftName(self.draft.Id))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		if create {
			if len(self.contents) == 0 {
				return client.keepDraft(ctx, self.draft)
			}
			complete := false
			defer func() {
				if !complete {
					if err := client.removeDraft(self.draft.Id); err != nil {
						client.log.Warningf("[mail]could not discard incomplete files")
					}
				}
			}()
			for i, data := range self.contents {
				expected := self.draft.Files[i]
				stored, err := client.attachDraftFile(ctx, self.draft.Id, expected.Id, expected.Name, bytes.NewReader(data))
				if err != nil {
					return err
				}
				if !stored.equal(expected) {
					return ErrMailDraftFileAbsent
				}
			}
			if err := client.keepDraft(ctx, self.draft); err != nil {
				return err
			}
			complete = true
			return nil
		}
		return fmt.Errorf("%w: the draft was removed", ErrMailSendInvalid)
	}
	if err != nil {
		return err
	}
	member, err := client.draftMember()
	if err != nil {
		return err
	}
	digest, err := agentMailDigest(held.Draft)
	if err != nil || digest != self.digest || held.MemberId != member {
		return fmt.Errorf("%w: the draft changed after it was shown", ErrMailSendInvalid)
	}
	return nil
}

// A successful send removes just the copy shown on its card. A
// concurrent save, an interruption or a refusal leaves the draft alone.
func (self *mailAgentSend) done(ctx context.Context, client *MailClient) {
	release, err := client.lockSendUse(ctx, mailDraftName(self.draft.Id))
	if err != nil {
		return
	}
	defer release()
	if self.checkHeld(ctx, client, false) == nil {
		if err := client.removeDraft(self.draft.Id); err != nil {
			client.log.Warningf("[mail]could not remove the sent agent draft")
		}
	}
}

// Consult the same requester ledger for the shell and mcp. Only a clean
// connected run addressing members or already approved recipients may
// carry the first decision forward. The agent never chooses that scope.
// records says that a yes to this send writes its recipients' records, as a
// send through another device doesn't, so that no card promises them there.
func (self *MailClient) prepareAgentMail(ctx context.Context, plan *mailSendPlan, args *MailSendArgs, records bool) (bool, error) {
	binding := plan.binding
	runId := Id{}
	if args.Action.RunId != nil {
		runId = *args.Action.RunId
	}
	if binding == nil || runId == (Id{}) && !args.agentAsksEach || args.Uses > 1 {
		return false, ErrMailSendInvalid
	}
	draft := &MailDraft{Id: args.DraftId, From: args.From, Category: args.Category,
		To: args.To, Cc: args.Cc, Bcc: args.Bcc, Subject: args.Subject, Text: args.Text,
		InReplyTo: args.InReplyTo, References: args.References, ReplySubject: args.ReplySubject, Files: args.Files}
	if draft.Id == (Id{}) {
		digest, err := agentMailDigest(draft)
		if err != nil {
			return false, err
		}
		identity := sha256.Sum256(append(runId.Bytes(), digest[:]...))
		copy(draft.Id[:], identity[:])
	}
	digest, err := agentMailDigest(draft)
	if err != nil {
		return false, err
	}
	mail := &mailAgentSend{draft: draft, digest: digest, session: runId}
	if runId != (Id{}) && binding.agentMailSession != nil {
		session, err := binding.agentMailSession(runId)
		if err != nil || session == (Id{}) {
			return false, ErrSidecarGateDenied
		}
		mail.session, mail.sessionOf = session, binding.agentMailSession
	}
	outside := plan.outsideRecipients()
	approved := len(outside) == 0 || self.ApprovedRecipients().ApprovedAll(ctx, plan.fromAddress, outside)
	mail.keeps = records && !approved
	previous := false
	ask := true
	if binding.agentMailInbox != nil {
		inbox, err := binding.agentMailInbox()
		if err != nil || inbox == nil || inbox.ensureLoaded() != nil {
			return false, ErrSidecarGateDenied
		}
		mail.offer = args.ConnectedHarness && !args.agentAsksEach && binding.RunTainted != nil &&
			!binding.RunTainted(runId) && !binding.RunTainted(mail.session) &&
			ctx.Value(approvalScheduleContextKey{}) == nil &&
			approved && (len(outside) == 0 || !self.sendTakenBack(ctx, plan, args))
		// A retry of this very action must recover the original spend,
		// denial or pending request, even after a later decision.
		for _, request := range inbox.requestsOf(SidecarActionMail) {
			action := request.Action.Action
			if recordIdOf(request.Request.GetRunId()) == runId && agentMailAction(action) && bytes.Equal(action.GetBodySha256(), digest[:]) {
				previous = true
				if !agentMailSessionOffered(action) {
					mail.offer, mail.keeps = false, agentMailKeepsRecipients(action)
				}
				break
			}
		}
		if mail.offer && !previous {
			if given, _ := inbox.sessionYes(SidecarActionMail, mail); given {
				ask = false
			}
		}
	}
	args.agentSend = mail
	if _, err := mail.action(args, plan, self.sendSettings()); err != nil {
		return false, err
	}
	if !previous {
		mail.contents = args.agentFiles
		if err := mail.check(ctx, self, true); err != nil {
			return false, err
		}
		mail.contents = nil
	}
	args.agentFiles = nil
	return ask, nil
}

// Check the standing decision and the recipient and run constraints
// once more, immediately before using the session's permission.
func (self *mailAgentSend) stands(ctx context.Context, client *MailClient, plan *mailSendPlan, args *MailSendArgs) bool {
	binding := plan.binding
	if !self.offer || binding == nil || binding.RunTainted == nil || binding.agentMailInbox == nil || args.Action.RunId == nil ||
		binding.RunTainted(*args.Action.RunId) || binding.RunTainted(self.session) || ctx.Err() != nil {
		return false
	}
	if outside := plan.outsideRecipients(); len(outside) > 0 && (!client.ApprovedRecipients().ApprovedAll(ctx, plan.fromAddress, outside) || client.sendTakenBack(ctx, plan, args)) {
		return false
	}
	inbox, err := binding.agentMailInbox()
	if err != nil || inbox == nil || inbox.ensureLoaded() != nil {
		return false
	}
	given, _ := inbox.sessionYes(SidecarActionMail, self)
	return given
}

// The shell submits the bytes each time. Derive the same file and draft
// references from that exact submission, without accepting either from it.
func (self *MailSendArgs) includeMailFiles(names []string, files [][]byte) error {
	if len(names) != len(files) || len(self.Files) != 0 || self.DraftId != (Id{}) {
		return ErrMailSendInvalid
	}
	for i, data := range files {
		kind := mailDraftFileType(names[i], data[:min(len(data), mailFileHeadByteCount)])
		digest := sha256.Sum256(data)
		id := sha256.Sum256(fmt.Appendf(nil, "attachment %d %x", i, digest))
		self.Files = append(self.Files, &MailDraftFile{
			Id: Id(id[:16]), Name: mailFileNameOf(names[i], kind), Type: kind, ByteCount: int64(len(data)), Sha256: digest[:],
		})
	}
	body, err := json.Marshal(&MailDraft{From: self.From, To: self.To, Cc: self.Cc, Bcc: self.Bcc, Subject: self.Subject, Text: self.Text, Files: self.Files})
	if err != nil {
		return err
	}
	run := Id{}
	if self.Action.RunId != nil {
		run = *self.Action.RunId
	}
	id := sha256.Sum256(append(run.Bytes(), body...))
	copy(self.DraftId[:], id[:])
	self.agentFiles = files
	return nil
}
