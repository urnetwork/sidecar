//go:build !sidecar_http && !ios_extension

// The receiver's half of remote mail (§15.4's paired mail; D-MAIL-22, D-MCP-41; question storage-plan-remote-mail-subject,
// QD-1567; STORAGE-814.md T60): POST /mail/v1/remote/<call>, mounted on the island this device holds with
// StorageRoutePairedMail and answered by its own mail component, never the keyless storage service.
//
//	peer     a bit-5 paired peer alone: the store's access already refuses every other class, and here a peer the
//	         Hello bound, not in process, that the judge finds among this island's paired peers under the key its
//	         admission names and not refused at once by an unpairing (Sidecar.IslandPairingPeerRefused), so an
//	         unpairing ends remote mail at once
//	judge    each call under the island's policy for that member's device: the member's-device view, for the mail
//	         service alone, never for evs, gkm or the log (QD-1567). A paired device is admitted under this device's
//	         member (storage_pair.go), so its calls read and write that member's mailbox, and each act passes the
//	         same mailcfg and send checks this device's own act would
//	place    a device whose store no longer holds the mail repos is no longer the receiver: every call answers
//	         not_receiver, and the paired device looks at its place again
//	acts     flags as the person's own Confirm call; alias_create and alias_delete under the effect key the paired
//	         device's gate reserved, their approval its own (the act gate, mail_remote.go); a send to members alone,
//	         untainted, through this device's own Send with no gate; each written into this island
//	sends    an outward send, an internet recipient or a tainted run's, carries the mail_send use's key the paired
//	         device's gate reserved, and runs as that device's act through this device's own Send or Reply under it,
//	         this device's gate asked nothing (owner decision 816's answer 25; STORAGE-814.md T77). Its route is
//	         mailRemoteSendModeFor's alone, from whether this device proves (provesSends) and stays on, and whether the
//	         paired one proves: receiver_outbox, send, queues an o/ entry this device signs; paired_proves, file_sent, keeps the
//	         sent copy and deposits the member part as any send does, files or/ queued under the key naming the send,
//	         and answers the message as it leaves for the paired desktop to prove, which then files each outcome
//	         (file_outcomes) and DSN (file_dsn) for that key alone, never an o/ entry's. A send whose route is no
//	         longer the one the call assumed answers send_mode, nothing kept. check_send and send_result are this
//	         device's CheckSend and SendResult
//	reply    mail_remote_wire.go's frame, a read's text as its body
//	wake     a successful call marks the device's view open for the paired wake (mail_remote_wake.go).
//	         Only mail filed before the call is covered.
//	apps     the apps' calls (D-SDK-41; STORAGE-814.md T63): the burners, made under the effect key the paired device's
//	         gate reserved (its approval its own, as an alias's is) and written into this island's mailcfg and this
//	         member's vault; the vault and its Used at, read and written only for a paired device that is itself a
//	         consented device of this device's member, the mailbox's owner (§8.5, §15.8), and the one-time codes,
//	         the vault's TOTP among them only for such a device and the mail codes alone otherwise; the groups and
//	         people, a group's member adds and removals, and its address's removal as an alias's is, alias_record and
//	         alias_delete each checking that the address still delivers to the group the paired device selected. A
//	         group's creation is no remote call (QD-1891; ErrMailRemoteGroupAddress on the paired device). The grant a
//	         member add files, and a removal's revocation, is this device's own statement by the yes the paired
//	         device's person gave there: by the client's poster where it has one, an app's, else by a confirmed act of
//	         this Sidecar, since a daemon's evs client files nothing by itself. Nobody is here to answer a presence
//	         check, so a statement the policy covers is refused
//
// Nothing here logs an address, a subject or the peer (I-13).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether peer may make call to this island's remote mail: nil, or the refusal.
type MailRemoteJudge func(ctx context.Context, peer *StoragePeer, call string) error

// The route's handler over this client, judge deciding each peer's call. A nil judge refuses every call. statements
// files what a paired device's act signs where the client's binding files nothing itself, nil for no such poster.
func (self *MailClient) remoteHandler(judge MailRemoteJudge, statements EvsFileStatementFunction) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeMailRemoteError(w, http.StatusMethodNotAllowed, mailRemoteCodeInvalid)
			return
		}
		call, found := strings.CutPrefix(request.URL.Path, MailRemoteRoutePrefix)
		if !found || !mailRemoteCallKnown(call) {
			writeMailRemoteError(w, http.StatusNotFound, mailRemoteCodeInvalid)
			return
		}
		ctx := request.Context()
		peer, ok := StoragePeerOf(ctx)
		if !ok || peer.InProcess || peer.Class != StoragePeerPaired || peer.SidecarId == (Id{}) || len(peer.IdentityPublicKey) == 0 {
			writeMailRemoteError(w, http.StatusForbidden, mailRemoteCodeRefused)
			return
		}
		if judge == nil || judge(ctx, peer, call) != nil {
			writeMailRemoteError(w, http.StatusForbidden, mailRemoteCodeRefused)
			return
		}
		holds, err := self.holdsMailRepos()
		if err != nil {
			status, code := mailRemoteServerErrorCode(err)
			writeMailRemoteError(w, status, code)
			return
		}
		if !holds {
			writeMailRemoteError(w, http.StatusConflict, mailRemoteCodeNotReceiver)
			return
		}
		settings := self.remoteSettings()
		body, err := io.ReadAll(io.LimitReader(request.Body, int64(settings.RequestMaxByteCount)+1))
		if err != nil || settings.RequestMaxByteCount < len(body) {
			writeMailRemoteError(w, http.StatusRequestEntityTooLarge, mailRemoteCodeInvalid)
			return
		}
		recordPoll := self.pairedMailWake().beginPoll(peer.SidecarId)
		payload, replyBody, err := self.serveRemote(ctx, call, body, statements)
		if err != nil {
			status, code := mailRemoteServerErrorCode(err)
			if code == mailRemoteCodeInvalid {
				// the paired device reads the code alone, so what was wrong with its call is told here
				self.log.Infof("[mail]a paired device's %s call was refused: %v", call, err)
			}
			writeMailRemoteRefusal(w, status, &mailRemoteError{Code: code, Part: errors.Is(err, errMailViewMonthPart)})
			return
		}
		recordPoll()
		if closer, ok := replyBody.(io.Closer); ok {
			// a proved send's message or a message's file, kept in a blob until it has gone
			defer closer.Close()
		}
		writeMailRemoteReply(w, payload, replyBody)
	})
}

// One call: the reply's JSON and its body, nil for none.
func (self *MailClient) serveRemote(ctx context.Context, call string, body []byte, statements EvsFileStatementFunction) ([]byte, io.Reader, error) {
	switch call {
	case MailRemoteCallList, MailRemoteCallListAddress:
		request := &mailRemoteListRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		var page *MailListPage
		var err error
		if call == MailRemoteCallList {
			if request.Address != "" {
				return nil, nil, ErrMailClientInvalid
			}
			page, err = self.List(ctx, request.args())
		} else {
			page, err = self.ListAddress(ctx, request.Address, request.args())
		}
		if err != nil {
			return nil, nil, err
		}
		wire, err := mailRemoteListPageOf(page)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(wire, nil)
	case MailRemoteCallListSelected:
		request := &mailRemoteListSelectedRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || request.Address != "" {
			return nil, nil, ErrMailClientInvalid
		}
		// this device's own ListSelected: its burners' chains and its member's All inboxes selection
		page, err := self.ListSelected(ctx, request.selection(), request.args())
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(page, nil)
	case MailRemoteCallSearch:
		request := &mailRemoteSearchRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		page, err := self.SearchMessages(ctx, request.args())
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(page, nil)
	case MailRemoteCallRead:
		request := &mailRemoteMessageRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		read, err := self.Read(ctx, &MailReadArgs{Month: request.Month, Id: request.Id})
		if err != nil {
			return nil, nil, err
		}
		wire, err := mailRemoteReadResultOf(read)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(wire, strings.NewReader(read.Text))
	case MailRemoteCallReadMessage:
		request := &mailRemoteMessageRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		read, err := self.ReadMessage(ctx, MailMessageRef{Month: request.Month, Id: request.Id})
		if err != nil {
			return nil, nil, err
		}
		text := read.Text
		read.Text = ""
		return mailRemoteServeJson(read, strings.NewReader(text))
	case MailRemoteCallReadSent:
		request := &mailRemoteMessageRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		message, err := self.ReadSent(ctx, MailMessageRef{Month: request.Month, Id: request.Id})
		if err != nil {
			return nil, nil, err
		}
		// its blocks as the body, since a long message passes what a reply's JSON holds
		sent, err := mailRemoteJson(message)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(struct{}{}, bytes.NewReader(sent))
	case MailRemoteCallReadSentPicture:
		request := &mailRemoteSentPictureRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		image, err := self.ReadSentPicture(ctx, MailMessageRef{Month: request.Month, Id: request.Id}, request.Picture)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(image, bytes.NewReader(image.Data))
	case MailRemoteCallLoadPictures:
		request := &mailRemoteMessageRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		load, err := self.LoadSentPictures(ctx, MailMessageRef{Month: request.Month, Id: request.Id})
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteLoadReply{Load: load}, nil)
	case MailRemoteCallReadLoadedPicture:
		request := &mailRemoteLoadedPictureRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		image, err := self.ReadLoadedPicture(ctx, MailMessageRef{Month: request.Month, Id: request.Id}, request.Load, request.Picture)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(image, bytes.NewReader(image.Data))
	case MailRemoteCallOpenFile:
		request := &mailRemoteFileRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		opened, err := self.OpenFile(ctx, MailMessageRef{Month: request.Month, Id: request.Id}, request.File)
		if err != nil {
			return nil, nil, err
		}
		payload, _, err := mailRemoteServeJson(opened, nil)
		if err != nil {
			opened.Close()
			return nil, nil, err
		}
		return payload, &mailRemoteBlobBody{reader: opened.Bytes.Reader(), blob: opened.Bytes}, nil
	case MailRemoteCallErased:
		request := &mailRemoteErasedRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || self.draftSettings().MaxCount < len(request.Refs) {
			return nil, nil, ErrMailClientInvalid
		}
		refs := []MailMessageRef{}
		for _, ref := range request.Refs {
			if ref == nil {
				return nil, nil, ErrMailClientInvalid
			}
			refs = append(refs, MailMessageRef{Month: ref.Month, Id: ref.Id})
		}
		erased, err := self.MessagesErased(ctx, refs)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteErasedReply{Erased: erased}, nil)
	case MailRemoteCallFind:
		args := &MailFindArgs{}
		if err := mailRemoteUnjsonRequest(body, args); err != nil || !self.findSettings().argsValid(args) {
			return nil, nil, ErrMailClientInvalid
		}
		// this device's own engine and its member's mail, whatever is asked: it passes no search on
		result, err := self.findHere(ctx, args)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(result, nil)
	case MailRemoteCallAttachment:
		request := &mailRemoteAttachmentRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		// decoded whole before the reply starts, so a message that fails mid-read is a refusal and not a short file
		var part *MailAttachmentPart
		content, err := writeBlob(self.store, self.newBlobBudget(), func(writer *BlobWriter) (err error) {
			part, err = self.writeAttachment(ctx, &MailAttachmentArgs{Month: request.Month, Id: request.Id, Index: request.Index}, writer)
			return
		})
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(part, &mailRemoteBlobBody{reader: NewBlobReader(content), blob: content})
	case MailRemoteCallUnread:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		unread, err := self.Unread(ctx)
		if err != nil {
			return nil, nil, err
		}
		// Only the paired reader can determine whether its own read fell back to cache.
		unread.Fresh = nil
		return mailRemoteServeJson(unread, nil)
	case MailRemoteCallFlags:
		request := &mailRemoteFlagsRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		refs := []MailMessageRef{}
		for _, ref := range request.Refs {
			if ref == nil {
				return nil, nil, ErrMailClientInvalid
			}
			refs = append(refs, MailMessageRef{Month: ref.Month, Id: ref.Id})
		}
		result, err := self.SetMessageFlags(ctx, refs, request.Flags)
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(result, nil)
	case MailRemoteCallAliases:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		lookups, err := self.Aliases(ctx)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(lookups, nil)
	case MailRemoteCallAliasCreate:
		request := &mailRemoteAliasCreateRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || !self.remoteEffectKeyValid(request.EffectKey) {
			return nil, nil, ErrMailClientInvalid
		}
		act := &mailRemoteAct{kind: SidecarActionAliasCreate, effectKey: request.EffectKey}
		lookup, err := self.CreateAlias(withMailRemoteAct(ctx, act), &MailAliasCreateArgs{LocalPart: request.LocalPart, Group: request.Group, Agent: request.Agent})
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteAliasResult{Lookup: lookup, EffectRef: act.effectRef()}, nil)
	case MailRemoteCallAliasRecord:
		request := &mailRemoteAliasRecordRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || request.LocalPart == "" || !mailRemoteExpectedGroupValid(request.ExpectedGroupRepoId) {
			return nil, nil, ErrMailClientInvalid
		}
		config, err := self.syncedConfig(ctx)
		if err != nil {
			return nil, nil, err
		}
		record, err := config.remoteAliasRecord(ctx, request.LocalPart, request.ExpectedGroupRepoId)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(record, nil)
	case MailRemoteCallAliasDelete:
		request := &mailRemoteAliasDeleteRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || !self.remoteEffectKeyValid(request.EffectKey) || !request.Record.complete() ||
			!mailRemoteExpectedGroupValid(request.ExpectedGroupRepoId) {
			return nil, nil, ErrMailClientInvalid
		}
		// the act gate removes only the record the paired device's gate approved (mailRemoteActGate), and a group's
		// address only while it still delivers to the group the paired device selected
		ctx := withMailRemoteAliasRecord(ctx, request.Record)
		act := &mailRemoteAct{kind: SidecarActionAliasDelete, effectKey: request.EffectKey}
		var err error
		if request.ExpectedGroupRepoId != nil {
			err = self.DeleteGroupAddress(withMailRemoteAct(ctx, act), request.LocalPart, *request.ExpectedGroupRepoId, MailConfigActionArgs{})
		} else {
			err = self.DeleteAlias(withMailRemoteAct(ctx, act), request.LocalPart, MailConfigActionArgs{})
		}
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteAliasResult{EffectRef: act.effectRef()}, nil)
	case MailRemoteCallSend:
		request := &mailRemoteSendRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		sent, err := self.serveRemoteSend(ctx, request, nil)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteSendResult{SendId: sent.SendId, Recipients: sent.Recipients, SentCopy: sent.SentCopy, EffectKey: sent.EffectKey}, nil)
	case MailRemoteCallStatus:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		status, err := self.Status(ctx)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(status, nil)
	case MailRemoteCallCoverage:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		coverage, err := self.ReceiverCoverage(ctx)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteCoverageResult{Coverage: coverage}, nil)
	case MailRemoteCallChanges:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		return mailRemoteServeJson(&mailRemoteChangesResult{Revision: self.remoteRevision()}, nil)
	case MailRemoteCallKept:
		request := &mailRemoteKeptRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || self.remoteSettings().CacheEntryMaxCount < len(request.Messages) {
			return nil, nil, ErrMailClientInvalid
		}
		result, err := self.remoteKept(ctx, request.Messages)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(result, nil)
	case MailRemoteCallLookup:
		request := &mailRemoteLookupRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || !self.remoteEffectKeyValid(request.EffectKey) {
			return nil, nil, ErrMailClientInvalid
		}
		if request.Kind == SidecarActionMail {
			// a send's use: the member's outbox and or/ under the key, else this device's checkpoint of the act
			outcome, err := self.outboxLookup(ctx, request.Canonical, request.EffectKey)
			if err != nil {
				return nil, nil, err
			}
			return mailRemoteServeJson(&mailRemoteLookupResult{Found: true, State: outcome.State, EffectRef: outcome.EffectRef}, nil)
		}
		if request.Kind != SidecarActionAliasCreate {
			// besides a creation, a removal is the one remote alias act: its action names the record's repo, path and
			// head as alias_record read them, which this mailcfg's lookup reads (MailConfig.Lookup)
			if request.Kind != SidecarActionAliasDelete {
				return nil, nil, ErrMailRemoteRefused
			}
		}
		config, err := self.syncedConfig(ctx)
		if err != nil {
			return nil, nil, err
		}
		outcome, err := config.Lookup(ctx, request.Canonical, request.EffectKey)
		if err != nil {
			return nil, nil, err
		}
		result := &mailRemoteLookupResult{}
		if outcome != nil {
			result.Found, result.State, result.EffectRef = true, outcome.State, outcome.EffectRef
		}
		return mailRemoteServeJson(result, nil)
	}
	if mailRemoteAppCallKnown(call) {
		return self.serveRemoteApp(ctx, call, body, statements)
	}
	if mailRemoteSendCallKnown(call) {
		return self.serveRemoteSendCall(ctx, call, body)
	}
	return nil, nil, ErrMailClientInvalid
}

// The code the receiver answers err with: the burners' and the search's refusals, which mail_remote_wire.go's legs do not all build,
// then mailRemoteErrorCode's.
func mailRemoteServerErrorCode(err error) (int, string) {
	switch {
	case errors.Is(err, ErrMailBurnerLimit):
		return http.StatusTooManyRequests, mailRemoteCodeBurnerLimit
	case errors.Is(err, ErrMailBurnerInvalid), errors.Is(err, ErrSearchQueryTooLong):
		return http.StatusBadRequest, mailRemoteCodeInvalid
	case errors.Is(err, ErrMailSearchUnavailable), errors.Is(err, ErrSidecarSearchUnavailable):
		return http.StatusServiceUnavailable, mailRemoteCodeUnavailable
	}
	return mailRemoteErrorCode(err)
}

// One of the apps' calls (the file header's apps row): the reply's JSON, with no body.
func (self *MailClient) serveRemoteApp(ctx context.Context, call string, body []byte, statements EvsFileStatementFunction) ([]byte, io.Reader, error) {
	switch call {
	case MailRemoteCallBurners:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		burners, err := self.Burners(ctx)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(burners, nil)
	case MailRemoteCallBurnerCreate:
		request := &mailRemoteBurnerCreateRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || !self.remoteEffectKeyValid(request.EffectKey) {
			return nil, nil, ErrMailClientInvalid
		}
		act := &mailRemoteAct{kind: SidecarActionAliasCreate, effectKey: request.EffectKey}
		created, err := self.CreateBurner(withMailRemoteAct(ctx, act), &MailBurnerCreateArgs{Site: request.Site})
		self.noteRemoteServed()
		reply := &mailRemoteBurnerCreated{EffectRef: act.effectRef()}
		switch {
		case err == nil:
		case created != nil && errors.Is(err, ErrMailBurnerNoVaultEntry):
			reply.NoVaultEntry = true
		case errors.Is(err, ErrMailConfigBurned) && 0 < len(reply.EffectRef):
			// the use's burner, made and burned since: the use ran, and its answer says so
			reply.Burned = true
			return mailRemoteServeJson(reply, nil)
		default:
			return nil, nil, err
		}
		reply.Address, reply.Label, reply.EntryId = created.Address, created.Label, created.EntryId
		reply.CoverageCopy, reply.Info = created.CoverageCopy, created.Info
		return mailRemoteServeJson(reply, nil)
	case MailRemoteCallBurn, MailRemoteCallBurnerPause:
		request := &mailRemoteBurnerRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || (call == MailRemoteCallBurn && request.Paused) {
			return nil, nil, ErrMailClientInvalid
		}
		var err error
		if call == MailRemoteCallBurn {
			err = self.Burn(ctx, request.Burner)
		} else {
			err = self.PauseBurner(ctx, request.Burner, request.Paused)
		}
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(struct{}{}, nil)
	case MailRemoteCallForward, MailRemoteCallForwardPut:
		answer, err := self.serveRemoteForward(ctx, call, body)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(answer, nil)
	case MailRemoteCallBurnerRotate:
		request := &mailRemoteBurnerRotateRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		rotated, err := self.serveRemoteRotate(ctx, request)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(rotated, nil)
	case MailRemoteCallStoreCandidate:
		request := &mailStoreCandidateRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		answer, err := self.serveStoreCandidate(ctx, request)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(answer, nil)
	case MailRemoteCallFillLogins, MailRemoteCallFillCredential:
		if err := self.remotePeerConsented(ctx); err != nil {
			return nil, nil, err
		}
		vault, err := self.Vault()
		if err != nil {
			return nil, nil, err
		}
		if call == MailRemoteCallFillLogins {
			query := &MailFillQuery{}
			if err := mailRemoteUnjsonRequest(body, query); err != nil {
				return nil, nil, ErrMailClientInvalid
			}
			answer, err := vault.fillLogins(ctx, query)
			if err != nil {
				return nil, nil, err
			}
			return mailRemoteServeJson(answer, nil)
		}
		selected := &MailFillSelection{}
		if err := mailRemoteUnjsonRequest(body, selected); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		answer, err := vault.fillCredential(ctx, selected)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(answer, nil)
	case MailRemoteCallVaultEntries:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		if err := self.remotePeerConsented(ctx); err != nil {
			return nil, nil, err
		}
		entries, err := self.VaultEntries(ctx)
		if err != nil {
			return nil, nil, err
		}
		wire, err := mailRemoteVaultEntriesOf(entries)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(wire, nil)
	case MailRemoteCallVaultEntry, MailRemoteCallUsedAt, MailRemoteCallVaultDelete:
		request := &mailRemoteVaultEntryRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || request.EntryId == (Id{}) {
			return nil, nil, ErrMailClientInvalid
		}
		if err := self.remotePeerConsented(ctx); err != nil {
			return nil, nil, err
		}
		switch call {
		case MailRemoteCallVaultEntry:
			entry, err := self.VaultEntry(ctx, request.EntryId)
			if err != nil {
				return nil, nil, err
			}
			wire, err := mailRemoteVaultEntryOf(entry)
			if err != nil {
				return nil, nil, err
			}
			return mailRemoteServeJson(wire, nil)
		case MailRemoteCallUsedAt:
			usedAt, err := self.UsedAt(ctx, request.EntryId)
			if err != nil {
				return nil, nil, err
			}
			wire, err := mailRemoteUsedAtOf(usedAt)
			if err != nil {
				return nil, nil, err
			}
			return mailRemoteServeJson(wire, nil)
		}
		err := self.DeleteVaultEntry(ctx, request.EntryId)
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(struct{}{}, nil)
	case MailRemoteCallLoginEnd:
		request := &mailRemoteLoginEndRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		if err := self.remotePeerConsented(ctx); err != nil {
			return nil, nil, err
		}
		answer, err := self.serveLoginEnd(ctx, request)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(answer, nil)
	case MailRemoteCallUnchecked:
		request := &mailRemoteUncheckedRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		if err := self.remotePeerConsented(ctx); err != nil {
			return nil, nil, err
		}
		answer, err := self.serveUnchecked(ctx, request)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(answer, nil)
	case MailRemoteCallVaultPut, MailRemoteCallVaultUpdate:
		var entry *protocol.VaultEntry
		var err error
		if call == MailRemoteCallVaultPut {
			request := &mailRemoteVaultEntry{}
			if err := mailRemoteUnjsonRequest(body, request); err != nil {
				return nil, nil, ErrMailClientInvalid
			}
			put, parseErr := request.entry()
			if parseErr != nil {
				return nil, nil, ErrMailClientInvalid
			}
			if err := self.remotePeerConsented(ctx); err != nil {
				return nil, nil, err
			}
			entry, err = self.PutVaultEntry(ctx, put)
		} else {
			request := &mailRemoteVaultUpdateRequest{}
			if err := mailRemoteUnjsonRequest(body, request); err != nil {
				return nil, nil, ErrMailClientInvalid
			}
			update, parseErr := request.update()
			if parseErr != nil {
				return nil, nil, parseErr
			}
			if err := self.remotePeerConsented(ctx); err != nil {
				return nil, nil, err
			}
			entry, err = self.UpdateVaultEntry(ctx, update)
		}
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		wire, err := mailRemoteVaultEntryOf(entry)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(wire, nil)
	case MailRemoteCallOneTimeCodes:
		request := &mailRemoteCodesRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		consented := self.remotePeerConsented(ctx)
		if consented != nil && !errors.Is(consented, ErrMailVaultNotConsented) {
			return nil, nil, consented
		}
		codes, err := self.oneTimeCodes(ctx, time.UnixMilli(request.SinceMillis), consented == nil && !request.MailedOnly)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(codes, nil)
	case MailRemoteCallGroups:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		groups, err := self.Groups(ctx)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(groups, nil)
	case MailRemoteCallPeople:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		people, err := self.People(ctx)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(people, nil)
	case MailRemoteCallGroupMemberAdd, MailRemoteCallGroupMemberRemove:
		request := &mailRemoteGroupMemberRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || request.Group == "" || request.MemberId == (Id{}) {
			return nil, nil, ErrMailClientInvalid
		}
		binding, _, err := self.bound()
		if err != nil {
			return nil, nil, err
		}
		if binding.FileStatement != nil {
			// an app's own poster, which can ask its person for the presence check
			statements = nil
		}
		if call == MailRemoteCallGroupMemberAdd {
			err = self.addGroupMember(ctx, request.Group, request.ExpectedRepoId, request.MemberId, statements)
		} else {
			err = self.removeGroupMember(ctx, request.Group, request.ExpectedRepoId, request.MemberId, statements)
		}
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(struct{}{}, nil)
	}
	return nil, nil, ErrMailClientInvalid
}

// Whether the paired device a call came from is a consented device of this device's member, the mailbox's owner,
// whose vault is its consented devices' alone (§8.5, §15.8): nil, ErrMailVaultNotConsented, or what kept it from being
// told. The vault's own check of this device's consent still runs at each call.
func (self *MailClient) remotePeerConsented(ctx context.Context) error {
	peer, ok := StoragePeerOf(ctx)
	if !ok || peer.SidecarId == (Id{}) {
		return ErrMailVaultNotConsented
	}
	binding, _, state, err := self.state()
	if err != nil {
		return err
	}
	memberId, ok := mailMemberOf(state, self.sidecarId)
	if !ok {
		return ErrMailNoMailbox
	}
	authority := &mailVaultAclAuthority{engine: binding.Engine}
	if !authority.Consented(peer.SidecarId, memberId) {
		return ErrMailVaultNotConsented
	}
	return nil
}

// The record a removal of localPart would name, as deleteAddress reads it before it asks its gate: this mailcfg's repo,
// the record's path and alias, and the head the removal is held to, with deleteAddress's refusals (no such address of
// the zone, with expectedGroupRepoId one no longer delivering to that group, none a reader honors, one this device may
// not change). A paired device's gate approves removing exactly that (mailRemoteCall.deleteAddress), and the act gate
// refuses the removal once the record has moved.
func (self *MailConfig) remoteAliasRecord(ctx context.Context, localPart string, expectedGroupRepoId *Id) (*mailRemoteAliasRecord, error) {
	if !mailRemoteExpectedGroupValid(expectedGroupRepoId) {
		// an expected group repo of zero
		return nil, ErrMailConfigInvalid
	}
	zone, _, err := self.zone()
	if err != nil {
		return nil, err
	}
	name, ok := mailConfigAddressName(zone, localPart+"@"+zone.Domain())
	if !ok {
		// no address of this zone
		return nil, ErrMailConfigInvalid
	}
	replay, err := self.refresh(ctx, name)
	if err != nil {
		return nil, err
	}
	if expectedGroupRepoId != nil && !replay.matchesGroup(*expectedGroupRepoId) {
		return nil, ErrMailConfigGroupChanged
	}
	if err := self.removalRefusal(name, replay); err != nil {
		return nil, err
	}
	return &mailRemoteAliasRecord{RepoId: self.store.RepoId().Bytes(), Path: name.path, Alias: name.alias, BaseVersion: replay.headVersion}, nil
}

// value as a reply's JSON, with body.
func mailRemoteServeJson(value any, body io.Reader) ([]byte, io.Reader, error) {
	payload, err := mailRemoteJson(value)
	if err != nil {
		return nil, nil, err
	}
	return payload, body, nil
}

// Whether key may be an act's effect key: present and within EffectKeyMaxByteCount.
func (self *MailClient) remoteEffectKeyValid(key []byte) bool {
	return 0 < len(key) && len(key) <= self.remoteSettings().EffectKeyMaxByteCount
}

// The effect reference the act's outcome named, nil for none.
func (self *mailRemoteAct) effectRef() []byte {
	if self.outcome == nil {
		return nil
	}
	return self.outcome.EffectRef
}

// A paired device's send or burner reply (the file header's acts and sends rows), its approval the paired device's
// (D-MAIL-22): with no effect key, to members alone through this device's own Send with no run; with one, the act of
// the use the paired device's gate reserved, under that key, by the route filing names: nil the outbox's
// (receiver_outbox), else the paired desktop's proving (paired_proves). A route mailRemoteSendModeFor no longer
// answers is refused with ErrMailRemoteSendModeChanged before anything is kept or deposited.
func (self *MailClient) serveRemoteSend(ctx context.Context, request *mailRemoteSendRequest, filing *mailRemoteFiling) (*MailSendResult, error) {
	args, err := self.remoteSendArgs(ctx, request)
	if err != nil {
		return nil, err
	}
	plan, err := self.planSend(ctx, args)
	if err != nil {
		return nil, err
	}
	outside := plan.outsideRecipients()
	if len(request.EffectKey) == 0 {
		if 0 < len(outside) || filing != nil {
			// an outward send comes with the use its own gate reserved, never without
			return nil, fmt.Errorf("%w: an outward send with no use", ErrMailClientInvalid)
		}
	} else {
		if len(request.EffectKey) != mailEffectKeyByteCount || !self.remoteEffectKeyValid(request.EffectKey) {
			return nil, ErrMailClientInvalid
		}
		if filing != nil && len(outside) == 0 {
			// nothing to prove: a send to members alone goes by send
			return nil, fmt.Errorf("%w: a proved send with no internet recipient", ErrMailClientInvalid)
		}
		if 0 < len(outside) {
			mode, err := self.remoteSendMode(filing != nil)
			want := MailRemoteSendReceiverOutbox
			if filing != nil {
				want = MailRemoteSendPairedProves
			}
			if err != nil || mode != want {
				return nil, ErrMailRemoteSendModeChanged
			}
		}
		peer, ok := StoragePeerOf(ctx)
		if !ok {
			return nil, ErrMailRemoteRefused
		}
		data, err := mailRemoteJson(request)
		if err != nil {
			return nil, err
		}
		act := &mailRemoteAct{kind: SidecarActionMail, effectKey: request.EffectKey, origin: &mailRemoteSendOrigin{
			SidecarId: peer.SidecarId, KeyHash: bridge.SigningKeyHash(peer.IdentityPublicKey),
			RequestHash: sha256.Sum256(data), Proves: filing != nil,
		}}
		if 0 < request.ApprovalNotAfterMillis {
			act.notAfter = time.UnixMilli(request.ApprovalNotAfterMillis)
		}
		if filing != nil {
			filing.effectKey = request.EffectKey
			act.filing = filing
		}
		ctx = withMailRemoteAct(ctx, act)
	}
	sent, err := self.Send(ctx, args)
	if err == nil {
		self.dropRemoteFiles(args)
	}
	self.noteRemoteServed()
	return sent, err
}

// Whether the person took back the very mail that request would send (sendTakenBackAt), for the paired device's own gate.
func (self *MailClient) serveRemoteTakenBack(ctx context.Context, request *mailRemoteSendRequest) (*mailRemoteTakenBackResult, error) {
	args := request.args()
	label := ""
	if request.Reply {
		var err error
		if label, err = self.replyBurner(ctx, args.From); err != nil {
			return nil, err
		}
	}
	plan, err := self.planSendDraft(ctx, args, label)
	if err != nil {
		return nil, err
	}
	takenBack, at := self.sendTakenBackAt(ctx, plan, args)
	result := &mailRemoteTakenBackResult{TakenBack: takenBack}
	if !at.IsZero() {
		result.Millis = at.UnixMilli()
	}
	return result, nil
}

// Notes an act served to a paired device, which moves the revision changes answers.
func (self *MailClient) noteRemoteServed() {
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	state.served += 1
}

// Which of a paired device's kept messages no longer stand here as it read them: erased, or with other flags. The
// revision is read first, so a change made meanwhile is found again at the device's next ask.
func (self *MailClient) remoteKept(ctx context.Context, messages []*mailRemoteKeptMessage) (*mailRemoteKeptResult, error) {
	result := &mailRemoteKeptResult{Revision: self.remoteRevision(), Gone: []string{}}
	view, err := self.readView()
	if err != nil {
		return nil, err
	}
	for _, kept := range messages {
		if kept == nil {
			return nil, ErrMailClientInvalid
		}
		ref, err := ParseMailMessageRef(kept.Message)
		if err != nil {
			return nil, err
		}
		entry, err := view.Entry(ctx, ref.Month, ref.Id)
		absent := errors.Is(err, ErrMailViewEntryAbsent) || errors.Is(err, ErrEvsPathAbsent)
		if err != nil && !absent {
			return nil, err
		}
		if absent || kept.State != mailRemoteStateNone && mailRemoteKeptState(entry.Flags, entry.Spam) != kept.State {
			result.Gone = append(result.Gone, kept.Message)
		}
	}
	return result, nil
}

// The revision changes answers: what this device's ingest, flag changes and erasures wrote, which IMAP's IDLE hears of
// too, and the acts it served.
func (self *MailClient) remoteRevision() uint64 {
	ingest := self.imapHints.Value()
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	return ingest + state.served
}

// Mounts remote mail on service, the island this device holds, answered by this Sidecar's mail client as it stands at
// each call. A network store mounts none: with a store indexer every device reads the mail itself (§15.4).
func (self *Sidecar) mountMailRemote(service StorageListenService, network bool) error {
	if service == nil || network {
		return nil
	}
	return service.Mount(MailRemoteRoutePrefix, StorageRoutePairedMail, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		client, err := self.Mail()
		if err != nil {
			writeMailRemoteError(w, http.StatusServiceUnavailable, mailRemoteCodeUnavailable)
			return
		}
		client.remoteHandler(self.judgeMailRemote, self.ConfirmedStatements(nil)).ServeHTTP(w, request)
	}))
}

// The judge over an island's pairings: pairedPeers answers the island's standing bit-5 admissions as
// Sidecar.PairedPeers does, and peerRefused the peers its pairing engine refuses at once, as
// Sidecar.IslandPairingPeerRefused does. A peer passes only under the key its admission names and while not refused.
func mailRemotePairedJudge(pairedPeers func() []PairedPeer, peerRefused func(peerId Id) bool) MailRemoteJudge {
	return func(ctx context.Context, peer *StoragePeer, call string) error {
		if peerRefused(peer.SidecarId) {
			return ErrMailRemoteRefused
		}
		keySha256 := bridge.SigningKeyHash(peer.IdentityPublicKey)
		for _, paired := range pairedPeers() {
			if paired.SidecarId == peer.SidecarId && paired.IdentityKeySha256 == keySha256 {
				return nil
			}
		}
		return ErrMailRemoteRefused
	}
}

// The Sidecar's judge (see the file header's peer and judge rows): the peer is a paired peer of this island under
// the key its admission names, not refused at once, and so a device of this device's member, judged as one for the
// mail service alone.
func (self *Sidecar) judgeMailRemote(ctx context.Context, peer *StoragePeer, call string) error {
	if mailRemotePairedJudge(self.PairedPeers, self.IslandPairingPeerRefused)(ctx, peer, call) == nil {
		return nil
	}
	return ErrMailRemoteRefused
}

// The route of a paired device's internet send with this device as the receiver.
func (self *MailClient) remoteSendMode(pairedProves bool) (MailRemoteSendMode, error) {
	return mailRemoteSendModeFor(self.provesSends(), !self.Profile().ForegroundOnly(), pairedProves)
}

// Whether this device proves internet mail itself, the input mailRemoteSendModeFor reads of the receiver: a sender is
// bound (MailBinding.Sender, a prover host's composition), or its host injects a prover.
func (self *MailClient) provesSends() bool {
	if binding, _, err := self.bound(); err == nil && binding.Sender != nil {
		return true
	}
	sidecar := self.sidecar
	return sidecar != nil && sidecar.settings != nil && sidecar.settings.Connect != nil && sidecar.settings.Connect.SmtpProver != nil
}

// One of the send calls (the file header's sends row): the reply's JSON, and file_sent's body, the message as it
// leaves, which the handler closes once written.
func (self *MailClient) serveRemoteSendCall(ctx context.Context, call string, body []byte) ([]byte, io.Reader, error) {
	switch call {
	case MailRemoteCallSendFile:
		request := &mailRemoteSendFileRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		held, err := self.serveRemoteSendFile(ctx, request)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(held, nil)
	case MailRemoteCallSendMode:
		request := &mailRemoteSendModeRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		mode, err := self.remoteSendMode(request.Proves)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteSendModeResult{Mode: mode}, nil)
	case MailRemoteCallCheckSend:
		request := &mailRemoteSendRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || len(request.EffectKey) != 0 {
			return nil, nil, ErrMailClientInvalid
		}
		check, err := self.CheckSend(ctx, request.args())
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(check, nil)
	case MailRemoteCallTakenBack:
		request := &mailRemoteSendRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || len(request.EffectKey) != 0 {
			return nil, nil, ErrMailClientInvalid
		}
		result, err := self.serveRemoteTakenBack(ctx, request)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(result, nil)
	case MailRemoteCallSendResult, MailRemoteCallCancelSend:
		request := &mailRemoteSendResultRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || request.SendId == (Id{}) {
			return nil, nil, ErrMailClientInvalid
		}
		answer := self.SendResult
		if call == MailRemoteCallCancelSend {
			answer = self.CancelSend
		}
		result, err := answer(ctx, request.SendId)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(result, nil)
	case MailRemoteCallSends:
		request := &mailRemoteSendsRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		page, err := self.ListSends(ctx, request.args())
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(page, nil)
	case MailRemoteCallFileSent:
		request := &mailRemoteSendRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || len(request.EffectKey) == 0 {
			return nil, nil, ErrMailClientInvalid
		}
		filing := &mailRemoteFiling{client: self}
		sent, err := self.serveRemoteSend(ctx, request, filing)
		if err != nil {
			filing.close()
			return nil, nil, err
		}
		reply := &mailRemoteSendResult{SendId: sent.SendId, Recipients: sent.Recipients, SentCopy: sent.SentCopy, EffectKey: sent.EffectKey}
		message := filing.fill(reply)
		payload, err := mailRemoteJson(reply)
		if err != nil {
			if message != nil {
				message.Close()
			}
			return nil, nil, err
		}
		if message == nil {
			// a retry's, filed before: nothing new to prove
			return payload, nil, nil
		}
		return payload, message, nil
	case MailRemoteCallOutcomes, MailRemoteCallFileOutcomes, MailRemoteCallFileDsn:
		request := &mailRemoteFilingRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || len(request.EffectKey) != mailEffectKeyByteCount {
			return nil, nil, ErrMailClientInvalid
		}
		return self.serveRemoteFiling(ctx, call, request)
	}
	return nil, nil, ErrMailClientInvalid
}

// A filing belongs to the paired desktop that made it. The effect key alone is public to other paired devices
// through send_result. Require the same authenticated peer, a completed file_sent and its original set of domains.
func (self *MailClient) serveRemoteFiling(ctx context.Context, call string, request *mailRemoteFilingRequest) ([]byte, io.Reader, error) {
	checkpoint, err := self.readSendCheckpoint(mailSendCheckpointName(request.EffectKey))
	if err != nil {
		return nil, nil, err
	}
	peer, ok := StoragePeerOf(ctx)
	if !ok || checkpoint == nil || !checkpoint.Complete || !checkpoint.Queued || checkpoint.Remote == nil ||
		!checkpoint.Remote.Proves || checkpoint.Remote.SidecarId != peer.SidecarId ||
		checkpoint.Remote.KeyHash != bridge.SigningKeyHash(peer.IdentityPublicKey) || !self.clock.Now().Before(checkpoint.Expires) {
		return nil, nil, ErrMailRemoteNotFiled
	}
	mailbox, err := self.filingMailbox()
	if err != nil {
		return nil, nil, err
	}
	sendId, standing, err := mailbox.ReadSendOutcomes(ctx, request.EffectKey)
	switch {
	case errors.Is(err, ErrSmtpMailboxNotFound):
		if call == MailRemoteCallOutcomes {
			return mailRemoteServeJson(&mailRemoteOutcomesResult{}, nil)
		}
		return nil, nil, ErrMailRemoteNotFiled
	case err != nil:
		return nil, nil, err
	}
	if sendId != checkpoint.SendId || sendId != checkpoint.EffectRef {
		return nil, nil, ErrMailRemoteNotFiled
	}
	if file, err := mailbox.ReadOutbox(ctx, request.EffectKey); err == nil {
		file.Close()
		return nil, nil, ErrMailRemoteNotFiled
	} else if !errors.Is(err, ErrSmtpMailboxNotFound) {
		return nil, nil, err
	}
	switch call {
	case MailRemoteCallOutcomes:
		record, err := mailRemoteOutcomeRecordBytes(sendId, standing)
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteOutcomesResult{Found: true, Record: record}, nil)
	case MailRemoteCallFileOutcomes:
		_, outcomes, err := mailDecodeSendOutcomes(request.Record)
		if err != nil || len(outcomes) == 0 || len(outcomes) != len(standing) {
			return nil, nil, ErrMailClientInvalid
		}
		domains := make(map[string]bool, len(standing))
		for _, filed := range standing {
			domains[filed.Domain] = true
		}
		for _, outcome := range outcomes {
			if !domains[outcome.Domain] {
				return nil, nil, fmt.Errorf("%w: a repeated or unfiled domain", ErrMailClientInvalid)
			}
			delete(domains, outcome.Domain)
		}
		err = mailbox.WriteOutcomes(ctx, request.EffectKey, outcomes)
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(struct{}{}, nil)
	}
	if len(request.Dsn) == 0 {
		return nil, nil, ErrMailClientInvalid
	}
	err = mailbox.DepositDsn(ctx, request.EffectKey, request.Dsn)
	self.noteRemoteServed()
	if err != nil {
		return nil, nil, err
	}
	return mailRemoteServeJson(struct{}{}, nil)
}

// The member's mailbox as the filing calls read and write it (MailClient.SmtpMailbox).
func (self *MailClient) filingMailbox() (*mailSmtpMailbox, error) {
	mailbox, err := self.SmtpMailbox()
	if err != nil {
		return nil, err
	}
	smtpMailbox, ok := mailbox.(*mailSmtpMailbox)
	if !ok {
		return nil, ErrMailUnbound
	}
	return smtpMailbox, nil
}

// A proved send's filing at this device (file_sent; the file header's sends row): the queue that takes its internet
// part in place of the outbox, filing or/ queued under the use's key naming the send, and the message it keeps for
// the reply. Safe for concurrent use.
type mailRemoteFiling struct {
	client    *MailClient
	effectKey []byte

	stateLock  sync.Mutex
	message    *Blob
	sender     string
	recipients []string
	flags      uint32
	createTime time.Time
}

// See mailRemoteSendFiling: the outbox's queue, whose envelope sender it keeps, becomes the filing's own. Any other
// queue refuses, nothing filed.
func (self *mailRemoteFiling) queueFor(queue mailSendQueue) mailSendQueue {
	outboxQueue, ok := queue.(*mailSendOutboxQueue)
	if !ok {
		return &mailRemoteFilingQueue{filing: self}
	}
	return &mailRemoteFilingQueue{filing: self, sender: outboxQueue.sender}
}

// What the reply names beside the result, the body the message, nil where this call filed nothing new (a retry's):
// the reply then says filed false.
func (self *mailRemoteFiling) fill(reply *mailRemoteSendResult) io.ReadCloser {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.message == nil {
		return nil
	}
	reply.Filed = true
	reply.Sender = self.sender
	reply.Internet = slices.Clone(self.recipients)
	reply.Flags = self.flags
	reply.CreateTimeMillis = self.createTime.UnixMilli()
	message := self.message
	self.message = nil
	return &mailRemoteBlobBody{reader: NewBlobReader(message), blob: message}
}

// Closes a message kept and never answered.
func (self *mailRemoteFiling) close() {
	self.stateLock.Lock()
	message := self.message
	self.message = nil
	self.stateLock.Unlock()
	if message != nil {
		message.Close()
	}
}

// A kept message or an attachment as a reply's body, its blob closed with it.
type mailRemoteBlobBody struct {
	reader *BlobReader
	blob   *Blob
}

// See io.Reader.
func (self *mailRemoteBlobBody) Read(p []byte) (int, error) {
	return self.reader.Read(p)
}

// See io.Closer.
func (self *mailRemoteBlobBody) Close() error {
	self.reader.Close()
	return self.blob.Close()
}

// The filing's queue (mailSendQueue): the message kept in a blob of this device's sealed store first, then or/ queued
// at each internet recipient's domain, created under the key only where none stands, so a retry finds the record and
// answers it, filing nothing twice and keeping no message.
type mailRemoteFilingQueue struct {
	filing *mailRemoteFiling
	// the envelope sender the edge derives now (MailClient.BounceSender); "" where the outbox's queue named none
	sender string
}

// See mailSendQueue.
func (self *mailRemoteFilingQueue) queue(ctx context.Context, args *mailSendQueueArgs) (*MailOutboxQueued, MailSendOutcome, error) {
	filing := self.filing
	client := filing.client
	if self.sender == "" || len(args.effectKey) != mailEffectKeyByteCount || !bytes.Equal(args.effectKey, filing.effectKey) {
		return nil, MailSendFailed, nil
	}
	sendId, ok := mailOutboxSendIdOfSource(args.message)
	if !ok {
		return nil, MailSendFailed, nil
	}
	mailbox, err := client.filingMailbox()
	if err != nil {
		return nil, MailSendFailed, nil
	}
	now := client.clock.Now().UTC()
	kept, err := writeBlob(client.store, client.newBlobBudget(), func(writer *BlobWriter) error {
		reader := NewBlobReader(args.message)
		defer reader.Close()
		_, err := writer.ReadFrom(reader)
		return err
	})
	if err != nil {
		return nil, MailSendFailed, nil
	}
	queued := []*SmtpDomainOutcome{}
	for _, recipient := range args.recipients {
		_, domain, ok := SplitSmtpEnvelopeAddress(recipient)
		if !ok {
			kept.Close()
			return nil, MailSendFailed, nil
		}
		if !slices.ContainsFunc(queued, func(outcome *SmtpDomainOutcome) bool { return outcome.Domain == domain }) {
			queued = append(queued, &SmtpDomainOutcome{Domain: domain, Outcome: SmtpOutcomeQueued, UpdateTime: now})
		}
	}
	standingId, created, err := mailbox.createSendOutcomes(ctx, args.effectKey, sendId, queued)
	if err != nil {
		kept.Close()
		return nil, "", err
	}
	if !created {
		kept.Close()
		return &MailOutboxQueued{EffectKey: bytes.Clone(args.effectKey), SendId: standingId}, MailSendQueued, nil
	}
	filing.stateLock.Lock()
	previous := filing.message
	filing.message, filing.sender, filing.recipients, filing.flags, filing.createTime = kept, self.sender, slices.Clone(args.recipients), args.flags, now
	filing.stateLock.Unlock()
	if previous != nil {
		previous.Close()
	}
	return &MailOutboxQueued{EffectKey: bytes.Clone(args.effectKey), SendId: sendId, Created: true}, MailSendQueued, nil
}

// Creates or/ under effectKey with outcomes, naming sendId, only where no record stands: true where this call wrote
// it, else the send the standing record names. A record created between the read and the write is read again.
func (self *mailSmtpMailbox) createSendOutcomes(ctx context.Context, effectKey []byte, sendId Id, outcomes []*SmtpDomainOutcome) (Id, bool, error) {
	path, err := MailOutcomePath(effectKey)
	if err != nil {
		return Id{}, false, err
	}
	content, err := mailRemoteOutcomeRecordBytes(sendId, outcomes)
	if err != nil {
		return Id{}, false, err
	}
	if self.settings.OutcomeRecordMaxByteCount < len(content) {
		return Id{}, false, ErrMailStoreTooLarge
	}
	for attempt := 0; ; attempt += 1 {
		standingId, _, err := self.ReadSendOutcomes(ctx, effectKey)
		if err == nil {
			return standingId, false, nil
		}
		if !errors.Is(err, ErrSmtpMailboxNotFound) {
			return Id{}, false, err
		}
		_, err = self.store.Write(ctx, []*mailStoreWrite{{Path: path, Content: content, IfVersion: 0}})
		if err == nil {
			return sendId, true, nil
		}
		if !mailStoreConflictOn(err, path) || self.settings.WriteRetryCount <= attempt {
			return Id{}, false, err
		}
	}
}
