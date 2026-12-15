//go:build !sidecar_http && !sidecar_page && !ios_extension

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
//	         through this device's own Send, untainted since its approval stays with the paired device (an internet
//	         recipient answers internet_send until storage-mail-remote-send); each written into this island
//	reply    mail_remote_wire.go's frame, a read's text as its body
//
// Nothing here logs an address, a subject or the peer (I-13).

package sidecar

import (
	"context"
	"io"
	"net/http"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether peer may make call to this island's remote mail: nil, or the refusal.
type MailRemoteJudge func(ctx context.Context, peer *StoragePeer, call string) error

// The most bytes of an act's effect key: the gate's keys are 32 bytes.
const mailRemoteEffectKeyMaxByteCount = 64

// The route's handler over this client, judge deciding each peer's call. A nil judge refuses every call.
func (self *MailClient) remoteHandler(judge MailRemoteJudge) http.Handler {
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
			status, code := mailRemoteErrorCode(err)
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
		payload, replyBody, err := self.serveRemote(ctx, call, body)
		if err != nil {
			status, code := mailRemoteErrorCode(err)
			writeMailRemoteError(w, status, code)
			return
		}
		writeMailRemoteReply(w, payload, replyBody)
	})
}

// One call: the reply's JSON and its body, nil for none.
func (self *MailClient) serveRemote(ctx context.Context, call string, body []byte) ([]byte, io.Reader, error) {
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
	case MailRemoteCallUnread:
		if err := mailRemoteUnjsonRequest(body, &struct{}{}); err != nil {
			return nil, nil, ErrMailClientInvalid
		}
		unread, err := self.Unread(ctx)
		if err != nil {
			return nil, nil, err
		}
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
		if err := mailRemoteUnjsonRequest(body, request); err != nil || !mailRemoteEffectKeyValid(request.EffectKey) {
			return nil, nil, ErrMailClientInvalid
		}
		act := &mailRemoteAct{kind: SidecarActionAliasCreate, effectKey: request.EffectKey}
		lookup, err := self.CreateAlias(withMailRemoteAct(ctx, act), &MailAliasCreateArgs{LocalPart: request.LocalPart, Group: request.Group})
		self.noteRemoteServed()
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteAliasResult{Lookup: lookup, EffectRef: act.effectRef()}, nil)
	case MailRemoteCallAliasDelete:
		request := &mailRemoteAliasDeleteRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || !mailRemoteEffectKeyValid(request.EffectKey) {
			return nil, nil, ErrMailClientInvalid
		}
		act := &mailRemoteAct{kind: SidecarActionAliasDelete, effectKey: request.EffectKey}
		err := self.DeleteAlias(withMailRemoteAct(ctx, act), request.LocalPart, MailConfigActionArgs{})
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
		sent, err := self.serveRemoteSend(ctx, &MailSendArgs{
			From:      request.From,
			To:        request.To,
			Cc:        request.Cc,
			Bcc:       request.Bcc,
			Subject:   request.Subject,
			Text:      request.Text,
			InReplyTo: request.InReplyTo,
		})
		if err != nil {
			return nil, nil, err
		}
		return mailRemoteServeJson(&mailRemoteSendResult{SendId: sent.SendId, Recipients: sent.Recipients, SentCopy: sent.SentCopy}, nil)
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
	case MailRemoteCallLookup:
		request := &mailRemoteLookupRequest{}
		if err := mailRemoteUnjsonRequest(body, request); err != nil || !mailRemoteEffectKeyValid(request.EffectKey) {
			return nil, nil, ErrMailClientInvalid
		}
		if request.Kind != SidecarActionAliasCreate {
			// an alias delete's lookup needs the record's path and head, which the paired device's action names
			// not: storage-mail-remote's review phase
			return nil, nil, ErrMailRemoteRefused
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
	return nil, nil, ErrMailClientInvalid
}

// value as a reply's JSON, with body.
func mailRemoteServeJson(value any, body io.Reader) ([]byte, io.Reader, error) {
	payload, err := mailRemoteJson(value)
	if err != nil {
		return nil, nil, err
	}
	return payload, body, nil
}

// Whether key may be an act's effect key: present and within the bound.
func mailRemoteEffectKeyValid(key []byte) bool {
	return 0 < len(key) && len(key) <= mailRemoteEffectKeyMaxByteCount
}

// The effect reference the act's outcome named, nil for none.
func (self *mailRemoteAct) effectRef() []byte {
	if self.outcome == nil {
		return nil
	}
	return self.outcome.EffectRef
}

// A paired device's send: to members alone, through this device's own Send with no run, its approval the paired
// device's (D-MAIL-22). An internet recipient refuses before anything is kept or deposited.
func (self *MailClient) serveRemoteSend(ctx context.Context, args *MailSendArgs) (*MailSendResult, error) {
	plan, err := self.planSend(ctx, args)
	if err != nil {
		return nil, err
	}
	if 0 < len(plan.outsideRecipients()) {
		return nil, ErrMailRemoteSendInternet
	}
	sent, err := self.Send(ctx, args)
	self.noteRemoteServed()
	return sent, err
}

// Notes an act served to a paired device, which moves the revision changes answers.
func (self *MailClient) noteRemoteServed() {
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	state.served += 1
}

// The revision changes answers: this device's ingest writes, which IMAP's IDLE hears of too, and the acts it served.
// A flag change this device's own person makes moves neither, so a paired device sees it at its next list.
func (self *MailClient) remoteRevision() uint64 {
	ingest := self.imapHints.Value()
	state := self.remoteState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	return ingest + state.served
}

// Mounts remote mail on service, the island this device holds, answered by this Sidecar's mail client as it stands at
// each call. A network store mounts none: with a store indexer every device reads the mail itself (§15.4).
func (self *Sidecar) mountMailRemote(service *StorageService, network bool) error {
	if service == nil || network {
		return nil
	}
	return service.Mount(MailRemoteRoutePrefix, StorageRoutePairedMail, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		client, err := self.Mail()
		if err != nil {
			writeMailRemoteError(w, http.StatusServiceUnavailable, mailRemoteCodeUnavailable)
			return
		}
		client.remoteHandler(self.judgeMailRemote).ServeHTTP(w, request)
	}))
}

// The Sidecar's judge (see the file header's peer and judge rows): the peer is a paired peer of this island under
// the key its admission names, not refused at once, and so a device of this device's member, judged as one for the
// mail service alone.
func (self *Sidecar) judgeMailRemote(ctx context.Context, peer *StoragePeer, call string) error {
	if self.IslandPairingPeerRefused(peer.SidecarId) {
		return ErrMailRemoteRefused
	}
	keySha256 := bridge.SigningKeyHash(peer.IdentityPublicKey)
	for _, paired := range self.PairedPeers() {
		if paired.SidecarId == peer.SidecarId && paired.IdentityKeySha256 == keySha256 {
			return nil
		}
	}
	return ErrMailRemoteRefused
}
