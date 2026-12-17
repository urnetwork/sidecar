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
//	wake     a call that passes every check is marked for the paired wake before it is served (notePairedMailPoll,
//	         mail_remote_wake.go): that device's view is open and the call reads what was filed before it, so the
//	         receiver does not wake its closed app for that mail
//	apps     the apps' calls (D-SDK-41; STORAGE-814.md T63): the burners, made under the effect key the paired device's
//	         gate reserved (its approval its own, as an alias's is) and written into this island's mailcfg and this
//	         member's vault; the vault and its Used at, read and written only for a paired device that is itself a
//	         consented device of this device's member, the mailbox's owner (§8.5, §15.8), and the one-time codes,
//	         the vault's TOTP among them only for such a device and the mail codes alone otherwise; the groups and
//	         people, a group's member adds and removals, and its address's removal as an alias's is, alias_record and
//	         alias_delete each checking that the address still delivers to the group the paired device selected. A
//	         group's creation is no remote call (QD-1891; ErrMailRemoteGroupAddress on the paired device)
//
// Nothing here logs an address, a subject or the peer (I-13).

package sidecar

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Whether peer may make call to this island's remote mail: nil, or the refusal.
type MailRemoteJudge func(ctx context.Context, peer *StoragePeer, call string) error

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
		// the peer's view is open, and this call reads what was filed before it, so the paired wake holds off
		// (mail_remote_wake.go); only a call that passed every check above marks it
		self.notePairedMailPoll(peer.SidecarId)
		payload, replyBody, err := self.serveRemote(ctx, call, body)
		if err != nil {
			status, code := mailRemoteServerErrorCode(err)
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
		if err := mailRemoteUnjsonRequest(body, request); err != nil || !self.remoteEffectKeyValid(request.EffectKey) {
			return nil, nil, ErrMailClientInvalid
		}
		act := &mailRemoteAct{kind: SidecarActionAliasCreate, effectKey: request.EffectKey}
		lookup, err := self.CreateAlias(withMailRemoteAct(ctx, act), &MailAliasCreateArgs{LocalPart: request.LocalPart, Group: request.Group})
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
		if err := mailRemoteUnjsonRequest(body, request); err != nil || !self.remoteEffectKeyValid(request.EffectKey) {
			return nil, nil, ErrMailClientInvalid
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
		return self.serveRemoteApp(ctx, call, body)
	}
	return nil, nil, ErrMailClientInvalid
}

// The code the receiver answers err with: the burners' refusals, which mail_remote_wire.go's legs do not all build,
// then mailRemoteErrorCode's.
func mailRemoteServerErrorCode(err error) (int, string) {
	switch {
	case errors.Is(err, ErrMailBurnerLimit):
		return http.StatusTooManyRequests, mailRemoteCodeBurnerLimit
	case errors.Is(err, ErrMailBurnerInvalid):
		return http.StatusBadRequest, mailRemoteCodeInvalid
	}
	return mailRemoteErrorCode(err)
}

// One of the apps' calls (the file header's apps row): the reply's JSON, with no body.
func (self *MailClient) serveRemoteApp(ctx context.Context, call string, body []byte) ([]byte, io.Reader, error) {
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
		codes, err := self.oneTimeCodes(ctx, time.UnixMilli(request.SinceMillis), consented == nil)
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
		var err error
		switch {
		case call == MailRemoteCallGroupMemberAdd && request.ExpectedRepoId != nil:
			err = self.AddGroupMemberForRepo(ctx, request.Group, *request.ExpectedRepoId, request.MemberId)
		case call == MailRemoteCallGroupMemberAdd:
			err = self.AddGroupMember(ctx, request.Group, request.MemberId)
		case request.ExpectedRepoId != nil:
			err = self.RemoveGroupMemberForRepo(ctx, request.Group, *request.ExpectedRepoId, request.MemberId)
		default:
			err = self.RemoveGroupMember(ctx, request.Group, request.MemberId)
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
	if replay.record == nil || !replay.record.lifeHonored {
		return nil, ErrMailConfigAddressAbsent
	}
	if !self.mayChange(replay.record.mailboxRepoId) {
		return nil, ErrMailConfigNotOwner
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
