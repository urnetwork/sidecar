// The daemon's methods for a remote-mode app's Burner (§15.8, §15.9, §18.5; D-CORE-13, I-7, I-13; UI-HANDOFF.md
// section 5.4's sdk-mail-wiring): what sdk's SidecarMail calls on ur daemon so the macOS app answers as a phone's app
// does in its own core, beside ur id's (cmd_id.go), ur burner's (cmd_burner.go) and the send methods
// (daemon_mail_send.go). Each acts on its call's network through that Sidecar's MailClient:
//
//	mail.coverage        GetReceiverCoverage: indexer, foreground-only or none (MailClient.ReceiverCoverage), with
//	                     the copy shown beside it. A plain read
//	mail.people          the network's members, each with its role, whether it is this device's, and the addresses
//	                     delivering to its mailbox (MailClient.People), for a group's people (B15, B17). A plain read:
//	                     ids, roles and addresses, which the network's every device reads in mailcfg and the config
//	mail.vault.ls        every vault entry, and one by its id: whether it holds a password, notes and a one-time
//	mail.vault.get       auth, and none of them (owner decision 1102)
//	mail.vault.put       changes only the fields its params name, or makes an entry (MailClient.UpdateVaultEntry): a
//	                     new password, notes and TOTP secret go in and never come back out
//	mail.vault.rm        shreds an entry's every version (owner decision 61)
//	mail.vault.used_at   an entry's Used at
//	mail.codes           the one-time codes mail brought since a time, newest first. A login's own are no part of it
//
// A login's password, its one-time code and its notes, which hold the passwords it had, leave the daemon by
// mail.secret.reveal alone (the root's mail_secret_daemon.go): one at a time, after the computer's own unlock, which
// ur asks for. A Confirm method is not enough for them, since any program of the same user can set its flag (owner
// decision 47).
//
// An entry answers its passkey's public parts, never its private key; the root's mail_passkey_daemon.go makes a passkey
// and signs in with it (AN-8), each after an unlock of its own.
//
// Beside them, the methods for its Burner inbox (UI-HANDOFF.md section 5.4's sdk-mail-read; MailClient's
// mail_inbox.go calls, whose types are the replies):
//
//	mail.list            one page of a folder of the messages a selection takes, some addresses, some burners' labels
//	                     or All inboxes (MailClient.ListSelected), each with where it landed, its label, trust, code and
//	                     spam reason
//	mail.read            one message (MailClient.ReadMessage): its text, headers, attachments as links, its label's
//	                     stated basis and the address a reply goes out from
//	mail.read_sent       the message as it was sent: its HTML as plain blocks, its links and its pictures' places
//	                     (MailClient.ReadSent), never the HTML itself. It and mail.read_picture are for the person's
//	                     screen: a caller under a harness reads mail.read's text
//	mail.read_picture    one picture that came inside it, as the core wrote it anew (MailClient.ReadSentPicture), or
//	                     with load one from the web (MailClient.ReadLoadedPicture)
//	mail.load_pictures   begins to load its pictures from the web, which the person asked for
//	                     (MailClient.LoadSentPictures), for the person's own app alone as well
//	mail.read_file       one file of it, in parts (daemon_mail_file.go), for the person's own app alone
//	mail.drafts          the messages the person has not sent, and mail.keep_draft and mail.drop_draft, which keep one and
//	                     let one go (daemon_mail_draft.go), for the person's own app alone; mail.attach_file and
//	                     mail.detach_file, its files (daemon_mail_attach.go), and
//	                     mail.find, a search (daemon_mail_find.go), alike
//	mail.search          the messages a search finds (MailClient.SearchMessages), each a mail.list message with how it
//	                     matched
//	mail.unread          the Inbox folder's unread counts by address and burner (MailClient.Unread). A plain read
//	mail.flags           a person's changes to messages' seen, flagged and trash flags and their spam verdict
//	                     (MailClient.SetMessageFlags): a Confirm method for a known caller outside the hosted networks'
//	                     Harness runs (Q-MAILCAL-4). ur native-host relays none
//	mail.inbox_settings      the member's private inbox preferences (MailClient.InboxSettings)
//	mail.inbox_settings.set  a person's change to one inbox (MailClient.SetInboxSettings)
//	                         Both require a confirmed control call and the mailbox owner's consented device
//
// mail.list, mail.search and the mail.read methods are plain reads that sign nothing (D-CORE-13), and outside mail is untrusted (R-MAIL-10): an
// answer holding any first taints, fsynced, each run whose harness process is the caller's ancestor, by the peer pid
// the system reports and never one the caller writes (§5.8's control-mode reads, §16.7's pid ancestry), as
// control-mode search does, and a caller whose process cannot be read gets none of it. The dispatch refuses the two, and
// mail.send, to an agent's shell before that (the core's daemon_method_rules.go): an agent has mail tools of its own.
//
// The vault's readers are the mailbox owner's consented devices alone (§15.8), and none of its paths is an agent's
// (QD-673): every vault method and mail.codes are Confirm methods, so only a control call a person confirmed in an
// app's UI reaches it. ur burner password alone of ur's commands sends mail.vault.ls, an MCP session and a hook reach
// none, and ur native-host, whose allow-list holds no Confirm method, relays none (D-CORE-13: the confirmation is
// how the daemon tells a person's call from an agent's on the same-user socket). MailVault still refuses every device
// that is not the owner's consented one, which answers the call's refusal.
//
// On a Community daemon whose store holds no mail repos (§15.4's paired mail; D-SDK-41; STORAGE-814.md T63) each of
// these methods' MailClient calls is the receiver's: through it where this daemon is paired with it, its vault and
// codes only for a daemon that is a consented device of the mailbox's owner, and MAIL_ON_RECEIVER where it is not
// paired; an act while the receiver is away answers EVS_HOLDER_OFFLINE, never queued. A refusal's text carries either
// code as the core's errors spell it, which the sdk's remote backend reads (sidecar_mail_place.go), and
// mail.place (cmd_mail_place.go) says where the mail is.
//
// Params are read strictly. A reply carries ids, addresses, words, a login's names on a confirmed call, and mail's
// codes, never a password, notes, a TOTP secret, a key or a token, which the daemon's reply walk holds it to for keys
// and tokens. No method logs an address, a password, a code or a secret, and no refusal names one.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The methods.
const (
	urMethodMailCoverage         = "mail.coverage"
	urMethodMailPeople           = "mail.people"
	urMethodMailVaultList        = "mail.vault.ls"
	urMethodMailVaultGet         = "mail.vault.get"
	urMethodMailVaultPut         = "mail.vault.put"
	urMethodMailVaultRemove      = "mail.vault.rm"
	urMethodMailVaultUsedAt      = "mail.vault.used_at"
	urMethodMailCodes            = "mail.codes"
	urMethodMailList             = "mail.list"
	urMethodMailRead             = "mail.read"
	urMethodMailReadSent         = "mail.read_sent"
	urMethodMailReadPicture      = "mail.read_picture"
	urMethodMailLoadPictures     = "mail.load_pictures"
	urMethodMailReadFile         = "mail.read_file"
	urMethodMailUnread           = "mail.unread"
	urMethodMailSearch           = "mail.search"
	urMethodMailFlags            = "mail.flags"
	urMethodMailInboxSettings    = "mail.inbox_settings"
	urMethodMailInboxSettingsSet = "mail.inbox_settings.set"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailAppMethods, urMailInboxMethods, urMailInboxSettingsMethods)
}

// The daemon's MailClient as these methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailAppClient interface {
	ReceiverCoverage(ctx context.Context) (sidecar.MailCoverage, error)
	People(ctx context.Context) ([]*sidecar.MailPerson, error)
	VaultEntries(ctx context.Context) ([]*protocol.VaultEntry, error)
	VaultEntry(ctx context.Context, entryId sidecar.Id) (*protocol.VaultEntry, error)
	UpdateVaultEntry(ctx context.Context, update *sidecar.MailVaultEntryUpdate) (*protocol.VaultEntry, error)
	DeleteVaultEntry(ctx context.Context, entryId sidecar.Id) error
	UsedAt(ctx context.Context, entryId sidecar.Id) ([]*protocol.VaultUsedAt, error)
	MailedOneTimeCodes(ctx context.Context, since time.Time) ([]*sidecar.MailOneTimeCode, error)
}

var _ urMailAppClient = (*sidecar.MailClient)(nil)

// A method's params: the call's network, and what the method names.
type urMailAppParams struct {
	Network string      `json:"network,omitempty"`
	EntryId *sidecar.Id `json:"entry_id,omitempty"`
	// mail.codes': milliseconds since the epoch, 0 for every code the core keeps.
	SinceMs int64 `json:"since_ms,omitempty"`
}

// mail.vault.put's params: each field left out keeps what the entry holds, and one given, empty included, replaces
// it. entry_id left out makes a new entry.
type urMailVaultPutParams struct {
	Network  string      `json:"network,omitempty"`
	EntryId  *sidecar.Id `json:"entry_id,omitempty"`
	Address  *string     `json:"address,omitempty"`
	Title    *string     `json:"title,omitempty"`
	Username *string     `json:"username,omitempty"`
	Password *string     `json:"password,omitempty"`
	// The password rotates the site's, the old one written into the notes under its date.
	Rotate    bool             `json:"rotate,omitempty"`
	Urls      *[]string        `json:"urls,omitempty"`
	Notes     *string          `json:"notes,omitempty"`
	Totp      *urMailVaultTotp `json:"totp,omitempty"`
	ClearTotp bool             `json:"clear_totp,omitempty"`
}

// A new one-time auth, every field set (RFC 6238; the core refuses one with a field left out). The secret goes in
// and never comes back out.
type urMailVaultTotp struct {
	Secret []byte `json:"secret"`
	// sha1, sha256 or sha512.
	Algorithm string `json:"algorithm"`
	Digits    uint32 `json:"digits"`
	// Seconds.
	Period uint32 `json:"period"`
}

// mail.coverage's reply.
type urMailCoverageReply struct {
	Coverage string `json:"coverage"`
	// The copy shown beside it (MailCoverageCopy): foreground-only's for foreground-only and none.
	Copy string `json:"copy,omitempty"`
}

// One member as mail.people lists it.
type urMailPerson struct {
	MemberId  *sidecar.Id `json:"member_id"`
	Role      string      `json:"role"`
	Me        bool        `json:"me,omitempty"`
	Addresses []string    `json:"addresses"`
}

// mail.people's reply.
type urMailPeopleReply struct {
	People []*urMailPerson `json:"people"`
}

// One vault entry as the vault methods answer it: its names, and which secrets it holds, never one of them.
type urMailVaultEntry struct {
	EntryId     *sidecar.Id `json:"entry_id"`
	Address     string      `json:"address,omitempty"`
	Title       string      `json:"title,omitempty"`
	Username    string      `json:"username,omitempty"`
	Urls        []string    `json:"urls,omitempty"`
	HasPassword bool        `json:"has_password,omitempty"`
	HasNotes    bool        `json:"has_notes,omitempty"`
	HasTotp     bool        `json:"has_totp,omitempty"`
	CreatedMs   int64       `json:"created_ms,omitempty"`
	UpdatedMs   int64       `json:"updated_ms,omitempty"`
	// live or burned.
	State string `json:"state"`
	// The site's passkey without its private key; none where the entry holds none.
	Passkey *urMailVaultPasskey `json:"passkey,omitempty"`
}

// An entry's passkey as the vault methods answer it: its public parts (§15.8; mail_passkey.go).
type urMailVaultPasskey struct {
	CredentialId []byte `json:"credential_id"`
	RpId         string `json:"rp_id"`
	UserHandle   []byte `json:"user_handle"`
	UserName     string `json:"user_name,omitempty"`
	CreatedMs    int64  `json:"created_ms,omitempty"`
}

// mail.vault.ls's reply.
type urMailVaultListReply struct {
	Entries []*urMailVaultEntry `json:"entries"`
}

// mail.vault.get's and mail.vault.put's reply.
type urMailVaultEntryReply struct {
	Entry *urMailVaultEntry `json:"entry"`
}

// One domain of mail.vault.used_at's reply.
type urMailUsedAt struct {
	RegistrableDomain string `json:"registrable_domain"`
	FirstMs           int64  `json:"first_ms"`
	LastMs            int64  `json:"last_ms"`
}

// mail.vault.used_at's reply.
type urMailUsedAtReply struct {
	UsedAt []*urMailUsedAt `json:"used_at"`
}

// One code of mail.codes' reply.
type urMailCode struct {
	Code string `json:"code"`
	// mail (sidecar.MailOneTimeCodeSource).
	Source  string `json:"source"`
	Address string `json:"address,omitempty"`
	// The message, and its month as yyyymm.
	MessageId *sidecar.Id `json:"message_id,omitempty"`
	Month     uint32      `json:"month,omitempty"`
	// The message's receive time; 0 for none.
	TimeMs int64 `json:"time_ms,omitempty"`
}

// mail.codes' reply.
type urMailCodesReply struct {
	Codes []*urMailCode `json:"codes"`
}

// A reply that answers nothing but done.
type urMailDoneReply struct{}

// What the daemon's mail makes none of these methods with: a MailClient that predates them.
var errUrMailAppUnsupported = errors.New("this daemon's mail has no Burner calls")

// The methods over target, when it hosts Sidecars that run mail (the file's comment).
func urMailAppMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	mail, ok := target.(urMailTarget)
	if !ok {
		return nil
	}
	client := func(call *sidecar.DaemonCall, params any, network func() string) (urMailAppClient, error) {
		if err := decodeUrParams(call, params); err != nil {
			return nil, err
		}
		mailClient, err := mail.mailClient(network())
		if err != nil {
			return nil, err
		}
		app, ok := mailClient.(urMailAppClient)
		if !ok {
			return nil, errUrMailAppUnsupported
		}
		return app, nil
	}
	method := func(name string, confirm bool, handle func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{
			Name:    name,
			Confirm: confirm,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailAppParams{}
				app, err := client(call, params, func() string { return params.Network })
				if err != nil {
					return nil, err
				}
				return handle(ctx, app, params)
			},
		}
	}
	entryIdOf := func(params *urMailAppParams) (sidecar.Id, error) {
		if params.EntryId == nil || *params.EntryId == (sidecar.Id{}) {
			return sidecar.Id{}, errors.New("no entry id")
		}
		return *params.EntryId, nil
	}
	return []*sidecar.DaemonMethod{
		method(urMethodMailCoverage, false, func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error) {
			coverage, err := app.ReceiverCoverage(ctx)
			if err != nil {
				return nil, err
			}
			return &urMailCoverageReply{Coverage: string(coverage), Copy: sidecar.MailCoverageCopy(coverage)}, nil
		}),
		method(urMethodMailPeople, false, func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error) {
			people, err := app.People(ctx)
			if err != nil {
				return nil, err
			}
			reply := &urMailPeopleReply{People: []*urMailPerson{}}
			for _, person := range people {
				memberId := person.MemberId
				addresses := append([]string{}, person.Addresses...)
				reply.People = append(reply.People, &urMailPerson{MemberId: &memberId, Role: urMailRoleWord(person.Role), Me: person.Me, Addresses: addresses})
			}
			return reply, nil
		}),
		method(urMethodMailVaultList, true, func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error) {
			entries, err := app.VaultEntries(ctx)
			if err != nil {
				return nil, err
			}
			reply := &urMailVaultListReply{Entries: []*urMailVaultEntry{}}
			for _, entry := range entries {
				reply.Entries = append(reply.Entries, urMailVaultEntryOf(entry))
			}
			return reply, nil
		}),
		method(urMethodMailVaultGet, true, func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error) {
			entryId, err := entryIdOf(params)
			if err != nil {
				return nil, err
			}
			entry, err := app.VaultEntry(ctx, entryId)
			if err != nil {
				return nil, err
			}
			return &urMailVaultEntryReply{Entry: urMailVaultEntryOf(entry)}, nil
		}),
		{
			Name:    urMethodMailVaultPut,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailVaultPutParams{}
				app, err := client(call, params, func() string { return params.Network })
				if err != nil {
					return nil, err
				}
				update, err := params.update()
				if err != nil {
					return nil, err
				}
				entry, err := app.UpdateVaultEntry(ctx, update)
				if err != nil {
					return nil, err
				}
				return &urMailVaultEntryReply{Entry: urMailVaultEntryOf(entry)}, nil
			},
		},
		method(urMethodMailVaultRemove, true, func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error) {
			entryId, err := entryIdOf(params)
			if err != nil {
				return nil, err
			}
			if err := app.DeleteVaultEntry(ctx, entryId); err != nil {
				return nil, err
			}
			return &urMailDoneReply{}, nil
		}),
		method(urMethodMailVaultUsedAt, true, func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error) {
			entryId, err := entryIdOf(params)
			if err != nil {
				return nil, err
			}
			usedAts, err := app.UsedAt(ctx, entryId)
			if err != nil {
				return nil, err
			}
			reply := &urMailUsedAtReply{UsedAt: []*urMailUsedAt{}}
			for _, usedAt := range usedAts {
				reply.UsedAt = append(reply.UsedAt, &urMailUsedAt{
					RegistrableDomain: usedAt.GetRegistrableDomain(), FirstMs: urMailMillisOf(usedAt.GetFirst()), LastMs: urMailMillisOf(usedAt.GetLast()),
				})
			}
			return reply, nil
		}),
		method(urMethodMailCodes, true, func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error) {
			var since time.Time
			if 0 < params.SinceMs {
				since = time.UnixMilli(params.SinceMs)
			}
			codes, err := app.MailedOneTimeCodes(ctx, since)
			if err != nil {
				return nil, err
			}
			reply := &urMailCodesReply{Codes: []*urMailCode{}}
			for _, code := range codes {
				// a login's own code takes an unlock (mail.secret.reveal), whatever the core answers here
				if code.Source == sidecar.MailOneTimeCodeMail {
					reply.Codes = append(reply.Codes, urMailCodeOf(code))
				}
			}
			return reply, nil
		}),
	}
}

// The update the params name, refusing a one-time auth both set and cleared, or one with an algorithm no word names.
func (self *urMailVaultPutParams) update() (*sidecar.MailVaultEntryUpdate, error) {
	update := &sidecar.MailVaultEntryUpdate{
		Address: self.Address, Title: self.Title, Username: self.Username, Password: self.Password, Rotate: self.Rotate, Notes: self.Notes,
		Urls: self.Urls, ClearTotp: self.ClearTotp,
	}
	if self.EntryId != nil {
		update.EntryId = *self.EntryId
	}
	if self.Totp != nil {
		if self.ClearTotp {
			return nil, errors.New("a one-time auth both set and cleared")
		}
		algorithm, ok := urMailTotpAlgorithmOf(self.Totp.Algorithm)
		if !ok {
			return nil, errors.New("a one-time auth's algorithm is sha1, sha256 or sha512")
		}
		update.Totp = &protocol.VaultTotp{Secret: self.Totp.Secret, Algorithm: algorithm, Digits: self.Totp.Digits, Period: self.Totp.Period}
	}
	return update, nil
}

// The algorithm a word names.
func urMailTotpAlgorithmOf(word string) (protocol.VaultTotpAlgorithm, bool) {
	switch word {
	case "sha1":
		return protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA1, true
	case "sha256":
		return protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA256, true
	case "sha512":
		return protocol.VaultTotpAlgorithm_VAULT_TOTP_SHA512, true
	}
	return protocol.VaultTotpAlgorithm_VAULT_TOTP_ALGORITHM_UNSPECIFIED, false
}

// An entry as the methods answer it: no password, now or earlier, no notes, no TOTP secret and no passkey's private key.
func urMailVaultEntryOf(entry *protocol.VaultEntry) *urMailVaultEntry {
	reply := &urMailVaultEntry{
		Address:     entry.GetAddress(),
		Title:       entry.GetTitle(),
		Username:    entry.GetUsername(),
		Urls:        append([]string{}, entry.GetUrls()...),
		HasPassword: entry.GetPassword() != "",
		HasNotes:    entry.GetNotes() != "",
		HasTotp:     0 < len(entry.GetTotp().GetSecret()),
		CreatedMs:   urMailMillisOf(entry.GetCreated()),
		UpdatedMs:   urMailMillisOf(entry.GetUpdated()),
		State:       urMailVaultStateWord(entry.GetState()),
	}
	if entryId, err := sidecar.IdFromBytes(entry.GetEntryId()); err == nil {
		reply.EntryId = &entryId
	}
	if passkey := entry.GetPasskey(); passkey != nil {
		reply.Passkey = &urMailVaultPasskey{
			CredentialId: passkey.GetCredentialId(), RpId: passkey.GetRpId(), UserHandle: passkey.GetUserHandle(),
			UserName: passkey.GetUserName(), CreatedMs: urMailMillisOf(passkey.GetCreated()),
		}
	}
	return reply
}

// A code as mail.codes answers it.
func urMailCodeOf(code *sidecar.MailOneTimeCode) *urMailCode {
	reply := &urMailCode{Code: code.Code, Source: string(code.Source), Address: code.Address}
	if code.MessageId != (sidecar.Id{}) {
		messageId := code.MessageId
		reply.MessageId = &messageId
		reply.Month = uint32(code.Month)
	}
	if !code.Time.IsZero() {
		reply.TimeMs = code.Time.UnixMilli()
	}
	return reply
}

// A vault entry's state's word.
func urMailVaultStateWord(state protocol.VaultEntryState) string {
	switch state {
	case protocol.VaultEntryState_VAULT_ENTRY_LIVE:
		return "live"
	case protocol.VaultEntryState_VAULT_ENTRY_BURNED:
		return "burned"
	}
	return "unknown"
}

// A member role's word.
func urMailRoleWord(role bridge.MemberRole) string {
	switch role {
	case bridge.MemberRole_MEMBER_ROLE_OWNER:
		return "owner"
	case bridge.MemberRole_MEMBER_ROLE_ADMIN:
		return "admin"
	case bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN:
		return "network_admin"
	case bridge.MemberRole_MEMBER_ROLE_IT_ADMIN:
		return "it_admin"
	case bridge.MemberRole_MEMBER_ROLE_BILLING_ADMIN:
		return "billing_admin"
	case bridge.MemberRole_MEMBER_ROLE_AUDITOR:
		return "auditor"
	case bridge.MemberRole_MEMBER_ROLE_MEMBER:
		return "member"
	}
	return "unknown"
}

// Milliseconds since the epoch as an int64, the largest for one past it.
func urMailMillisOf(millis uint64) int64 {
	return int64(min(millis, uint64(1<<63-1)))
}

// The daemon's MailClient as the inbox methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailInboxClient interface {
	ListSelected(ctx context.Context, selection *sidecar.MailInboxSelect, args *sidecar.MailListArgs) (*sidecar.MailInboxPage, error)
	ReadMessage(ctx context.Context, ref sidecar.MailMessageRef) (*sidecar.MailInboxRead, error)
	ReadMessageHead(ctx context.Context, ref sidecar.MailMessageRef, withholdSignIn bool) (*sidecar.MailInboxMessage, error)
	ReadSent(ctx context.Context, ref sidecar.MailMessageRef) (*sidecar.MailSentMessage, error)
	ReadSentPicture(ctx context.Context, ref sidecar.MailMessageRef, number int) (*sidecar.MailSentImage, error)
	LoadSentPictures(ctx context.Context, ref sidecar.MailMessageRef) (sidecar.Id, error)
	ReadLoadedPicture(ctx context.Context, ref sidecar.MailMessageRef, load sidecar.Id, number int) (*sidecar.MailSentImage, error)
	OpenFile(ctx context.Context, ref sidecar.MailMessageRef, number int) (*sidecar.MailOpenedFile, error)
	CheckMessage(ctx context.Context, ref sidecar.MailMessageRef) error
	Drafts(ctx context.Context) ([]*sidecar.MailDraft, error)
	KeepDraft(ctx context.Context, draft *sidecar.MailDraft) error
	DropDraft(ctx context.Context, id sidecar.Id) error
	Find(ctx context.Context, args *sidecar.MailFindArgs) (*sidecar.MailFindResult, error)
	AttachDraftFile(ctx context.Context, draftId sidecar.Id, name string, source io.Reader) (*sidecar.MailDraftFile, error)
	DetachDraftFile(ctx context.Context, draftId sidecar.Id, fileId sidecar.Id) error
	Unread(ctx context.Context) (*sidecar.MailInboxUnread, error)
	SearchMessages(ctx context.Context, args *sidecar.MailSearchArgs) (*sidecar.MailSearchPage, error)
	SetMessageFlags(ctx context.Context, refs []sidecar.MailMessageRef, flags *sidecar.MailInboxFlags) (*sidecar.MailInboxFlagsResult, error)
}

var _ urMailInboxClient = (*sidecar.MailClient)(nil)

// What a confirmed flag call can use after checking its caller.
type urMailFlagsTarget interface {
	mailFlagsClient(ctx context.Context, network string, pid int) (urMailInboxClient, error)
}

// Refuses flag changes when the caller cannot be identified as outside the hosted Harness runs.
var errUrMailFlagsPersonOnly = errors.New("changing mail flags requires a confirmed caller outside a harness")

// Refuses a message as it was sent to a caller that cannot be identified as outside the hosted Harness runs.
var errUrMailScreenPersonOnly = errors.New("a message as it was sent is for the person's own app, never under a harness")

// Opens the chosen mailbox only after checking the caller against every hosted network's runs.
func (self *urDaemonNetwork) mailFlagsClient(ctx context.Context, network string, pid int) (urMailInboxClient, error) {
	if self.daemon == nil || pid <= 0 {
		return nil, errUrMailFlagsPersonOnly
	}
	networkId, err := self.daemon.ResolveNetwork(&sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, network)
	if err != nil {
		return nil, err
	}
	var running *sidecar.Sidecar
	for _, hosted := range self.hosted() {
		if hosted.Sidecar.HarnessAncestor(ctx, pid) {
			return nil, errUrMailFlagsPersonOnly
		}
		if hosted.NetworkId == networkId {
			running = hosted.Sidecar
		}
	}
	if running == nil {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	return startUrMailClient(running)
}

// What taints the caller's harness runs before outside mail reaches it: the hosted network's Sidecar.TaintAncestorRuns.
type urMailTaintTarget interface {
	// Taints, fsynced, each run of network's Sidecar whose harness process is an ancestor of pid.
	taintMailCaller(ctx context.Context, network string, pid int) error
}

// The hosted network's Sidecar, as mailClient resolves it, taints the runs pid's ancestry binds.
func (self *urDaemonNetwork) taintMailCaller(ctx context.Context, network string, pid int) error {
	if self.daemon == nil {
		return fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	networkId, err := self.daemon.ResolveNetwork(&sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, network)
	if err != nil {
		return err
	}
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	return running.TaintAncestorRuns(ctx, pid)
}

// mail.list's params: the folder by its word, a selection, and the page's place and size.
type urMailListParams struct {
	Network string `json:"network,omitempty"`
	// inbox (the default), sent, spam, trash, archive (QD-1477's archive label), all or label (sidecar.ParseMailFolder).
	Folder string `json:"folder,omitempty"`
	Label  string `json:"label,omitempty"`
	// sidecar.MailInboxSelect's: messages to these addresses, to any name of these burners, or All inboxes.
	Addresses    []string `json:"addresses,omitempty"`
	BurnerLabels []string `json:"burner_labels,omitempty"`
	Inboxes      bool     `json:"inboxes,omitempty"`
	// A next_cursor an earlier page answered; "" for the newest.
	Cursor string `json:"cursor,omitempty"`
	// The most messages; 0 for the core's page size.
	Limit int `json:"limit,omitempty"`
}

// mail.search's params, as sidecar.MailSearchArgs names them.
type urMailSearchParams struct {
	Network string `json:"network,omitempty"`
	Text    string `json:"text"`
	// Spam and Trash, which a search leaves out unless asked.
	Spam  bool `json:"spam,omitempty"`
	Trash bool `json:"trash,omitempty"`
	// The whole mailbox, which a designated indexer may answer, rather than its latest months.
	Older bool `json:"older,omitempty"`
	// The most messages; 0 for the core's page size.
	Limit int `json:"limit,omitempty"`
}

// A message's id as mail.list names it.
type urMailMessageParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id"`
}

// mail.read's params.
type urMailReadParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id"`
	// what a list says of the message, without its text, headers and files
	Head bool `json:"head,omitempty"`
	// with Head, no more of sign-in mail than an agent is given (MailClient.ReadMessageHead)
	WithholdSignIn bool `json:"withhold_sign_in,omitempty"`
}

// mail.read's reply.
type urMailReadReply struct {
	Message *sidecar.MailInboxRead `json:"message"`
}

// mail.read_sent's reply.
type urMailReadSentReply struct {
	Message *sidecar.MailSentMessage `json:"message"`
}

// mail.read_picture's params: the message, and the picture by its number in mail.read_sent's reply.
type urMailReadPictureParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id"`
	Picture int    `json:"picture"`
	// For one from the web, what mail.load_pictures answered.
	Load *sidecar.Id `json:"load,omitempty"`
}

// mail.load_pictures' reply.
type urMailLoadPicturesReply struct {
	Load *sidecar.Id `json:"load,omitempty"`
	// this device loads none
	Off bool `json:"off,omitempty"`
}

// mail.read_picture's reply.
type urMailReadPictureReply struct {
	*sidecar.MailSentImage
	Data []byte `json:"data,omitempty"`
	// this device never shows it: nothing else is said
	Refused bool `json:"refused,omitempty"`
}

// A mail read which only names its network.
type urMailNetworkParams struct {
	Network string `json:"network,omitempty"`
}

// mail.flags' params: the messages by their ids, and what changes of each.
type urMailFlagsParams struct {
	Network string   `json:"network,omitempty"`
	Ids     []string `json:"ids"`
	sidecar.MailInboxFlags
}

// What the inbox methods make none of: a MailClient that predates them, and a caller whose process the system did
// not report, which outside mail is never answered to.
var (
	errUrMailInboxUnsupported = errors.New("this daemon's mail has no inbox calls")
	errUrMailCallerUnread     = errors.New("the caller's process cannot be read, so no outside mail is returned")
)

// The inbox methods over target, when it hosts Sidecars that run mail (the file's comment).
func urMailInboxMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	mail, ok := target.(urMailTarget)
	if !ok {
		return nil
	}
	client := func(network string) (urMailInboxClient, error) {
		mailClient, err := mail.mailClient(network)
		if err != nil {
			return nil, err
		}
		inbox, ok := mailClient.(urMailInboxClient)
		if !ok {
			return nil, errUrMailInboxUnsupported
		}
		return inbox, nil
	}
	// the caller's runs tainted before an answer holding outside mail goes out (the file's comment)
	taint := func(ctx context.Context, call *sidecar.DaemonCall, network string) error {
		taints, ok := target.(urMailTaintTarget)
		if !ok || call.Hello == nil || call.Hello.PeerPid <= 0 {
			return errUrMailCallerUnread
		}
		return taints.taintMailCaller(ctx, network, int(call.Hello.PeerPid))
	}
	// the mailbox for the person's own screen: a message as it was sent and its pictures are no agent's to read, so a
	// caller under a harness, or one nobody can name, gets none of them
	screen := func(ctx context.Context, call *sidecar.DaemonCall, network string) (urMailInboxClient, error) {
		person, ok := target.(urMailFlagsTarget)
		pid := urCallPid(call)
		if !ok || pid <= 0 {
			return nil, errUrMailScreenPersonOnly
		}
		return person.mailFlagsClient(ctx, network, pid)
	}
	files := newUrMailFiles(sidecar.RealClock{})
	untrusted := func(message *sidecar.MailInboxMessage) bool {
		return message.Trust != string(sidecar.MailTrustMember)
	}
	return append([]*sidecar.DaemonMethod{
		{
			Name: urMethodMailList,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailListParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				folder, err := sidecar.ParseMailFolder(params.Folder, params.Label)
				if err != nil {
					return nil, err
				}
				args := &sidecar.MailListArgs{Folder: folder, Label: params.Label, Limit: params.Limit}
				if params.Cursor != "" {
					if args.After, err = sidecar.ParseMailListCursor(params.Cursor); err != nil {
						return nil, err
					}
				}
				if params.Limit < 0 {
					return nil, errors.New("a page's limit is not negative")
				}
				inbox, err := client(params.Network)
				if err != nil {
					return nil, err
				}
				selection := &sidecar.MailInboxSelect{Addresses: params.Addresses, BurnerLabels: params.BurnerLabels, Inboxes: params.Inboxes}
				page, err := inbox.ListSelected(ctx, selection, args)
				if err != nil {
					return nil, err
				}
				if slices.ContainsFunc(page.Messages, untrusted) || slices.ContainsFunc(page.Waiting, untrusted) {
					if err := taint(ctx, call, params.Network); err != nil {
						return nil, err
					}
				}
				return page, nil
			},
		},
		{
			Name: urMethodMailRead,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailReadParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				ref, err := sidecar.ParseMailMessageRef(params.Id)
				if err != nil {
					return nil, err
				}
				inbox, err := client(params.Network)
				if err != nil {
					return nil, err
				}
				read := &sidecar.MailInboxRead{}
				if params.Head {
					head, err := inbox.ReadMessageHead(ctx, ref, params.WithholdSignIn)
					if err != nil {
						return nil, err
					}
					read.MailInboxMessage = *head
				} else if read, err = inbox.ReadMessage(ctx, ref); err != nil {
					return nil, err
				}
				if untrusted(&read.MailInboxMessage) {
					if err := taint(ctx, call, params.Network); err != nil {
						return nil, err
					}
				}
				return &urMailReadReply{Message: read}, nil
			},
		},
		{
			Name: urMethodMailReadSent,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailMessageParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				ref, err := sidecar.ParseMailMessageRef(params.Id)
				if err != nil {
					return nil, err
				}
				inbox, err := screen(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				message, err := inbox.ReadSent(ctx, ref)
				if err != nil {
					return nil, err
				}
				return &urMailReadSentReply{Message: message}, nil
			},
		},
		{
			Name: urMethodMailReadPicture,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailReadPictureParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				ref, err := sidecar.ParseMailMessageRef(params.Id)
				if err != nil {
					return nil, err
				}
				inbox, err := screen(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				var image *sidecar.MailSentImage
				if params.Load == nil {
					image, err = inbox.ReadSentPicture(ctx, ref, params.Picture)
				} else {
					image, err = inbox.ReadLoadedPicture(ctx, ref, *params.Load, params.Picture)
				}
				if errors.Is(err, sidecar.ErrMailSentPicture) {
					// an answer and no failure: asking again changes nothing
					return &urMailReadPictureReply{Refused: true}, nil
				}
				if err != nil {
					return nil, err
				}
				return &urMailReadPictureReply{MailSentImage: image, Data: image.Data}, nil
			},
		},
		{
			Name: urMethodMailLoadPictures,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailMessageParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				ref, err := sidecar.ParseMailMessageRef(params.Id)
				if err != nil {
					return nil, err
				}
				inbox, err := screen(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				load, err := inbox.LoadSentPictures(ctx, ref)
				if errors.Is(err, sidecar.ErrMailSentPicturesOff) {
					return &urMailLoadPicturesReply{Off: true}, nil
				}
				if err != nil {
					return nil, err
				}
				return &urMailLoadPicturesReply{Load: &load}, nil
			},
		},
		{
			Name: urMethodMailReadFile,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailReadFileParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				ref, err := sidecar.ParseMailMessageRef(params.Id)
				if err != nil {
					return nil, err
				}
				inbox, err := screen(ctx, call, params.Network)
				if err != nil {
					return nil, err
				}
				return files.part(ctx, urMailFileKey{network: params.Network, ref: ref, number: params.File}, params.Offset,
					func() error { return inbox.CheckMessage(ctx, ref) },
					func(ctx context.Context) (*sidecar.MailOpenedFile, error) {
						return inbox.OpenFile(ctx, ref, params.File)
					})
			},
		},
		{
			Name: urMethodMailSearch,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailSearchParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				inbox, err := client(params.Network)
				if err != nil {
					return nil, err
				}
				page, err := inbox.SearchMessages(ctx, &sidecar.MailSearchArgs{
					Text: params.Text, IncludeSpam: params.Spam, IncludeTrash: params.Trash, More: params.Older, PageSize: params.Limit,
				})
				if err != nil {
					return nil, err
				}
				if slices.ContainsFunc(page.Messages, func(message *sidecar.MailSearchMessage) bool { return untrusted(&message.MailInboxMessage) }) {
					if err := taint(ctx, call, params.Network); err != nil {
						return nil, err
					}
				}
				return page, nil
			},
		},
		{
			Name: urMethodMailUnread,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				inbox, err := client(params.Network)
				if err != nil {
					return nil, err
				}
				// counts, addresses of this network and burners' labels: no word a sender wrote
				return inbox.Unread(ctx)
			},
		},
		{
			Name:    urMethodMailFlags,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				flagTarget, ok := target.(urMailFlagsTarget)
				pid := urCallPid(call)
				if !ok || !call.Confirmed || pid <= 0 {
					return nil, errUrMailFlagsPersonOnly
				}
				params := &urMailFlagsParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				refs := make([]sidecar.MailMessageRef, 0, len(params.Ids))
				for _, id := range params.Ids {
					ref, err := sidecar.ParseMailMessageRef(id)
					if err != nil {
						return nil, err
					}
					refs = append(refs, ref)
				}
				inbox, err := flagTarget.mailFlagsClient(ctx, params.Network, pid)
				if err != nil {
					return nil, err
				}
				return inbox.SetMessageFlags(ctx, refs, &params.MailInboxFlags)
			},
		},
	}, slices.Concat(urMailDraftMethods(screen), urMailAttachMethods(screen), urMailFindMethods(screen))...)
}

// The member's private Burner settings, both operations bound to a consented device by the core.
type urMailInboxSettingsClient interface {
	InboxSettings(ctx context.Context) (map[string]*sidecar.MailInboxPreference, error)
	SetInboxSettings(ctx context.Context, update *sidecar.MailInboxPreferenceUpdate) error
}

var _ urMailInboxSettingsClient = (*sidecar.MailClient)(nil)

// A change to one address's private inbox preferences on the paired network.
type urMailInboxSettingsParams struct {
	Network string `json:"network,omitempty"`
	sidecar.MailInboxPreferenceUpdate
}

// The confirmed settings methods over target, when it hosts Sidecars that run mail.
func urMailInboxSettingsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	mail, ok := target.(urMailTarget)
	if !ok {
		return nil
	}
	client := func(network string) (urMailInboxSettingsClient, error) {
		mailClient, err := mail.mailClient(network)
		if err != nil {
			return nil, err
		}
		settings, ok := mailClient.(urMailInboxSettingsClient)
		if !ok {
			return nil, errors.New("this daemon's mail has no inbox settings")
		}
		return settings, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodMailInboxSettings,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				settings, err := client(params.Network)
				if err != nil {
					return nil, err
				}
				return settings.InboxSettings(ctx)
			},
		},
		{
			Name:    urMethodMailInboxSettingsSet,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailInboxSettingsParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				settings, err := client(params.Network)
				if err != nil {
					return nil, err
				}
				if err := settings.SetInboxSettings(ctx, &params.MailInboxPreferenceUpdate); err != nil {
					return nil, err
				}
				return &urMailDoneReply{}, nil
			},
		},
	}
}
