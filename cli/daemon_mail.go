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
//
// No method reads or changes the vault, §15.8's saved logins. Any program of the same person can set a control call's
// confirmation (owner decision 47), so a Confirm method would hand it a password, a note, a code or a passkey's
// signature. The names those methods had are closed (urMailClosedMethods), and they return with the computer's own
// unlock, which ur asks for itself. burner.create and burner.burn (cmd_burner.go) note an address in the vault and
// answer nothing out of it.
//
// Beside them, the methods for its Burner inbox (UI-HANDOFF.md section 5.4's sdk-mail-read; MailClient's
// mail_inbox.go calls, whose types are the replies):
//
//	mail.list            one page of a folder of the messages a selection takes, some addresses, some burners' labels
//	                     or All inboxes (MailClient.ListSelected), each with where it landed, its label, trust, code and
//	                     spam reason
//	mail.read            one message (MailClient.ReadMessage): its text, headers, attachments as links, its label's
//	                     stated basis and the address a reply goes out from
//	mail.unread          the Inbox folder's unread counts by address and burner (MailClient.Unread). A plain read
//	mail.flags           a person's changes to messages' seen, flagged and trash flags and their spam verdict
//	                     (MailClient.SetMessageFlags): a Confirm method for a known caller outside the hosted networks'
//	                     Harness runs (Q-MAILCAL-4). ur native-host relays none
//	mail.inbox_settings      the member's private inbox preferences (MailClient.InboxSettings)
//	mail.inbox_settings.set  a person's change to one inbox (MailClient.SetInboxSettings)
//	                         Both require a confirmed control call and the mailbox owner's consented device
//
// mail.list and mail.read are plain reads that sign nothing (D-CORE-13), and outside mail is untrusted (R-MAIL-10): an
// answer holding any first taints, fsynced, each run whose harness process is the caller's ancestor, by the peer pid
// the system reports and never one the caller writes (§5.8's control-mode reads, §16.7's pid ancestry), as
// control-mode search does, and a caller whose process cannot be read gets none of it.
//
// Params are read strictly. A reply carries ids, addresses, words, counts and mail, never a key or a token, which the
// daemon's reply walk holds it to. No method logs an address, and no refusal names one.

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The methods.
const (
	urMethodMailCoverage         = "mail.coverage"
	urMethodMailPeople           = "mail.people"
	urMethodMailList             = "mail.list"
	urMethodMailRead             = "mail.read"
	urMethodMailUnread           = "mail.unread"
	urMethodMailFlags            = "mail.flags"
	urMethodMailInboxSettings    = "mail.inbox_settings"
	urMethodMailInboxSettingsSet = "mail.inbox_settings.set"
)

// The vault's methods before 2026-12-23, and what a caller of one is told (the file's comment).
// TestUrDaemonHasNoVaultMethod holds the daemon to having none.
var urMailClosedMethods = []string{
	"mail.vault.ls", "mail.vault.get", "mail.vault.put", "mail.vault.rm", "mail.vault.used_at", "mail.vault.passkey.create",
	"mail.vault.passkey.assert", "mail.codes",
}

const urMailClosedSentence = "Saved logins open in the app only"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailAppMethods, urMailInboxMethods, urMailInboxSettingsMethods)
}

// The daemon's MailClient as these methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailAppClient interface {
	ReceiverCoverage(ctx context.Context) (sidecar.MailCoverage, error)
	People(ctx context.Context) ([]*sidecar.MailPerson, error)
}

var _ urMailAppClient = (*sidecar.MailClient)(nil)

// A method's params: the call's network.
type urMailAppParams struct {
	Network string `json:"network,omitempty"`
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
	method := func(name string, handle func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error)) *sidecar.DaemonMethod {
		return &sidecar.DaemonMethod{
			Name: name,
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
	return []*sidecar.DaemonMethod{
		method(urMethodMailCoverage, func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error) {
			coverage, err := app.ReceiverCoverage(ctx)
			if err != nil {
				return nil, err
			}
			return &urMailCoverageReply{Coverage: string(coverage), Copy: sidecar.MailCoverageCopy(coverage)}, nil
		}),
		method(urMethodMailPeople, func(ctx context.Context, app urMailAppClient, params *urMailAppParams) (any, error) {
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
	}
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

// The daemon's MailClient as the inbox methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailInboxClient interface {
	ListSelected(ctx context.Context, selection *sidecar.MailInboxSelect, args *sidecar.MailListArgs) (*sidecar.MailInboxPage, error)
	ReadMessage(ctx context.Context, ref sidecar.MailMessageRef) (*sidecar.MailInboxRead, error)
	Unread(ctx context.Context) (*sidecar.MailInboxUnread, error)
	SetMessageFlags(ctx context.Context, refs []sidecar.MailMessageRef, flags *sidecar.MailInboxFlags) (*sidecar.MailInboxFlagsResult, error)
}

var _ urMailInboxClient = (*sidecar.MailClient)(nil)

// What a confirmed flag call can use after checking its caller.
type urMailFlagsTarget interface {
	mailFlagsClient(ctx context.Context, network string, pid int) (urMailInboxClient, error)
}

// Refuses flag changes when the caller cannot be identified as outside the hosted Harness runs.
var errUrMailFlagsPersonOnly = errors.New("changing mail flags requires a confirmed caller outside a harness")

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
	return running.StartMail()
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

// mail.read's params: a message's id as mail.list names it.
type urMailReadParams struct {
	Network string `json:"network,omitempty"`
	Id      string `json:"id"`
}

// mail.read's reply.
type urMailReadReply struct {
	Message *sidecar.MailInboxRead `json:"message"`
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
	untrusted := func(message *sidecar.MailInboxMessage) bool {
		return message.Trust != string(sidecar.MailTrustMember)
	}
	return []*sidecar.DaemonMethod{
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
				if slices.ContainsFunc(page.Messages, untrusted) {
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
				read, err := inbox.ReadMessage(ctx, ref)
				if err != nil {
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
	}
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
