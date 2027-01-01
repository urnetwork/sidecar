//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's send methods (QD-853, owner decision 288; §5.8, §14.5, §15.10, §18.5, D-CORE-13, I-7, I-8, I-13):
// mail.check_send, mail.send_result, mail.sends and mail.send, what a remote-mode app's SidecarMail.CheckSend,
// GetSendResult, Inbox().Sends and Send call, so a desktop app on ur daemon composes, sends and follows mail as a
// phone's app does in its own core.
// Each acts on the call's network (§5.8's network rule) through its Sidecar's MailClient:
//
//	check_send    the draft's fields in, the root's SmtpSendCheck out as JSON: per recipient domain the mode, the
//	              encoded bytes, the DATA cap, the expected delay in ms and the prediction, each enum by its number.
//	              A plain read that signs and sends nothing, so no Confirm (D-CORE-13). The default backend is the
//	              call's Sidecar's MailClient.CheckSend (QD-1122): the daemon's bound sender's check, or through the
//	              member's p/ where it binds none
//	send_result   a send_id in, the root's SmtpSendResult out as JSON: per recipient domain the outcome with what it
//	              carries, in or/'s MailOutcome names and numbers, and a send no device of the member wrote is
//	              ErrMailSendUnknown. A plain read too. The default backend is MailClient.SendResult, or/'s record by
//	              the send_id it names, so a desktop app's daemon follows its phone's sends as its own (§18.5)
//	cancel_send   a send_id in, and send_result's reply out once the mail that waited is taken back (mail_send_cancel.go),
//	              ErrMailSendNotWaiting where it no longer waits. A Confirm method: a person's act in the app's UI
//	outside_sender  who sends this network's mail to outside addresses from here (MailClient.OutsideSender): here, computer
//	              or none, "" where it can't be told. A plain read
//	waiting_sends the member's mail that still waits in the outbox, newest first, each with what cancel_send takes. A
//	              plain read
//	other_receivers  whether another device of the network receives its mail now (MailClient.OtherReceivers): some or none,
//	              "" where it can't be told. What a person hears before and after disable. A plain read
//	disable       mail off on this device alone (MailClient.Disable, mail_disable.go); it stays on for the network. A
//	              Confirm method
//	sends         a page of the member's sends out, newest first, or with open the ones on their way or needing the
//	              person: each its send_id, where it stands, its copy in Sent as mail.list shows one, and its outcomes
//	              as send_result's. A plain read too. The default backend is MailClient.ListSends (mail_send_list.go)
//	send          the draft's fields in, through MailClient.SubmitSend (mail_send_gate.go): a send to the network's own
//	              addresses deposits at once, and one naming any outside recipient waits on the daemon's gate as a
//	              submission waits (§15.10's step 1), answered with the approval it waits on and nothing kept or sent;
//	              once a person approves on another approval-capable device (`ur approve <id>`), the same draft sent
//	              again goes. Not a Confirm method: I-8's approval is the gate's, and the caller's word adds nothing
//
// A reply's thread, a draft's id and its files are for the person's own app and commands: check_send and send refuse
// them from a caller under a harness, or one nobody can name, since an approver sees no thread and the files are the
// person's.
//
// Params are read strictly. A reply carries ids, the addresses the person named, outcome words and numbers, never a
// key or a token, which the reply walk holds it to (I-7). Addresses and subjects go only between the app and its
// daemon: nothing here logs one, and no refusal names one (I-13). ur daemon registers the methods (cli's
// daemon_mail_send.go); ur native-host relays none of them. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The methods.
const (
	// A remote-mode app's SidecarMail.CheckSend.
	DaemonMethodMailCheckSend = "mail.check_send"
	// A remote-mode app's SidecarMail.GetSendResult.
	DaemonMethodMailSendResult = "mail.send_result"
	// A remote-mode app's SidecarMail.CancelSend.
	DaemonMethodMailCancelSend = "mail.cancel_send"
	// A remote-mode app's SidecarMailInbox.Sends.
	DaemonMethodMailSends = "mail.sends"
	// A remote-mode app's SidecarMail.Send.
	DaemonMethodMailSend = "mail.send"
	// A shell presents a draft, with no authority to approve it.
	DaemonMethodMailAgentSend = "mail.agent_send"
	// Who sends the network's mail to outside addresses from here.
	DaemonMethodMailOutsideSender = "mail.outside_sender"
	// The member's mail that waits in the outbox.
	DaemonMethodMailWaitingSends = "mail.waiting_sends"
	// Whether another device of the network receives its mail now.
	DaemonMethodMailOtherReceivers = "mail.other_receivers"
	// Mail off on this device.
	DaemonMethodMailDisable = "mail.disable"
)

// The longest one mail.send with files takes: 20 min, all that a message takes (MailSendSettings.MessageMaxByteCount)
// over a line of about 350 kbit/s.
const daemonMailSendFilesTimeout = 20 * time.Minute

// mail.outside_sender's, mail.waiting_sends's, mail.other_receivers's and mail.disable's params.
type DaemonMailNetworkParams struct {
	// The call's network, empty for .ur's or the only one (§5.8).
	Network string `json:"network,omitempty"`
}

// mail.outside_sender's reply.
type DaemonMailOutsideSenderReply struct {
	// MailOutsideSender's word: here, computer, none or "".
	Sender string `json:"sender"`
}

// mail.other_receivers's reply.
type DaemonMailOtherReceiversReply struct {
	// MailOtherReceivers's word: some, none or "".
	Others string `json:"others"`
}

// mail.waiting_sends's reply.
type DaemonMailWaitingSendsReply struct {
	Sends []*DaemonMailWaitingSend `json:"sends"`
}

// One mail that waits (MailWaitingSend).
type DaemonMailWaitingSend struct {
	SendId Id     `json:"send_id"`
	From   string `json:"from"`
	// The outside recipients it waits for.
	Recipients       []string `json:"recipients"`
	Subject          string   `json:"subject,omitempty"`
	CreateTimeMillis int64    `json:"create_time_ms"`
}

// mail.disable's reply.
type DaemonMailDisableReply struct {
	// Mail is off here, but the log could not be told yet that this device receives no more; the daemon tries again.
	PermissionStands bool `json:"permission_stands,omitempty"`
}

// mail.check_send's and mail.send's params: a draft's fields, as MailSendArgs holds them, and the call's network.
type DaemonMailDraftParams struct {
	// The call's network, empty for .ur's or the only one (§5.8).
	Network string `json:"network,omitempty"`
	// One of the network's addresses this device may send as.
	From string `json:"from"`
	// From is one of the member's categories' addresses (MailSendArgs.Category).
	Category bool `json:"category,omitempty"`
	// The recipients, each an RFC 5321 address; at least one among the three.
	To  []string `json:"to,omitempty"`
	Cc  []string `json:"cc,omitempty"`
	Bcc []string `json:"bcc,omitempty"`
	// The subject and the plain-text body, UTF-8.
	Subject string `json:"subject,omitempty"`
	Text    string `json:"text,omitempty"`
	// A reply's thread (MailSendArgs.InReplyTo, References).
	InReplyTo  string   `json:"in_reply_to,omitempty"`
	References []string `json:"references,omitempty"`
	// The subject of the message it answers, for the person who approves it (MailSendArgs.ReplySubject).
	ReplySubject string `json:"reply_subject,omitempty"`
	// Its files, each attached to the draft draft_id (MailSendArgs.Files).
	DraftId *Id              `json:"draft_id,omitempty"`
	Files   []*MailDraftFile `json:"files,omitempty"`
	// Send it though it was sent before (MailSendArgs.AgainMillis).
	AgainMillis int64 `json:"again_ms,omitempty"`
}

// Whether it has what only the person's own app may give (the file header).
func (self *DaemonMailDraftParams) personOnly() bool {
	return self.Category || self.InReplyTo != "" || len(self.References) != 0 || self.ReplySubject != "" || self.DraftId != nil || len(self.Files) != 0 || self.AgainMillis != 0
}

// The draft as MailSendArgs, ErrMailSendInvalid where it names no From or no recipient: the rest of its shape is the
// backend's to hold it to, as Send holds a draft.
func (self *DaemonMailDraftParams) sendArgs() (*MailSendArgs, error) {
	if self.From == "" || len(self.To)+len(self.Cc)+len(self.Bcc) == 0 {
		return nil, fmt.Errorf("%w: a message needs a From and a recipient", ErrMailSendInvalid)
	}
	draftId := Id{}
	if self.DraftId != nil {
		draftId = *self.DraftId
	}
	return &MailSendArgs{
		From: self.From, Category: self.Category, To: self.To, Cc: self.Cc, Bcc: self.Bcc, Subject: self.Subject, Text: self.Text,
		InReplyTo: self.InReplyTo, References: self.References, ReplySubject: self.ReplySubject, DraftId: draftId, Files: self.Files, AgainMillis: self.AgainMillis,
	}, nil
}

// mail.send_result's and mail.cancel_send's params.
type DaemonMailSendResultParams struct {
	// The call's network, empty for .ur's or the only one (§5.8).
	Network string `json:"network,omitempty"`
	// The send, as mail.send answered it.
	SendId *Id `json:"send_id"`
}

// mail.sends' params: MailSendListArgs, its cursor as a page names one.
type DaemonMailSendsParams struct {
	// The call's network, empty for .ur's or the only one (§5.8).
	Network string `json:"network,omitempty"`
	// The sends on their way or needing the person alone, in one answer that takes no cursor.
	Open   bool   `json:"open,omitempty"`
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// The list args the params name, ErrMailClientInvalid for a cursor no page named.
func (self *DaemonMailSendsParams) listArgs() (*MailSendListArgs, error) {
	args := &MailSendListArgs{Open: self.Open, Limit: self.Limit}
	if self.Cursor != "" {
		after, err := ParseMailListCursor(self.Cursor)
		if err != nil {
			return nil, err
		}
		args.After = after
	}
	return args, nil
}

// mail.check_send's reply: SmtpSendCheck, an entry a recipient domain in the order each first appears among the
// recipients.
type DaemonMailSendCheckReply struct {
	Domains []*DaemonMailDomainCheck `json:"domains"`
}

// One recipient domain's prediction (SmtpDomainCheck).
type DaemonMailDomainCheck struct {
	Domain string `json:"domain"`
	// SmtpMode's number: 0 unknown, 1 bdat, 2 data.
	Mode uint32 `json:"mode"`
	// The message's encoded bytes, and the DATA cap, 0 where no host recorded one.
	ByteCount    uint64 `json:"byte_count"`
	CapByteCount uint64 `json:"cap_byte_count"`
	// ExpectedDelay, in milliseconds.
	ExpectedDelayMillis int64 `json:"expected_delay_ms"`
	// SmtpCheckPrediction's number: 1 ok, 2 too_large, 3 unknown.
	Prediction uint32 `json:"prediction"`
	// About what the send uploads from this device, in whole MB, absent for not known (SmtpDomainCheck).
	UploadByteCount uint64 `json:"upload_byte_count,omitempty"`
}

// mail.send_result's reply: SmtpSendResult's outcomes, an entry a recipient domain in the order each first appears
// among the recipients.
type DaemonMailSendResultReply struct {
	Domains []*DaemonMailDomainOutcome `json:"domains"`
}

// mail.sends' reply: MailSendPage, each send's outcomes as send_result's.
type DaemonMailSendsReply struct {
	Sends      []*DaemonMailSendsEntry `json:"sends"`
	NextCursor string                  `json:"next_cursor,omitempty"`
	More       bool                    `json:"more,omitempty"`
	Untold     bool                    `json:"untold,omitempty"`
	Unreadable int                     `json:"unreadable"`
}

// One send of it (MailSendEntry).
type DaemonMailSendsEntry struct {
	SendId *Id `json:"send_id,omitempty"`
	// needs_attention, on_its_way, sent or unread; absent where the mailbox keeps no outcome of it.
	State      string                     `json:"state,omitempty"`
	TimeMillis uint64                     `json:"time_millis"`
	Message    *MailInboxMessage          `json:"message,omitempty"`
	Domains    []*DaemonMailDomainOutcome `json:"domains"`
}

// One recipient domain's outcome (SmtpDomainOutcome), in or/'s MailOutcome names and numbers.
type DaemonMailDomainOutcome struct {
	Domain string `json:"domain"`
	// SmtpMode's number.
	Mode uint32 `json:"mode"`
	// too_large: the message's encoded bytes and the DATA cap it passed.
	ByteCount    uint64 `json:"byte_count"`
	CapByteCount uint64 `json:"cap_byte_count"`
	// SmtpOutcomeKind's number: 1 sent, 2 queued, 3 deferred, 4 too_large, 5 refused, 6 tls_refused, 7 failed.
	Outcome uint32 `json:"outcome"`
	// refused: the MX's reply code.
	ReplyCode uint32 `json:"reply_code"`
	// deferred: how long the queue holds the message from the result's write, in milliseconds.
	RetryAfterMillis int64 `json:"retry_after_ms"`
	// The sending device's last write of this domain's result, in unix milliseconds; 0 for unknown.
	UpdateTimeMillis int64 `json:"update_time_ms"`
	// SmtpTlsLevel's number: 0 for none reached, 1 to 4 for TL1 to TL4. tls_refused: 4 where the person may allow the
	// domain (SmtpDomainOutcome.TlsLevel).
	TlsLevel uint32 `json:"tls_level"`
	// queued, where this device sends it itself: as DaemonMailDomainCheck's, absent for not known.
	UploadByteCount uint64 `json:"upload_byte_count,omitempty"`
	// deferred at a limit of the plan: which, and how much of it is used; absent for any other hold.
	Limit *QuotaRefusal `json:"limit,omitempty"`
	// deferred: the daily limit the network has used up, which holds the message back; absent for none.
	DayLimit *SmtpDayLimit `json:"day_limit,omitempty"`
}

// mail.send's reply: the send, or the approval it waits on.
type DaemonMailSendReply struct {
	// The send's id, its sent copy's and its Message-ID's left side (MailSendResult.SendId); nil while it waits.
	SendId *Id `json:"send_id,omitempty"`
	// The approval §5.4's gate holds the send for, which `ur approve` names; nil once the send went.
	ApprovalId *Id `json:"approval_id,omitempty"`
	// Each distinct recipient's outcome, To then Cc then Bcc; none for a retry the gate answered from its record.
	Recipients []*DaemonMailSendRecipient `json:"recipients,omitempty"`
	// The sent copy was kept in this device's member's mailbox.
	SentCopy bool `json:"sent_copy,omitempty"`
	// When this same mail was sent, in unix milliseconds, where the gate answered from its record: nothing was sent now.
	SentBeforeMillis int64 `json:"sent_before_ms,omitempty"`
}

// One recipient's outcome of a send.
type DaemonMailSendRecipient struct {
	// As the caller named it, lowercase.
	Address string `json:"address"`
	// MailSendOutcome's word: delivered, queued, unknown, refused, internet_refused, internet_waits or failed.
	Outcome string `json:"outcome"`
	// See MailSendRecipient.Limit; absent where nothing says it.
	Limit *QuotaRefusal `json:"limit,omitempty"`
}

// What the send methods act through, for the call's Sidecar: a nil Check, Result, Cancel, List or Send takes the Sidecar's
// MailClient.CheckSend, SendResult, CancelSend, ListSends or SubmitSend, and a Sidecar with no network or identity yet answers ErrMailUnbound,
// which an app reads as unavailable.
type DaemonMailSendBackends struct {
	// The check of the message a send of args would make (§14.5's Check).
	Check func(ctx context.Context, sidecar *Sidecar, args *MailSendArgs) (*SmtpSendCheck, error)
	// The outcomes of the send sendId names, ErrMailSendUnknown for none.
	Result func(ctx context.Context, sidecar *Sidecar, sendId Id) (*SmtpSendResult, error)
	// Takes the send sendId names back while it waits.
	Cancel func(ctx context.Context, sidecar *Sidecar, sendId Id) (*SmtpSendResult, error)
	// One page of the member's sends and their outcomes.
	List func(ctx context.Context, sidecar *Sidecar, args *MailSendListArgs) (*MailSendPage, error)
	// A host's submission of args, *ApprovalPendingError while the gate holds it.
	Send func(ctx context.Context, sidecar *Sidecar, args *MailSendArgs) (*MailSendResult, error)
	// Whether the call's process runs under a harness, true where it cannot be named. Nil asks the call's own network.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
}

// A reply's thread, a draft's id or files, from a caller that is not the person's own app.
var ErrMailSendPersonOnly = errors.New("mail send: a reply's thread and files are for the person's own app")

// The send methods of this daemon: a harness of any network it hosts counts as the caller's.
func (self *Daemon) MailSendMethods() []*DaemonMethod {
	return DaemonMailSendMethods(&DaemonMailSendBackends{UnderHarness: programDaemonUnderHarness(self)})
}

// The daemon's send methods over backends: mail.check_send, mail.send_result, mail.cancel_send, mail.sends, mail.send,
// mail.outside_sender, mail.waiting_sends, mail.other_receivers and mail.disable, each on its call's network, and only mail.cancel_send and
// mail.disable Confirm ones (the file header).
// The daemon's composition registers them with RegisterMethod.
func DaemonMailSendMethods(backends *DaemonMailSendBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonMailSendBackends{}
	}
	// the call's Sidecar's mail; no network or identity yet is unbound, which an app reads as unavailable
	mailOf := func(sidecar *Sidecar) (*MailClient, error) {
		client, err := sidecar.Mail()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMailUnbound, err)
		}
		return client, nil
	}
	checkOf := backends.Check
	if checkOf == nil {
		checkOf = func(ctx context.Context, sidecar *Sidecar, args *MailSendArgs) (*SmtpSendCheck, error) {
			client, err := mailOf(sidecar)
			if err != nil {
				return nil, err
			}
			return client.CheckSend(ctx, args)
		}
	}
	resultOf := backends.Result
	if resultOf == nil {
		resultOf = func(ctx context.Context, sidecar *Sidecar, sendId Id) (*SmtpSendResult, error) {
			client, err := mailOf(sidecar)
			if err != nil {
				return nil, err
			}
			return client.SendResult(ctx, sendId)
		}
	}
	cancelOf := backends.Cancel
	if cancelOf == nil {
		cancelOf = func(ctx context.Context, sidecar *Sidecar, sendId Id) (*SmtpSendResult, error) {
			client, err := mailOf(sidecar)
			if err != nil {
				return nil, err
			}
			return client.CancelSend(ctx, sendId)
		}
	}
	// the params, strictly
	decode := func(call *DaemonCall, params any) error {
		if err := decodeDaemonSocketParams(call, params); err != nil {
			return fmt.Errorf("%w: %w", ErrMailSendInvalid, err)
		}
		if call.Sidecar == nil {
			return ErrMailUnbound
		}
		return nil
	}
	// the outcomes of the send a call names, as answer gives them
	resultHandler := func(answer func(ctx context.Context, sidecar *Sidecar, sendId Id) (*SmtpSendResult, error)) func(ctx context.Context, call *DaemonCall) (any, error) {
		return func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &DaemonMailSendResultParams{}
			if err := decode(call, params); err != nil {
				return nil, err
			}
			if params.SendId == nil || *params.SendId == (Id{}) {
				return nil, fmt.Errorf("%w: a send's result names its send_id", ErrMailSendInvalid)
			}
			result, err := answer(ctx, call.Sidecar, *params.SendId)
			if err != nil {
				return nil, err
			}
			if result == nil {
				return nil, ErrMailSendUnknown
			}
			return newDaemonMailSendResultReply(result), nil
		}
	}
	listOf := backends.List
	if listOf == nil {
		listOf = func(ctx context.Context, sidecar *Sidecar, args *MailSendListArgs) (*MailSendPage, error) {
			client, err := mailOf(sidecar)
			if err != nil {
				return nil, err
			}
			return client.ListSends(ctx, args)
		}
	}
	sendOf := backends.Send
	if sendOf == nil {
		sendOf = func(ctx context.Context, sidecar *Sidecar, args *MailSendArgs) (*MailSendResult, error) {
			client, err := mailOf(sidecar)
			if err != nil {
				return nil, err
			}
			return client.SubmitSend(ctx, args)
		}
	}
	underHarness := backends.UnderHarness
	if underHarness == nil {
		underHarness = daemonSafetyApprovalUnderHarness
	}
	// a draft holds a From and a recipient
	draftOf := func(ctx context.Context, call *DaemonCall) (*MailSendArgs, error) {
		params := &DaemonMailDraftParams{}
		if err := decode(call, params); err != nil {
			return nil, err
		}
		if params.personOnly() && (call.Hello == nil || call.Hello.Agent != "" || call.Hello.fromContainer || call.Agent != nil || underHarness(ctx, call)) {
			return nil, ErrMailSendPersonOnly
		}
		return params.sendArgs()
	}
	// a method over the call's MailClient that takes its network alone
	clientHandler := func(answer func(ctx context.Context, client *MailClient) (any, error)) func(ctx context.Context, call *DaemonCall) (any, error) {
		return func(ctx context.Context, call *DaemonCall) (any, error) {
			if err := decode(call, &DaemonMailNetworkParams{}); err != nil {
				return nil, err
			}
			client, err := mailOf(call.Sidecar)
			if err != nil {
				return nil, err
			}
			return answer(ctx, client)
		}
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodMailOutsideSender,
			Network: true,
			Handler: clientHandler(func(ctx context.Context, client *MailClient) (any, error) {
				sender, err := client.OutsideSender(ctx)
				if err != nil {
					return nil, err
				}
				return &DaemonMailOutsideSenderReply{Sender: string(sender)}, nil
			}),
		},
		{
			Name:    DaemonMethodMailWaitingSends,
			Network: true,
			Handler: clientHandler(func(ctx context.Context, client *MailClient) (any, error) {
				sends, err := client.WaitingSends(ctx)
				if err != nil {
					return nil, err
				}
				return newDaemonMailWaitingSendsReply(sends), nil
			}),
		},
		{
			Name:    DaemonMethodMailOtherReceivers,
			Network: true,
			Handler: clientHandler(func(ctx context.Context, client *MailClient) (any, error) {
				others, err := client.OtherReceivers(ctx)
				if err != nil {
					return nil, err
				}
				return &DaemonMailOtherReceiversReply{Others: string(others)}, nil
			}),
		},
		{
			Name:    DaemonMethodMailDisable,
			Network: true,
			Confirm: true,
			Handler: clientHandler(func(ctx context.Context, client *MailClient) (any, error) {
				err := client.Disable(ctx)
				if err != nil && !client.DisabledHere() {
					return nil, err
				}
				return &DaemonMailDisableReply{PermissionStands: err != nil}, nil
			}),
		},
		{
			Name:    DaemonMethodMailCheckSend,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				args, err := draftOf(ctx, call)
				if err != nil {
					return nil, err
				}
				check, err := checkOf(ctx, call.Sidecar, args)
				if err != nil {
					return nil, err
				}
				if check == nil {
					return nil, fmt.Errorf("%w: the check answered nothing", ErrMailSendUnavailable)
				}
				return newDaemonMailSendCheckReply(check), nil
			},
		},
		{
			Name:    DaemonMethodMailSendResult,
			Network: true,
			Handler: resultHandler(resultOf),
		},
		{
			Name:    DaemonMethodMailCancelSend,
			Network: true,
			Confirm: true,
			Handler: resultHandler(cancelOf),
		},
		{
			Name:    DaemonMethodMailSends,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonMailSendsParams{}
				if err := decode(call, params); err != nil {
					return nil, err
				}
				args, err := params.listArgs()
				if err != nil {
					return nil, err
				}
				page, err := listOf(ctx, call.Sidecar, args)
				if err != nil {
					return nil, err
				}
				if page == nil {
					return nil, fmt.Errorf("%w: the list answered nothing", ErrMailSendUnavailable)
				}
				return newDaemonMailSendsReply(page), nil
			},
		},
		{
			Name: DaemonMethodMailAgentSend, Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonMailAgentSendParams{}
				if err := decode(call, params); err != nil {
					return nil, err
				}
				if params.personOnly() || call.mailUpload == nil || call.Sidecar == nil || call.Hello == nil || call.Hello.fromContainer || call.Hello.PeerPid <= 0 {
					return nil, ErrMailSendPersonOnly
				}
				upload := call.mailUpload
				if params.Part != nil {
					client, err := mailOf(call.Sidecar)
					if err != nil {
						return nil, err
					}
					if err := upload.part(call.NetworkId, params.Part, client.draftSettings()); err != nil {
						*upload = daemonMailUpload{}
						return nil, err
					}
					return &DaemonMailSendReply{}, nil
				}
				files := *upload
				*upload = daemonMailUpload{}
				if len(files.files) != params.FileCount || params.FileCount > 0 && (files.networkId != call.NetworkId || !files.complete) {
					return nil, ErrMailSendInvalid
				}
				args, err := params.sendArgs()
				if err != nil {
					return nil, err
				}
				if err := call.bindMailSender(ctx, args); err != nil {
					return nil, err
				}
				if params.FileCount > 0 {
					if err := args.includeMailFiles(files.names, files.files); err != nil {
						return nil, err
					}
					defer daemonPersonWait(ctx)()
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, daemonMailSendFilesTimeout)
					defer cancel()
				}
				sent, err := sendOf(ctx, call.Sidecar, args)
				var pending *ApprovalPendingError
				if errors.As(err, &pending) {
					return &DaemonMailSendReply{ApprovalId: &pending.ApprovalId}, nil
				}
				if err != nil {
					return nil, err
				}
				if sent == nil {
					return nil, ErrMailSendUncertain
				}
				return newDaemonMailSendReply(sent), nil
			},
		},
		{
			Name:    DaemonMethodMailSend,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				args, err := draftOf(ctx, call)
				if err != nil {
					return nil, err
				}
				if 0 < len(args.Files) {
					// its files take as long as the line does, which the request's own bound is not for
					defer daemonPersonWait(ctx)()
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, daemonMailSendFilesTimeout)
					defer cancel()
				}
				result, err := sendOf(ctx, call.Sidecar, args)
				var pending *ApprovalPendingError
				if errors.As(err, &pending) {
					approvalId := pending.ApprovalId
					return &DaemonMailSendReply{ApprovalId: &approvalId}, nil
				}
				if err != nil {
					return nil, err
				}
				if result == nil {
					return nil, fmt.Errorf("%w: the send answered nothing", ErrMailSendUncertain)
				}
				return newDaemonMailSendReply(result), nil
			},
		},
	}
}

// check's reply: its bound domains in order, an empty list for none.
func newDaemonMailSendCheckReply(check *SmtpSendCheck) *DaemonMailSendCheckReply {
	reply := &DaemonMailSendCheckReply{Domains: []*DaemonMailDomainCheck{}}
	for _, domain := range check.Domains {
		if domain == nil {
			continue
		}
		reply.Domains = append(reply.Domains, &DaemonMailDomainCheck{
			Domain:              domain.Domain,
			Mode:                uint32(domain.Mode),
			ByteCount:           domain.ByteCount,
			CapByteCount:        domain.CapByteCount,
			ExpectedDelayMillis: max(domain.ExpectedDelay.Milliseconds(), 0),
			Prediction:          uint32(domain.Prediction),
			UploadByteCount:     domain.UploadByteCount,
		})
	}
	return reply
}

// result's reply: its bound domains in order, an empty list for none. A time before the epoch reads unknown, as or/
// keeps none.
func newDaemonMailSendResultReply(result *SmtpSendResult) *DaemonMailSendResultReply {
	return &DaemonMailSendResultReply{Domains: daemonMailDomainOutcomesOf(result.Domains)}
}

// page's reply: its sends in order, an empty list for none.
func newDaemonMailSendsReply(page *MailSendPage) *DaemonMailSendsReply {
	reply := &DaemonMailSendsReply{
		Sends: []*DaemonMailSendsEntry{}, NextCursor: page.NextCursor, More: page.More, Untold: page.Untold, Unreadable: page.Unreadable,
	}
	for _, send := range page.Sends {
		if send == nil {
			continue
		}
		reply.Sends = append(reply.Sends, &DaemonMailSendsEntry{
			SendId: send.SendId, State: send.State, TimeMillis: send.TimeMillis, Message: send.Message,
			Domains: daemonMailDomainOutcomesOf(send.Domains),
		})
	}
	return reply
}

// The bound outcomes in order, an empty list for none.
func daemonMailDomainOutcomesOf(outcomes []*SmtpDomainOutcome) []*DaemonMailDomainOutcome {
	domains := []*DaemonMailDomainOutcome{}
	for _, outcome := range outcomes {
		if outcome == nil {
			continue
		}
		updateTimeMillis := int64(0)
		if !outcome.UpdateTime.IsZero() {
			updateTimeMillis = max(outcome.UpdateTime.UnixMilli(), 0)
		}
		domains = append(domains, &DaemonMailDomainOutcome{
			Domain:           outcome.Domain,
			Mode:             uint32(outcome.Mode),
			ByteCount:        outcome.ByteCount,
			CapByteCount:     outcome.CapByteCount,
			Outcome:          uint32(outcome.Outcome),
			ReplyCode:        outcome.ReplyCode,
			RetryAfterMillis: max(outcome.RetryAfter.Milliseconds(), 0),
			UpdateTimeMillis: updateTimeMillis,
			TlsLevel:         uint32(outcome.TlsLevel),
			UploadByteCount:  outcome.UploadByteCount,
			Limit:            outcome.Limit,
			DayLimit:         outcome.DayLimit,
		})
	}
	return domains
}

// sends' reply, an empty list for none.
func newDaemonMailWaitingSendsReply(sends []*MailWaitingSend) *DaemonMailWaitingSendsReply {
	reply := &DaemonMailWaitingSendsReply{Sends: []*DaemonMailWaitingSend{}}
	for _, send := range sends {
		if send == nil {
			continue
		}
		reply.Sends = append(reply.Sends, &DaemonMailWaitingSend{
			SendId: send.SendId, From: send.From, Recipients: append([]string{}, send.Recipients...), Subject: send.Subject,
			CreateTimeMillis: max(send.CreateTime.UnixMilli(), 0),
		})
	}
	return reply
}

// result's reply: the send and each recipient's outcome.
func newDaemonMailSendReply(result *MailSendResult) *DaemonMailSendReply {
	sendId := result.SendId
	reply := &DaemonMailSendReply{SendId: &sendId, SentCopy: result.SentCopy, SentBeforeMillis: mailSentBeforeMillis(result)}
	for _, recipient := range result.Recipients {
		if recipient == nil {
			continue
		}
		reply.Recipients = append(reply.Recipients, &DaemonMailSendRecipient{Address: recipient.Address, Outcome: string(recipient.Outcome), Limit: recipient.Limit})
	}
	return reply
}

// Only the daemon can associate a shell with a connected run. A standalone
// script may present a single draft. Ambiguous ancestry grants no session.
func (self *DaemonCall) bindMailSender(ctx context.Context, args *MailSendArgs) error {
	if self.Hello == nil || self.Hello.PeerPid <= 0 || self.Sidecar == nil || self.Hello.fromContainer {
		return ErrMailSendPersonOnly
	}
	runs, err := self.Sidecar.Runs()
	if err != nil {
		return err
	}
	args.agentAsksEach = true
	if self.Agent != nil {
		args.Action.AgentId = self.Agent.Id
	}
	return self.Sidecar.eachAncestorRun(ctx, int(self.Hello.PeerPid), func(current *RunStore, id Id) error {
		if current != runs || args.Action.RunId != nil && *args.Action.RunId != id {
			return ErrMailSendPersonOnly
		}
		file, err := runs.Get(id)
		if err != nil {
			return err
		}
		args.Action.RunId = &id
		args.ConnectedHarness = !file.NativeHarness && !file.Scheduled
		args.agentAsksEach = !args.ConnectedHarness
		return nil
	})
}

// Submit one file part, or the complete draft after the last part.
// A shell supplies bytes. It cannot name the person's stored files.
type DaemonMailAgentSendParams struct {
	DaemonMailDraftParams
	Part      *DaemonMailAgentPart `json:"part,omitempty"`
	FileCount int                  `json:"file_count,omitempty"`
}

// Ordered parts of one file on the calling control connection.
type DaemonMailAgentPart struct {
	Name   string `json:"name"`
	Index  int    `json:"index"`
	Offset int64  `json:"offset"`
	Data   []byte `json:"data"`
	Last   bool   `json:"last"`
}

// Hold at most one message on the connection, on a single network.
func (self *daemonMailUpload) part(network Id, part *DaemonMailAgentPart, settings *MailDraftSettings) error {
	if len(self.files) == 0 {
		self.networkId = network
	}
	if network == (Id{}) || network != self.networkId || part.Name == "" || len(part.Data) == 0 && !part.Last {
		return ErrMailSendInvalid
	}
	if int64(len(part.Data)) > settings.FilesMaxByteCount-self.byteCount || part.Index >= settings.FileMaxCount {
		return ErrMailDraftFilesTooLarge
	}
	if len(self.files) == 0 || self.complete {
		self.files = append(self.files, nil)
		self.names = append(self.names, part.Name)
	}
	i := len(self.files) - 1
	if part.Index != i || int64(len(self.files[i])) != part.Offset || self.names[i] != part.Name {
		return ErrMailSendInvalid
	}
	self.files[i] = append(self.files[i], part.Data...)
	self.byteCount += int64(len(part.Data))
	self.complete = part.Last
	return nil
}
