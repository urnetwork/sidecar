//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// One submission session (mail_submission.go's auth, rcpt and data rows; MAIL-M9-01), on go-smtp's Session and
// AuthSession, and what it submits through: MailClient.SubmitMessage (mail_submit.go) and MailClient.CheckSubmitRecipient,
// the RCPT check. No reply names an address, a subject or a credential, and nothing here logs one (I-7, I-13).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

// A same-network recipient no honored record holds, refused at RCPT.
var ErrMailSubmitUnknownRecipient = errors.New("mail submission: no such recipient here")

// The session's replies, as their codes say (RFC 3463, RFC 4954).
var (
	mailSubmitReplyAuthRequired = &smtp.SMTPError{Code: 530, EnhancedCode: smtp.EnhancedCode{5, 7, 0}, Message: "Authentication required"}
	mailSubmitReplyNoMail       = &smtp.SMTPError{Code: 503, EnhancedCode: smtp.EnhancedCode{5, 5, 1}, Message: "MAIL first"}
	mailSubmitReplyTooMany      = &smtp.SMTPError{Code: 452, EnhancedCode: smtp.EnhancedCode{4, 5, 3}, Message: "Too many recipients"}
	mailSubmitReplyBadAddress   = &smtp.SMTPError{Code: 501, EnhancedCode: smtp.EnhancedCode{5, 1, 3}, Message: "Bad recipient address syntax"}
	mailSubmitReplyUnknown      = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "No such recipient here"}
	mailSubmitReplyTryLater     = &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "Try again later"}
	mailSubmitReplyFromRefused  = &smtp.SMTPError{Code: 553, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "This account may not send as that From"}
	mailSubmitReplyInvalid      = &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 6, 0}, Message: "The message is not one this server sends"}
	mailSubmitReplyRefused      = &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Refused"}
	mailSubmitReplySomeRefused  = &smtp.SMTPError{Code: 554, EnhancedCode: smtp.EnhancedCode{5, 7, 1}, Message: "Some recipients were refused"}
)

// One session. Its methods run on the connection's goroutine, one at a time, but Logout may race a closing server,
// so its state is guarded.
type mailSubmissionSession struct {
	server *MailSubmissionServer
	conn   net.Conn
	client netip.Addr

	stateLock  sync.Mutex
	account    *MailSubmissionAccount
	signIn     *MailLocalSignIn
	mailTaken  bool
	recipients []string
	loggedOut  bool
}

// A session on conn.
func newMailSubmissionSession(server *MailSubmissionServer, conn *smtp.Conn) *mailSubmissionSession {
	return &mailSubmissionSession{server: server, conn: conn.Conn(), client: mailImapClient(conn.Conn())}
}

var (
	_ smtp.Session     = (*mailSubmissionSession)(nil)
	_ smtp.AuthSession = (*mailSubmissionSession)(nil)
)

// PLAIN alone: the one credential is a user name and a secret.
func (self *mailSubmissionSession) AuthMechanisms() []string {
	return []string{sasl.Plain}
}

// The local credential's check (mail_local_credential.go): the matching secret names the session's network, and a
// refusal answers only after the client's cost has passed.
func (self *mailSubmissionSession) Auth(mechanism string) (sasl.Server, error) {
	if mechanism != sasl.Plain {
		return nil, smtp.ErrAuthUnknownMechanism
	}
	return sasl.NewPlainServer(func(identity string, username string, password string) error {
		if identity != "" && identity != username {
			return smtp.ErrAuthFailed
		}
		accounts := self.server.accounts()
		credentials := make([]*MailLocalCredential, len(accounts))
		for index, account := range accounts {
			credentials[index] = account.Credential
		}
		matched := self.server.login.Check(self.server.ctx, self.client, username, password, credentials)
		if matched < 0 {
			return smtp.ErrAuthFailed
		}
		self.server.apps.signedIn(DaemonLocalSubmission, accounts[matched].NetworkId, self.conn)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.account = accounts[matched]
		self.signIn = newMailLocalSignIn(credentials[matched], username, password)
		return nil
	}), nil
}

// The session's account, nil before AUTH and once its credential has been replaced.
func (self *mailSubmissionSession) authenticated() *MailSubmissionAccount {
	account, signIn := func() (*MailSubmissionAccount, *MailLocalSignIn) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.account, self.signIn
	}()
	if signIn == nil || signIn.Replaced() {
		return nil
	}
	return account
}

// Starts a transaction. The envelope's reverse path is not the message's sender and is not used (the server's data
// row), so it is not read.
func (self *mailSubmissionSession) Mail(from string, opts *smtp.MailOptions) error {
	if self.authenticated() == nil {
		return mailSubmitReplyAuthRequired
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mailTaken = true
	self.recipients = nil
	return nil
}

// Names one recipient (the server's rcpt row).
func (self *mailSubmissionSession) Rcpt(to string, opts *smtp.RcptOptions) error {
	account := self.authenticated()
	if account == nil {
		return mailSubmitReplyAuthRequired
	}
	mailTaken, recipientCount := func() (bool, int) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.mailTaken, len(self.recipients)
	}()
	if !mailTaken {
		return mailSubmitReplyNoMail
	}
	if self.server.settings.RecipientMaxCount <= recipientCount {
		return mailSubmitReplyTooMany
	}
	address := mailSendAddress(NetworkLabelRow{}, to)
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address || parsed.Name != "" || strings.ContainsAny(address, "\r\n<>,") {
		return mailSubmitReplyBadAddress
	}
	if _, _, ok := SplitSmtpEnvelopeAddress(address); !ok {
		// refused for its own recipient, so a mail client's others still go (mailSendAddressCarried)
		return mailSubmitReplyBadAddress
	}
	ctx, done := self.server.submitContext()
	defer done()
	if err := account.Submitter.CheckSubmitRecipient(ctx, address); err != nil {
		if errors.Is(err, ErrMailSubmitUnknownRecipient) {
			return mailSubmitReplyUnknown
		}
		return mailSubmitReplyTryLater
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.Contains(self.recipients, address) {
		self.recipients = append(self.recipients, address)
	}
	return nil
}

// Takes the message and sends it (the server's data row).
func (self *mailSubmissionSession) Data(reader io.Reader) error {
	account := self.authenticated()
	if account == nil {
		return mailSubmitReplyAuthRequired
	}
	recipients := func() []string {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.recipients)
	}()
	// go-smtp's reader stops at MaxMessageBytes with its own 552, which it answers itself; the message goes into a
	// blob of the submitter's, never held whole (R-EVS-14, owner decision 815)
	message, err := mailSubmissionBlob(account.Submitter, reader)
	if err != nil {
		return err
	}
	defer message.Close()
	if self.authenticated() == nil {
		// replaced while the message came in
		return mailSubmitReplyAuthRequired
	}
	if len(recipients) == 0 {
		return mailSubmitReplyNoMail
	}
	ctx, done := self.server.submitContext()
	defer done()
	result, err := account.Submitter.SubmitMessage(ctx, &MailSubmitArgs{Source: message, Recipients: recipients})
	var pending *ApprovalPendingError
	switch {
	case errors.As(err, &pending):
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 7, 1},
			Message:      fmt.Sprintf("Held for approval %s: run ur approve %s, then send again", pending.ApprovalId, pending.ApprovalId),
		}
	case errors.Is(err, ErrMailSendFromRefused):
		return mailSubmitReplyFromRefused
	case errors.Is(err, ErrMailSendInvalid):
		return mailSubmitReplyInvalid
	case errors.Is(err, ErrMailSendUncertain), errors.Is(err, ErrMailSendCopyFailed), errors.Is(err, ErrSidecarEffectNotDone):
		return mailSubmitReplyTryLater
	case err != nil:
		if mailSendGateRefused(err) {
			return mailSubmitReplyRefused
		}
		// a read that failed, a time that ran out, a device not bound yet: nothing went, and nothing says it never may. A
		// 5yz would have the client drop the message for good
		return mailSubmitReplyTryLater
	}
	if result.missed {
		// the same bytes sent before, and not to everyone: nothing goes now either, and 250 would say that it had
		return mailSubmitReplySomeRefused
	}
	sent, waits, refused := false, false, false
	for _, recipient := range result.Recipients {
		switch recipient.Outcome {
		case MailSendDelivered, MailSendQueued:
			sent = true
		case MailSendFailed:
			return mailSubmitReplyTryLater
		case MailSendInternetWaits:
			waits = true
		default:
			refused = true
		}
	}
	switch {
	case waits && !sent && !refused:
		// nothing has gone and the wait ends, as a grace's does once the mail repos move. Beside a recipient the message
		// did reach it is refused instead: each try would bring that one another copy
		return mailSubmitReplyTryLater
	case waits, refused:
		return mailSubmitReplySomeRefused
	}
	return nil
}

// Discards the transaction.
func (self *mailSubmissionSession) Reset() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mailTaken = false
	self.recipients = nil
}

// The session's end, giving its place back once.
func (self *mailSubmissionSession) Logout() error {
	loggedOut := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		loggedOut := self.loggedOut
		self.loggedOut = true
		return loggedOut
	}()
	if !loggedOut {
		self.server.sessionClosed()
	}
	return nil
}

// A submitter that takes a session's DATA into a blob of its own sealed store: MailClient.
type mailSubmitBlobs interface {
	submissionBlob(reader io.Reader) (*Blob, error)
}

// DATA as reader gives it, in a blob of submitter's where it keeps one, else in memory: a test's submitter. The
// reader's own error, go-smtp's past its bound among them, is answered as it is.
func mailSubmissionBlob(submitter MailSubmitter, reader io.Reader) (*Blob, error) {
	if blobs, ok := submitter.(mailSubmitBlobs); ok {
		return blobs.submissionBlob(reader)
	}
	message, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	return BlobOf(message), nil
}

// A session's DATA in a blob of the submission's own budget, in this client's sealed store past it. go-smtp's reader
// holds it to MaxMessageBytes, and SubmitMessage to MessageMaxByteCount.
func (self *MailClient) submissionBlob(reader io.Reader) (*Blob, error) {
	return CopyToBlob(self.store, self.newBlobBudget(), reader, -1)
}

// Whether a submission may name recipient (mail_submission.go's rcpt row): an internet address is taken, and a
// same-network one only where a record a receiver honors holds it.
func (self *MailClient) CheckSubmitRecipient(ctx context.Context, recipient string) error {
	binding, _, _, err := self.state()
	if err != nil {
		return err
	}
	row := self.networkRow()
	if binding.Network != nil {
		row = binding.Network()
	}
	parsed, own := mailSendOwnRecipient(row, recipient)
	if !own {
		return nil
	}
	if err := self.awaitSeat(ctx, mailSeatConfig); err != nil {
		return err
	}
	config, err := self.syncedConfig(ctx)
	if err != nil {
		return err
	}
	lookup, err := config.Resolve(ctx, parsed)
	if err != nil {
		return err
	}
	if !lookup.Known {
		return ErrMailSubmitUnknownRecipient
	}
	return nil
}
