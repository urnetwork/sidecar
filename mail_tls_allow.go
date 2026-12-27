//go:build !sidecar_http && !ios_extension

// The person's choice to send to one recipient domain although its mail server can't be authenticated (§14.4's TL4;
// owner decisions 38 and 436), on a device's mail client. SmtpTlsPolicy.AllowUnauthenticated makes it: an outward
// action of its own, which waits for the person's approval, and an allowance kept until it ends.
//
//	who     the person alone: SidecarActConfirmed, and every other origin is refused before the gate is asked
//	yes     the person's own approval of the one domain, on another device, with a key, or by this computer's own unlock
//	        where the choice has an end (approvalUnlockStarts, owner decision 1558)
//	end     the person ends one before its time without an approval, since that takes a right away. It stands under
//	        Settings, Approvals until then (standing_approvals_start.go), which the approval's cancel tells their other devices
//	where   one store a client, in the client's own directory, so a phone that runs no sender keeps its person's
//	        allowances too. This device's senders ask the same one (mail_component_smtp.go, mail_remote_prover_sidecar.go)
//	lookup  registered with kind mail's on the client's gate (registerOutboxLookup), without which the gate refuses
//	        the kind
//	queue   an entry this device writes to the outbox names those of its recipients' domains that an allowance holds
//	        for (tl4_domains), since another of the member's devices may send it: a phone's always, a desktop's where
//	        that device takes the entry. That device honors them for the one message and keeps nothing. An entry
//	        keeps what it was written with when the allowance ends, and is given up with its retries, 5 days after
//	        it was made (SmtpSenderSettings.RetryGiveUpTimeout)
//
// No log or error names a domain (I-13). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// The choice came from no person: an MCP or hook session, or a call without the person's yes.
var ErrMailTlsAllowPerson = errors.New("mail: only the person may allow a domain whose mail server can't be authenticated")

// This client's allowances, the one store of every sender and choice of it.
func (self *MailClient) tlsAllowances() *SmtpTlsAllowanceStore {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	allowances, ok := self.tlsAllowed.(*SmtpTlsAllowanceStore)
	if !ok {
		// it reads its file at its first use, not here
		allowances = NewSmtpTlsAllowanceStore(self.store, self.smtpSenderSettings(), self.clock)
		self.tlsAllowed = allowances
	}
	return allowances
}

// The policy as far as an allowance needs it: it checks no server. A nil gate allows nothing.
func (self *MailClient) tlsAllowPolicy(gate SmtpTlsAuthorizer) *SmtpTlsPolicy {
	return NewSmtpTlsPolicy(nil, nil, nil, self.tlsAllowances(), gate, nil, nil, self.smtpSenderSettings(), self.clock)
}

// Lets this device's mail go to recipientDomain though its mail server can't be authenticated, until expireTime, the
// zero time for a choice that does not end. A later choice for the domain replaces it. nil once it holds;
// *ApprovalPendingError while it waits for the person, after whose approval the same call with the same expireTime
// makes it. After EndUnauthenticated the used approval makes it no more: ErrSmtpTlsAllowanceNotKept for the same time,
// and another time asks the person again. ErrMailTlsAllowPerson for an origin other than SidecarActConfirmed; else as SmtpTlsPolicy.AllowUnauthenticated.
func (self *MailClient) AllowUnauthenticated(ctx context.Context, recipientDomain string, expireTime time.Time, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrMailTlsAllowPerson
	}
	binding, _, err := self.bound()
	if err != nil {
		return err
	}
	if binding.Gate == nil {
		return ErrMailUnbound
	}
	self.registerOutboxLookup(binding.Gate)
	return self.tlsAllowPolicy(binding.Gate).AllowUnauthenticated(ctx, recipientDomain, expireTime, nil)
}

// Ends this device's allowance of recipientDomain before its time, for a file and memory that then hold none. nil where
// none stands. ErrMailTlsAllowPerson for an origin other than SidecarActConfirmed, ErrSmtpTlsRequest for no domain name;
// any other error is the store's, and the allowance may still hold.
func (self *MailClient) EndUnauthenticated(ctx context.Context, recipientDomain string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrMailTlsAllowPerson
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	domain, ok := smtpTlsName(recipientDomain)
	if !ok {
		return ErrSmtpTlsRequest
	}
	allowance, err := self.tlsAllowances().Allowance(domain)
	if err != nil {
		return err
	}
	if err := self.endAllowance(domain); err != nil {
		return err
	}
	if allowance != nil && allowance.ApprovalId != nil && self.sidecar != nil {
		self.sidecar.tellStandingEnd(ctx, *allowance.ApprovalId)
	}
	return nil
}

// Ends the allowance of recipientDomain, in its store's form, and tells nobody (standingMailServers).
func (self *MailClient) endAllowance(recipientDomain string) error {
	return self.tlsAllowances().end(recipientDomain)
}

// The domains the person allowed on this device whose allowances hold now, by domain.
func (self *MailClient) UnauthenticatedAllowances() ([]*SmtpTlsAllowance, error) {
	return self.tlsAllowances().Allowances()
}

// Kind mail_tls_unauthenticated's Lookup, over this client's allowances (SmtpTlsPolicy.Lookup).
func (self *MailClient) tlsAllowanceLookup(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
	return self.tlsAllowPolicy(nil).Lookup(ctx, canonical, effectKey)
}

// Those of recipients' domains that an allowance holds for now. None where the store can't be read, so the message
// goes only to servers that authenticate.
func (self *MailClient) allowedTlsDomains(recipients []string) []string {
	var allowed []string
	for _, domain := range mailRecipientDomains(recipients) {
		allowance, err := self.tlsAllowances().Allowance(domain)
		if errors.Is(err, ErrSmtpTlsRequest) {
			// no domain name, an address literal say, which nobody can allow
			continue
		}
		if err != nil {
			self.log.Warningf("[mail]the domains allowed without an authenticated server can't be read: %v", err)
			return nil
		}
		if allowance != nil {
			allowed = append(allowed, allowance.RecipientDomain)
		}
	}
	return allowed
}
