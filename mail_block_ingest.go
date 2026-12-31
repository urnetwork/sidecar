//go:build !ios_extension

// A receiver that missed a push can have already accepted a blocked
// message. File it before the new index entry becomes visible. Never
// notify, forward or train from this automatic choice (D-BW-6).
package sidecar

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

const MailLabelBlocked = "blocked"

// The two possible overrides of ordinary spam classification.
type mailBlockDelivery struct {
	blocked bool
	kept    bool
}

// A Keep applies only to an aligned list signer or a DMARC-authenticated sender.
func mailBlockAuthenticated(sender mailBlockSender, domain string, deposit *protocol.MailDeposit) bool {
	evidence := deposit.GetEvidence()
	if evidence == nil {
		return false
	}
	if sender.Kind != "list" {
		return evidence.GetDmarc().GetResult() == protocol.DmarcVerdict_DMARC_PASS
	}
	return slices.ContainsFunc(evidence.GetDkim(), func(signature *protocol.DkimResult) bool {
		return signature.GetResult() == protocol.DkimVerdict_DKIM_PASS && mailBlockAligned(signature.GetDomain(), domain)
	})
}

// Whether a signature of signer's is aligned with domain, a From address's.
func mailBlockAligned(signer string, domain string) bool {
	signer = strings.ToLower(signer)
	from, known := mailRegistrableDomain(domain)
	other, ok := mailRegistrableDomain(signer)
	return signer == domain || (ok && known && other == from)
}

// Looks up a message's candidate keys directly, giving a refusal precedence over a Keep.
func (self *MailVault) blockDelivery(ctx context.Context, deposit *protocol.MailDeposit, header textproto.MIMEHeader) (mailBlockDelivery, error) {
	var answer mailBlockDelivery
	if err := self.consented(); err != nil {
		return answer, err
	}
	var addresses []*mail.Address
	for _, value := range header.Values("From") {
		parsed, err := mail.ParseAddressList(value)
		if err == nil {
			addresses = append(addresses, parsed...)
		}
	}
	var keys []mailBlockSender
	for _, value := range header.Values("List-Id") {
		if name := mailBlockList(self.settings.blockSettings(), value); name != "" {
			keys = append(keys, mailBlockSender{Kind: "list", Value: name})
		}
	}
	var fromDomain string
	for _, address := range addresses {
		normalized, domain := mailBlockAddress(address.Address)
		if normalized == "" {
			continue
		}
		fromDomain = domain
		keys = append(keys, mailBlockSender{Kind: "address", Value: normalized})
		for strings.Contains(domain, ".") {
			keys = append(keys, mailBlockSender{Kind: "domain", Value: domain})
			_, domain, _ = strings.Cut(domain, ".")
		}
	}
	for _, key := range keys {
		content, _, err := self.store.Read(ctx, key.path(), self.settings.blockSettings().DecisionMaxByteCount)
		if errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		unopened := mailStoreUnopened(err)
		if err != nil && !unopened {
			return answer, err
		}
		var record mailBlockDecision
		if unopened || json.Unmarshal(content, &record) != nil || record.Sender != key {
			// An error here ends the pass, and the next read finds the same file: the mailbox would take no mail, this
			// sender's or anyone's, for as long as it stands. It decides nothing, so the message is filed as any other.
			self.log.Warningf("[mail]a block decision does not decode as its sender's, passed over")
			continue
		}
		if record.blocked() {
			return mailBlockDelivery{blocked: true}, nil
		}
		if previous := record.effective(); previous.Finished != 0 && previous.Card.Decision == "keep" && len(addresses) == 1 && mailBlockAuthenticated(key, fromDomain, deposit) {
			answer.kept = true
		}
	}
	return answer, nil
}

// Applies mailbox decisions to personal deposits only, before the message is indexed. It writes nothing: a list of
// the mail that waits in a read-only mailbox asks it too (mail_grace.go).
func (self *MailClient) mailBlockIngest(ctx context.Context, repo Id, deposit *protocol.MailDeposit, message BlobSource) (mailBlockDelivery, error) {
	mailbox, err := self.mailboxId()
	if err != nil || mailbox != repo {
		return mailBlockDelivery{}, nil
	}
	// Delivery notices use the null reverse path. Keep the same exemption
	// as the SMTP session, including when the notice mentions a blocked list.
	if len(deposit.GetMailFrom()) == 0 {
		return mailBlockDelivery{}, nil
	}
	vault, err := self.Vault()
	if err != nil {
		return mailBlockDelivery{}, err
	}
	limit := DefaultMailParseSettings().HeaderMaxByteCount
	header, err := textproto.NewReader(bufio.NewReader(io.NewSectionReader(message, 0, int64(limit)))).ReadMIMEHeader()
	if err != nil {
		return mailBlockDelivery{}, nil
	}
	return vault.blockDelivery(ctx, deposit, header)
}
