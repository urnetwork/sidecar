package ur

import (
	"context"
	"strings"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// A mail to send. It goes out from the person's own address in the network, unless From names another one that this
// device may use.
type Mail struct {
	From    string
	To      []string
	Cc      []string
	Subject string
	// plain text
	Text string
}

// What became of a mail for one recipient.
type MailRecipient struct {
	Address string
	// "delivered" or "queued"
	Outcome string
}

// Sends a mail once the person approved it, and waits for that. Each mail asks, unless the person allowed its
// recipients before; while the Go app serves anybody outside the network, each one asks. ErrUncertain says that it may
// have gone out: sending it again is a second mail.
func SendMail(ctx context.Context, mail *Mail) ([]*MailRecipient, error) {
	result := &wire.MailResult{}
	if _, err := callHost(ctx, wire.AreaMail, openMail, wire.CallSend, strings.Join(mail.To, ", "), (*wire.MailRequest)(mail), nil, result); err != nil {
		return nil, err
	}
	recipients := make([]*MailRecipient, len(result.Recipients))
	for i, recipient := range result.Recipients {
		recipients[i] = (*MailRecipient)(recipient)
	}
	return recipients, nil
}
