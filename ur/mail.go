package ur

import (
	"context"
	"strings"
	"time"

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
	// Send it though the same mail was sent before: that send's time in ms,
	// from SentBeforeError. It asks the person once more.
	AgainMillis int64
}

// Nothing was sent: this same mail was sent before. Set Mail.AgainMillis to
// At.UnixMilli() to send it once more.
type SentBeforeError struct {
	At time.Time
}

func (self *SentBeforeError) Error() string {
	return "not sent: this same mail was sent on " + self.At.UTC().Format(time.RFC3339)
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
	if 0 < result.SentBeforeMillis {
		return nil, &SentBeforeError{At: time.UnixMilli(result.SentBeforeMillis)}
	}
	recipients := make([]*MailRecipient, len(result.Recipients))
	for i, recipient := range result.Recipients {
		recipients[i] = (*MailRecipient)(recipient)
	}
	return recipients, nil
}
