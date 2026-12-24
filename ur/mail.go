package ur

import (
	"context"
	"strings"
)

// A mail to send. It goes out from the person's own address in the network, unless From names another one that this
// device may use.
type Mail struct {
	From    string   `json:"from,omitempty"`
	To      []string `json:"to"`
	Cc      []string `json:"cc,omitempty"`
	Subject string   `json:"subject"`
	// plain text
	Text string `json:"text"`
}

// What became of a mail for one recipient.
type MailRecipient struct {
	Address string `json:"address"`
	// "delivered" or "queued"
	Outcome string `json:"outcome"`
}

// Sends a mail once the person approved it, and waits for that. Each mail asks, unless the person allowed its
// recipients before; while the Go app serves anybody outside the network, each one asks. ErrUncertain says that it may
// have gone out: sending it again is a second mail.
func SendMail(ctx context.Context, mail *Mail) ([]*MailRecipient, error) {
	head := &struct {
		Recipients []*MailRecipient `json:"recipients"`
	}{}
	if _, err := callHost(ctx, "mail.send", importedMailSend, strings.Join(mail.To, ", "), mail, nil, head); err != nil {
		return nil, err
	}
	return head.Recipients, nil
}
