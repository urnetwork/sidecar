//go:build !ios_extension

package sidecar

// A mail app on another computer as the daemon's IMAP and submission met it (mail_app_tls.go), which ur mail status and
// an app's mail status tell the person: one whose session is not post-quantum, and one refused for what its TLS lacks.

import (
	"fmt"
	"time"
)

// What a MailAppConnection tells, as mail.status carries it.
const (
	// It signed in over X25519 alone.
	MailAppProblemClassical = "classical_key_exchange"
	// Refused: it has no TLS 1.3.
	MailAppProblemOldTls = "old_tls"
	// Refused: it has TLS 1.3 and neither X25519MLKEM768 nor X25519.
	MailAppProblemNoKeyExchange = "no_key_exchange"
)

// A mail app told of: the service it asked for, the address it came from, what is wrong and when it was last so.
type MailAppConnection struct {
	// imap or submission, as DaemonLocalService names them.
	Service string `json:"service"`
	// The app's computer, an IP address of the person's own network.
	Address    string `json:"address"`
	Problem    string `json:"problem"`
	LastMillis int64  `json:"last_ms"`
}

// The connection in words, with what the person can do.
func (self *MailAppConnection) Text() string {
	purpose := "read mail (IMAP)"
	if self.Service == "submission" {
		purpose = "send mail (submission)"
	}
	last := time.UnixMilli(self.LastMillis).UTC().Format("2006-01-02 15:04Z")
	refused := fmt.Sprintf("the mail app at %s was refused when it came to %s, last %s: ", self.Address, purpose, last)
	const remedy = "Update that app, or use one on the computer that runs ur"
	switch self.Problem {
	case MailAppProblemClassical:
		return fmt.Sprintf("the mail app at %s signs in to %s without post-quantum protection, last %s: whoever records that connection could read it later. %s",
			self.Address, purpose, last, remedy)
	case MailAppProblemOldTls:
		return refused + "it speaks TLS 1.2 or older, and another computer's app needs TLS 1.3. " + remedy
	case MailAppProblemNoKeyExchange:
		return refused + "its TLS has neither X25519MLKEM768 nor X25519. " + remedy
	}
	// a daemon newer than this reader
	return refused + "its TLS lacks what ur needs. " + remedy
}
