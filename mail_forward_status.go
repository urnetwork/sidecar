//go:build !ios_extension

// What a person sees of their mailbox's forwarding (mail_forward_manage.go), and the errors of it that cross to a paired
// device. On every leg but the extension's, since the remote mail's error table reads them.

package sidecar

import "errors"

var (
	// The address cannot take forwards: not an address, one under the user root, or one at this network's own domain.
	ErrMailForwardAddressRefused = errors.New("mail forward: that address cannot take forwards")
	// A burner or an address named is none of this member's live ones, or none was named.
	ErrMailForwardBurnerRefused = errors.New("mail forward: no such address or burner of this member's")
	// No code is pending, or the pending one is past its life or its tries.
	ErrMailForwardNoCode = errors.New("mail forward: no code is pending")
	// The code given is not the one sent. Names no code.
	ErrMailForwardCodeWrong = errors.New("mail forward: wrong code")
	// The code's message was taken by no outbox, as a network that may send no mail outside answers.
	ErrMailForwardNotSent = errors.New("mail forward: the code was not sent")
	// Nothing is forwarded, so there is nothing to change.
	ErrMailForwardNone = errors.New("mail forward: no address is confirmed")
)

// Why a confirmed address gets nothing until it confirms a new code. Format values: the sdk and `ur` show them.
type MailForwardPauseKind string

const (
	// Forwarding runs.
	MailForwardRuns MailForwardPauseKind = ""
	// The address's mail server refused one forward after another.
	MailForwardPausedRefused MailForwardPauseKind = "refused"
	// A message from the address asked to stop.
	MailForwardPausedStopped MailForwardPauseKind = "stopped"
)

// What a source of forwards is.
type MailForwardSourceKind string

const (
	// One of the member's own addresses, whole.
	MailForwardSourceAddress MailForwardSourceKind = "address"
	// A category, a burner's label.
	MailForwardSourceCategory MailForwardSourceKind = "category"
)

// One address or category whose mail may go on.
type MailForwardSource struct {
	Kind MailForwardSourceKind `json:"kind"`
	// The address, and a category's with the name it keeps, or its domain alone where it keeps none.
	Address string `json:"address"`
	// A category's label, "" for an address.
	Label string `json:"label,omitempty"`
	// Its mail goes on.
	On bool `json:"on,omitempty"`
}

// A code sent and not entered yet, which this device alone takes.
type MailForwardCode struct {
	Address   string   `json:"address"`
	Burners   []string `json:"burners,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	// When it stops being good, ms since the epoch.
	ExpiresMillis int64 `json:"expires_ms"`
	// The wrong tries it still takes.
	TriesLeft int `json:"tries_left"`
}

// A mailbox's forwarding.
type MailForwardStatus struct {
	// The confirmed address, "" for none.
	Address        string               `json:"address,omitempty"`
	VerifiedMillis int64                `json:"verified_ms,omitempty"`
	Pause          MailForwardPauseKind `json:"pause,omitempty"`
	PauseMillis    int64                `json:"pause_ms,omitempty"`
	// The messages that went on today, those that stayed because the day's most was reached, that most, and when the
	// day ends, ms since the epoch.
	DayCount     int64 `json:"day_count,omitempty"`
	DayLeftCount int64 `json:"day_left_count,omitempty"`
	DayMaxCount  int64 `json:"day_max_count"`
	DayEndMillis int64 `json:"day_end_ms"`
	// Every address and category of the member's that could be a source, the addresses first.
	Sources []*MailForwardSource `json:"sources"`
	// This device's own pending code, nil for none.
	Code *MailForwardCode `json:"code,omitempty"`
}
