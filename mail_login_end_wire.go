//go:build !ios_extension

// What the end of a login says of itself (mail_login_end.go), as MailClient, the receiver of a paired device and ur
// daemon answer it.

package sidecar

import "errors"

// Where one step stands.
const (
	MailLoginEndWaiting = "waiting"
	MailLoginEndWorking = "working"
	MailLoginEndDone    = "done"
	MailLoginEndFailed  = "failed"
	// There is nothing to do for it: no list to leave, or an address that stays or is burned already.
	MailLoginEndSkipped = "skipped"
)

// Why a list wasn't left, the first of these that holds for any of them.
const (
	// The site said no.
	MailLoginEndRefused = "refused"
	// It was asked and said nothing that can be read, so it may have happened.
	MailLoginEndNoAnswer = "no_answer"
	// Nothing left this device.
	MailLoginEndOffline = "offline"
)

var (
	// The login, its address or who else uses it is not what the person was shown: nothing was done.
	ErrMailLoginEndChanged = errors.New("mail login end: the login changed since it was shown")
	// The login is being ended already.
	ErrMailLoginEndRunning = errors.New("mail login end: it runs already")
)

// The steps of one act.
type MailLoginEndState struct {
	Unsubscribe string `json:"unsubscribe"`
	// Why Unsubscribe failed, "" otherwise.
	UnsubscribeReason string `json:"unsubscribe_reason,omitempty"`
	Burn              string `json:"burn"`
	Delete            string `json:"delete"`
	Running           bool   `json:"running,omitempty"`
}

// What ending a login will do, for the person to confirm.
type MailLoginEndReview struct {
	EntryId Id `json:"entry_id"`
	// What the login is called, and its site's first address, "" where it has none.
	Site    string `json:"site"`
	SiteUrl string `json:"site_url,omitempty"`
	Address string `json:"address"`
	// The names of the other logins that use the address, which then stays.
	KeptFor []string `json:"kept_for,omitempty"`
	// How many lists it leaves.
	ListCount int               `json:"list_count"`
	State     MailLoginEndState `json:"state"`
	// What the person confirms, for EndLogin.
	Review string `json:"review"`
}

// What EndLogin takes beside the login.
type MailLoginEndArgs struct {
	// The review the person confirmed.
	Review string
	// The person's own tap, confirmed on the device: false refuses before anything is read.
	Confirmed bool
}
