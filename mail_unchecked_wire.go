//go:build !ios_extension

// What a removed device deleted and nobody can check (mail_unchecked.go), as MailClient, the receiver of a paired device
// and ur daemon answer it.

package sidecar

import "errors"

// The person's answer about one removed device.
type MailUncheckedAnswer string

const (
	// Delete for good what it had deleted.
	MailUncheckedDelete MailUncheckedAnswer = "delete"
	// Keep it, and don't ask again on this device.
	MailUncheckedKeep MailUncheckedAnswer = "keep"
)

// What the device had deleted is not what the person was shown any more: nothing was done.
var ErrMailUncheckedChanged = errors.New("mail unchecked deletions: they changed since they were shown")

// What one removed device had deleted of the person's logins and mail, all of it still there.
type MailUncheckedReview struct {
	SidecarId Id `json:"sidecar_id"`
	// The device's name, "" where none is known.
	Device       string `json:"device,omitempty"`
	LoginCount   int    `json:"login_count"`
	MessageCount int    `json:"message_count"`
	// What the first of the logins are called, those that have a name, by name.
	LoginNames []string `json:"login_names,omitempty"`
	// How many of the logins LoginNames leaves out: those past the first, and those without a name.
	LoginMoreCount int `json:"login_more_count,omitempty"`
	// What the person answers, for AnswerUncheckedDeletions.
	Review string `json:"review"`
}

// The person's answer, given in an app on one of their devices.
type MailUncheckedAnswerArgs struct {
	SidecarId Id
	Answer    MailUncheckedAnswer
	// MailUncheckedReview.Review as they were shown it.
	Review string
	// Their own confirmation. Nothing is done without it.
	Confirmed bool
}

// What became of an answer.
type MailUncheckedAnswered struct {
	// How much of it was deleted, and how much is still there and still asked about: a deletion can wait for storage or
	// end short. Zeros for what the person keeps.
	LoginCount       int `json:"login_count"`
	MessageCount     int `json:"message_count"`
	LoginLeftCount   int `json:"login_left_count"`
	MessageLeftCount int `json:"message_left_count"`
}
