//go:build !ios_extension && !sidecar_http

// Why a session doesn't go on from an entry that no device of the member checked while its writer still belonged
// (owner decision 1125; DESIGN-COMPUTE §24.7's "not checked"), as data: an app names the device, and offers the newest
// entry before it that was checked as a press of its own. No plan starts there by itself.

package sidecar

import "fmt"

// The refusal of a continue or a fork whose path crosses an entry that this device could not judge.
type SessionUncheckedError struct {
	RunId  Id `json:"run"`
	NodeId Id `json:"node"`
	// The device that wrote it.
	WriterSidecarId Id    `json:"writer"`
	TimeMillis      int64 `json:"time_ms,omitempty"`
	// Another device's merge vouches for the writer (record_merge_vouched.go), and nothing else does.
	Vouched bool `json:"vouched,omitempty"`
	// The newest entry before it that was checked, nil where none was.
	Last *SessionCheckedNode `json:"last,omitempty"`
}

// An entry that a fork can start at. Its run can be one that the refused run continues.
type SessionCheckedNode struct {
	RunId      Id    `json:"run"`
	NodeId     Id    `json:"node"`
	TimeMillis int64 `json:"time_ms,omitempty"`
}

// The refusal in words, both entries by their ids.
func (self *SessionUncheckedError) Error() string {
	last := "no node before it was"
	if self.Last != nil {
		last = fmt.Sprintf("the last one checked before it is node %s of run %s, where a fork can start", self.Last.NodeId, self.Last.RunId)
	}
	return fmt.Sprintf("%s: %s: node %s is from %s, which was removed before this device had checked it; %s",
		ErrSessionContinueRefused, ErrSessionRunUnchecked, self.NodeId, self.WriterSidecarId, last)
}

// The refusal's two kinds, for errors.Is.
func (self *SessionUncheckedError) Unwrap() []error {
	return []error{ErrSessionContinueRefused, ErrSessionRunUnchecked}
}
