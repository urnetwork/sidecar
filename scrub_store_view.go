// What a redaction says about the files an attached harness keeps itself (DESIGN-COMPUTE §37.13's stores and there
// rows; D-SCRUB-8, Q-SCRUB-4): each file that holds the value, offered to the person each time, and what became of the
// ones they accepted. Only these views leave the device's daemon for the person's own app or terminal. None holds the
// value, and a path that holds it is shown with its marker.

package sidecar

import "errors"

// What a store is, so a person knows it by more than its path. Format values.
const (
	RedactionStoreTranscript    = "transcript"
	RedactionStoreSubagent      = "subagent"
	RedactionStoreSpill         = "spill"
	RedactionStoreSnapshot      = "snapshot"
	RedactionStorePaste         = "paste"
	RedactionStoreDebug         = "debug"
	RedactionStoreHistory       = "history"
	RedactionStoreShellSnapshot = "shell_snapshot"
	RedactionStoreDatabase      = "database"
	// a file in a session folder that this release knows no format for
	RedactionStoreOther = "other"
)

// What has become of a store. Format values.
const (
	// it holds the value and the person has not answered for it this time
	RedactionStoreOffered = "offered"
	// the person accepted, and its harness still holds it, or its turn has not come
	RedactionStoreWaiting = "waiting"
	// the person accepted, and it was rewritten
	RedactionStoreRedacted = "redacted"
	// it is named and stays as it is, for the reason beside it
	RedactionStoreRefused = "refused"
)

// Why a store waits or is refused. Format values.
const (
	// a session, or another program, still has it open
	RedactionStoreReasonOpen = "open"
	// it was written while it was being rewritten, so nothing was swapped in
	RedactionStoreReasonChanged = "changed"
	// the harness's version is not one this release knows
	RedactionStoreReasonVersion = "version"
	// its content does not read as the format the harness writes there
	RedactionStoreReasonFormat = "format"
	// a database, whose pages a marker would break
	RedactionStoreReasonDatabase = "database"
	// a link, or a file with another name elsewhere, which a swap would leave as written
	RedactionStoreReasonLinked = "linked"
	// past ScrubStoreSettings' caps
	RedactionStoreReasonSize = "size"
	// another account's file, or one this one may not replace
	RedactionStoreReasonPermission = "permission"
	// it was moved or removed before its turn came, by its harness or the person: what was moved may still hold the
	// value, and the next search names it where it is now
	RedactionStoreReasonGone = "gone"
	// since the person accepted, the value came to stand in reasoning its provider sealed, so the session may not
	// resume, which the offer did not say: the next search offers it again and says so
	RedactionStoreReasonSealed = "sealed"
)

var (
	// No store was offered under the id for these values: search again and ask again.
	ErrRedactionStoreUnknown = errors.New("redaction: no such store was offered for these values")
	// This device has no attached harness's files to search.
	ErrRedactionStoresUnavailable = errors.New("redaction: this device keeps no harness's own files")
)

// One file of an attached harness's that holds a value the person redacted.
type RedactionStore struct {
	// names the file for one answer; it says nothing of the value
	Id string `json:"id"`
	// the harness, as `ur hook` names it, and as a person reads it
	Harness string `json:"harness"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	// where it is, the value itself masked
	Path string `json:"path"`
	// how many places a rewrite masks, or masked
	Count int `json:"count"`
	// how many places keep it because the harness's format takes no marker there: an id, a path, a number or a
	// provider's sealed text
	Left int `json:"left,omitempty"`
	// a model's reasoning is masked beside a seal its provider made of it, which stays: the provider may refuse the
	// session if it is resumed
	Sealed   bool     `json:"sealed,omitempty"`
	EntryIds []string `json:"entry_ids"`
	State    string   `json:"state"`
	Reason   string   `json:"reason,omitempty"`
	// when the person accepted, and when it was rewritten or refused
	AcceptedMs int64 `json:"accepted_ms,omitempty"`
	FinishedMs int64 `json:"finished_ms,omitempty"`
}

// The stores that hold the values named, on this device alone.
type RedactionStoresView struct {
	Stores []*RedactionStore `json:"stores"`
	// every file of the harness homes known here was read; false means that more may hold the value
	Checked bool `json:"checked"`
	// how many reads of files the search ran out of time for: ask again to go on from there. Each search that ends for
	// want of time leaves fewer, as one file that takes a whole search is given up
	Remaining int `json:"remaining,omitempty"`
	// the harnesses that met a value and keep files ur can't search
	Unsearched []string `json:"unsearched,omitempty"`
}

// redactions.stores' params.
type RedactionsStoresParams struct {
	Network  string   `json:"network,omitempty"`
	EntryIds []string `json:"entry_ids"`
}

// redactions.stores.redact's params: the person's answer for the stores named, for these values and this time only.
type RedactionsStoresRedactParams struct {
	Network  string   `json:"network,omitempty"`
	EntryIds []string `json:"entry_ids"`
	StoreIds []string `json:"store_ids"`
}
