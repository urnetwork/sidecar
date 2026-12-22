//go:build !ios_extension && !sidecar_http

// The control protocol for the person's redactions. Both the desktop daemon and the
// sdk use the same parameter types. The value travels only in a secret request.
package sidecar

import "errors"

// The methods' names.
const (
	RedactionsDaemonMethodList    = "redactions.list"
	RedactionsDaemonMethodDecide  = "redactions.decide"
	RedactionsDaemonMethodDrop    = "redactions.drop"
	RedactionsDaemonMethodPreview = "redactions.preview"
	RedactionsDaemonMethodRedact  = "redactions.redact"
	RedactionsDaemonMethodDisplay = "redactions.display"
	RedactionsDaemonMethodStores  = "redactions.stores"
	// the person's answer for the stores named, this time only
	RedactionsDaemonMethodStoresRedact = "redactions.stores.redact"
)

// A tagged sidecar holds no person's list.
var ErrRedactionsTagged = errors.New("redaction: a tagged sidecar holds no person's redaction list; every match there is redacted")

// redactions.list's params.
type RedactionsListParams struct {
	Network string `json:"network,omitempty"`
}

// redactions.decide's params.
type RedactionsDecideParams struct {
	Network   string               `json:"network,omitempty"`
	Decisions []*RedactionDecision `json:"decisions"`
}

// redactions.drop's params.
type RedactionsDropParams struct {
	Network string `json:"network,omitempty"`
	Ask     string `json:"ask"`
}

// redactions.display's answer: the text the app sent, as it may be drawn now.
type RedactionDisplay struct {
	Text string `json:"text"`
}

// redactions.preview's and redactions.redact's params, the string the person typed, and redactions.display's, the text
// an app drew: zeroed once read.
type RedactionsValueParams struct {
	Network string `json:"network,omitempty"`
	Value   []byte `json:"value"`
}

// A secret no reply carries.
func (self *RedactionsValueParams) daemonSecret() {}
