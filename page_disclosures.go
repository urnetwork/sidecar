//go:build !ios_extension && !sidecar_http

// ur.io's disclosures page host (DESIGN-COMPUTE §2.8, §7.6, D-HARN-10; owner decision 794, CO-48): the seam ur.io's
// Bot reads the disclosures' whole text through and records the person's acknowledgment with, in the key origin's page
// Worker, a full member device.
//
//	disclosure_list    {locale?}: every disclosure of the newest verified policy, each whole, as every surface shows it
//	                   (ComputeDisclosureView), with the confirmation an acknowledgment of exactly that text repeats
//	disclosure_opened  {disclosure, locale, confirmation}: the person opened that text, which ends its "changed" mark
//	disclosure_ack     {disclosure, locale, confirmation, confirmed: true}: the person's own acknowledgment, after the
//	                   text was shown. A call waiting on it goes on once the member's vault holds it (disclosure_ack.go)
//
// A confirmation is the digest of the text shown, bound to this page host, so a page can acknowledge only what this
// Worker gave it to show: a text whose version, revision or words moved since answers changed with nothing recorded, and
// the page shows the new text. Nothing answers an acknowledgment for the person: a dialog's ui_response only declines
// (harness_ui.go), and the write itself refuses a device that is not approval-capable.
//
// Every operation waits on the page's authorization, that it stands as one of the member's own devices reading the
// member's own vault, before and after it reads. Replies carry the page Worker's codes, never an error's text (I-13).
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
)

// The page host's operations.
const (
	DisclosurePageOpList   = "disclosure_list"
	DisclosurePageOpOpened = "disclosure_opened"
	DisclosurePageOpAck    = "disclosure_ack"
)

// The reply codes, the page Worker's words for them (sdk's sidecarworker views.go), and changed: the text the page
// showed is no longer the verified policy's, so the page reads it again.
const (
	disclosurePageCodeInvalid          = "invalid"
	disclosurePageCodeUnknownOperation = "unknown_operation"
	disclosurePageCodeUnavailable      = "unavailable"
	disclosurePageCodeRefused          = "refused"
	disclosurePageCodeChanged          = "changed"
	disclosurePageCodeTooLarge         = "too_large"
	disclosurePageCodeFailed           = "failed"
)

// A request's correlation id's letters: what the page Worker takes, letters, digits, _ and -.
var disclosurePageRequestIdPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
})

var (
	// A request's shape the page host does not take.
	errDisclosurePageRequest = errors.New("disclosure page request invalid")
	// The page host has closed with its page.
	errDisclosurePageClosed = errors.New("the disclosures page host has closed")
)

// Bounds on what the page host reads.
type DisclosurePageSettings struct {
	// The largest request's JSON.
	RequestMaxByteCount int
	// The largest correlation id a reply repeats.
	RequestIdMaxByteCount int
}

// A 16 KiB request, past any id, locale and digest, and the page Worker's 64-byte correlation ids.
func DefaultDisclosurePageSettings() *DisclosurePageSettings {
	return &DisclosurePageSettings{RequestMaxByteCount: 16 * 1024, RequestIdMaxByteCount: 64}
}

// What a page host is made on, the Sidecar's own (Sidecar.DisclosurePageHostArgs) or a test's.
type DisclosurePageHostArgs struct {
	// The newest verified policy's texts in a locale, with this member's acknowledgments (Sidecar.ComputeDisclosures).
	List func(ctx context.Context, locale string) (*ComputeDisclosureList, error)
	// The person's acts on exactly the text shown (Sidecar.AckComputeDisclosureShown, OpenedComputeDisclosureShown).
	Ack    func(ctx context.Context, shown ComputeDisclosureShown, origin SidecarActOrigin) error
	Opened func(ctx context.Context, shown ComputeDisclosureShown, origin SidecarActOrigin) error
	// Nil while this page Worker stands as one of the member's own admitted devices reading the member's own vault. The
	// page Worker sets it (sdk's disclosures_js.go); unset, every operation is refused.
	Authorized func() error
	// Nil takes DefaultDisclosurePageSettings.
	Settings *DisclosurePageSettings
}

// The page host's sources over this Sidecar. The page's authorization is the page Worker's to set.
func (self *Sidecar) DisclosurePageHostArgs() *DisclosurePageHostArgs {
	return &DisclosurePageHostArgs{List: self.ComputeDisclosures, Ack: self.AckComputeDisclosureShown,
		Opened: self.OpenedComputeDisclosureShown}
}

// ur.io's disclosures page host. See the file header.
type DisclosurePageHost struct {
	args     DisclosurePageHostArgs
	settings DisclosurePageSettings
	// Fresh for each page host, so no other page's confirmation is taken here.
	sessionId Id

	stateLock sync.Mutex
	closed    bool
}

// A page host over args.
func NewDisclosurePageHost(args *DisclosurePageHostArgs) (*DisclosurePageHost, error) {
	if args == nil || args.List == nil || args.Ack == nil || args.Opened == nil {
		return nil, fmt.Errorf("%w: a disclosures page host needs its sources", errDisclosurePageRequest)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultDisclosurePageSettings()
	}
	if settings.RequestMaxByteCount <= 0 || settings.RequestIdMaxByteCount <= 0 {
		return nil, errInvalidSettings
	}
	return &DisclosurePageHost{args: *args, settings: *settings, sessionId: NewId()}, nil
}

// Closes the page host with its page: every later request is unavailable.
func (self *DisclosurePageHost) Close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.closed = true
}

// A request from the page. Every field is one an operation reads; any other is refused.
type disclosurePageRequest struct {
	Id           string `json:"id"`
	Operation    string `json:"op"`
	Disclosure   string `json:"disclosure,omitempty"`
	Locale       string `json:"locale,omitempty"`
	Confirmation string `json:"confirmation,omitempty"`
	Confirmed    bool   `json:"confirmed,omitempty"`
}

// A reply to the page.
type disclosurePageReply struct {
	Id          string              `json:"id"`
	Ok          bool                `json:"ok"`
	Code        string              `json:"code,omitempty"`
	Disclosures *DisclosurePageList `json:"disclosures,omitempty"`
}

// The newest verified policy's disclosures as the page shows them.
type DisclosurePageList struct {
	PolicyVersion uint64                    `json:"policy_version"`
	Items         []*DisclosurePageListItem `json:"items"`
	// Whether the apps' staging banner is due (ComputeDisclosureList.Staging).
	Staging bool `json:"staging,omitempty"`
}

// One disclosure whole, and the confirmation of exactly its text.
type DisclosurePageListItem struct {
	*ComputeDisclosureView
	Confirmation string `json:"confirmation"`
}

// Whether op is one of the page host's.
func DisclosurePageOperation(op string) bool {
	return op == DisclosurePageOpList || op == DisclosurePageOpOpened || op == DisclosurePageOpAck
}

// Answers one request's JSON with its reply's JSON.
func (self *DisclosurePageHost) HandleJson(ctx context.Context, requestJson []byte) []byte {
	reply := self.handle(ctx, requestJson)
	encoded, err := json.Marshal(reply)
	if err != nil {
		encoded, _ = json.Marshal(&disclosurePageReply{Id: reply.Id, Code: disclosurePageCodeFailed})
	}
	return encoded
}

// The reply to one request.
func (self *DisclosurePageHost) handle(ctx context.Context, requestJson []byte) *disclosurePageReply {
	if self.settings.RequestMaxByteCount < len(requestJson) {
		return &disclosurePageReply{Code: disclosurePageCodeTooLarge}
	}
	request := &disclosurePageRequest{}
	decoder := json.NewDecoder(bytes.NewReader(requestJson))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(request); err != nil || decoder.More() || !self.readableId(request.Id) {
		partial := &struct {
			Id string `json:"id"`
		}{}
		if json.Unmarshal(requestJson, partial) != nil || !self.readableId(partial.Id) {
			partial.Id = ""
		}
		return &disclosurePageReply{Id: partial.Id, Code: disclosurePageCodeInvalid}
	}
	if !DisclosurePageOperation(request.Operation) {
		return &disclosurePageReply{Id: request.Id, Code: disclosurePageCodeUnknownOperation}
	}
	list, err := self.operate(ctx, request)
	if err != nil {
		return &disclosurePageReply{Id: request.Id, Code: disclosurePageCode(err)}
	}
	return &disclosurePageReply{Id: request.Id, Ok: true, Disclosures: list}
}

// Whether a reply may repeat id.
func (self *DisclosurePageHost) readableId(id string) bool {
	return len(id) <= self.settings.RequestIdMaxByteCount && disclosurePageRequestIdPattern().MatchString(id)
}

// The code a refusal answers.
func disclosurePageCode(err error) string {
	switch {
	case errors.Is(err, errDisclosurePageRequest):
		return disclosurePageCodeInvalid
	case errors.Is(err, ErrDisclosureChanged):
		return disclosurePageCodeChanged
	case errors.Is(err, ErrDisclosureAckRefused):
		return disclosurePageCodeRefused
	case errors.Is(err, errDisclosurePageClosed), errors.Is(err, ErrComputeDisclosurePolicyUnavailable),
		errors.Is(err, ErrComputeComponentUnavailable), errors.Is(err, ErrEvsUnauthorized), errors.Is(err, ErrSidecarNoIdentity),
		StoreUnanswered(err):
		return disclosurePageCodeUnavailable
	}
	return disclosurePageCodeFailed
}

// Nil while the page host is open and its page stands as the member's own device.
func (self *DisclosurePageHost) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	self.stateLock.Lock()
	closed := self.closed
	self.stateLock.Unlock()
	if closed {
		return errDisclosurePageClosed
	}
	if self.args.Authorized == nil {
		return ErrEvsUnauthorized
	}
	if self.args.Authorized() != nil {
		return ErrEvsUnauthorized
	}
	return nil
}

// One checked request's operation; the list for disclosure_list alone.
func (self *DisclosurePageHost) operate(ctx context.Context, request *disclosurePageRequest) (*DisclosurePageList, error) {
	acting := request.Disclosure != "" || request.Confirmation != "" || request.Confirmed
	if request.Operation == DisclosurePageOpList {
		if acting {
			return nil, errDisclosurePageRequest
		}
		return self.list(ctx, request.Locale)
	}
	acknowledging := request.Operation == DisclosurePageOpAck
	if request.Disclosure == "" || request.Locale == "" || request.Confirmation == "" || request.Confirmed != acknowledging {
		return nil, errDisclosurePageRequest
	}
	list, err := self.list(ctx, request.Locale)
	if err != nil {
		return nil, err
	}
	index := slices.IndexFunc(list.Items, func(item *DisclosurePageListItem) bool {
		return item.Id == request.Disclosure && item.Locale == request.Locale
	})
	if index < 0 || list.Items[index].Confirmation != request.Confirmation {
		return nil, ErrDisclosureChanged
	}
	item := list.Items[index]
	shown := ComputeDisclosureShown{Id: item.Id, Version: item.Version, Revision: item.Revision, Locale: item.Locale}
	if acknowledging {
		return nil, self.args.Ack(ctx, shown, SidecarActConfirmed)
	}
	return nil, self.args.Opened(ctx, shown, SidecarActConfirmed)
}

// The disclosures in locale with their confirmations. Nothing is answered to a page that lost its standing meanwhile.
func (self *DisclosurePageHost) list(ctx context.Context, locale string) (*DisclosurePageList, error) {
	if err := self.ready(ctx); err != nil {
		return nil, err
	}
	read, err := self.args.List(ctx, locale)
	if err != nil {
		return nil, err
	}
	if read == nil || read.Unavailable != "" {
		return nil, ErrComputeDisclosurePolicyUnavailable
	}
	list := &DisclosurePageList{PolicyVersion: read.PolicyVersion, Items: []*DisclosurePageListItem{}, Staging: read.Staging}
	for _, view := range read.Disclosures {
		if view != nil {
			list.Items = append(list.Items, &DisclosurePageListItem{ComputeDisclosureView: view, Confirmation: self.confirmation(view)})
		}
	}
	if err := self.ready(ctx); err != nil {
		return nil, err
	}
	return list, nil
}

// The digest of view's text, bound to this page host. What the member and the network acknowledged and the marks are left
// out: they say nothing of the words, and an acknowledgment on another device must not void the text this page shows.
func (self *DisclosurePageHost) confirmation(view *ComputeDisclosureView) string {
	text := *view
	text.Scope, text.Acknowledged, text.Covered, text.Changed, text.Network = "", 0, false, false, nil
	return pageApprovalDigest(struct {
		Session Id
		Text    ComputeDisclosureView
	}{Session: self.sessionId, Text: text})
}
