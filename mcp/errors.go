//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// McpError (D-MCP-3, I-7): the one error a tool's call answers with, a code, constant text and whether the same call
// may be sent again. go-sdk embeds a returned error's text in the tool's result, so the framework (tool.go) turns
// every error a handler or a check returns into an McpError before go-sdk sees it: one of its own, a JSON-RPC error
// the server already made (mcp.go's newMcpError), a sidecar sentinel it maps to a constant text, or else a constant
// "the tool failed", with where the call stood and whether to send it again (McpError.advised). No text here, nor any the
// framework writes, holds a call's input, so no error echoes an argument, a secret among them: arguments that do not fit
// are refused by the member's name in the schema and what it takes. On Community an *EvsHolderOfflineError, the store's
// holder away, answers UNAVAILABLE, retryable, EVS_HOLDER_OFFLINE, its data naming the holder (§16.5's offline row,
// D-MCP-36), and a *MailOnReceiverError, the mail on a receiver this device is not paired with, answers
// FAILED_PRECONDITION MAIL_ON_RECEIVER, its data naming the receiver (§16.5, D-MCP-41).

package mcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/urnetwork/sidecar"
)

// The framework's codes, beside mcp.go's, in the range JSON-RPC leaves to servers.
const (
	// The guard, the local allow or the tier refused the call (§16.6's refused-from-MCP table, §8's local allow).
	McpCodeRefused = -32008
	// The result held a credential or a token form, so nothing of it was sent (I-7).
	McpCodeResultRefused = -32009
	// The arguments do not fit the tool's input schema.
	McpCodeInvalidArguments = jsonrpc.CodeInvalidParams
	// The tool failed for a reason it does not say.
	McpCodeFailed = -32010
	// The call needs what this daemon does not offer yet, or cannot read now.
	McpCodeUnavailable = -32011
)

// One tool error: a code, constant text, and whether the same call may be sent again.
type McpError struct {
	Code int64
	// Constant but for names that the caller can read (named): never a call's input or another value read for it.
	Message   string
	Retryable bool
	// The drop an EVS_DROPPED refusal names, which its data carries beside the constant text: ids only (I-13). Nil
	// for every other error.
	Drop *McpErrorDrop
	// The requests rule's maxExpiry, ms, which the refusal of an expires past it carries in its data beside the
	// constant text, so the agent can ask an end within it (owner decision 687). 0 for every other error.
	MaxExpiryMillis int64
	// The store's holder an EVS_HOLDER_OFFLINE refusal names in its data beside the constant text (§16.5's offline
	// row, D-MCP-36): the person's own device, ids and its name. Nil for every other error.
	Offline *McpHolderOffline
	// The receiver a MAIL_ON_RECEIVER refusal names in its data beside the constant text (D-MCP-41). Nil for every
	// other error.
	Receiver *McpMailReceiver
	// Why it failed isn't known, or isn't told, so the caller is told what to do next by the tool's tier (advised).
	unexplained bool
	// The text has names of the network's files or repositories, all of which the caller can read. So it goes out only
	// once it was checked for secrets, as a result does (mcpCheckedError).
	named bool
}

// The text, which is constant.
func (self *McpError) Error() string {
	return self.Message
}

// The wire error go-sdk answers with.
func (self *McpError) wire() *jsonrpc.Error {
	if self.Drop == nil && self.MaxExpiryMillis == 0 && self.Offline == nil && self.Receiver == nil {
		return newMcpError(self.Code, self.Message, self.Retryable)
	}
	errorData := McpErrorData{Retryable: self.Retryable, Drop: self.Drop, MaxExpiryMillis: self.MaxExpiryMillis}
	var data []byte
	if self.Offline == nil && self.Receiver == nil {
		data, _ = json.Marshal(&errorData)
	} else {
		// McpErrorData's fields, then the holder or the receiver
		data, _ = json.Marshal(&struct {
			McpErrorData
			Offline  *McpHolderOffline `json:"offline,omitempty"`
			Receiver *McpMailReceiver  `json:"receiver,omitempty"`
		}{McpErrorData: errorData, Offline: self.Offline, Receiver: self.Receiver})
	}
	return &jsonrpc.Error{Code: self.Code, Message: self.Message, Data: data}
}

// A tool error of code with constant text.
func NewMcpError(code int64, message string, retryable bool) *McpError {
	return &McpError{Code: code, Message: message, Retryable: retryable}
}

// A refusal whose text has names in it (McpError.named).
func newMcpNamedError(code int64, message string, retryable bool) *McpError {
	refusal := NewMcpError(code, message, retryable)
	refusal.named = true
	return refusal
}

// The refusals the framework answers, each constant.
var (
	errMcpNoCall           = NewMcpError(McpCodeFailed, "the call has no network: send it again", true)
	errMcpNoToolNetwork    = NewMcpError(McpCodeUnavailable, "this daemon cannot check a tool call's grants yet: run ur status in your own terminal", false)
	errMcpInvalidArguments = NewMcpError(McpCodeInvalidArguments, "the arguments do not fit the tool's input schema", false)
	errMcpNoPolicy         = NewMcpError(McpCodeRefused, "no policy is installed to allow the call: run ur status in your own terminal", true)
	errMcpNotAllowed       = NewMcpError(McpCodeRefused, "the network's policy does not allow this call for this sidecar", false)
	errMcpUntaintedUntrust = NewMcpError(McpCodeFailed, "the tool returned untrusted data without tainting its run", false)
	errMcpTaintFailed      = NewMcpError(McpCodeFailed, "the run's taint could not be written, so nothing untrusted is returned", true)
	errMcpResultSecret     = NewMcpError(McpCodeResultRefused, "the result holds a credential or a token, so it is not returned", false)
	errMcpMatcher          = NewMcpError(McpCodeUnavailable, "the daemon's credentials cannot be read to check the result: run ur status in your own terminal", true)
	errMcpTooLarge         = NewMcpError(McpCodeFailed, "the result is too large and names no resource to read it from", false)
	errMcpFailed           = newMcpFailure("")
	errMcpLocked           = NewMcpError(McpCodeFailedPrecondition, "the keychain is locked: only the person can open it, in the URnetwork app or with ur unlock in their own terminal", false)
	errMcpUnenrolled       = NewMcpError(McpCodeFailedPrecondition, "this device is not enrolled in the network: run ur login in your own terminal", false)
	errMcpCanceled         = NewMcpError(McpCodeFailed, "the call was canceled", true)
	// the store, its keys or a token for them gave no answer, or a write's answer was lost (sidecar.StoreUnanswered)
	errMcpStoreUnanswered = NewMcpError(McpCodeUnavailable, "this network's store does not answer now: send the same call "+
		"again later, and after a write first read whether it was kept", true)
	// what the call needs of the network has not reached this device yet
	errMcpKeyWaits = NewMcpError(McpCodeUnavailable, "this device has no key of the repo yet, and waits for another of "+
		"the network's devices to give it one: send the same call again once the repo has synced", true)
	errMcpStorageWaits = NewMcpError(McpCodeUnavailable, "the storage that keeps this device's work is not ready yet: send "+
		"the same call again later, and after a write first read whether it was kept", true)
	errMcpStartUnread = NewMcpError(McpCodeUnavailable, "this device has not read the network's log to its end since it "+
		"started, so it writes nothing yet: send the same call again in a moment", true)
	// EVS_HOLDER_OFFLINE (§16.5's offline row, D-MCP-36): on Community another device holds the network's store and
	// cannot be reached, and the call needs it; the same call answers once it is back, never waited out here
	errMcpHolderOffline = NewMcpError(McpCodeUnavailable, sidecar.EvsHolderOfflineCode+": the device that holds this "+
		"network's store is offline: send the same call again once it is back", true)
	// the same for a repo that a move of the network's store has yet to bring to the hosted store
	errMcpRepoMoving = NewMcpError(McpCodeUnavailable, sidecar.EvsHolderOfflineCode+": the repo is still moving to this "+
		"network's hosted store: send the same call again once it is there", true)
	// MAIL_ON_RECEIVER (§16.5, D-MCP-41): on Community this device's store holds no mail repos and it is not paired
	// with the receiver, so its mail tools read and send nothing; its data names the receiver where sockets' list
	// shows it, ids only (I-13)
	errMcpMailOnReceiver = NewMcpError(McpCodeFailedPrecondition, sidecar.MailOnReceiverCode+": this network's mail is "+
		"on another of your devices: pair this device with it, or set up a store indexer, in your own terminal or app", false)
	// A paired device's mail_send naming an internet recipient where neither it nor the receiver proves (a phone
	// pairing with a phone receiver; QD-1683): it fails closed
	errMcpMailRemoteInternet = NewMcpError(McpCodeFailedPrecondition, "this device sends mail through another of "+
		"your devices, and neither can send internet mail: send it from a desktop paired with that device: nothing was sent", false)
)

// errMcpInvalidArguments with why: issue's words are the schema's names and what it takes, never a value of the call.
func mcpArgumentsRefused(issue string) *McpError {
	if issue == "" {
		return errMcpInvalidArguments
	}
	return NewMcpError(McpCodeInvalidArguments, errMcpInvalidArguments.Message+": "+issue, false)
}

// The failures that say no more than where the call stood, since nothing else is known of them or may be shown. What comes
// next depends on the tool's tier (McpError.advised).
var (
	// The tool was done, and its answer was not made.
	errMcpAnswerFailed = newMcpFailure(" at writing its answer")
	errMcpReasonSecret = newMcpFailure(", and its reason holds a credential or a token, so it is not shown")
	errMcpReasonUnread = newMcpFailure(", and its reason cannot be checked for credentials now, so it is not shown")
)

// A failure with step after "the tool failed".
func newMcpFailure(step string) *McpError {
	return &McpError{Code: McpCodeFailed, Message: "the tool failed" + step, unexplained: true}
}

// The error with what an agent does next, for a failure whose reason it isn't told: a read changed nothing, so it is sent
// again, once. Of anything else a part may be done.
func (self *McpError) advised(tier McpTier) *McpError {
	if !self.unexplained || tier == 0 {
		return self
	}
	advised := *self
	if tier == McpTierRead {
		advised.Message += ". Nothing was changed: send the same call once more, and if it fails again, do without it and tell your person"
		advised.Retryable = true
	} else {
		advised.Message += ". A part of it may be done: read what stands before you send it again"
	}
	return &advised
}

// refusal in the words of err where it names an argument and what that takes, which hold no value of the call
// (sidecar.ToolArgumentError), else refusal as it is.
func mcpRefusalSaid(err error, refusal *McpError) *McpError {
	if text, ok := sidecar.ToolArgumentText(err); ok {
		return newMcpNamedError(refusal.Code, text, refusal.Retryable)
	}
	return refusal
}

// refusal naming the member it is about and what that takes.
func mcpRefusalOfMember(refusal *McpError, member string, takes string) *McpError {
	return NewMcpError(refusal.Code, member+" takes "+takes, refusal.Retryable)
}

// err naming the member it is about, where it is refusal, which names none, or says itself what is wrong with an id, a time
// or a place.
func mcpRefusalNaming(err error, refusal *McpError, member string, takes string) error {
	mcpError := (*McpError)(nil)
	switch {
	case !errors.As(err, &mcpError):
		return err
	case mcpError == refusal:
		return mcpRefusalOfMember(refusal, member, takes)
	case mcpError.Code == McpCodeInvalidArguments:
		return newMcpNamedError(mcpError.Code, member+": "+mcpError.Message, mcpError.Retryable)
	}
	return err
}

// The error with its times in zone.
func (self *McpError) zoned(zone *sidecar.TimeZone) *McpError {
	if zone == nil || self.Drop == nil && self.Offline == nil {
		return self
	}
	shown := *self
	if self.Drop != nil {
		drop := *self.Drop
		drop.NotBefore = zone.TimeText(drop.notBefore)
		shown.Drop = &drop
	}
	if self.Offline != nil {
		offline := *self.Offline
		offline.Since = zone.TimeText(offline.since)
		shown.Offline = &offline
	}
	return &shown
}

// errMcpHolderOffline naming the holder offline names in its data (McpError.Offline).
func mcpHolderOfflineError(offline *sidecar.EvsHolderOfflineError) *McpError {
	refusal := *errMcpHolderOffline
	if offline != nil {
		if offline.Moving {
			refusal = *errMcpRepoMoving
		}
		refusal.Offline = mcpHolderOffline(offline.HolderId, offline.Holder, offline.Since, nil)
	}
	return &refusal
}

// errMcpMailOnReceiver naming the receiver onReceiver names in its data (McpError.Receiver).
func mcpMailOnReceiverError(onReceiver *sidecar.MailOnReceiverError) *McpError {
	refusal := *errMcpMailOnReceiver
	if onReceiver != nil && onReceiver.Receiver != nil {
		refusal.Receiver = &McpMailReceiver{SidecarId: onReceiver.Receiver.SidecarId.String()}
		if onReceiver.Receiver.ClientId != (sidecar.Id{}) {
			refusal.Receiver.ClientId = onReceiver.Receiver.ClientId.String()
		}
	}
	return &refusal
}

// The receiver a MAIL_ON_RECEIVER refusal names in its data: its sidecar and client ids, which the person's app resolves
// to the device's name (STORAGE-814.md section 7's reading). Ids only (I-13).
type McpMailReceiver struct {
	SidecarId string `json:"sidecar_id"`
	ClientId  string `json:"client_id,omitempty"`
}

// Whether err says that the person's vault, which keeps what an agent does, is still being made or moved, or that what this
// device wrote before then still waits to be sealed. Both pass by themselves. A vault whose key no device is known to
// have does not, and only the person can open it.
func mcpStorageWaits(err error) bool {
	switch sidecar.RecordVaultWaitingReason(err) {
	case sidecar.RecordVaultWaitingKeyNoDevice:
		return false
	case "":
		return errors.Is(err, sidecar.ErrSessionJournalSpooled)
	}
	return true
}

// What reaches go-sdk for err: an McpError's wire form, a JSON-RPC error the server made, a sidecar sentinel's
// constant text, or "the tool failed". nil for nil.
func mcpWireError(err error) error {
	return mcpTierError(err, 0, nil)
}

// mcpWireError for a call of a tool of tier, by which a failure that isn't explained says what to do next, 0 for none, with
// its times in the call's zone.
func mcpTierError(err error, tier McpTier, zone *sidecar.TimeZone) error {
	if err == nil {
		return nil
	}
	var mcpError *McpError
	if errors.As(err, &mcpError) {
		return mcpError.advised(tier).zoned(zone).wire()
	}
	var wire *jsonrpc.Error
	if errors.As(err, &wire) {
		// the server's own, whose text is constant (mcp.go, limits.go)
		return wire
	}
	if offline, ok := sidecar.EvsHolderOfflineOf(err); ok {
		// any call that met the Community store's holder away, retryable and naming it
		return mcpHolderOfflineError(offline).zoned(zone).wire()
	}
	if onReceiver, ok := sidecar.MailOnReceiverOf(err); ok {
		// a mail tool on a Community device that is not paired with the receiver (D-MCP-41)
		return mcpMailOnReceiverError(onReceiver).wire()
	}
	if errors.Is(err, sidecar.ErrMailOnReceiver) {
		// the receiver said it no longer holds the mail, or mail_enable on a device whose store holds none while
		// mail is on elsewhere (mail_client.go's Enable): no receiver to name
		return errMcpMailOnReceiver.wire()
	}
	if errors.Is(err, sidecar.ErrMailRemoteSendInternet) {
		return errMcpMailRemoteInternet.wire()
	}
	if text, ok := sidecar.ToolArgumentText(err); ok {
		// a refusal that names an argument and what it takes says so from every tool
		return NewMcpError(McpCodeInvalidArguments, text, false).wire()
	}
	switch {
	case errors.Is(err, sidecar.ErrSidecarStoreLocked):
		return errMcpLocked.wire()
	case errors.Is(err, sidecar.ErrSidecarNoIdentity):
		return errMcpUnenrolled.wire()
	case errors.Is(err, sidecar.ErrConfigStartUnread):
		return errMcpStartUnread.wire()
	case errors.Is(err, sidecar.ErrEvsReplyLate):
		// the client's own bound, which ends the request with a cancel that no caller made
		return errMcpStoreUnanswered.wire()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return errMcpCanceled.wire()
	case mcpStorageWaits(err):
		return errMcpStorageWaits.wire()
	case sidecar.StoreUnanswered(err):
		return errMcpStoreUnanswered.wire()
	case sidecar.EvsKeyWaits(err):
		return errMcpKeyWaits.wire()
	}
	return errMcpFailed.advised(tier).wire()
}
