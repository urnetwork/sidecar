//go:build !js && !ios && !android && !sdk_mobile_bind

// McpError (D-MCP-3, I-7): the one error a tool's call answers with, a code, constant text and whether the same call
// may be sent again. go-sdk embeds a returned error's text in the tool's result, so the framework (tool.go) turns
// every error a handler or a check returns into an McpError before go-sdk sees it: one of its own, a JSON-RPC error
// the server already made (mcp.go's newMcpError), a sidecar sentinel it maps to a constant text, or else a constant
// "the tool failed". No text here, nor any the framework writes, holds a call's input, so no error echoes an argument,
// a secret among them. On Community an *EvsHolderOfflineError, the store's holder away, answers UNAVAILABLE, retryable,
// EVS_HOLDER_OFFLINE, its data naming the holder (§16.5's offline row, D-MCP-36).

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
	// Constant: never a call's input or a value read for it.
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
}

// The text, which is constant.
func (self *McpError) Error() string {
	return self.Message
}

// The wire error go-sdk answers with.
func (self *McpError) wire() *jsonrpc.Error {
	if self.Drop == nil && self.MaxExpiryMillis == 0 && self.Offline == nil {
		return newMcpError(self.Code, self.Message, self.Retryable)
	}
	errorData := McpErrorData{Retryable: self.Retryable, Drop: self.Drop, MaxExpiryMillis: self.MaxExpiryMillis}
	var data []byte
	if self.Offline == nil {
		data, _ = json.Marshal(&errorData)
	} else {
		// McpErrorData's fields, then the holder
		data, _ = json.Marshal(&struct {
			McpErrorData
			Offline *McpHolderOffline `json:"offline"`
		}{McpErrorData: errorData, Offline: self.Offline})
	}
	return &jsonrpc.Error{Code: self.Code, Message: self.Message, Data: data}
}

// A tool error of code with constant text.
func NewMcpError(code int64, message string, retryable bool) *McpError {
	return &McpError{Code: code, Message: message, Retryable: retryable}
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
	errMcpFailed           = NewMcpError(McpCodeFailed, "the tool failed", false)
	errMcpLocked           = NewMcpError(McpCodeFailedPrecondition, "the keychain is locked: run ur unlock in your own terminal", false)
	errMcpUnenrolled       = NewMcpError(McpCodeFailedPrecondition, "this device is not enrolled in the network: run ur login in your own terminal", false)
	errMcpCanceled         = NewMcpError(McpCodeFailed, "the call was canceled", true)
	// EVS_HOLDER_OFFLINE (§16.5's offline row, D-MCP-36): on Community another device holds the network's store and
	// cannot be reached, and the call needs it; the same call answers once it is back, never waited out here
	errMcpHolderOffline = NewMcpError(McpCodeUnavailable, sidecar.EvsHolderOfflineCode+": the device that holds this "+
		"network's store is offline: send the same call again once it is back", true)
)

// errMcpHolderOffline naming the holder offline names in its data (McpError.Offline).
func mcpHolderOfflineError(offline *sidecar.EvsHolderOfflineError) *McpError {
	refusal := *errMcpHolderOffline
	if offline != nil {
		refusal.Offline = mcpHolderOffline(offline.HolderId, offline.Holder, offline.Since)
	}
	return &refusal
}

// What reaches go-sdk for err: an McpError's wire form, a JSON-RPC error the server made, a sidecar sentinel's
// constant text, or "the tool failed". nil for nil.
func mcpWireError(err error) error {
	if err == nil {
		return nil
	}
	var mcpError *McpError
	if errors.As(err, &mcpError) {
		return mcpError.wire()
	}
	var wire *jsonrpc.Error
	if errors.As(err, &wire) {
		// the server's own, whose text is constant (mcp.go, limits.go)
		return wire
	}
	if offline, ok := sidecar.EvsHolderOfflineOf(err); ok {
		// any call that met the Community store's holder away, retryable and naming it
		return mcpHolderOfflineError(offline).wire()
	}
	switch {
	case errors.Is(err, sidecar.ErrSidecarStoreLocked):
		return errMcpLocked.wire()
	case errors.Is(err, sidecar.ErrSidecarNoIdentity):
		return errMcpUnenrolled.wire()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return errMcpCanceled.wire()
	}
	return errMcpFailed.wire()
}
