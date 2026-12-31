//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Package mcp is §16's MCP server inside `ur daemon` (R-MCP-1, R-MCP-3, D-MCP-1, D-MCP-2): one go-sdk ServerSession
// per `ur mcp` relay connection, over IOTransport on the daemon's local socket, so every harness on the host shares one
// client, one keychain and one key set (D-CORE-9). Only `ur` links this package, which cli/ injects as the daemon's
// mcp mode, since the root never imports a child, and so go-sdk reaches no sdk, gomobile or wasm build (D-MCP-1).
//
// The server's half lives here: McpServer holds one go-sdk Server per instructions text, each session connecting to
// the one its value picks at the session's start (D-MCP-29's trap: ServerOptions is copied at NewServer); McpSession
// holds a session's agent, hello and run bindings; limits.go holds §16.4's bounds. The tools, their tiers and the guard
// are MCP-M3-12's, registered through McpServer.Install, so the tool list is one static table; the hooks, run binding
// and coverage lapses are hook*.go's (MCP-M3-15).
//
// Nothing here writes to stdout, which the relay owns, and nothing logs a call's arguments or results (I-13):
// go-sdk's own log reaches the daemon's Logger as its message text alone.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/urnetwork/sidecar"
)

// The JSON-RPC errors this server and ur's relay answer, in the range JSON-RPC leaves to servers, clear of go-sdk's
// own (-32002, -32004, -32020 to -32022, -32042), and otherwise equal to the daemon's control codes where they mean the
// same.
const (
	// The call ran past SidecarMcpSettings.CallTimeout (§16.4).
	McpCodeTimeout = -32003
	// §5.8's FAILED_PRECONDITION: the call's network is Locked or Unenrolled, or none resolves. The message names what
	// the person runs in their own terminal; MCP never asks for the pass (§16.4). Not the daemon's -32004, which go-sdk's
	// client takes for a closed connection, dropping the message.
	McpCodeFailedPrecondition = -32012
	// A W call past the session's rate (§16.4).
	McpCodeRateLimited = -32005
	// ur's relay lost its daemon while the call was in flight, so nothing says whether it ran; the same call may be
	// sent again (§16.4's restarts).
	McpCodeRestarted = -32006
	// The session cannot serve calls: its hello names an agent label that is not one.
	McpCodeInvalidSession = -32007
)

// What each of these errors' data carries.
type McpErrorData struct {
	// Whether the same call may be sent again as it is.
	Retryable bool `json:"retryable"`
	// EVS_DROPPED's drop (§16.5's evs_read row), absent from every other error.
	Drop *McpErrorDrop `json:"drop,omitempty"`
	// The longest the requests rule lets a grant run, ms, beside the refusal of an expires past it (socket_listen's;
	// owner decision 687), absent from every other error.
	MaxExpiryMillis int64 `json:"max_expiry_millis,omitempty"`
}

// The drop that took a version: its id, its signer, a repo admin, and its window's end; ids only (I-13).
type McpErrorDrop struct {
	DropId    string `json:"drop_id"`
	SignerId  string `json:"signer_id"`
	NotBefore string `json:"not_before"`
	// NotBefore, which zoned writes in a call's zone.
	notBefore time.Time
}

// err's code and retryable bit when it is a JSON-RPC error, as a handler returns or the wire carries one; ok false
// for any other error. An error without McpErrorData reads not retryable.
func McpErrorCode(err error) (code int64, retryable bool, ok bool) {
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) {
		return 0, false, false
	}
	data := &McpErrorData{}
	if len(wire.Data) != 0 && json.Unmarshal(wire.Data, data) != nil {
		data.Retryable = false
	}
	return wire.Code, data.Retryable, true
}

// A JSON-RPC error of code with constant text, which never echoes a call's input (I-7): go-sdk's wire error, which a
// handler or middleware returns to answer with its code.
func newMcpError(code int64, message string, retryable bool) *jsonrpc.Error {
	data, _ := json.Marshal(&McpErrorData{Retryable: retryable})
	return &jsonrpc.Error{Code: code, Message: message, Data: data}
}

// The context keys of a call.
type mcpSessionContextKey struct{}
type mcpCallContextKey struct{}

// One call's place: the session it came on, the network it acts on, resolved by §5.8's rules before any tool runs,
// and the run it acts in there (hook_bind.go), whose taint Taint and Tainted reach.
type McpCall struct {
	Session   *McpSession
	NetworkId sidecar.Id
	Network   McpNetwork
	// The session's harness process's newest run, or, while no hook has bound it, its placeholder, which reads tainted.
	RunId sidecar.Id
	// RunId first, then each run of a harness above the session, which a taint reaches (hook_bind.go)
	members []sidecar.Id
	// Whether the verified mailcfg confirms a general repo is an ordinary file repo.
	ordinaryFileRepo func(repoId sidecar.Id) bool
	// When an approved action of this call was done, ms, where that was before the call; 0 for none (noteUse)
	doneBeforeMillis atomic.Int64
	// What the call's session calls its repositories, nil until it is asked for (evsPlaces)
	places *sidecar.EvsPlaces
}

// A network that has a time zone (CO-265), as a Sidecar's.
type mcpZonedNetwork interface {
	TimeZone() *sidecar.TimeZone
}

var _ mcpZonedNetwork = (*mcpSidecarNetwork)(nil)

// The zone that the call's times are read and written in, nil where its network can't say, which is UTC.
func (self *McpCall) timeZone() *sidecar.TimeZone {
	if self == nil {
		return nil
	}
	if zoned, ok := self.Network.(mcpZonedNetwork); ok {
		return zoned.TimeZone()
	}
	return nil
}

// Keeps when an action the gate passed for this call was done, where that was before the call: the result's done_before.
func (self *McpCall) noteUse(outcome *sidecar.SidecarOutcome) {
	if at, before := outcome.DoneBefore(); before {
		self.noteDoneBefore(at)
	}
}

// See noteUse; at is zero for an action done in this call.
func (self *McpCall) noteDoneBefore(at time.Time) {
	if !at.IsZero() {
		self.doneBeforeMillis.Store(at.UnixMilli())
	}
}

// When noteUse's action was done, RFC 3339; "" for none.
func (self *McpCall) doneBefore() string {
	if self == nil {
		return ""
	}
	return self.timeZone().MillisText(self.doneBeforeMillis.Load())
}

// The session a request came on, which the server's middleware puts in every request's context. Nil outside one.
func McpSessionOf(ctx context.Context) *McpSession {
	session, _ := ctx.Value(mcpSessionContextKey{}).(*McpSession)
	return session
}

// A tools/call or resources/read's call, which the server puts in its context once its network resolves and is
// ready, or, for a tool that resolves none (McpToolSpec.Release), with its session alone. Nil outside one.
func McpCallOf(ctx context.Context) *McpCall {
	call, _ := ctx.Value(mcpCallContextKey{}).(*McpCall)
	return call
}
