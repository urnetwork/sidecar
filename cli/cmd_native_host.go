// ur native-host (§18.8's connectNative path, D-SDK-30): URnetwork's extension reaches the default instance's ur
// daemon through this process until its own Worker (Later). A browser starts it by a manifest (native_host_manifest.go)
// and speaks native messaging's frames on its stdin and stdout (native_host_frame.go); it relays each request to the
// daemon's control mode (§5.8), so the daemon's peer check, its version check and its reply walk hold as for any ur.
//
// It relays only what its allow-list names: what the extension's bar shows, which signs nothing and takes no secret, and
// Burner in web pages (mail.browser.*, sidecar's mail_browser.go), where the daemon gives a paired browser one login's
// secret for each unlock of this computer. A method an area adds later is refused until it joins the list, so a new
// Confirm method can never pass by default. For Burner it tells the daemon which extension asks, by what the browser
// started it with, whatever the extension says of itself.
// It never sends ur_confirmed: no call §5.8 signs only on a person's confirmation crosses it, and a request that asks
// for one is refused. A revocation, §5.6's or any call naming one, is answered REVOKE_NOT_CAPABLE here, since the
// extension is alarms-only (§18.4) and not approval-capable (§16.6).
//
// Requests are answered one at a time, in order, on one control session. events (QD-821) long-polls there, so the
// extension's sdk holds one call at a time and reads status between polls. Frames are read a frame ahead, so the
// stream's end is seen while a call runs: a long poll then ends, its session with it, which ends its wait at the
// daemon, and its answer goes nowhere; any other call runs to its answer. A frame that cannot be read ends the session
// once the requests before it are answered.
//
// A call that waits on the person's unlock ends with the browser's stream too, and takes its prompt back: the extension
// gives each one a host of its own.
//
// stdout carries frames and nothing else: every log, refusal and error goes to stderr. A request's reply never holds a
// token, a key or the pass, which the daemon's walk refuses before this process sees it.
//
// In a desktop app without ur the same relay runs in the app's own program (native_host_keep.go). It starts no daemon: with
// the app closed, Burner's state says so, and host.open_app opens it.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// The methods the native host relays: the extension's alarms-only surface, each signing nothing and carrying no
// secret either way. status is the state and generation, which the extension shows; events is every event kind of
// the daemon's hosted sidecars, its alarms among them, long-polled past a cursor (QD-821).
var nativeHostRelayedMethods = []string{
	urMethodStatus,
	sidecar.DaemonMethodEvents,
	// storage's plain methods (D-CORE-22; §5.8's allow-list): the state the extension's bar shows, the cache, which
	// evicts only clean content, the migrations the bar's wizard lists and the export, which changes no store;
	// storage.cap, storage.import and every migration act stay the person's on /dev/tty or in an app's UI, so the
	// native host refuses them
	sidecar.DaemonMethodStorageStatus,
	sidecar.DaemonMethodStorageCache,
	sidecar.DaemonMethodStorageMigrations,
	sidecar.DaemonMethodStorageExport,
	// the island's pairings and candidates (§5.8's storage.pairings), a plain read; storage.pair and storage.unpair are
	// the person's acts, so the native host refuses them
	sidecar.DaemonMethodStoragePairings,
}

// The native host's own method: opens the desktop app whose program it is.
const nativeHostOpenAppMethod = "host.open_app"

// What host.open_app answers: false where no app is known.
type nativeHostOpened struct {
	Opened bool `json:"opened"`
}

// The relayed methods that wait for the person at the computer's own unlock.
var nativeHostUnlockMethods = []string{
	sidecar.DaemonMethodMailBrowserFill,
	sidecar.DaemonMethodMailBrowserAddress,
	sidecar.DaemonMethodMailBrowserPasskeyGet,
	sidecar.DaemonMethodMailBrowserPasskeyCreate,
}

// The relayed methods whose call waits on the daemon for an event rather than runs to an answer: the stream's end
// ends such a call at once and closes its session, which ends the wait at the daemon (QD-821), and its answer goes
// nowhere. Every other call runs to its answer, which is written even once the stream has ended.
var nativeHostLongPollMethods = []string{
	sidecar.DaemonMethodEvents,
}

// What a native host answers a revocation, which the extension may not sign (D-SDK-30).
const nativeHostRevokeNotCapable = "REVOKE_NOT_CAPABLE"

func init() {
	registerUrCommand(&urCommand{
		name:    "native-host",
		usage:   "  ur native-host [--parent-window=<window>] [<argument>...]",
		summary: "relay URnetwork's extension to the daemon (a browser runs this)",
		run:     runUrNativeHost,
	})
}

func runUrNativeHost(ctx context.Context, cli *urCli, options docopt.Opts) error {
	arguments, _ := options["<argument>"].([]string)
	return serveNativeHost(ctx, cli, arguments, nil)
}

// Serves the browser that started this process with arguments, on cli's stdin and stdout. openApp opens the desktop app that
// this program is; nil for ur.
func serveNativeHost(ctx context.Context, cli *urCli, arguments []string, openApp func() error) error {
	ids, err := cli.nativeHostIds()
	if err != nil {
		return err
	}
	extension := ids.caller(arguments)
	if extension == "" {
		// nothing reaches stdout: a browser that is not URnetwork's extension gets no frame
		return errors.New("the native host serves only URnetwork's extension")
	}
	relay := newNativeHostRelay(cli, slices.Concat(nativeHostRelayedMethods, sidecar.MailBrowserMethods()))
	relay.extension, relay.openApp = extension, openApp
	defer relay.close()
	return relay.serve(ctx, cli.stdin)
}

// One native host session's relay to the daemon.
type nativeHostRelay struct {
	cli     *urCli
	relayed []string
	// the control session, dialed at the first relayed request and again after it fails
	client *sidecar.DaemonClient
	// ends once the browser's stream does, which a long poll's call ends with; nil before serve
	streamCtx context.Context
	// the extension that asks, by the browser's arguments, "" for one that asks for nothing of Burner's
	extension string
	// opens the app this program is, nil in ur
	openApp func() error
}

// A relay of the methods relayed.
func newNativeHostRelay(cli *urCli, relayed []string) *nativeHostRelay {
	return &nativeHostRelay{cli: cli, relayed: relayed}
}

// Ends the control session.
func (self *nativeHostRelay) close() {
	if self.client != nil {
		self.client.Close()
		self.client = nil
	}
}

// Answers each frame reader carries, in order, until it ends between frames, which is a session's normal end. A
// goroutine reads the frames, at most one ahead of the request being answered, so a stream that ends, between frames
// or inside one, ends a long poll in flight at once (nativeHostLongPollMethods). A frame that cannot be read ends the
// session with an error once the requests before it are answered, since the stream cannot be resynced. The reader
// ends with the stream, which in a native host is the process's stdin.
func (self *nativeHostRelay) serve(ctx context.Context, reader io.Reader) error {
	streamCtx, endStream := context.WithCancel(ctx)
	defer endStream()
	self.streamCtx = streamCtx
	type frame struct {
		message []byte
		err     error
	}
	frames := make(chan frame)
	// closed once this returns, so a reader holding a frame nobody takes ends
	served := make(chan struct{})
	defer close(served)
	go func() {
		for {
			message, err := readNativeHostFrame(reader, int(self.cli.settings.NativeHostRequestByteCount))
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				// the browser is gone: a long poll in flight ends
				endStream()
			}
			select {
			case frames <- frame{message: message, err: err}:
			case <-served:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		next := <-frames
		if errors.Is(next.err, io.EOF) {
			return nil
		}
		if next.err != nil {
			fmt.Fprintf(self.cli.stderr, "ur native-host: %s\n", next.err)
			return next.err
		}
		id, reply := self.answer(ctx, next.message)
		if reply == nil {
			continue
		}
		if err := writeNativeHostReply(self.cli.stdout, id, reply, self.cli.settings.NativeHostChunkByteCount); err != nil {
			fmt.Fprintf(self.cli.stderr, "ur native-host: %s\n", err)
			return err
		}
	}
}

// A request as the extension sends it: JSON-RPC 2.0, and nothing more, so ur_confirmed or any other field refuses.
type nativeHostRequest struct {
	JsonRpc string          `json:"jsonrpc"`
	Id      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// A reply as the extension reads it.
type nativeHostResponse struct {
	JsonRpc string                  `json:"jsonrpc"`
	Id      json.RawMessage         `json:"id"`
	Result  json.RawMessage         `json:"result,omitempty"`
	Error   *sidecar.DaemonRpcError `json:"error,omitempty"`
}

// The answer to one message, and its request's id, or a nil answer for a notification, which is neither relayed nor
// answered.
func (self *nativeHostRelay) answer(ctx context.Context, message []byte) (json.RawMessage, []byte) {
	refuseWith := func(id json.RawMessage, refusal *sidecar.DaemonRpcError) (json.RawMessage, []byte) {
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		encoded, err := json.Marshal(&nativeHostResponse{JsonRpc: "2.0", Id: id, Error: refusal})
		if err != nil {
			return nil, nil
		}
		return id, encoded
	}
	refuse := func(id json.RawMessage, code int, text string) (json.RawMessage, []byte) {
		return refuseWith(id, &sidecar.DaemonRpcError{Code: code, Message: text})
	}
	request := &nativeHostRequest{}
	decoder := json.NewDecoder(bytes.NewReader(message))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(request); err != nil || decoder.More() {
		return refuse(nil, -32600, "invalid request: JSON-RPC 2.0 with jsonrpc, id, method and params only")
	}
	if self.cli.settings.NativeHostIdByteCount < len(request.Id) {
		return refuse(nil, -32600, fmt.Sprintf("invalid request: an id past %d bytes", self.cli.settings.NativeHostIdByteCount))
	}
	if request.JsonRpc != "2.0" || request.Method == "" {
		return refuse(request.Id, -32600, "invalid request")
	}
	if len(request.Id) == 0 || string(request.Id) == "null" {
		// a notification: no answer, and nothing relayed
		return nil, nil
	}
	if strings.Contains(strings.ToLower(request.Method), "revoke") {
		return refuse(request.Id, sidecar.DaemonRpcFailed, nativeHostRevokeNotCapable)
	}
	answerWith := func(result json.RawMessage) (json.RawMessage, []byte) {
		if len(result) == 0 {
			result = json.RawMessage("null")
		}
		encoded, err := json.Marshal(&nativeHostResponse{JsonRpc: "2.0", Id: request.Id, Result: result})
		if err != nil {
			return refuse(request.Id, -32603, "internal error")
		}
		return request.Id, encoded
	}
	if request.Method == nativeHostOpenAppMethod && self.extension != "" {
		err := openUrApp(self.openApp)
		if err != nil {
			fmt.Fprintf(self.cli.stderr, "ur native-host: %s\n", err)
		}
		result, _ := json.Marshal(&nativeHostOpened{Opened: err == nil})
		return answerWith(result)
	}
	browser := slices.Contains(sidecar.MailBrowserMethods(), request.Method)
	if !self.relays(request.Method) || browser && self.extension == "" {
		return refuse(request.Id, -32601, "the native host does not relay this method")
	}
	params := request.Params
	if browser {
		// the browser's word on which extension asks, in place of whatever the request says
		asked := &sidecar.MailBrowserRequest{}
		if 0 < len(params) {
			if err := jsonUnmarshalStrict(params, asked); err != nil {
				return refuse(request.Id, -32602, "invalid params")
			}
		}
		asked.Extension = self.extension
		encoded, err := json.Marshal(asked)
		if err != nil {
			return refuse(request.Id, -32603, "internal error")
		}
		params = encoded
	}

	result, err := self.call(ctx, request.Method, params)
	if err != nil {
		if self.endsWithStream(request.Method) && self.streamCtx != nil && self.streamCtx.Err() != nil && ctx.Err() == nil {
			// the stream ended under a long poll: nobody reads its answer
			return nil, nil
		}
		var rpcErr *sidecar.DaemonRpcError
		if errors.As(err, &rpcErr) {
			return refuseWith(request.Id, rpcErr)
		}
		fmt.Fprintf(self.cli.stderr, "ur native-host: the daemon did not answer %s: %s\n", request.Method, err)
		if browser {
			return answerWith(self.browserAway(request.Method, err))
		}
		return refuse(request.Id, sidecar.DaemonRpcFailed, "the daemon did not answer")
	}
	return answerWith(result)
}

// Whether method is on the allow-list.
func (self *nativeHostRelay) relays(method string) bool {
	for _, relayed := range self.relayed {
		if relayed == method {
			return true
		}
	}
	return false
}

// Whether method's call is a long poll, which the stream's end ends.
func (self *nativeHostRelay) longPoll(method string) bool {
	return slices.Contains(nativeHostLongPollMethods, method)
}

// Whether method's call ends with the browser's stream: a long poll, or one that waits for the person.
func (self *nativeHostRelay) endsWithStream(method string) bool {
	return self.longPoll(method) || slices.Contains(nativeHostUnlockMethods, method)
}

// What a Burner method answers where no daemon did: the text of why, which the popup and the page show as any other.
func (self *nativeHostRelay) browserAway(method string, err error) json.RawMessage {
	text, action := "browser_fill_ur_stopped", ""
	var refusal *sidecar.DaemonHelloRefusal
	var none *urNoDaemonError
	switch {
	case errors.As(err, &refusal):
		text = "browser_fill_other_release"
	case self.openApp != nil && errors.As(err, &none):
		text, action = "browser_fill_app_closed", sidecar.MailBrowserActionOpenApp
	}
	var reply any = &sidecar.MailBrowserFill{Refused: sidecar.MailBrowserRefusedNotReady, Text: text}
	switch method {
	case sidecar.DaemonMethodMailBrowserPair, sidecar.DaemonMethodMailBrowserState, sidecar.DaemonMethodMailBrowserUnpair:
		reply = &sidecar.MailBrowserState{State: sidecar.MailBrowserNotReady, Text: text, Action: action}
	}
	encoded, _ := json.Marshal(reply)
	return encoded
}

// Calls method on the daemon's control session, unconfirmed, dialing one, and spawning a daemon, when none is open. A
// failure other than the daemon's own refusal drops the session, so the next request dials again; a long poll the
// stream's end ended is such a failure, and the daemon's wait ends with the session it drops.
func (self *nativeHostRelay) call(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	parent := ctx
	if self.endsWithStream(method) && self.streamCtx != nil {
		parent = self.streamCtx
	}
	timeout := self.cli.settings.CallTimeout
	if slices.Contains(nativeHostUnlockMethods, method) {
		timeout += sidecar.DefaultPersonUnlockSettings().PromptTimeout
	}
	callCtx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if self.client == nil {
		client, err := self.cli.connectDaemon(callCtx, self.cli.hello(sidecar.DaemonModeControl), nil)
		if err != nil {
			return nil, err
		}
		self.client = client
	}
	var callParams any
	if 0 < len(params) {
		callParams = params
	}
	result := json.RawMessage{}
	if method == urMethodStatus || self.longPoll(method) {
		// the extension asks these by itself, for as long as the browser runs
		callCtx = sidecar.WithDaemonQuiet(callCtx)
	}
	// never confirmed: no call §5.8 signs only on a person's confirmation crosses the native host
	err := self.client.Call(callCtx, method, callParams, false, &result)
	if err != nil {
		var rpcErr *sidecar.DaemonRpcError
		if !errors.As(err, &rpcErr) {
			self.close()
		}
		return nil, err
	}
	return result, nil
}
