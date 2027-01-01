//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The control and hook modes' newline-delimited JSON-RPC 2.0 (§5.8): one request a line, one response a line, every
// method an area registers as a DaemonMethod, so no area edits this file. The mode selects a protocol, never a
// privilege (D-CORE-9): a method marked Confirm runs only from control, and only when the request says the ur that
// sent it confirmed on /dev/tty or in an app's UI (DaemonCall.Confirmed), never from mcp or hook. Any same-uid
// process can forge that flag, the residual owner decision 47 discloses; a presence check closes it for the acts it
// covers (§5.6).
//
// Replies never carry a token, a key, the pass or a recovery code (I-7): a method's result is walked before it is
// encoded, and one holding a value of a secret type (daemonSecretValue, or one of daemonSecretTypes) is refused with
// an internal error in its place, so a method that returns the wrong struct fails loudly rather than leaking.

package sidecar

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"google.golang.org/protobuf/runtime/protoimpl"
)

// The method every `ur hook` calls, mcp.McpHookMethod, which that package registers: the one a hook of another version
// of ur reaches (DaemonHello.otherVersion).
const daemonHookMethod = "hook.event"

// A control method an area registers (§5.8): what it is called, whether it acts on one network and whether it needs
// a person's confirmation.
type DaemonMethod struct {
	// The JSON-RPC method name.
	Name string
	// The call acts on one network: its network argument, else .ur's, else the only network the daemon hosts
	// (§5.8). One that resolves to none is refused FAILED_PRECONDITION before the handler runs, and the handler gets
	// the network and its Sidecar.
	Network bool
	// A control request whose explicit scope spans the daemon's hosted networks.
	allNetworks func(json.RawMessage) bool
	// Signs or approves what only a person may (D-CORE-13): runs only from control, with Confirmed set.
	Confirm bool
	// Its work is as long as what the person gave it, a repository's history or a file of gigabytes, so no
	// RequestTimeout ends it. It runs until it is done, until its caller's session ends, as with a Ctrl-C in ur, or
	// until the daemon ends.
	Long bool
	// As Long, but it runs on where its caller's session ends, as a confirmed launch does once a machine was asked for,
	// until it is done or the daemon ends.
	Finishes bool
	// It reads no keychain, so a call of it opens none that locked itself.
	KeepsLocks bool
	// Runs the call. Its result is JSON-encoded as the response's result, after the secret walk; its error's text
	// is the response's message.
	Handler func(ctx context.Context, call *DaemonCall) (any, error)
}

// One call of a DaemonMethod.
type DaemonCall struct {
	mailUpload *daemonMailUpload
	// The owner of work that outlives a confirmed call.
	daemon *Daemon
	// The session's hello.
	Hello *DaemonHello
	// The request's params, as sent. They are cleared as the handler ends, so what keeps them takes a copy
	// (DaemonSettings.EndedParamsFill).
	Params json.RawMessage
	// The network argument as sent, for a Network method.
	Network string
	// A Network method's network, resolved by §5.8's rule, and the Sidecar hosting it.
	NetworkId Id
	Sidecar   *Sidecar
	// The hosted networks for a method whose request selected all of them.
	Networks []DaemonNetwork
	// The agent the session acts as: its hello's, else its project's .ur default; nil for none (daemon_agent.go). A
	// Network method's carries its id in NetworkId, the one the session took at its first call there, unless none can
	// be taken there now.
	Agent *SidecarAgent
	// The ur that sent the call confirmed it on /dev/tty or in an app's UI (D-CORE-13). Only control mode sets it;
	// any same-uid process can forge it (owner decision 47).
	Confirmed bool
	// The person's other device sent it over a management link (Sidecar.answerNames), so Confirmed says that they opened
	// the link and not that they confirmed this call.
	linked bool
	// The requests that the person's press waited on, nil where its caller doesn't say (WithPersonWaits).
	waits *[]Id
	// Closed once the session's caller is gone: its connection ended or failed, or it sent a line past the request
	// bound. The handler's context does not end with it, a Long method's aside, so a call a caller left still finishes
	// as before; a long poll ends its wait on it (daemon_events.go). Nil, which never closes, for a call no session
	// reader watches.
	SessionDone <-chan struct{}
	// Sends a JSON-RPC notification, a method and its params with no id, on the call's session before its answer: what
	// a method streams as it runs, as search's search.progress (§16.10's wire row). Its params pass the reply walk, so
	// none carries a secret. A notification once the call answered, or past its session's end, is dropped with an
	// error, so none follows the answer. Nil outside a control session no reader watches.
	Notify func(method string, params any) error
}

// A notification sent once its call answered, or past its session's end: dropped.
var errDaemonNotifyEnded = errors.New("the call answered: no notification follows its answer")

// A value no reply may carry: the root's types holding a token, a key, a seed or a pass carry this method, so the
// reply walk refuses them wherever they sit.
type daemonSecretValue interface {
	daemonSecret()
}

// A secret no reply carries.
func (self *AuthKey) daemonSecret() {}

// A secret no reply carries.
func (self *AuthKeyBundle) daemonSecret() {}

// A secret no reply carries.
func (self *SidecarServiceToken) daemonSecret() {}

// A secret no reply carries.
func (self *SidecarEnrollResult) daemonSecret() {}

// A secret no reply carries.
func (self *SidecarEnrollCredential) daemonSecret() {}

// A secret no reply carries.
func (self *SidecarAuthClientResult) daemonSecret() {}

// A secret no reply carries.
func (self *sidecarIdentityKeys) daemonSecret() {}

// A secret no reply carries.
func (self *sidecarIdentityRecord) daemonSecret() {}

// A secret no reply carries.
func (self *SidecarApi) daemonSecret() {}

// A secret no reply carries.
func (self *keychain) daemonSecret() {}

// A reply that hands one secret to the person's own app, once they unlocked for it (mail_secret_daemon.go; owner
// decision 1102). It is no exception to the walk above, which goes over it too: the marker only has the daemon write
// it past the buffers it keeps, and clear it.
type daemonUnlockedReply interface {
	// Adds the reply's JSON to line, which has room for unlockedByteCount more.
	appendUnlocked(line []byte) []byte
	unlockedByteCount() int
	// Clears the secret in the reply itself.
	clearUnlocked()
}

// The response line of an unlocked reply, in one buffer of its own.
func daemonUnlockedLine(id json.RawMessage, reply daemonUnlockedReply) []byte {
	const head, middle, tail = `{"jsonrpc":"2.0","id":`, `,"result":`, "}\n"
	line := make([]byte, 0, len(head)+len(id)+len(middle)+reply.unlockedByteCount()+len(tail))
	line = append(append(append(line, head...), id...), middle...)
	line = append(reply.appendUnlocked(line), tail...)
	reply.clearUnlocked()
	return line
}

// Secret types the root does not own, so they cannot carry the method.
var daemonSecretTypes = map[reflect.Type]bool{
	reflect.TypeFor[ed25519.PrivateKey](): true,
}

// The secret marker's interface, for the walk.
var daemonSecretValueType = reflect.TypeFor[daemonSecretValue]()

// What protobuf's runtime keeps in a message once something has read it: the message's type, and none of its values.
var daemonMessageStateType = reflect.TypeFor[protoimpl.MessageState]()

// checkDaemonReplyTo on the default settings' depth bound, for a caller that holds no daemon's settings.
func checkDaemonReply(value any) error {
	return checkDaemonReplyTo(value, DefaultSidecarSettings().LocalSettings.ReplyMaxDepth)
}

// Refuses a reply that holds a secret anywhere it can reach: a value of a type marked daemonSecretValue, as itself or
// behind a pointer, or one of daemonSecretTypes. Unexported fields are walked too, since encoding/json skips them
// but a MarshalJSON need not; the type a protobuf message points to is not, since it leads into the registry of every
// type and holds nothing of the message. A value nested past maxDepth is refused too
// (SidecarLocalSettings.ReplyMaxDepth), since a cycle would otherwise never end.
func checkDaemonReplyTo(value any, maxDepth int) error {
	visited := map[uintptr]bool{}
	var walk func(value reflect.Value, depth int) error
	walk = func(value reflect.Value, depth int) error {
		if !value.IsValid() {
			return nil
		}
		if maxDepth < depth {
			return errors.New("the reply nests too deep")
		}
		valueType := value.Type()
		if valueType == daemonMessageStateType {
			return nil
		}
		if daemonSecretTypes[valueType] || valueType.Implements(daemonSecretValueType) ||
			reflect.PointerTo(valueType).Implements(daemonSecretValueType) {
			return fmt.Errorf("the reply holds a %s", valueType)
		}
		switch value.Kind() {
		case reflect.Pointer, reflect.Interface:
			if value.IsNil() {
				return nil
			}
			if value.Kind() == reflect.Pointer {
				if visited[value.Pointer()] {
					return nil
				}
				visited[value.Pointer()] = true
			}
			return walk(value.Elem(), depth+1)
		case reflect.Struct:
			for i := 0; i < value.NumField(); i += 1 {
				if err := walk(value.Field(i), depth+1); err != nil {
					return err
				}
			}
		case reflect.Slice, reflect.Array:
			if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Uint8 {
				return nil
			}
			for i := 0; i < value.Len(); i += 1 {
				if err := walk(value.Index(i), depth+1); err != nil {
					return err
				}
			}
		case reflect.Map:
			iterator := value.MapRange()
			for iterator.Next() {
				if err := walk(iterator.Key(), depth+1); err != nil {
					return err
				}
				if err := walk(iterator.Value(), depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(reflect.ValueOf(value), 0)
}

// The network argument a Network method's params carry: a JSON object's "network" string, or "".
func daemonCallNetwork(params json.RawMessage) string {
	var withNetwork struct {
		Network string `json:"network"`
	}
	if len(params) == 0 || json.Unmarshal(params, &withNetwork) != nil {
		return ""
	}
	return withNetwork.Network
}

// Overwrites a call's params once they are done with.
func (self *Daemon) endParams(params json.RawMessage) {
	for i := range params {
		params[i] = self.settings.EndedParamsFill
	}
}

// The response to one request line of a session, or nil for a notification, which has no id and gets no answer. run
// runs the method's handler under the request bound, which the session gives; a Long method's runs under its session,
// and a Finishes method's under the daemon.
func (self *Daemon) dispatch(line []byte, session *daemonSession, run func(handler func(ctx context.Context) (any, error)) (any, error, bool)) *daemonRpcResponse {
	hello := session.hello
	request := &daemonRpcRequest{}
	if err := json.Unmarshal(line, request); err != nil {
		return &daemonRpcResponse{JsonRpc: "2.0", Id: json.RawMessage("null"), Error: &DaemonRpcError{Code: daemonRpcParseError, Message: "parse error"}}
	}
	// the params are a copy of the line's, and go as the line does: with the handler's end, or here where none ran
	handled := false
	defer func() {
		if !handled {
			self.endParams(request.Params)
		}
	}()
	id := request.Id
	answer := func(code int, message string) *daemonRpcResponse {
		if id == nil {
			return nil
		}
		return &daemonRpcResponse{JsonRpc: "2.0", Id: id, Error: &DaemonRpcError{Code: code, Message: message}}
	}
	if request.JsonRpc != "2.0" || request.Method == "" {
		if id == nil {
			id = json.RawMessage("null")
		}
		return answer(daemonRpcInvalidRequest, "invalid request")
	}
	if hello.otherVersion && request.Method != daemonHookMethod {
		// between an update and the daemon's restart the new release's hooks tell their events, and that is all of it
		return answer(DaemonRpcFailedPrecondition, "this daemon runs another version of ur, whose hooks reach "+daemonHookMethod+" alone")
	}
	method, ok := self.method(request.Method)
	if !ok {
		return answer(daemonRpcMethodNotFound, "method not found")
	}
	if !request.UrQuiet {
		defer self.answerRequest()()
	}
	confirmed := hello.Mode == DaemonModeControl && request.UrConfirmed
	if method.Confirm && !confirmed {
		return answer(DaemonRpcConfirmationRequired, "this call needs a person's confirmation on /dev/tty or in an app")
	}
	if !request.UrQuiet && !method.KeepsLocks && !self.unlocksKeychain(request.Method) {
		self.useKeychains(hello)
	}
	call := &DaemonCall{daemon: self, mailUpload: &session.mailUpload, Hello: hello, Params: request.Params, Confirmed: confirmed, waits: request.UrWaits, SessionDone: session.done, Notify: session.notify}
	if method.allNetworks != nil && method.allNetworks(request.Params) {
		if hello.Mode != DaemonModeControl {
			return answer(DaemonRpcFailedPrecondition, "host-wide search requires a control session")
		}
		call.Networks = self.Sidecars()
	} else if method.Network {
		call.Network = daemonCallNetwork(request.Params)
		networkId, err := self.resolveSessionNetwork(session, call.Network)
		if err != nil {
			return answer(daemonNetworkErrorCode(err), err.Error())
		}
		sidecar, ok := self.SidecarForNetwork(networkId)
		if !ok {
			return answer(DaemonRpcFailedPrecondition, (&DaemonNetworkError{Reason: "unknown", Networks: self.hostedNetworkNames()}).Error())
		}
		call.NetworkId = networkId
		call.Sidecar = sidecar
	}
	agent, err := self.sessionAgent(session, call.NetworkId, call.Sidecar)
	if err != nil {
		return answer(daemonRpcInvalidParams, err.Error())
	}
	call.Agent = agent
	handled = true
	var sign *agentSign
	var start *SidecarStart
	if call.Sidecar != nil {
		start = call.Sidecar.StartOf()
	}
	if method.Long || method.Finishes {
		run = func(handler func(ctx context.Context) (any, error)) (any, error, bool) {
			ended := session.done
			if method.Finishes {
				ended = nil
			}
			return self.runForSession(ended, handler)
		}
	}
	result, err, timedOut := run(func(ctx context.Context) (any, error) {
		defer self.endParams(call.Params)
		peerCtx := withDaemonPeer(ctx, hello)
		// also of a call that is refused before its handler
		defer func() { sign = notedAgentSign(peerCtx) }()
		ctx, err := self.ruledContext(peerCtx, method, call)
		if err != nil {
			return nil, err
		}
		if request.UrUnwaited {
			ctx = WithoutHolderWait(ctx)
		}
		if bound := daemonRequestBoundOf(ctx); bound != nil && call.Notify != nil && id != nil {
			// a caller that is gone hears nothing, and its request goes on
			bound.tellWaits(func(waiting bool) { call.Notify(DaemonNotifyRequestWaits, &DaemonRequestWaits{Waiting: waiting}) })
		}
		ctx, end := withStatementCall(self.personStartContext(ctx, method.Name, call), call.statementOrigin(ctx, method.Name))
		defer end()
		return method.Handler(withDaemonCall(ctx, call), call)
	})
	if timedOut {
		return answer(DaemonRpcTimeout, "the call timed out")
	}
	if err != nil {
		response := answer(daemonFailureCode(err), err.Error())
		if response != nil {
			failure := err
			if call.Sidecar != nil {
				failure = call.Sidecar.StorageFailure(err)
				// a handler that sets its device itself, as some tests' do, has no start from before its call
				if start != nil {
					failure = start.Failure(failure)
				}
			}
			response.Error.Data = newDaemonRpcErrorData(failure)
			if sign != nil {
				response.Error.AgentMark, response.Error.AgentProgram = sign.mark, sign.program
			}
		}
		return response
	}
	if err := checkDaemonReplyTo(result, self.settings.Local.ReplyMaxDepth); err != nil {
		self.log.Errorf("[daemon]method %s answered a secret, which no reply carries", request.Method)
		return answer(daemonRpcInternalError, "internal error")
	}
	if unlocked, ok := result.(daemonUnlockedReply); ok {
		if id == nil {
			unlocked.clearUnlocked()
			return nil
		}
		return &daemonRpcResponse{JsonRpc: "2.0", Id: id, unlocked: daemonUnlockedLine(id, unlocked)}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return answer(daemonRpcInternalError, "internal error")
	}
	if id == nil {
		return nil
	}
	return &daemonRpcResponse{JsonRpc: "2.0", Id: id, Result: encoded}
}

// A handler's refusal with the code an app tells it by.
type daemonRefusal struct {
	code int
	err  error
}

// The wrapped error's text.
func (self *daemonRefusal) Error() string {
	return self.err.Error()
}

// Gives the wrapped error to errors.Is and errors.As.
func (self *daemonRefusal) Unwrap() error {
	return self.err
}

// The code a handler's error answers: its own, or DaemonRpcFailed.
func daemonFailureCode(err error) int {
	var refusal *daemonRefusal
	if errors.As(err, &refusal) {
		return refusal.code
	}
	return DaemonRpcFailed
}

// Only a control connection can submit the sequence it started.
type daemonMailUpload struct {
	networkId Id
	names     []string
	files     [][]byte
	byteCount int64
	complete  bool
}
