//go:build !ios_extension && !sidecar_http

// The calls of a Go app (DESIGN-COMPUTE.md §58.5, §58.6; CO-196, CO-197): a program the person built, a .wasm file that
// reaches the sidecar through one import for each call, ur.<area> <name>. This file holds the one table of them, what a
// request and an answer look like, and the errors. A call without a row can't be imported, so what a Go app can do at
// all is what is read here.
//
//	request   the length of a JSON head in four little-endian bytes, the head {"call":id,"args":{...}}, then bytes
//	answer    0 with the same form, its head the call's result; else one of the codes below, its head
//	          {"message":"...","devices":[...]}
//	waiting   an approval, a question to the person and a device that is away never reach the file: its call stays open
//	          until there is an answer, or until the file gives it up (ur.app cancel)
//	unknown   an argument that this app doesn't know is refused as newer_app, never passed over
//
// Never a row: keys, secrets and one-time codes; approving, answering, confirming; members, devices, policy and
// settings; other Go apps; the daemon's own methods. The handlers call the root's functions, under the checks the
// agents' tools make, and none of MCP's.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// What the bridge speaks. A row that is added needs no other version: a file that imports a call this app doesn't have
// isn't started. It rises when a call that exists changes its meaning.
const GoAppBridgeVersion = 1

// Why a call failed, as the file's ur package reads it (ur/ur.go holds the same numbers). Below zero is the engine's.
type GoAppCode int32

const (
	// the person said no, or a rule does
	GoAppCodeRefused GoAppCode = iota + 1
	GoAppCodeNotFound
	// somebody wrote since the version that was read
	GoAppCodeConflict
	GoAppCodeOverLimit
	// the device that holds the network's storage is away, and this one kept nothing of what is asked
	GoAppCodeOffline
	// this place can't be reached from outside; the error names the devices that can
	GoAppCodeCannotListen
	GoAppCodeInvalid
	GoAppCodeClosed
	GoAppCodeFailed
	// it may have been done
	GoAppCodeUncertain
	// this app is older than what the file asks
	GoAppCodeNewerApp
)

var goAppCodeNames = map[GoAppCode]string{
	GoAppCodeRefused: "refused", GoAppCodeNotFound: "not_found", GoAppCodeConflict: "conflict", GoAppCodeOverLimit: "over_limit",
	GoAppCodeOffline: "offline", GoAppCodeCannotListen: "cannot_listen", GoAppCodeInvalid: "invalid", GoAppCodeClosed: "closed",
	GoAppCodeFailed: "failed", GoAppCodeUncertain: "uncertain", GoAppCodeNewerApp: "newer_app",
}

// A call's error as the file gets it. Message is the core's own words: it names no path, key or host of the network.
type GoAppError struct {
	Code    GoAppCode
	Message string
	// of cannot_listen: the person's devices that can publish, by name
	Devices []string

	// what went wrong, for this side alone
	cause error
}

func (self *GoAppError) Error() string {
	return goAppCodeNames[self.Code] + ": " + self.Message
}

func (self *GoAppError) Unwrap() error {
	return self.cause
}

func newGoAppError(code GoAppCode, message string, cause error) *GoAppError {
	return &GoAppError{Code: code, Message: message, cause: cause}
}

// How far a call reaches: it reads, it writes what is the person's own, it acts outward, or it goes on with a stream
// that a call before it opened.
type goAppCallTier int

const (
	goAppTierRead goAppCallTier = iota + 1
	goAppTierWrite
	goAppTierOutward
	goAppTierStream
)

// What a call needs from the person before it runs. The handler asks for the exact thing (goAppRun.need), and the
// tests hold each handler to its row.
type goAppCallNeed string

const (
	goAppNeedNothing goAppCallNeed = "nothing"
	// a folder of a repo
	goAppNeedFolder goAppCallNeed = "folder"
	// a name at the TLS edge, on this device, for an audience and a time
	goAppNeedName goAppCallNeed = "name"
	// each recipient, or the approval of the one mail
	goAppNeedRecipient goAppCallNeed = "recipient"
	// a stream that this run opened
	goAppNeedStream goAppCallNeed = "stream"
)

// The areas, each an import module "ur.<area>".
const (
	goAppAreaApp  = "app"
	goAppAreaTls  = "tls"
	goAppAreaEvs  = "evs"
	goAppAreaMail = "mail"
)

const goAppModulePrefix = "ur."

// One call of the bridge.
type goAppCallRow struct {
	area   string
	name   string
	tier   goAppCallTier
	need   goAppCallNeed
	handle func(ctx context.Context, run *goAppRun, request *goAppRequest) (head any, content []byte, err error)
}

// The bridge, whole. ur/bridge_wasip1.go has an import for each row and no other, which a test holds it to.
var goAppCallRows = []*goAppCallRow{
	{area: goAppAreaApp, name: "info", tier: goAppTierRead, need: goAppNeedNothing, handle: goAppInfoCall},
	{area: goAppAreaApp, name: "cancel", tier: goAppTierRead, need: goAppNeedNothing, handle: goAppCancelCall},
	{area: goAppAreaTls, name: "listen", tier: goAppTierOutward, need: goAppNeedName, handle: goAppTlsListenCall},
	{area: goAppAreaTls, name: "accept", tier: goAppTierStream, need: goAppNeedStream, handle: goAppTlsAcceptCall},
	{area: goAppAreaTls, name: "read", tier: goAppTierStream, need: goAppNeedStream, handle: goAppTlsReadCall},
	{area: goAppAreaTls, name: "write", tier: goAppTierStream, need: goAppNeedStream, handle: goAppTlsWriteCall},
	{area: goAppAreaTls, name: "close", tier: goAppTierStream, need: goAppNeedStream, handle: goAppTlsCloseCall},
	{area: goAppAreaEvs, name: "read", tier: goAppTierRead, need: goAppNeedFolder, handle: goAppEvsReadCall},
	{area: goAppAreaEvs, name: "list", tier: goAppTierRead, need: goAppNeedFolder, handle: goAppEvsListCall},
	{area: goAppAreaEvs, name: "write", tier: goAppTierWrite, need: goAppNeedFolder, handle: goAppEvsWriteCall},
	{area: goAppAreaEvs, name: "remove", tier: goAppTierWrite, need: goAppNeedFolder, handle: goAppEvsWriteCall},
	{area: goAppAreaMail, name: "send", tier: goAppTierOutward, need: goAppNeedRecipient, handle: goAppMailSendCall},
}

// The row of a call as an engine names it, by its import module and function; nil for none.
func goAppCallRowOf(module string, name string) *goAppCallRow {
	for _, row := range goAppCallRows {
		if goAppModulePrefix+row.area == module && row.name == name {
			return row
		}
	}
	return nil
}

// Every import module this app offers, with its functions: what an engine holds a file's import list to before it runs.
func GoAppModules() map[string][]string {
	modules := map[string][]string{}
	for _, row := range goAppCallRows {
		module := goAppModulePrefix + row.area
		modules[module] = append(modules[module], row.name)
	}
	return modules
}

// A call as its handler gets it.
type goAppRequest struct {
	row *goAppCallRow
	// the file's own id for it, which app.cancel names
	id      uint32
	args    json.RawMessage
	content []byte
}

// The call's name as the record and a page show it, "evs.read".
func (self *goAppRequest) name() string {
	return self.row.area + "." + self.row.name
}

// Reads the arguments into into, refusing one that this app doesn't know.
func (self *goAppRequest) read(into any) error {
	decoder := json.NewDecoder(bytes.NewReader(self.args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		if fields := map[string]json.RawMessage{}; json.Unmarshal(self.args, &fields) != nil {
			return newGoAppError(GoAppCodeInvalid, "the call's arguments don't read", err)
		}
		return newGoAppError(GoAppCodeNewerApp, "this app is older than what the Go app asks for", err)
	}
	return nil
}

var errGoAppMessage = errors.New("a message of the bridge that doesn't read")

// A message's head and bytes, which share its memory.
func decodeGoAppMessage(message []byte) (head []byte, content []byte, err error) {
	if len(message) < 4 {
		return nil, nil, errGoAppMessage
	}
	byteCount := uint64(binary.LittleEndian.Uint32(message))
	if uint64(len(message)-4) < byteCount {
		return nil, nil, errGoAppMessage
	}
	return message[4 : 4+byteCount], message[4+byteCount:], nil
}

func encodeGoAppMessage(head any, content []byte) ([]byte, error) {
	headBytes, err := json.Marshal(head)
	if err != nil {
		return nil, err
	}
	message := make([]byte, 0, 4+len(headBytes)+len(content))
	message = binary.LittleEndian.AppendUint32(message, uint32(len(headBytes)))
	message = append(message, headBytes...)
	return append(message, content...), nil
}

// The request of a call as an engine hands it over.
func newGoAppRequest(module string, name string, message []byte) (*goAppRequest, error) {
	row := goAppCallRowOf(module, name)
	if row == nil {
		return nil, newGoAppError(GoAppCodeNewerApp, fmt.Sprintf("this app has no %s %s", module, name), nil)
	}
	headBytes, content, err := decodeGoAppMessage(message)
	if err != nil {
		return nil, newGoAppError(GoAppCodeInvalid, "the call doesn't read", err)
	}
	head := &struct {
		Call uint32          `json:"call"`
		Args json.RawMessage `json:"args"`
	}{}
	if err := json.Unmarshal(headBytes, head); err != nil {
		return nil, newGoAppError(GoAppCodeInvalid, "the call doesn't read", err)
	}
	return &goAppRequest{row: row, id: head.Call, args: head.Args, content: content}, nil
}

// What a handler's end is to the file: the code, and the message with it.
func goAppAnswerOf(head any, content []byte, err error) (int32, []byte) {
	if err == nil {
		if head == nil {
			head = struct{}{}
		}
		message, encodeErr := encodeGoAppMessage(head, content)
		if encodeErr == nil {
			return 0, message
		}
		err = encodeErr
	}
	failed := &GoAppError{}
	if !errors.As(err, &failed) {
		failed = newGoAppError(GoAppCodeFailed, "the app couldn't do this", err)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			failed = newGoAppError(GoAppCodeClosed, "the call was given up", err)
		}
	}
	message, encodeErr := encodeGoAppMessage(&struct {
		Message string   `json:"message"`
		Devices []string `json:"devices,omitempty"`
	}{Message: failed.Message, Devices: failed.Devices}, nil)
	if encodeErr != nil {
		message = nil
	}
	return int32(failed.Code), message
}
