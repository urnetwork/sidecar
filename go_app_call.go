//go:build !ios_extension && !sidecar_http

// The calls of a Go app (DESIGN-COMPUTE.md §58.5, §58.6; CO-196, CO-197, CO-200): a program the person built, a .wasm
// file that is joined to this app by a pipe in memory and by nothing else (go_app_pipe.go). This file holds the one
// table of what it can ask for, how a request is read, and the errors. A call without a row is refused as newer_app, so
// what a Go app can do at all is what is read here.
//
//	request   a head {"call":"read","args":{...}} on a stream of its own, then bytes to the end (protocol/wire's messages.go)
//	answer    a head {"code":0,"result":{...}}, then bytes; or a code below with the app's own words
//	waiting   an approval, a question to the person and a device that is away never reach the file: its stream stays
//	          open until there is an answer, or until the file closes it, which gives the call up
//	going on  a listener, a connection and a watch keep the stream that asked for them, and end with it
//	unknown   an argument that this app doesn't know is refused as newer_app, never passed over
//
// Never a row: keys, secrets and one-time codes; approving, answering, confirming; members, devices, policy and
// settings; other Go apps; the daemon's own methods. The handlers call the root's functions, under the checks the
// agents' tools make, and none of MCP's.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/urnetwork/sidecar/protocol/wire"
)

// Why a call failed, as the file's ur package reads it: wire.Code's numbers.
type GoAppCode = wire.Code

const (
	// the person said no, or a rule does
	GoAppCodeRefused  = wire.CodeRefused
	GoAppCodeNotFound = wire.CodeNotFound
	// somebody wrote since the version that was read
	GoAppCodeConflict  = wire.CodeConflict
	GoAppCodeOverLimit = wire.CodeTooMuch
	// the device that holds the network's storage is away, and this one kept nothing of what is asked
	GoAppCodeOffline = wire.CodeOffline
	// this place can't be reached from outside; the error names the devices that can
	GoAppCodeCannotListen = wire.CodeCannotListen
	GoAppCodeInvalid      = wire.CodeInvalid
	GoAppCodeClosed       = wire.CodeClosed
	GoAppCodeFailed       = wire.CodeFailed
	// it may have been done
	GoAppCodeUncertain = wire.CodeUncertain
	// this app is older than what the file asks
	GoAppCodeNewerApp = wire.CodeNewerApp
)

// A call's error as the file gets it. Message is the core's own words: it names no path, key or host of the network but
// the Go app's own repository and what the program wrote itself.
type GoAppError struct {
	Code    GoAppCode
	Message string
	// of cannot_listen: the person's devices that can publish, by name
	Devices []string

	// what went wrong, for this side alone
	cause error
}

// The code's name and the words.
func (self *GoAppError) Error() string {
	return self.Code.String() + ": " + self.Message
}

// What went wrong underneath, for this side alone.
func (self *GoAppError) Unwrap() error {
	return self.cause
}

// An error for the file, with what caused it kept on this side.
func newGoAppError(code GoAppCode, message string, cause error) *GoAppError {
	return &GoAppError{Code: code, Message: message, cause: cause}
}

// How far a call reaches: it reads, it writes what is the person's own, or it acts outward.
type goAppCallTier int

const (
	goAppTierRead goAppCallTier = iota + 1
	goAppTierWrite
	goAppTierOutward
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
	// a host of the internet
	goAppNeedHost goAppCallNeed = "host"
	// an application name of the network, to listen on or to connect to
	goAppNeedNetName goAppCallNeed = "network_name"
)

// The areas, each an import module "ur.<area>" with the one function open(stream).
const (
	goAppAreaDevice = "device"
	goAppAreaTls    = "tls"
	goAppAreaEvs    = "evs"
	goAppAreaMail   = "mail"
	goAppAreaNet    = "net"
)

const goAppModulePrefix = "ur."

// One call of the bridge. One of handle and serve is set.
type goAppCallRow struct {
	area string
	name string
	tier goAppCallTier
	need goAppCallNeed
	// a Go app in an agent's run never has it, whatever the agent's tools
	personOnly bool
	// answers once
	handle func(ctx context.Context, run *goAppRun, request *goAppRequest) (result any, content []byte, err error)
	// Answers by request.answer and keeps the stream until it returns. An error before that is the answer, and one after
	// it what the stream is closed with.
	serve func(ctx context.Context, run *goAppRun, request *goAppRequest) error
}

// The bridge, whole. protocol/wire's messages.go names each call that is here and no other, which a test holds it to.
var goAppCallRows = []*goAppCallRow{
	{area: goAppAreaDevice, name: wire.CallInfo, tier: goAppTierRead, need: goAppNeedNothing, handle: goAppInfoCall},
	{area: goAppAreaDevice, name: wire.CallDial, tier: goAppTierOutward, need: goAppNeedHost, personOnly: true, serve: goAppDeviceDialCall},
	{area: goAppAreaTls, name: wire.CallListen, tier: goAppTierOutward, need: goAppNeedName, serve: goAppTlsListenCall},
	{area: goAppAreaEvs, name: wire.CallRead, tier: goAppTierRead, need: goAppNeedFolder, handle: goAppEvsReadCall},
	{area: goAppAreaEvs, name: wire.CallList, tier: goAppTierRead, need: goAppNeedFolder, handle: goAppEvsListCall},
	{area: goAppAreaEvs, name: wire.CallWrite, tier: goAppTierWrite, need: goAppNeedFolder, handle: goAppEvsWriteCall},
	{area: goAppAreaEvs, name: wire.CallRemove, tier: goAppTierWrite, need: goAppNeedFolder, handle: goAppEvsWriteCall},
	{area: goAppAreaEvs, name: wire.CallWatch, tier: goAppTierRead, need: goAppNeedFolder, serve: goAppEvsWatchCall},
	{area: goAppAreaMail, name: wire.CallSend, tier: goAppTierOutward, need: goAppNeedRecipient, handle: goAppMailSendCall},
	{area: goAppAreaNet, name: wire.CallListen, tier: goAppTierOutward, need: goAppNeedNetName, personOnly: true, serve: goAppNetListenCall},
	{area: goAppAreaNet, name: wire.CallDial, tier: goAppTierOutward, need: goAppNeedNetName, personOnly: true, serve: goAppNetDialCall},
}

// The row of a call by its area's import module and its name; nil for none.
func goAppCallRowOf(module string, name string) *goAppCallRow {
	for _, row := range goAppCallRows {
		if goAppModulePrefix+row.area == module && row.name == name {
			return row
		}
	}
	return nil
}

// Every area this app offers, by its import module: what an engine holds a file's import list to before it runs.
func GoAppAreas() []string {
	areas := []string{}
	for _, row := range goAppCallRows {
		if module := goAppModulePrefix + row.area; !slices.Contains(areas, module) {
			areas = append(areas, module)
		}
	}
	return areas
}

// A call as its handler gets it.
type goAppRequest struct {
	row    *goAppCallRow
	args   json.RawMessage
	stream *wire.Stream
	pipe   *wire.Pipe
	// the answer is written
	answered bool
}

// The call's name as the record and a page show it, "evs.read".
func (self *goAppRequest) name() string {
	return self.row.area + "." + self.row.name
}

// Reads the arguments into into, refusing one that this app doesn't know.
func (self *goAppRequest) read(into any) error {
	args := self.args
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(args))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		if fields := map[string]json.RawMessage{}; json.Unmarshal(args, &fields) != nil {
			return newGoAppError(GoAppCodeInvalid, "the call's arguments don't read", err)
		}
		return newGoAppError(GoAppCodeNewerApp, "this app is older than what the Go app asks for", err)
	}
	return nil
}

// The request's content, at most byteCount of it.
func (self *goAppRequest) content(byteCount int) ([]byte, error) {
	// a file that writes much waits less for each part to be read
	self.stream.AddRoom(goAppContentRoomByteCount)
	content, err := io.ReadAll(io.LimitReader(self.stream, int64(byteCount)+1))
	if err != nil {
		return nil, newGoAppError(GoAppCodeClosed, "the call was given up", err)
	}
	if byteCount < len(content) {
		return nil, newGoAppError(GoAppCodeOverLimit, "the file is larger than a Go app writes at once", nil)
	}
	return content, nil
}

// How much of a request's content the file may send before any of it was read, beside what each stream begins with.
const goAppContentRoomByteCount = 1024 * 1024

// Writes the answer's head and content.
func (self *goAppRequest) answer(result any, content []byte) error {
	if result == nil {
		result = struct{}{}
	}
	resultBytes, err := json.Marshal(result)
	if err != nil {
		return err
	}
	self.answered = true
	return wire.WriteMessage(self.stream, &wire.AnswerHead{Result: resultBytes}, content)
}

// Reads the call that a stream of module's begins with.
func readGoAppRequest(module string, stream *wire.Stream) (*goAppRequest, error) {
	headBytes, err := wire.ReadHeadBytes(stream)
	if err != nil {
		return nil, newGoAppError(GoAppCodeInvalid, "the call doesn't read", err)
	}
	head := &wire.RequestHead{}
	decoder := json.NewDecoder(bytes.NewReader(headBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(head); err != nil {
		if fields := map[string]json.RawMessage{}; json.Unmarshal(headBytes, &fields) == nil {
			return nil, newGoAppError(GoAppCodeNewerApp, "this app is older than what the Go app asks for", err)
		}
		return nil, newGoAppError(GoAppCodeInvalid, "the call doesn't read", err)
	}
	row := goAppCallRowOf(module, head.Call)
	if row == nil {
		return nil, newGoAppError(GoAppCodeNewerApp, fmt.Sprintf("this app has no %q in %s", head.Call, module), nil)
	}
	return &goAppRequest{row: row, args: head.Args, stream: stream}, nil
}

// What a handler's error is to the file.
func goAppErrorOf(err error) *GoAppError {
	failed := &GoAppError{}
	switch {
	case errors.As(err, &failed):
		return failed
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return newGoAppError(GoAppCodeClosed, "the call was given up", err)
	}
	return newGoAppError(GoAppCodeFailed, "the app couldn't do this", err)
}
