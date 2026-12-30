//go:build !js && (!ios || macos) && !android && !ios_extension

// DaemonClient, the caller's side of §5.8's local IPC, which ur's commands and relays use, and a desktop sdk's remote
// backend links too (§18.4), so this file and the hello's and wire's are the daemon's only files without
// sdk_mobile_bind's exclusion. It dials the instance's socket or pipe, sends the hello, reads the daemon's answer,
// and then either calls control methods by JSON-RPC 2.0 or hands the stream to a relay (mcp, git).
//
// A desktop is any system but the phones', and gomobile's macOS slices are desktops: their archives compile with
// GOOS=darwin, and their binding step type-checks with GOOS=ios and the macos tag, which `|| macos` lets in here, so
// both select the client the sdk's desktop dial names (§18.10's tags; owner decisions 493, 554).
//
// A sandboxed macOS app's remote backend cannot reach the instance's socket, so it dials the one in its app-group
// container (daemon_pair.go), whose name DaemonAppGroupSocketName gives both ends; the app supplies the container,
// since a build with sdk_mobile_bind links none of the daemon's own files.
//
// A refused hello is a *DaemonHelloRefusal, whose version_skew tells a just-upgraded ur to restart the daemon rather
// than relay through it. A client is not safe for concurrent use: one call at a time, as the daemon answers them.
//
// A caller that may leave before the daemon answers, as `ur hook` does (§16.7), sends its one call with the hello
// (DaemonHello.First), so a busy daemon has the call whether or not the caller is still there.

package sidecar

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

// JSON-RPC 2.0's error codes (https://www.jsonrpc.org/specification#error_object), and this daemon's own, which take
// the range the specification leaves to servers.
const (
	daemonRpcParseError     = -32700
	daemonRpcInvalidRequest = -32600
	daemonRpcMethodNotFound = -32601
	daemonRpcInvalidParams  = -32602
	daemonRpcInternalError  = -32603
	// A Confirm method called from any mode but control, or without the confirmation (D-CORE-13).
	DaemonRpcConfirmationRequired = -32001
	// The method's handler failed. Its message is the error's text, which a handler writes knowing a same-user
	// agent may read it.
	DaemonRpcFailed = -32002
	// The method ran past SidecarLocalSettings.RequestTimeout.
	DaemonRpcTimeout = -32003
	// §5.8's FAILED_PRECONDITION: a network-scoped call with no network to act on, whose message names the networks.
	DaemonRpcFailedPrecondition = -32004
	// A handler's refusals that an app tells apart, by the code and never by the message's words: the caller or this
	// device may not have it, this device has no such thing, and it waits for another of the person's devices. The
	// numbers between are mcp's.
	DaemonRpcNotAllowed   = -32020
	DaemonRpcNotAvailable = -32021
	DaemonRpcWaiting      = -32022
)

// The socket or pipe is another user's, so nothing was sent to it.
var ErrDaemonSocketOwner = errors.New("the daemon's socket belongs to another user")

// The default instance's socket name in an app-group container, and the prefix of every other's.
const (
	daemonAppGroupDefaultSocketName = "ur"
	daemonAppGroupSocketNamePrefix  = "u"
	daemonAppGroupSocketNameDomain  = "urnetwork-sidecar-v1/app-group-socket/"
)

// The socket's name in an app-group container for instance.
func DaemonAppGroupSocketName(instance string) string {
	if instance == "" || instance == "default" {
		return daemonAppGroupDefaultSocketName
	}
	sum := sha256.Sum256([]byte(daemonAppGroupSocketNameDomain + instance))
	return daemonAppGroupSocketNamePrefix + hex.EncodeToString(sum[:])[:7]
}

// A JSON-RPC 2.0 request line. ur_confirmed, ur_quiet (WithDaemonQuiet) and ur_waits (WithPersonWaits) sit beside params,
// where only a ur or an app sets them.
type daemonRpcRequest struct {
	JsonRpc     string          `json:"jsonrpc"`
	Id          json.RawMessage `json:"id,omitempty"`
	Method      string          `json:"method"`
	Params      json.RawMessage `json:"params,omitempty"`
	UrConfirmed bool            `json:"ur_confirmed,omitempty"`
	UrQuiet     bool            `json:"ur_quiet,omitempty"`
	// nil where the caller doesn't say, which an empty list does
	UrWaits *[]Id `json:"ur_waits,omitempty"`
	// Nobody waits for the answer: an open view's refresh by its own clock (storage_holder_wait.go). Every other request
	// is taken for a person's.
	UrUnwaited bool `json:"ur_unwaited,omitempty"`
}

// The notification of a control call whose request came to wait with an end of its own, or goes on after one
// (daemon_request_bound.go): the daemon's bound of the call stands still meanwhile, and so may its caller's.
const DaemonNotifyRequestWaits = "request.waits"

// DaemonNotifyRequestWaits' params.
type DaemonRequestWaits struct {
	Waiting bool `json:"waiting"`
}

// A JSON-RPC 2.0 response line.
type daemonRpcResponse struct {
	JsonRpc string          `json:"jsonrpc"`
	Id      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *DaemonRpcError `json:"error,omitempty"`

	// The whole line with its end, in the daemon alone, where it holds a secret a person unlocked
	// (daemonUnlockedReply): written as it is and then cleared.
	unlocked []byte
}

// A JSON-RPC 2.0 error object, which DaemonClient.Call returns as its error.
type DaemonRpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	// What an app words for the person in place of the message, nil for none.
	Data *DaemonRpcErrorData `json:"data,omitempty"`
	// The variable, or the program above the caller, by which the daemon took it for an agent's while it judged the call
	// (agent_mark.go).
	AgentMark    string `json:"agent_mark,omitempty"`
	AgentProgram string `json:"agent_program,omitempty"`
}

// A failure's reason by its fixed id.
type DaemonRpcErrorData struct {
	// RecordVaultWaitingReason's: vault_not_ready, vault_other_device, vault_key_waiting, vault_key_no_device,
	// storage_switching or storage_switching_waits; SidecarDeletionRefusalReason's: account_stands, deletion_unheard or
	// deletion_no_sign_in; SidecarTakeBackRefusalReason's; SidecarHostCredentialStoreRefused; or a limit's own key,
	// team_seats, for a role that takes a paid seat where the Team has none free (config_member_seats.go).
	Reason string `json:"reason"`
	// The network's Sidecar here was still starting as the call began (sidecar_starting.go): DaemonStartRuns, so the same
	// read answers in a moment, or DaemonStartWaits, empty for neither. An act may have been done for all it says.
	Start string `json:"start,omitempty"`
	// The device that storage_switching_waits waits for, nil where there is none to name.
	HolderId *Id `json:"holder_id,omitempty"`
	// disclosure_required's: the disclosure to accept and its version, models:tiers for the page on who reads a
	// person's work, and whose acceptance it is.
	Disclosure string                 `json:"disclosure,omitempty"`
	Version    uint32                 `json:"version,omitempty"`
	Scope      ComputeDisclosureScope `json:"scope,omitempty"`
	// device_limit's: how many devices the plan lets connect at once, and how many are in use. team_seats': the Team's
	// paid seats, and the members that hold one.
	Limit int64 `json:"limit,omitempty"`
	Used  int64 `json:"used,omitempty"`
	// program_run_refused's: why a program's run did not start.
	ProgramRun *ProgramRunRefusedError `json:"program_run,omitempty"`
	// template_repository_refused's: why a repository gets no plan of a template.
	TemplateRepository *ProgramTemplateRefusedError `json:"template_repository,omitempty"`
	// session_not_checked's: the entry that nobody checked, and the last one before it that was.
	SessionUnchecked *SessionUncheckedError `json:"session_unchecked,omitempty"`
}

// DaemonRpcErrorData.Start's values.
const (
	DaemonStartRuns = "runs"
	// The start doesn't get on, or takes longer than one does.
	DaemonStartWaits = "waits"
)

// The reasons of a use refused for want of an acceptance, and for a privacy tier that is off.
const (
	DaemonReasonDisclosureRequired = ComputeDisclosureCodeRequired
	DaemonReasonTierOff            = "tier_off"
	// A program's run that did not start: ProgramRun says why.
	DaemonReasonProgramRunRefused = "program_run_refused"
	// A template that got no plan for a repository: TemplateRepository says why.
	DaemonReasonTemplateRepositoryRefused = "template_repository_refused"
	// A session that goes on from no entry nobody checked: SessionUnchecked says which.
	DaemonReasonSessionNotChecked = "session_not_checked"
)

// The failure of an act on a share with another network. Its answer says why it was refused (BridgeShareRefusalReason),
// which the other refusals of Bridge's filings don't: they are no share's.
type daemonShareActError struct {
	err error
}

// The failure's own text.
func (self *daemonShareActError) Error() string {
	return self.err.Error()
}

// The failure itself, for errors.Is and errors.As.
func (self *daemonShareActError) Unwrap() error {
	return self.err
}

// What the daemon's answer to a call that failed with err tells beside its message, nil for nothing.
func newDaemonRpcErrorData(err error) *DaemonRpcErrorData {
	data := daemonRpcReasonOf(err)
	if starting := (*SidecarStartingError)(nil); errors.As(err, &starting) {
		if data == nil {
			data = &DaemonRpcErrorData{}
		}
		if data.Start = DaemonStartRuns; starting.Waits {
			data.Start = DaemonStartWaits
		}
	}
	return data
}

// The reason of err by its fixed id, with what goes with it, nil for none.
func daemonRpcReasonOf(err error) *DaemonRpcErrorData {
	if refused := (*ProgramRunRefusedError)(nil); errors.As(err, &refused) {
		return &DaemonRpcErrorData{Reason: DaemonReasonProgramRunRefused, ProgramRun: refused}
	}
	if refused := (*ProgramTemplateRefusedError)(nil); errors.As(err, &refused) {
		return &DaemonRpcErrorData{Reason: DaemonReasonTemplateRepositoryRefused, TemplateRepository: refused}
	}
	if refused := (*SessionUncheckedError)(nil); errors.As(err, &refused) {
		return &DaemonRpcErrorData{Reason: DaemonReasonSessionNotChecked, SessionUnchecked: refused}
	}
	reason := cmp.Or(RecordVaultWaitingReason(err), SidecarDeletionRefusalReason(err), SidecarTakeBackRefusalReason(err))
	if required := (*DisclosureRequiredError)(nil); reason == "" && errors.As(err, &required) && required.cause == nil {
		return &DaemonRpcErrorData{Reason: DaemonReasonDisclosureRequired, Disclosure: required.Id, Version: required.Version, Scope: required.Scope}
	}
	if refused := (*ComputeModelRefusedError)(nil); reason == "" && errors.As(err, &refused) && refused.Rule == ComputeModelRuleTier {
		return &DaemonRpcErrorData{Reason: DaemonReasonTierOff}
	}
	if reason == "" && errors.Is(err, ErrEnclaveOwnStorage) {
		reason = DaemonReasonOwnStorage
	}
	if reason == "" && errors.Is(err, ErrComputeHold) {
		reason = DaemonReasonComputeHold
	}
	if full := (*EnclaveDeviceLimitError)(nil); reason == "" && errors.As(err, &full) {
		return &DaemonRpcErrorData{Reason: DaemonReasonDeviceLimit, Limit: full.Limit, Used: full.Used}
	}
	if full := (*TeamSeatsError)(nil); reason == "" && errors.As(err, &full) && full.Refusal != nil {
		return &DaemonRpcErrorData{Reason: QuotaLimitKeyTeamSeats, Limit: full.Refusal.Limit, Used: full.Refusal.Used}
	}
	if reason == "" && errors.Is(err, ErrEnclaveCreditFirst) {
		reason = DaemonReasonCreditFirst
	}
	if reason == "" && errors.Is(err, ErrSidecarHostCredentialStore) {
		reason = SidecarHostCredentialStoreRefused
	}
	if refused := (*daemonShareActError)(nil); reason == "" && errors.As(err, &refused) {
		reason = BridgeShareRefusalReason(err)
	}
	if reason == "" {
		return nil
	}
	data := &DaemonRpcErrorData{Reason: reason}
	if switching := (*StorageSwitchingError)(nil); errors.As(err, &switching) {
		data.HolderId = switching.HolderId
	}
	return data
}

// The daemon's own error as this process knows it, for a reason that names one.
func (self *DaemonRpcError) Unwrap() error {
	if self.Data == nil {
		return nil
	}
	switch self.Data.Reason {
	case RecordVaultWaitingNotReady:
		return ErrRecordVaultNotReady
	case RecordVaultWaitingOtherDevice:
		return ErrRecordVaultOtherDevice
	case RecordVaultWaitingKey:
		return ErrRecordVaultKeyWaiting
	case RecordVaultWaitingKeyNoDevice:
		return ErrRecordVaultKeyNoDevice
	case StorageSwitching, StorageSwitchingWaits:
		return &StorageSwitchingError{Waits: self.Data.Reason == StorageSwitchingWaits, HolderId: self.Data.HolderId}
	case DaemonReasonDisclosureRequired:
		return &DisclosureRequiredError{Id: self.Data.Disclosure, Version: self.Data.Version, Scope: self.Data.Scope}
	case DaemonReasonProgramRunRefused:
		if self.Data.ProgramRun != nil {
			return self.Data.ProgramRun
		}
	case DaemonReasonTemplateRepositoryRefused:
		if self.Data.TemplateRepository != nil {
			return self.Data.TemplateRepository
		}
	case DaemonReasonSessionNotChecked:
		if self.Data.SessionUnchecked != nil {
			return self.Data.SessionUnchecked
		}
	case DaemonReasonOwnStorage:
		return ErrEnclaveOwnStorage
	case DaemonReasonComputeHold:
		return ErrComputeHold
	case DaemonReasonCreditFirst:
		return ErrEnclaveCreditFirst
	case DaemonReasonDeviceLimit:
		return &EnclaveDeviceLimitError{Limit: self.Data.Limit, Used: self.Data.Used}
	case QuotaLimitKeyTeamSeats:
		return &TeamSeatsError{Refusal: &QuotaRefusal{LimitKey: QuotaLimitKeyTeamSeats, Limit: self.Data.Limit, Used: self.Data.Used, Upgrade: true}}
	case DaemonReasonTierOff:
		return &ComputeModelRefusedError{Rule: ComputeModelRuleTier, Reason: self.Message}
	case SidecarAccountStands:
		return ErrSidecarAccountStands
	case SidecarDeletionUnheard:
		return ErrSidecarDeletionUnheard
	case SidecarDeletionWithoutSignIn:
		return ErrSidecarDeletionNoSignIn
	case SidecarHostCredentialStoreRefused:
		return ErrSidecarHostCredentialStore
	}
	for _, refusal := range sidecarTakeBackRefusals {
		if refusal.reason == self.Data.Reason {
			return refusal.err
		}
	}
	return nil
}

// The code and message, as the daemon wrote them, and what a person can do who was taken for an agent.
func (self *DaemonRpcError) Error() string {
	text := fmt.Sprintf("daemon rpc %d: %s", self.Code, self.Message)
	switch {
	case self.AgentProgram != "":
		text += fmt.Sprintf(" (%s started what this command runs in; if you typed it yourself, run it in a terminal you opened yourself)", self.AgentProgram)
	case self.AgentMark != "":
		text += fmt.Sprintf(" (%s is set, so an agent started what this command runs in; if you typed it yourself, run it in a terminal you opened yourself)", self.AgentMark)
	}
	return text
}

// The daemon refused the hello: Code is version_skew, malformed or mode, and Version the daemon's.
type DaemonHelloRefusal struct {
	Code    string
	Version string
	// It runs in the URnetwork app, which is what to update or quit.
	InApp bool
}

// The refusal's code, which holds nothing of the hello.
func (self *DaemonHelloRefusal) Error() string {
	return "daemon refused the hello: " + self.Code
}

// The caller's time ran out before the daemon answered the hello, and the whole of DaemonHello.First had gone with it: a
// daemon is there and holds the call.
var ErrDaemonFirstCallSent = errors.New("the daemon has the call and has not answered its hello")

// What a DaemonClient reads with (QD-702): the bounds of the lines it takes from the daemon.
type DaemonClientSettings struct {
	// The longest hello answer it reads: the daemon's own bound on a hello line, SidecarLocalSettings.HelloByteCount,
	// which both ends share.
	HelloByteCount int64
	// The longest answer line it reads: 64 MiB, far past any result a control method answers, which the daemon bounds
	// no tighter, so a broken daemon cannot make a client hold more.
	AnswerByteCount int64
	// The socket is the one an enclave's daemon binds into its agents' container, whose owner the container does not
	// map (EnclaveContainerSocket.Listen). Any other socket must be the caller's own user's.
	ContainerSocket bool
}

// The defaults, a fresh value each call, the hello's bound read from the daemon's own settings so it has one default.
func DefaultDaemonClientSettings() *DaemonClientSettings {
	return &DaemonClientSettings{
		HelloByteCount:  DefaultSidecarSettings().LocalSettings.HelloByteCount,
		AnswerByteCount: 64 * 1024 * 1024,
	}
}

// The defaults for ur in an enclave's agents' container, whose socket the enclave's daemon binds there.
func DefaultContainerDaemonClientSettings() *DaemonClientSettings {
	settings := DefaultDaemonClientSettings()
	settings.ContainerSocket = true
	return settings
}

// A session with the local daemon.
type DaemonClient struct {
	settings *DaemonClientSettings
	conn     net.Conn
	reader   *bufio.Reader
	nextId   int64
	// the id of the call that went with the hello, nil for none or once Answer took it
	firstId json.RawMessage
}

// Dials socketPath (DaemonSocketPath's for an instance), sends hello and reads the daemon's answer, on
// DefaultDaemonClientSettings. A refusal is a *DaemonHelloRefusal; a daemon that is not there is the dial's error; one
// that holds hello's First and had not answered when ctx ended is ErrDaemonFirstCallSent.
func DialDaemon(ctx context.Context, socketPath string, hello *DaemonHello) (*DaemonClient, error) {
	return DialDaemonWithSettings(ctx, socketPath, hello, DefaultDaemonClientSettings())
}

// DialDaemon on settings.
func DialDaemonWithSettings(ctx context.Context, socketPath string, hello *DaemonHello, settings *DaemonClientSettings) (*DaemonClient, error) {
	conn, err := dialDaemon(ctx, socketPath, settings.ContainerSocket)
	if err != nil {
		return nil, err
	}
	// The context bounds the protocol hello as well as opening the socket.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	client, sent, err := startDaemonClient(conn, hello, settings)
	stop()
	if cause := ctx.Err(); cause != nil {
		conn.Close()
		if sent {
			return nil, fmt.Errorf("%w: %w", ErrDaemonFirstCallSent, cause)
		}
		return nil, cause
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return client, nil
}

// Sends hello on conn, its First with it, and reads the hello's answer. sent says that the whole First went.
func startDaemonClient(conn net.Conn, hello *DaemonHello, settings *DaemonClientSettings) (client *DaemonClient, sent bool, err error) {
	client = &DaemonClient{settings: settings, conn: conn, reader: bufio.NewReader(conn)}
	encoded, err := encodeDaemonHello(hello)
	if err != nil {
		return nil, false, err
	}
	if first := hello.First; first != nil {
		line, id, err := client.encodeCall(&daemonRpcRequest{Method: first.Method}, first.Params)
		if err != nil {
			return nil, false, err
		}
		client.firstId = id
		// one write, so no daemon reads the hello of a call that is not there yet
		encoded = append(encoded, line...)
		clear(line)
		defer clear(encoded)
		if room, ok := conn.(interface{ SetWriteBuffer(byteCount int) error }); ok {
			// all of it is the daemon's at once, read or not: macOS gives a local socket room for 8 KiB, and a longer write
			// would wait on the daemon. Where the system gives less, it does
			room.SetWriteBuffer(len(encoded))
		}
	}
	if _, err := conn.Write(encoded); err != nil {
		return nil, false, err
	}
	sent = client.firstId != nil
	line, err := readDaemonLine(client.reader, settings.HelloByteCount)
	if err != nil {
		return nil, sent, fmt.Errorf("daemon hello: %w", err)
	}
	answer := &daemonHelloAnswer{}
	if err := json.Unmarshal(line, answer); err != nil || answer.UrLocal != daemonLocalProtocol {
		return nil, sent, errors.New("daemon hello: not an answer")
	}
	if answer.Error != "" {
		return nil, sent, &DaemonHelloRefusal{Code: answer.Error, Version: answer.Version, InApp: answer.InApp}
	}
	return client, sent, nil
}

// The line of the session's next call, request with its id and params set, and the id. The caller clears the line once it
// is sent. Any request may hold what a person typed, a recovery code's words or a new secret. Two copies stay that no code
// here reaches: the JSON encoder's own buffer, which it keeps for later calls, and the text that a typed recovery code is
// parsed from, which is a string.
func (self *DaemonClient) encodeCall(request *daemonRpcRequest, params any) ([]byte, json.RawMessage, error) {
	self.nextId += 1
	request.JsonRpc, request.Id = "2.0", json.RawMessage(strconv.FormatInt(self.nextId, 10))
	if params != nil {
		encoded, err := json.Marshal(params)
		if err != nil {
			return nil, nil, err
		}
		request.Params = encoded
	}
	encoded, err := json.Marshal(request)
	clear(request.Params)
	if err != nil {
		return nil, nil, err
	}
	line := append(encoded, '\n')
	if &line[0] != &encoded[0] {
		clear(encoded)
	}
	return line, request.Id, nil
}

// The context key that marks calls nobody asked for.
type daemonQuietKey struct{}

// The ctx of calls that nobody asked for, such as an app's look at the status by itself: they are no use of the keychain
// and open none, so an open app doesn't hold off auto-lock (§5.9).
func WithDaemonQuiet(ctx context.Context) context.Context {
	return context.WithValue(ctx, daemonQuietKey{}, true)
}

// Calls method with params, JSON-encoded, and decodes the result into result when it is not nil. confirmed says the
// person confirmed this call on /dev/tty or in an app's UI (D-CORE-13), which only a control session carries. A
// refusal is a *DaemonRpcError. ctx's end closes the session, since an answer still on its way cannot be framed. A ctx
// of WithoutHolderWait tells the daemon that nobody waits for the answer. One of WithRequestTimeout stands still while
// the daemon says that the call waits. The bytes that carried the call are cleared once they are sent; params stays the
// caller's.
func (self *DaemonClient) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	return self.CallNotified(ctx, method, params, confirmed, result, nil)
}

// Call, with each notification the daemon sends on the session before the answer handed to notified in order: a
// method and its params as sent (DaemonCall.Notify). Nil notified drops them. That the call waits is no notification of
// the method's: ctx takes it (DaemonNotifyRequestWaits).
func (self *DaemonClient) CallNotified(ctx context.Context, method string, params any, confirmed bool, result any, notified func(method string, params json.RawMessage)) error {
	request := &daemonRpcRequest{Method: method, UrConfirmed: confirmed, UrUnwaited: holderUnwaited(ctx)}
	request.UrQuiet, _ = ctx.Value(daemonQuietKey{}).(bool)
	if waits := personWaits(ctx); waits != nil {
		request.UrWaits = &waits
	}
	line, id, err := self.encodeCall(request, params)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		self.conn.Close()
	})
	defer stop()
	_, err = self.conn.Write(line)
	clear(line)
	if err != nil {
		return err
	}
	return self.readAnswer(ctx, id, result, notified)
}

// Reads the answer to the call that went with the hello (DaemonHello.First), as Call does its own's. It comes before any
// Call, once.
func (self *DaemonClient) Answer(ctx context.Context, result any) error {
	id := self.firstId
	if id == nil {
		return errors.New("daemon rpc: no call went with the hello")
	}
	self.firstId = nil
	stop := context.AfterFunc(ctx, func() {
		self.conn.Close()
	})
	defer stop()
	return self.readAnswer(ctx, id, result, nil)
}

// Reads the answer to the call of id into result, handing each notification before it to notified. The caller closes the
// session at ctx's end.
func (self *DaemonClient) readAnswer(ctx context.Context, id json.RawMessage, result any, notified func(method string, params json.RawMessage)) error {
	var resume func()
	waits := func(waiting bool) {
		switch {
		case waiting && resume == nil:
			resume = pauseRequest(ctx)
		case !waiting && resume != nil:
			resume()
			resume = nil
		}
	}
	defer waits(false)
	var response *daemonRpcResponse
	for {
		line, err := readDaemonLine(self.reader, self.settings.AnswerByteCount)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		response = &daemonRpcResponse{}
		if err := json.Unmarshal(line, response); err != nil {
			return errors.New("daemon rpc: not this call's answer")
		}
		if response.Id == nil {
			// a line with no id is a notification of this call's, which its answer follows
			notification := &daemonRpcRequest{}
			if err := json.Unmarshal(line, notification); err != nil || notification.Method == "" {
				return errors.New("daemon rpc: not this call's answer")
			}
			if notification.Method == DaemonNotifyRequestWaits {
				standing := &DaemonRequestWaits{}
				if err := json.Unmarshal(notification.Params, standing); err != nil {
					return errors.New("daemon rpc: not this call's answer")
				}
				waits(standing.Waiting)
				continue
			}
			if notified != nil {
				notified(notification.Method, notification.Params)
			}
			continue
		}
		if string(response.Id) != string(id) {
			return errors.New("daemon rpc: not this call's answer")
		}
		// it may hold a secret the person unlocked (mail_secret_wire.go), and what the caller keeps is a copy
		clear(line)
		defer clear(response.Result)
		break
	}
	if response.Error != nil {
		return response.Error
	}
	if result != nil {
		if err := json.Unmarshal(response.Result, result); err != nil {
			return fmt.Errorf("daemon rpc: the result does not decode: %w", err)
		}
	}
	return nil
}

// The session's stream after the hello, for a relay of an mcp, git or socket session: reads continue past what the
// hello's answer left buffered. Its CloseWrite ends this side's half (DaemonSessionStream).
func (self *DaemonClient) Stream() DaemonSessionStream {
	return &daemonSessionStream{reader: self.reader, conn: self.conn}
}

// A session's stream past its hello, with the half-close a socket session's relay needs: CloseWrite ends what this
// side sends while it reads on, where the connection has halves (a Unix socket); elsewhere it answers
// ErrDaemonNoHalfClose and the relay ends the session whole.
type DaemonSessionStream interface {
	io.ReadWriter
	CloseWrite() error
}

// The connection has no halves to close one of: a Windows pipe.
var ErrDaemonNoHalfClose = errors.New("the daemon session cannot close one half")

// Ends the session.
func (self *DaemonClient) Close() error {
	return self.conn.Close()
}

// A session's stream past its hello: reads continue from the buffer the hello was read through.
type daemonSessionStream struct {
	reader *bufio.Reader
	conn   net.Conn
	// Told, on the daemon's side, that the session's other end wrote.
	requested func()
}

// Reads past the hello, from the buffer it was read through.
func (self *daemonSessionStream) Read(p []byte) (int, error) {
	count, err := self.reader.Read(p)
	if 0 < count && self.requested != nil {
		self.requested()
	}
	return count, err
}

// Writes to the session's connection.
func (self *daemonSessionStream) Write(p []byte) (int, error) {
	return self.conn.Write(p)
}

// Ends the session's connection, both ways.
func (self *daemonSessionStream) Close() error {
	return self.conn.Close()
}

// Ends what this side writes, reads going on, where the connection has halves.
func (self *daemonSessionStream) CloseWrite() error {
	halves, ok := self.conn.(interface{ CloseWrite() error })
	if !ok {
		return ErrDaemonNoHalfClose
	}
	return halves.CloseWrite()
}

// A line past its bound: the session closes, since what follows cannot be framed.
var errDaemonLineTooLong = errors.New("line past its bound")

// One line without its newline, at most maxByteCount bytes; errDaemonLineTooLong past that, and io.EOF for a stream
// that ends before a newline.
func readDaemonLine(reader *bufio.Reader, maxByteCount int64) ([]byte, error) {
	line := []byte{}
	for {
		chunk, err := reader.ReadSlice('\n')
		if int64(len(line)+len(chunk)) > maxByteCount+1 {
			return nil, errDaemonLineTooLong
		}
		grown := append(line, chunk...)
		if cap(grown) != cap(line) {
			// moved to a larger array: what it left goes too
			clear(line)
		}
		line = grown
		// the reader's buffer keeps what it handed out until later bytes take its place
		clear(chunk)
		if err == nil {
			return line[:len(line)-1], nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}
