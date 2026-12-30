//go:build !ios_extension && !sidecar_http

// Human-only input (§37.15 to §37.20). Each instance belongs to one
// person's network on one device. Only the host can supply the secure
// dialog, its independent signature check and the owner-bound vault.
// None of those interfaces belongs to a tool, MCP, chat or an agent.
package sidecar

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// How a value may be held after a call. Empty means this call alone.
const (
	HumanInputUseRun  = "run"
	HumanInputSave    = "save"
	humanInputKeySize = 32
)

// One bound destination. An enclave's identity includes its incarnation,
// provider and egress. A service's includes the connection and HTTPS origin.
type HumanDestination struct {
	Origin        string `json:"origin"`
	ConnectionId  Id     `json:"connection_id"`
	EnclaveId     Id     `json:"enclave_id"`
	IncarnationId Id     `json:"incarnation_id"`
	Provider      string `json:"provider,omitempty"`
	Label         string `json:"label,omitempty"`
	Egress        string `json:"egress,omitempty"`
	Warning       string `json:"warning,omitempty"`
}

// The complete call as shown by the host. It contains only stand-ins.
type HumanInputRequest struct {
	RequestId   Id                `json:"request_id"`
	DeviceId    Id                `json:"device_id"`
	RunId       Id                `json:"run_id"`
	AgentId     Id                `json:"agent_id"`
	Tool        string            `json:"tool"`
	Task        string            `json:"task"`
	Call        string            `json:"call"`
	Destination HumanDestination  `json:"destination"`
	Tainted     bool              `json:"tainted"`
	Fields      []HumanInputField `json:"fields"`
	NotAfterMs  int64             `json:"not_after_ms"`
	// Said to the dialog alone, never signed: this device can't check the person. It shows the request, so they learn
	// that their agent asked, with no field and with Cancel. Any value it returns is refused.
	NoPresence bool `json:"-"`
	// Said to the host alone: the person was shown this run's request for these fields often enough where they could not
	// answer it. It opens no dialog where they still can't.
	seen bool
	// What the run calls the asking agent, for the dialog's own words alone (§37.15); empty where no agent asks. The
	// authorization binds AgentId and never this, so the signed fields stay QD-2000's.
	AgentName string `json:"-"`
	// The person typed the command at their own terminal: it is of no run, so nothing of it is recorded or counted
	// (§37.17). HumanBash alone sets it, by who called.
	Own bool `json:"-"`
	// The domain of ur's own list the destination's host can be taken for, empty for none (§37.15). The dialog's warning
	// says it, which the person's proof covers.
	Resembles string `json:"-"`
	// The person asked, for the run's record alone (§37.17). Unsigned here: the proof's own body binds them.
	MemberId Id `json:"-"`
	// What the person calls the device that asks, for the run's record alone (§37.17); empty where the config's names
	// are not held here. Unsigned, as AgentName is: the authorization binds DeviceId.
	DeviceName string `json:"-"`
	// The names this call asks for that the person has already saved, which a typed value cannot be saved over
	// (CanSave). For the dialog's choices alone and unsigned, as AgentName is; the broker refuses that Save itself.
	SavedNames []string `json:"-"`
	// The address that the person's saved value goes to, by its name, where that is not this destination: the dialog asks
	// for a new value and says so. The destination's warning says it too, which the person's proof covers.
	SavedFor map[string]string `json:"-"`
	// The person's presence did not verify on their last try: nothing was sent, and the dialog says so as it asks again.
	// For the dialog alone and unsigned, as AgentName is.
	Unverified bool `json:"-"`
	// This computer holds no presence key of the person's, and its own unlock confirms the answer (human_unlock.go): the
	// value is for this one call, so the dialog offers neither use that lasts. Set by the device alone, and unsigned: the
	// uses, which the person's proof covers, say the same.
	Once bool `json:"-"`
}

// Whether the dialog may offer "Save to my vault" for a field: never for a code or a saved reference, nor for a value
// whose name is already saved, here or for another destination, where the saved one stays as it is (§37.18). Nor where the
// answer is for this one call.
func (self *HumanInputRequest) CanSave(field HumanInputField) bool {
	return !self.Once && !field.Saved && field.Kind != "code" && !slices.Contains(self.SavedNames, field.Label)
}

// Whether the dialog may offer "Use for this run" for a field: never for a code or a saved reference, nor in a run that
// read outside content, whose every such call is the person's own to approve (§37.18, §37.20). Nor where the answer is
// for this one call.
func (self *HumanInputRequest) CanUseForRun(field HumanInputField) bool {
	return !self.Once && !field.Saved && field.Kind != "code" && !self.Tainted
}

// The host transfers ownership of each buffer on return. Neither the
// value nor the proof can be serialized in the ordinary response path.
type HumanInputAnswer struct {
	DeviceId Id       `json:"-"`
	Values   [][]byte `json:"-"`
	Uses     []string `json:"-"`
	Proof    []byte   `json:"-"`
	// The computer's own unlock confirmed it, for the one call that asked: nothing of it is held for the run or saved.
	once bool
}

// Binds the device approval to one call, deadline, run and reuse choices.
func (self *HumanInputRequest) Approval(uses []string) ([]byte, error) {
	return json.Marshal(struct {
		Request *HumanInputRequest `json:"human_input"`
		Uses    []string           `json:"uses"`
	}{Request: self, Uses: uses})
}

// An optional capability of an enrolled SidecarHost. Resolve the broker
// for this Sidecar so no member or network inherits another's run grants.
// Without the capability every tool continues to refuse private input.
type HumanInputProvider interface {
	HumanInputFor(*Sidecar) *HumanInput
}

// Resolve at the owning host, never from a serialized settings value.
func (self *Sidecar) humanInputProvider() *HumanInput {
	if self != nil {
		if provider, ok := self.host.(HumanInputProvider); ok {
			return provider.HumanInputFor(self)
		}
	}
	return nil
}

// A registered platform authenticator and the device's signing key must
// both approve the exact bytes. There is no approval via an input flag.
type HumanInputHost interface {
	Prompt(context.Context, *HumanInputRequest) (*HumanInputAnswer, error)
	Verify(context.Context, Id, []byte, []byte) error
}

// A host that knows before anything is asked whether the person can answer
// here now. One that cannot must refuse the call as unavailable, since a
// refused prompt alone would tell the agent the person declined (§37.15).
type HumanInputReadiness interface {
	HumanInputReady() bool
}

// Save must seal the value to its owner's readers and add it to the
// owner's permanent redactions. Open must check that same destination,
// and names the entry that it opened.
type HumanInputVault interface {
	Save(context.Context, HumanDestination, HumanInputField, []byte) error
	Open(context.Context, HumanDestination, string) ([]byte, Id, error)
	// Whether the person still keeps an entry and lets this device use it,
	// as far as the device has heard. It waits for no network.
	Stands(Id) bool
	// Calls changed, which returns soon, whenever an entry may have ended,
	// until the answer is called. No lock is held across that call.
	Watch(changed func()) (stop func())
}

// A vault that says where a saved name is bound, without its value. With
// it a call to another destination asks afresh, naming the mismatch, and
// an erased name is refused before the person confirms anything (§37.18).
type HumanInputBinding interface {
	Binding(ctx context.Context, name string) (*HumanSecret, error)
}

// An owner device's secure input channel. Use the defaults for timing
// and byte limits. No vault support means Save and saved names are refused.
type HumanInputSettings struct {
	DeviceId Id
	// The person it asks, named in the run's record; zero for a broker bound to no member.
	MemberId Id
	// What the person calls the device now, empty where it is not known. Nil for a broker whose record keeps the id alone.
	DeviceName func(context.Context) string
	Host       HumanInputHost
	Vault      HumanInputVault
	Clock      Clock
	// Counts what a caller that holds its call open asked and was answered, in its run's tally. A run's agent counts
	// its own by its events (harness_private_counts.go). Nil counts nothing.
	Count func(ctx context.Context, runId Id, count func(tally *RunPrivateTally))
	// Keeps what became of such a caller's stand-ins beside its run, an answer before the call can use it: one that is
	// not kept fills nothing. Nil keeps nothing.
	Record func(ctx context.Context, agentId Id, input *HarnessHumanInput) error
	// The dialog window of a caller that holds its call open, in the absence of a shorter request deadline. A parked
	// call waits as an approval does instead (K-100, HarnessSettings.ParkedCallTimeout). Must be positive.
	PromptTimeout time.Duration
	// How long a value is held for reuse, in hours, up to eight per §37.18. Must be positive.
	RunLifetime time.Duration
	// The largest accepted field in bytes. Non-positive values disable the broker.
	ValueByteCount int
	// The number of explicit refusals before the run stops asking (§37.20). Must be positive.
	DeclineCount int
	// The protocol's maximum label length, in Unicode characters (§37.14).
	LabelCharacterCount int
}

// Separate limits for one dialog and the longest run reuse (§37.18).
func DefaultHumanInputSettings() *HumanInputSettings {
	return &HumanInputSettings{PromptTimeout: 5 * time.Minute, RunLifetime: 8 * time.Hour, ValueByteCount: 64 * 1024, DeclineCount: 2, LabelCharacterCount: 48}
}

// A key includes the entire destination so reuse cannot follow a change
// of account, egress, host or enclave incarnation.
type humanInputKey struct {
	field       HumanInputField
	destination HumanDestination
}

// One value held for reuse, erased with its run or at until, whichever comes first (§37.18).
// One that the person saved names its entry and ends with that too. One typed for the run has none.
type humanInputHeld struct {
	sealed []byte
	entry  Id
	until  time.Time
	stop   func() bool
}

// One run's transient state, discarded at the run's end. Sealed values
// have fresh nonces and their own expiry. The scrub list holds only keyed
// fingerprints, which last as long as the run may echo a value (§37.17).
type humanInputRun struct {
	key  []byte
	held map[humanInputKey]*humanInputHeld
	// ends the watch over the saved values among them, nil before the first
	unwatch  func()
	declines map[HumanInputField]int
	// how often a field was asked for where the person could not answer
	notHere map[HumanInputField]int
	echoes  *RedactionList
	ctx     context.Context
	cancel  context.CancelFunc
}

// A host-owned input broker. Calls never hold its lock across the dialog,
// the authenticator, vault I/O or the operation being approved.
type HumanInput struct {
	settings  HumanInputSettings
	stateLock sync.Mutex
	runs      map[Id]*humanInputRun
}

// An absent host or an unbound device must not default to terminal input.
func NewHumanInput(settings *HumanInputSettings) (*HumanInput, error) {
	if settings == nil || settings.Host == nil || settings.DeviceId == (Id{}) || settings.PromptTimeout <= 0 || settings.RunLifetime <= 0 || settings.RunLifetime > DefaultHumanInputSettings().RunLifetime || settings.ValueByteCount <= 0 || settings.DeclineCount <= 0 || settings.LabelCharacterCount <= 0 {
		return nil, ErrHumanInputUnavailable
	}
	input := &HumanInput{settings: *settings, runs: map[Id]*humanInputRun{}}
	input.settings.Clock = clockOrReal(settings.Clock)
	return input, nil
}

// Erases a held value. A delayed timer cannot erase a later value under the same key.
func (self *humanInputRun) eraseWithLock(key humanInputKey, held *humanInputHeld) {
	if held == nil || self.held[key] != held {
		return
	}
	delete(self.held, key)
	held.stop()
	clear(held.sealed)
}

// Revokes pending prompts as well as held values.
func (self *HumanInput) EndRun(id Id) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runs[id]
	if run == nil {
		return
	}
	delete(self.runs, id)
	run.cancel()
	for key, held := range run.held {
		run.eraseWithLock(key, held)
	}
	clear(run.key)
	clear(run.declines)
	if run.unwatch != nil {
		run.unwatch()
	}
}

// Forgets the run's copy of each saved value that was erased since, on this
// device or as far as it has heard on another, or that it may use no longer.
// What was typed for the run stays. The vault is asked without the lock.
func (self *HumanInput) dropEnded(id Id) {
	ended := map[Id]bool{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if run := self.runs[id]; run != nil {
			for _, held := range run.held {
				if held.entry != (Id{}) {
					ended[held.entry] = true
				}
			}
		}
	}()
	for entry := range ended {
		if self.settings.Vault.Stands(entry) {
			delete(ended, entry)
		}
	}
	if len(ended) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if run := self.runs[id]; run != nil {
		for key, held := range run.held {
			if ended[held.entry] {
				run.eraseWithLock(key, held)
			}
		}
	}
}

// Ends every run the broker holds a value or a wait for, as its host does once the device's enrollment or the host itself
// ends.
func (self *HumanInput) EndRuns() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	runIds := []Id{}
	for runId := range self.runs {
		runIds = append(runIds, runId)
	}
	self.stateLock.Unlock()
	for _, runId := range runIds {
		self.EndRun(runId)
	}
}

// Creates a volatile list for the run. Even a short code embedded inside
// a larger word must not survive an echo.
func (self *HumanInput) runWithLock(id Id) (*humanInputRun, error) {
	if existing := self.runs[id]; existing != nil {
		return existing, nil
	}
	settings := DefaultScrubSettings()
	settings.StandaloneUnderByteCount = 0
	echoes, err := NewRedactionList(&RedactionListArgs{Settings: settings, Clock: self.settings.Clock})
	if err != nil {
		return nil, ErrHumanInputUnavailable
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &humanInputRun{key: make([]byte, humanInputKeySize), held: map[humanInputKey]*humanInputHeld{}, declines: map[HumanInputField]int{}, notHere: map[HumanInputField]int{}, echoes: echoes, ctx: ctx, cancel: cancel}
	rand.Read(run.key)
	self.runs[id] = run
	return run, nil
}

// Holds a value for the run's later calls until its own expiry. A wait for the
// person does not count: the hours start when they answered. entry is the saved
// one that the value was opened from, none for a typed one.
func (self *HumanInput) holdWithLock(run *humanInputRun, key humanInputKey, value []byte, entry Id) error {
	sealed, err := run.cryptWithLock(key, value, false)
	if err != nil {
		return err
	}
	run.eraseWithLock(key, run.held[key])
	held := &humanInputHeld{sealed: sealed, entry: entry, until: self.settings.Clock.Now().Add(self.settings.RunLifetime)}
	held.stop = self.settings.Clock.AfterFunc(self.settings.RunLifetime, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		run.eraseWithLock(key, held)
	})
	run.held[key] = held
	return nil
}

// A sealed run entry is authenticated for its exact field and destination.
func (self *humanInputRun) cryptWithLock(key humanInputKey, data []byte, open bool) ([]byte, error) {
	block, err := aes.NewCipher(self.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	aad, err := json.Marshal([]any{key.field, key.destination})
	if err != nil {
		return nil, err
	}
	if open {
		return aead.Open(nil, nil, data, aad)
	}
	return aead.Seal(nil, nil, data, aad), nil
}

// One execution's private copies. Keys and buffers are never furnished
// to the agent. Close clears only these copies, even for a reused entry.
type humanValues struct {
	byField map[HumanInputField][]byte
	echoes  *RedactionList
	// the saved entries that some of them came from
	entries []Id
}

// Private dialog data must also be rejected before any daemon reply
// serialization, even if a later change adds a visible field.
func (self *HumanInputAnswer) daemonSecret() {}

// Decrypted request fields are never a daemon response.
func (self *humanValues) daemonSecret() {}

// Releases all field buffers including those already opened on failure.
func (self *humanValues) close() {
	for _, value := range self.byField {
		clear(value)
	}
	clear(self.byField)
}

// Reads each saved name's binding before anything is asked. A name bound
// elsewhere never opens here: the dialog asks for a new value instead, and
// its warning, which the person's proof covers, names where the saved one
// goes. That warning is this dialog's alone, never part of what a value is
// bound to. Returns what the dialog asks in place of each such field.
func (self *HumanInput) askAfresh(ctx context.Context, request *HumanInputRequest, fields []HumanInputField) (map[HumanInputField]HumanInputField, error) {
	vault, ok := self.settings.Vault.(HumanInputBinding)
	if !ok {
		return nil, nil
	}
	destination := request.Destination
	afresh := map[HumanInputField]HumanInputField{}
	warnings := []string{}
	if destination.Warning != "" {
		warnings = append(warnings, destination.Warning)
	}
	for _, field := range fields {
		if _, done := afresh[field]; done || !field.Saved {
			continue
		}
		saved, err := vault.Binding(ctx, field.Label)
		if errors.Is(err, ErrHumanInputSavedTwice) {
			return nil, ErrHumanInputSavedTwice
		}
		if err != nil || saved == nil {
			return nil, ErrHumanInputUnavailable
		}
		request.SavedNames = append(request.SavedNames, field.Label)
		if saved.Destination == destination {
			continue
		}
		asked := HumanInputField{Kind: saved.Kind, Label: field.Label}
		if slices.Contains(fields, asked) {
			// one row of the dialog cannot answer for two stand-ins
			return nil, ErrHumanInputField
		}
		afresh[field] = asked
		if request.SavedFor == nil {
			request.SavedFor = map[string]string{}
		}
		where := saved.Destination.Origin
		request.SavedFor[field.Label] = where
		if where == destination.Origin {
			where = "another connection to " + where
		}
		warnings = append(warnings, fmt.Sprintf("Your saved %s is for %s and is not used here.", field.Label, where))
	}
	request.Destination.Warning = strings.Join(warnings, " ")
	return afresh, nil
}

// Adds to the request's SavedNames the new values it asks for under a name
// already saved, so no dialog offers a Save that would fail the call once
// the person has answered. Only that offer turns on it: where the vault
// does not read, Save still refuses the name itself.
func (self *HumanInput) noteSavedNames(ctx context.Context, request *HumanInputRequest) {
	vault, ok := self.settings.Vault.(HumanInputBinding)
	if !ok {
		return
	}
	for _, field := range request.Fields {
		if !request.CanSave(field) {
			continue
		}
		saved, err := vault.Binding(ctx, field.Label)
		if errors.Is(err, errHumanInputUnread) {
			// the vault waited as long as it does, and would again for each other name while the person sees no dialog
			return
		}
		if (err == nil && saved != nil) || errors.Is(err, ErrHumanInputSavedTwice) {
			request.SavedNames = append(request.SavedNames, field.Label)
		}
	}
}

// The run lookup and decline check are atomic for the whole dialog.
// Returns the stand-in behind each field left to ask, in dialog order.
// bound is the call's own destination, which held values are keyed by.
func (self *HumanInput) prepare(request *HumanInputRequest, bound HumanDestination, fields []HumanInputField, afresh map[HumanInputField]HumanInputField, values *humanValues) (*humanInputRun, []HumanInputField, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, err := self.runWithLock(request.RunId)
	if err != nil {
		return nil, nil, err
	}
	values.echoes = run.echoes
	standIns := []HumanInputField{}
	for _, field := range fields {
		if !self.settings.labelValid(field.Label) {
			return nil, nil, ErrHumanInputField
		}
		asked, ok := afresh[field]
		if !ok {
			asked = field
		}
		if run.declines[asked] >= self.settings.DeclineCount {
			return nil, nil, ErrHumanInputRepeated
		}
		key := humanInputKey{field: field, destination: bound}
		if held := run.held[key]; held != nil && self.settings.Clock.Now().Before(held.until) && !request.Tainted {
			opened, err := run.cryptWithLock(key, held.sealed, true)
			if err != nil {
				return nil, nil, ErrHumanInputUnavailable
			}
			values.byField[field] = opened
			if held.entry != (Id{}) {
				values.entries = append(values.entries, held.entry)
			}
		} else {
			request.Fields = append(request.Fields, asked)
			standIns = append(standIns, field)
		}
	}
	return run, standIns, nil
}

// One prompt for every missing field. The host receives a detached copy.
// The caller's context, not_after and the run's lifetime each bound it.
func (self *HumanInput) resolve(ctx context.Context, request HumanInputRequest, fields []HumanInputField) (*humanValues, error) {
	if self == nil {
		return nil, ErrHumanInputNotHere
	}
	if request.RunId == (Id{}) || len(fields) == 0 {
		return nil, ErrHumanInputUnavailable
	}
	request.Fields = nil
	request.SavedNames, request.SavedFor = nil, nil
	request.DeviceId, request.MemberId = self.settings.DeviceId, self.settings.MemberId
	request.DeviceName = ""
	if self.settings.DeviceName != nil {
		request.DeviceName = self.settings.DeviceName(ctx)
	}
	request.RequestId = NewId()
	now := self.settings.Clock.Now()
	call, _ := HarnessCallFromContext(ctx)
	deadline := now.Add(self.settings.PromptTimeout)
	if call != nil && call.agent != nil {
		// it parks, so nothing but the person's answer waits on it
		deadline = now.Add(call.agent.harness.settings.ParkedCallTimeout)
	}
	if request.NotAfterMs != 0 && request.NotAfterMs < deadline.UnixMilli() {
		deadline = time.UnixMilli(request.NotAfterMs)
	}
	request.NotAfterMs = deadline.UnixMilli()
	if !deadline.After(now) || ctx.Err() != nil {
		return nil, ErrHumanInputDeclined
	}
	values := &humanValues{byField: map[HumanInputField][]byte{}}
	ok := false
	defer func() {
		if !ok {
			values.close()
		}
	}()
	// what saved and held values are bound to, before the dialog's own warning joins the destination it shows
	bound := request.Destination
	if request.Resembles != "" {
		request.Destination.Warning = strings.TrimSpace(request.Destination.Warning + " This host is not " + request.Resembles + ", which it resembles. Check it carefully.")
	}
	afresh, err := self.askAfresh(ctx, &request, fields)
	// a name saved again after its erasure is another value, and asks again. A device that may use no saved value any more
	// keeps none either, though it is refused here
	self.dropEnded(request.RunId)
	if err != nil {
		return nil, err
	}
	run, standIns, err := self.prepare(&request, bound, fields, afresh, values)
	if err != nil {
		return nil, err
	}
	if call == nil || call.human == nil {
		// a parked call's dialog was shown with the names saved then (harnessHumanPrompt.take)
		self.noteSavedNames(ctx, &request)
	}
	var pending *harnessHumanPrompt
	if call != nil && call.agent != nil {
		if call.run == nil || call.run.Id() != request.RunId || call.agentId != request.AgentId {
			return nil, ErrHumanInputUnavailable
		}
		if request.Task == "" {
			request.Task = call.humanTask()
		}
		request.AgentName = call.agent.name
		if call.human != nil {
			pending = call.human
			call.human = nil
			if len(request.Fields) == 0 || pending.request.NotAfterMs > request.NotAfterMs {
				return nil, ErrHumanInputDeclined
			}
			deadline = time.UnixMilli(pending.request.NotAfterMs)
			if !deadline.After(now) {
				return nil, ErrHumanInputDeclined
			}
		} else if len(request.Fields) != 0 {
			return nil, call.parkHuman(self, run, request)
		}
	}
	if len(request.Fields) == 0 {
		if self.recordFilled(ctx, call, &request, fields, afresh, standIns) != nil {
			return nil, ErrHumanInputUnavailable
		}
		ok = true
		return values, nil
	}
	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	endRun := context.AfterFunc(run.ctx, cancel)
	defer endRun()
	stop := self.settings.Clock.AfterFunc(deadline.Sub(now), cancel)
	defer stop()
	var answer *HumanInputAnswer
	resume := ctx.Err
	if pending != nil {
		answer, err = pending.take(wait, self, run, &request)
	} else {
		self.count(ctx, &request, func(tally *RunPrivateTally, callId string) { tally.hold(callId, uint64(len(request.Fields))) })
		cancelled := false
		defer func() {
			// last, since a run that ended has its coverage written again, over every entry of its own
			defer self.count(ctx, &request, func(tally *RunPrivateTally, callId string) { tally.settle(callId, ok) })
			switch {
			case ok:
			case !self.settings.Clock.Now().Before(deadline):
				self.recordUnfilled(ctx, &request, harnessHumanWhyExpired)
			case wait.Err() != nil:
				self.recordUnfilled(ctx, &request, harnessHumanWhyEnded)
			case cancelled:
				self.recordUnfilled(ctx, &request, harnessHumanWhyDeclined)
			case answer != nil:
				self.recordUnfilled(ctx, &request, harnessHumanWhyChanged)
			default:
				// the person can't answer here, or the device lost its standing or its key with the request open
				self.recordUnfilled(ctx, &request, harnessHumanWhyEnded)
			}
		}()
		// PromptTimeout is the person's time (DESIGN-COMPUTE 37.15), and a held call's own limit is far shorter
		resume = programImportWait(ctx)
		answer, err = self.ask(wait, run, request)
		cancelled = errors.Is(err, ErrHumanInputDeclined)
	}
	defer answer.clear()
	if resume() != nil || wait.Err() != nil || !self.settings.Clock.Now().Before(deadline) {
		return nil, ErrHumanInputDeclined
	}
	if errors.Is(err, ErrHumanInputDeclined) {
		self.noteDecline(run, request.Fields)
		return nil, ErrHumanInputDeclined
	}
	if errors.Is(err, ErrHumanInputNotHere) {
		return nil, ErrHumanInputNotHere
	}
	if err != nil || answer == nil || answer.DeviceId != request.DeviceId || len(answer.Proof) == 0 || len(answer.Values) != len(request.Fields) || len(answer.Uses) != len(request.Fields) {
		return nil, ErrHumanInputUnavailable
	}
	uses := slices.Clone(answer.Uses)
	approved, err := request.Approval(uses)
	if err != nil || self.settings.Host.Verify(wait, request.DeviceId, approved, answer.Proof) != nil {
		return nil, ErrHumanInputUnavailable
	}
	if err := self.recordAnswer(wait, run, &request, bound, standIns, values, uses, answer); err != nil {
		return nil, err
	}
	// The person may have erased one of the saved values while the dialog
	// stood, or since it was opened: then this call has it no more either.
	self.dropEnded(request.RunId)
	if slices.ContainsFunc(values.entries, func(entry Id) bool { return !self.settings.Vault.Stands(entry) }) {
		return nil, ErrHumanInputUnavailable
	}
	if self.recordFilled(wait, call, &request, fields, afresh, standIns) != nil {
		// nor may an answer that is not on record fill a later call of the run
		self.dropHeld(run, bound, standIns)
		return nil, ErrHumanInputUnavailable
	}
	if pending != nil {
		pending.filled.Store(true)
	}
	ok = true
	return values, nil
}

// One dialog, over a copy of request. Where the person can't answer, that is counted apart from their refusals.
func (self *HumanInput) ask(ctx context.Context, run *humanInputRun, request HumanInputRequest) (*HumanInputAnswer, error) {
	request.Fields = slices.Clone(request.Fields)
	fields := slices.Clone(request.Fields)
	self.stateLock.Lock()
	request.seen = !slices.ContainsFunc(fields, func(field HumanInputField) bool {
		return run.notHere[field] < self.settings.DeclineCount
	})
	self.stateLock.Unlock()
	answer, err := self.settings.Host.Prompt(ctx, &request)
	if errors.Is(err, ErrHumanInputNotHere) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, field := range fields {
			run.notHere[field] += 1
		}
	}
	return answer, err
}

// Counts something of a held call's one dialog, which its request names.
func (self *HumanInput) count(ctx context.Context, request *HumanInputRequest, count func(tally *RunPrivateTally, callId string)) {
	if self.settings.Count == nil || request.Own {
		return
	}
	callId := request.RequestId.String()
	// a caller that left was still asked
	self.settings.Count(context.WithoutCancel(ctx), request.RunId, func(tally *RunPrivateTally) { count(tally, callId) })
}

// Reject the whole set before saving or enabling reuse. standIns holds the
// call's own field behind each asked one, and bound the destination its
// values are saved, opened and held for. A saved reference
// always opens on the device after presence and never accepts agent bytes.
func (self *HumanInput) recordAnswer(ctx context.Context, run *humanInputRun, request *HumanInputRequest, bound HumanDestination, standIns []HumanInputField, values *humanValues, uses []string, answer *HumanInputAnswer) error {
	answers := answer.Values
	entries := map[HumanInputField]Id{}
	for i, field := range request.Fields {
		use := uses[i]
		if (use != "" && use != HumanInputUseRun && use != HumanInputSave) || (field.Kind == "code" && use != "") || (field.Saved && (len(answers[i]) != 0 || use != "")) || (use == HumanInputSave && !request.CanSave(field)) {
			return ErrHumanInputField
		}
		if answer.once && use != "" {
			return ErrHumanInputField
		}
		if (field.Saved || use == HumanInputSave) && self.settings.Vault == nil {
			return ErrHumanInputUnavailable
		}
		if field.Saved {
			opened, entry, err := self.settings.Vault.Open(ctx, bound, field.Label)
			if err != nil || entry == (Id{}) {
				clear(opened)
				return ErrHumanInputUnavailable
			}
			values.byField[standIns[i]] = opened
			values.entries = append(values.entries, entry)
			entries[standIns[i]] = entry
		} else {
			values.byField[standIns[i]] = bytes.Clone(answers[i])
		}
		value := values.byField[standIns[i]]
		if len(value) == 0 || len(value) > self.settings.ValueByteCount || !utf8.Valid(value) {
			return ErrHumanInputField
		}
	}
	for i, field := range request.Fields {
		if ctx.Err() != nil || run.ctx.Err() != nil || self.settings.Clock.Now().UnixMilli() >= request.NotAfterMs {
			return ErrHumanInputDeclined
		}
		value := values.byField[standIns[i]]
		if _, err := run.echoes.Redact(value); err != nil {
			return ErrHumanInputUnavailable
		}
		if uses[i] == HumanInputSave && self.settings.Vault.Save(ctx, bound, field, value) != nil {
			return ErrHumanInputUnavailable
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runs[request.RunId] != run || ctx.Err() != nil || self.settings.Clock.Now().UnixMilli() >= request.NotAfterMs {
		return ErrHumanInputDeclined
	}
	for i, field := range request.Fields {
		if uses[i] != HumanInputUseRun && !field.Saved || request.Tainted || answer.once {
			// a run that read outside content is asked each time, so nothing is held for it, nor from an answer for one call
			continue
		}
		key := humanInputKey{field: standIns[i], destination: bound}
		if err := self.holdWithLock(run, key, values.byField[standIns[i]], entries[standIns[i]]); err != nil {
			return ErrHumanInputUnavailable
		}
	}
	if len(entries) != 0 && run.unwatch == nil {
		run.unwatch = self.settings.Vault.Watch(func() { self.dropEnded(request.RunId) })
	}
	return nil
}

// Erases what the run holds for standIns at bound.
func (self *HumanInput) dropHeld(run *humanInputRun, bound HumanDestination, standIns []HumanInputField) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, field := range standIns {
		key := humanInputKey{field: field, destination: bound}
		run.eraseWithLock(key, run.held[key])
	}
}

// A call can echo an earlier secret even when it asked for none itself.
func (self *HumanInput) echoesForRun(runId Id) *humanValues {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if run := self.runs[runId]; run != nil {
		return &humanValues{echoes: run.echoes}
	}
	return nil
}

// Whether a call may ask the person here. A host that does not say is asked.
func (self *HumanInput) ready() bool {
	if self == nil {
		return false
	}
	host, ok := self.settings.Host.(HumanInputReadiness)
	return !ok || host.HumanInputReady()
}

// The relay releases all of its run grants before discarding its bindings.
func (self *Sidecar) EndHumanInput(runId Id) {
	self.humanInputProvider().EndRun(runId)
}

// Formatting a private reply for diagnostics must never reveal a value.
func (self HumanInputAnswer) String() string { return "[private human input]" }

// A Go-syntax diagnostic has the same restriction.
func (self HumanInputAnswer) GoString() string { return self.String() }
