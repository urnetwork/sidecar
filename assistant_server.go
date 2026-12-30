//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// A person's own computer as the server of their private tools for assistants outside URnetwork (DESIGN-MCP.md §51.30; owner
// decisions 1593, 1596 and 1597):
//
//	off        until the person turns it on at this computer, by a confirmed act that no agent and no tool can make
//	reached    at this computer's own address (assistant_address.go). TLS ends here, on this computer's own certificate, so
//	           nobody between reads or changes anything, our servers included
//	let in     each assistant by itself: it asks through a page this computer serves (assistant_oauth.go), and the person's
//	           yes on a device of theirs (kind 35, assistant_use.go) is what makes its sign-in. Nothing here says yes
//	asks       are taken for WindowTimeout after the person opened that on this computer, AskCount at once, and never
//	           after DeniedCount refusals: a stranger who has the address can't keep a phone ringing
//	each call  asks again whether it is on, whether this computer may still serve, whether the end is reached, and whether
//	           nobody took the yes back. Where that can't be told, nothing is served until it can
//	ends       every assistant and every sign-in at once, when the person turns it off here or the network drops this
//	           computer. One assistant ends by its time, by itself, or in any app of the person's (standing_approvals.go)
//	two        computers have two addresses, and nothing of the one counts on the other
//	asleep     or off, the address answers nobody: nothing here stands in for the computer, since that could read
//
// Safe for concurrent use. The tools themselves are the MCP server's (AssistantTools).

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"
)

// The bounds of what a computer takes from outside.
type AssistantServerSettings struct {
	Use *AssistantUseSettings
	// How long the computer takes asks once the person opened that, how long one waits for the answer, how many wait at
	// once, and after how many refusals no more are taken until the person opens it again.
	WindowTimeout time.Duration
	AskTimeout    time.Duration
	AskCount      int
	DeniedCount   int
	// How long a form of the browser page is good, and the code that the browser takes to the assistant.
	FormTimeout          time.Duration
	CodeTimeout          time.Duration
	AccessTokenTimeout   time.Duration
	RefreshRepeatTimeout time.Duration
	// The access tokens of one assistant that count at once, and the assistants one computer holds.
	AccessTokenCount int
	GrantCount       int
	// How long an answer to "did anyone take it back" is used again.
	HoldsTimeout time.Duration
	// The most calls of one assistant a minute and at once, and the most requests a minute without a sign-in.
	CallMinuteCount    int
	CallCount          int
	StrangeMinuteCount int
	// The most of one call, and of one form.
	CallByteCount int64
	FormByteCount int64
	// How often the server looks at what stands without being asked.
	CheckInterval time.Duration
	// The longest an app waits for the log of the approvals.
	HoldsReadTimeout time.Duration
}

// The server's limits and timeouts as they are unless a host changes them.
func DefaultAssistantServerSettings() *AssistantServerSettings {
	return &AssistantServerSettings{
		Use:                  DefaultAssistantUseSettings(),
		WindowTimeout:        15 * time.Minute,
		AskTimeout:           10 * time.Minute,
		AskCount:             3,
		DeniedCount:          3,
		FormTimeout:          10 * time.Minute,
		CodeTimeout:          2 * time.Minute,
		AccessTokenTimeout:   time.Hour,
		RefreshRepeatTimeout: 2 * time.Minute,
		AccessTokenCount:     4,
		GrantCount:           16,
		HoldsTimeout:         5 * time.Second,
		CallMinuteCount:      600,
		CallCount:            8,
		StrangeMinuteCount:   120,
		CallByteCount:        4 << 20,
		FormByteCount:        16 << 10,
		CheckInterval:        30 * time.Second,
		HoldsReadTimeout:     10 * time.Second,
	}
}

var (
	// It can't be told now whether an assistant is still let in.
	ErrAssistantUnsure = errors.New("assistants: this computer can't check now whether you still allow this")
)

// One assistant as its calls reach the tools.
type AssistantAccess struct {
	NetworkId  Id
	ApprovalId Id
	Use        *AssistantUse
	EndMs      int64
	// nil while the assistant may go on: a long answer asks again before it gives more.
	Holds func(ctx context.Context) error
}

// The MCP server's half: the private tools for one assistant, over MCP's streamable HTTP.
type AssistantTools interface {
	ServeAssistant(w http.ResponseWriter, r *http.Request, access *AssistantAccess)
	// Ends every session of an assistant whose yes is over.
	EndAssistant(approvalId Id)
}

// What the server stands on, a Sidecar's or a test's.
type assistantServerArgs struct {
	NetworkId Id
	SidecarId Id
	Store     func() (SidecarStore, error)
	Random    io.Reader
	Tools     AssistantTools
	// Whether this computer may serve now, by the one rule (AssistantServeFacts).
	Refusal func() AssistantServeRefusal
	// This computer's host in its network, and the names it is reached at, the first of which is shown.
	Host func(ctx context.Context) (host string, serverNames []string, err error)
	// Serves handler at host until the closer is closed, registered while held.
	Publish func(ctx context.Context, host string, handler http.Handler, held func(now time.Time) bool) (io.Closer, error)
	// The gate, and where an approval stands.
	Authorize func(ctx context.Context, action *SidecarAction) error
	Approvals func() (HarnessApprovals, error)
	// Whether nobody took a yes back, and the word to the person's other devices that one is over.
	Holds func(ctx context.Context, approvalId Id) (bool, error)
	Tell  func(approvalId Id)
	// Writes for the person's other devices whether this computer serves, and where.
	Announce func(ctx context.Context, on bool, address string) error
	Changed  func()
	Settings *AssistantServerSettings
	Clock    Clock
	Log      Logger
}

// Whether the yes of an assistant was there when it was last asked.
type assistantHolding struct {
	atMs int64
	err  error
}

// This computer's server for outside assistants: its open questions, codes and connections, and the loop that keeps it published
// or closed as the person chose.
type AssistantServer struct {
	ctx    context.Context
	cancel context.CancelFunc
	args   *assistantServerArgs
	wake   chan struct{}
	done   chan struct{}

	// one pass at a time
	passLock sync.Mutex

	stateLock sync.Mutex
	started   bool
	closed    bool
	// the person turned it off and that couldn't be kept: it stays off here all the same
	stopped   bool
	book      *assistantBook
	publish   io.Closer
	host      string
	address   string
	announced *bool
	// asks are taken until then
	windowEnd   time.Time
	deniedCount int
	asks        map[Id]*assistantAsk
	codes       map[string]*assistantCode
	holdings    map[Id]*assistantHolding
	strange     assistantPace
	paces       map[Id]*assistantPace
}

// Counts what comes in one minute, and what runs.
type assistantPace struct {
	minute  int64
	count   int
	running int
}

// Whether one more fits into now's minute.
func (self *assistantPace) take(now time.Time, maxCount int) bool {
	if minute := now.Unix() / 60; minute != self.minute {
		self.minute, self.count = minute, 0
	}
	if maxCount <= self.count {
		return false
	}
	self.count += 1
	return true
}

// A server that isn't running yet, with an empty book read from the device's store when first needed.
func newAssistantServer(ctx context.Context, args *assistantServerArgs) *AssistantServer {
	runCtx, cancel := context.WithCancel(ctx)
	return &AssistantServer{
		ctx: runCtx, cancel: cancel, args: args, wake: make(chan struct{}, 1), done: make(chan struct{}),
		book: &assistantBook{settings: args.Settings, store: args.Store, random: args.Random},
		asks: map[Id]*assistantAsk{}, codes: map[string]*assistantCode{}, holdings: map[Id]*assistantHolding{}, paces: map[Id]*assistantPace{},
	}
}

// See SidecarComponent.
func (self *AssistantServer) Name() string { return assistantComponentName }

// See SidecarComponent: a new generation is a reason to look again.
func (self *AssistantServer) Attach(env *SidecarEnv) error {
	self.Refresh()
	return nil
}

// See SidecarActiveComponent: a computer that serves assistants stays reachable for them.
func (self *AssistantServer) Active() bool { return self.serving(self.args.Clock.Now()) }

// Starts the server's loop once, unless it was closed.
func (self *AssistantServer) start() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.started && !self.closed {
		self.started = true
		go self.run()
	}
}

// Brings the server in line with the person's choice at each interval and whenever it is woken, until the server is closed.
func (self *AssistantServer) run() {
	defer close(self.done)
	for {
		self.pass(self.ctx)
		select {
		case <-self.ctx.Done():
			return
		case <-self.args.Clock.After(self.args.Settings.CheckInterval):
		case <-self.wake:
		}
	}
}

// Asks for a look soon.
func (self *AssistantServer) Refresh() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Ends the server with its Sidecar. What the person set stays as it is.
func (self *AssistantServer) Close() {
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		return self.started
	}()
	self.cancel()
	if started {
		<-self.done
	}
	self.withdraw()
}

// Takes the address down.
func (self *AssistantServer) withdraw() {
	publish := func() io.Closer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		publish := self.publish
		self.publish = nil
		return publish
	}()
	if publish != nil {
		publish.Close()
	}
}

// Whether the computer serves at now: what the registration and each connection ask, so that turning it off ends both.
func (self *AssistantServer) serving(now time.Time) bool {
	if self.args.Refusal() != AssistantServes {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.onWithLock()
}

// Whether the person turned it on, as far as the file says so.
func (self *AssistantServer) onWithLock() bool {
	return !self.closed && !self.stopped && self.book.load() == nil && self.book.file.On
}

// One look: takes the address up or down, and ends what is over.
func (self *AssistantServer) pass(ctx context.Context) {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	switch self.args.Refusal() {
	case AssistantServes:
	case AssistantServeRefusedNetwork, AssistantServeRefusedInternet:
		// no network to ask now, or no internet access for this cloud computer, which says nothing about the person's switch
		self.withdraw()
		return
	default:
		// the network no longer counts this computer as the person's: everything of it ends, as if they turned it off
		if on := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.onWithLock()
		}(); on {
			if err := self.turnOff(ctx); err != nil {
				self.args.Log.Warningf("[assistants]the end of this computer's assistants was not kept: %s", err)
			}
		}
		self.withdraw()
		return
	}
	now := self.args.Clock.Now()
	on, approvalIds, over := func() (bool, []Id, []Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.onWithLock() {
			return false, nil, nil
		}
		approvalIds, over := []Id{}, []Id{}
		for _, grant := range self.book.file.Grants {
			if grant.EndMs <= now.UnixMilli() {
				over = append(over, grant.ApprovalId)
			} else {
				approvalIds = append(approvalIds, grant.ApprovalId)
			}
		}
		for code, held := range self.codes {
			if !now.Before(held.end) {
				delete(self.codes, code)
			}
		}
		return true, approvalIds, over
	}()
	if !on {
		self.withdraw()
		self.announce(ctx, false)
		return
	}
	for _, approvalId := range over {
		self.drop(approvalId, false)
	}
	for _, approvalId := range approvalIds {
		// drops one that was taken back, so its sessions end though it asks nothing
		_ = self.holds(ctx, approvalId)
	}
	if self.published() {
		self.announce(ctx, true)
		return
	}
	host, serverNames, err := self.args.Host(ctx)
	if err != nil || len(serverNames) == 0 {
		self.args.Log.V(1).Infof("[assistants]this computer has no address now: %T", err)
		return
	}
	publish, err := self.args.Publish(self.ctx, host, self.Handler(serverNames), self.serving)
	if err != nil {
		// the address is the person's and never logged
		self.args.Log.Infof("[assistants]the address did not register, and is tried again: %T", err)
		return
	}
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.onWithLock() {
			return false
		}
		self.publish, self.host, self.address = publish, host, assistantAddressOf(serverNames)
		return true
	}()
	if !kept {
		publish.Close()
		return
	}
	self.announce(ctx, true)
	self.args.Changed()
}

// The address an assistant is given, from the first of the server's names.
func assistantAddressOf(serverNames []string) string {
	return "https://" + serverNames[0] + AssistantMcpPath
}

// Whether the server is reachable from outside now.
func (self *AssistantServer) published() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.publish != nil
}

// Tells the person's other devices once for each change, and again at the next look where it didn't land.
func (self *AssistantServer) announce(ctx context.Context, on bool) {
	address, told := func() (string, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.address, self.announced != nil && *self.announced == on
	}()
	if told {
		return
	}
	if err := self.args.Announce(ctx, on, address); err != nil {
		self.args.Log.V(1).Infof("[assistants]the other devices weren't told, and are told later: %T", err)
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.announced = &on
}

// Turns it on: the person's own confirmed act at this computer, which the daemon method holds it to. It opens the time in
// which an assistant can ask too, since that is what one turns it on for.
func (self *AssistantServer) TurnOn(ctx context.Context) error {
	if self.args.Refusal() != AssistantServes {
		return ErrAssistantServe
	}
	key := make([]byte, sha256.Size)
	if _, err := io.ReadFull(self.args.Random, key); err != nil {
		return err
	}
	if err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return ErrAssistantServe
		}
		if self.onWithLock() {
			return nil
		}
		if errors.Is(self.book.load(), ErrAssistantBookInvalid) {
			// what doesn't read allowed nobody, and is replaced
			self.book.loaded, self.book.file = true, assistantBookFile{}
		}
		err := self.book.change(func(file *assistantBookFile) error {
			*file = assistantBookFile{On: true, OnMs: self.args.Clock.Now().UnixMilli(), Key: key}
			return nil
		})
		if err == nil {
			self.stopped = false
		}
		return err
	}(); err != nil {
		return err
	}
	self.pass(ctx)
	return self.OpenWindow()
}

// Takes asks from now on for WindowTimeout: the person's own act at this computer.
func (self *AssistantServer) OpenWindow() error {
	defer self.args.Changed()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.onWithLock() {
		return ErrAssistantOff
	}
	self.windowEnd, self.deniedCount = self.args.Clock.Now().Add(self.args.Settings.WindowTimeout), 0
	return nil
}

// Turns it off and ends every assistant of this computer. An error is that it couldn't be kept: it is off all the same
// until this program starts again, and the caller says so.
func (self *AssistantServer) TurnOff(ctx context.Context) error {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	// the next look tells the other devices, which may take as long as a connection does
	defer self.Refresh()
	return self.turnOff(ctx)
}

// See TurnOff. passLock is held.
func (self *AssistantServer) turnOff(ctx context.Context) error {
	approvalIds, asks, err := func() ([]Id, []*assistantAsk, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		approvalIds := []Id{}
		if self.book.load() == nil {
			for _, grant := range self.book.file.Grants {
				approvalIds = append(approvalIds, grant.ApprovalId)
			}
		}
		asks := []*assistantAsk{}
		for _, ask := range self.asks {
			asks = append(asks, ask)
		}
		self.stopped, self.windowEnd = true, time.Time{}
		clear(self.codes)
		clear(self.holdings)
		clear(self.paces)
		// a file that doesn't read is replaced: what it allowed is over
		self.book.loaded, self.book.file = true, assistantBookFile{}
		return approvalIds, asks, self.book.change(func(file *assistantBookFile) error {
			*file = assistantBookFile{}
			return nil
		})
	}()
	self.withdraw()
	for _, ask := range asks {
		ask.cancel()
	}
	for _, approvalId := range approvalIds {
		self.args.Tools.EndAssistant(approvalId)
		self.args.Tell(approvalId)
	}
	self.args.Changed()
	return err
}

// Ends one assistant here. tell files the end for the person's other devices, where it isn't in the log already.
func (self *AssistantServer) drop(approvalId Id, tell bool) {
	found, err := func() (bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.holdings, approvalId)
		delete(self.paces, approvalId)
		if self.book.load() != nil || !slices.ContainsFunc(self.book.file.Grants, func(grant *assistantGrant) bool { return grant.ApprovalId == approvalId }) {
			return false, nil
		}
		without := func(file *assistantBookFile) error {
			file.Grants = slices.DeleteFunc(file.Grants, func(grant *assistantGrant) bool { return grant.ApprovalId == approvalId })
			return nil
		}
		err := self.book.change(without)
		if err != nil {
			// over in this program all the same; the log or its time ends it after a restart
			_ = without(&self.book.file)
		}
		return true, err
	}()
	if err != nil {
		self.args.Log.Warningf("[assistants]the end of an assistant was not kept: %s", err)
	}
	if !found {
		return
	}
	self.args.Tools.EndAssistant(approvalId)
	if tell {
		self.args.Tell(approvalId)
	}
	self.args.Changed()
}

// nil while the person's yes to approvalId stands. ErrAssistantToken once it is over, which ends it here, and
// ErrAssistantUnsure where that can't be told.
func (self *AssistantServer) holds(ctx context.Context, approvalId Id) error {
	now := self.args.Clock.Now()
	held := func() *assistantHolding {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.onWithLock() || self.book.file.grant(func(grant *assistantGrant) bool { return grant.ApprovalId == approvalId }, now) == nil {
			return &assistantHolding{err: ErrAssistantToken}
		}
		if holding := self.holdings[approvalId]; holding != nil && now.UnixMilli() < holding.atMs+self.args.Settings.HoldsTimeout.Milliseconds() && holding.atMs <= now.UnixMilli() {
			return holding
		}
		return nil
	}()
	if held != nil {
		return held.err
	}
	readCtx, cancel := context.WithTimeout(ctx, self.args.Settings.HoldsReadTimeout)
	defer cancel()
	stands, err := self.args.Holds(readCtx, approvalId)
	if err == nil && !stands {
		self.drop(approvalId, false)
		return ErrAssistantToken
	}
	if err != nil {
		if ctx.Err() == nil {
			self.args.Log.V(1).Infof("[assistants]it can't be read now whether an assistant is still let in: %T", err)
		}
		err = ErrAssistantUnsure
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if ctx.Err() == nil {
		self.holdings[approvalId] = &assistantHolding{atMs: now.UnixMilli(), err: err}
	}
	return err
}

// How this computer stands, for its own screens.
func (self *AssistantServer) Status() *AssistantServerStatus {
	status := &AssistantServerStatus{Refusal: self.args.Refusal()}
	now := self.args.Clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.book.load()
	status.Unread = errors.Is(err, ErrAssistantBookInvalid)
	status.On = self.onWithLock() && status.Refusal == AssistantServes
	if status.On {
		status.Reachable, status.Address = self.publish != nil, self.address
		if now.Before(self.windowEnd) {
			status.WindowEndMs = self.windowEnd.UnixMilli()
		}
		for _, ask := range self.asks {
			if ask.state == assistantAskWaits {
				status.Waiting += 1
			}
		}
	}
	return status
}

// Ends the assistant of a yes that was taken back on this device: the caller files the word to the others.
func (self *AssistantServer) end(approvalId Id) { self.drop(approvalId, false) }

// The approvals of the assistants that are let in here.
func (self *AssistantServer) approvalIds() (map[Id]bool, error) {
	now := self.args.Clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.book.load(); err != nil {
		return nil, err
	}
	approvalIds := map[Id]bool{}
	for _, grant := range self.book.file.Grants {
		if self.onWithLock() && now.UnixMilli() < grant.EndMs {
			approvalIds[grant.ApprovalId] = true
		}
	}
	return approvalIds, nil
}
