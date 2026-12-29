//go:build !ios_extension && !sidecar_http

// What ended on one of the person's devices, for the phone whose app is closed (§18.7): a program that is done, stopped or
// failed, a schedule that failed or paused, and a session of the person's that worked for a while and settled. The device
// whose Harness ran it writes it down, and the push of that write wakes the phones that lease it (HoldWakeLeases).
//
//	where   ends/<sidecar_id>.json on the main ref of the member's vault: one file for each device, which that device alone
//	        writes, versionless. A reader takes a file from the device it names, signed by it, while that device is live
//	what    ids, a reason and a time. No name, no path and no text: the phone reads those itself, where it opens the page
//	which   the programs whose finish the person wants to hear of, and every failed or paused schedule, as the device itself
//	        tells of them (ProgramFinishNotifier). A session without a program that worked for SessionMinDuration, unless
//	        the person stopped it: they know
//	often   the first at once, then together, no sooner than WriteInterval after the last write, so that many ends are one
//	        push. Nothing is written while the person has no other device
//	long    the newest MaxCount of the last Keep. An end that was written is never written again by this device
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// The directory on a vault's main ref, an identifier.
const wakeEndsDirectory = "ends"

// What ended: WakeEnd.Kind.
const (
	WakeEndProgram = "program"
	WakeEndSession = "session"
)

// Why a session without a program settled, beside the ProgramFinishReason values.
const (
	// it has an answer, or a question
	WakeEndReasonAnswered = "answered"
)

// The local file of the ends that this device has written down.
const wakeEndsWrittenName = "wake_ends_written"

// How what ended on a device is written for the person's phones: which sessions count, how often and how much is written, and how
// long it is kept.
type WakeEndsSettings struct {
	SessionMinDuration time.Duration
	WriteInterval      time.Duration
	Keep               time.Duration
	MaxCount           int
	MaxByteCount       int
	// how long one write or read may take
	Timeout time.Duration
	// how many ends are remembered as written
	WrittenMaxCount int
	// how long a write that failed waits
	RetryInterval time.Duration
}

// The settings for writing what ended, as they are unless a host changes them.
func DefaultWakeEndsSettings() *WakeEndsSettings {
	return &WakeEndsSettings{
		SessionMinDuration: 2 * time.Minute,
		WriteInterval:      time.Minute,
		Keep:               7 * 24 * time.Hour,
		MaxCount:           64,
		MaxByteCount:       32 << 10,
		Timeout:            time.Minute,
		WrittenMaxCount:    512,
		RetryInterval:      5 * time.Minute,
	}
}

// One thing that ended.
type WakeEnd struct {
	// a WakeEnd* kind, and the id of the program or of the session's agent
	Kind     string `json:"kind"`
	TargetId Id     `json:"target"`
	RunId    Id     `json:"run"`
	// a ProgramFinishReason, or WakeEndReasonAnswered
	Reason string `json:"reason"`
	// tells two ends of one run apart
	Part   uint64 `json:"part,omitempty"`
	TimeMs int64  `json:"time_ms"`
	// the device it ended on: the file's, never read from it
	SidecarId Id `json:"-"`
}

// Names the end: the same for the same one, wherever it is read.
func (self *WakeEnd) Key() string {
	sum := sha256.New()
	for _, part := range []string{self.Kind, self.TargetId.String(), self.RunId.String(), self.Reason, strconv.FormatUint(self.Part, 10)} {
		sum.Write([]byte(part + "\x00"))
	}
	return hex.EncodeToString(sum.Sum(nil)[:16])
}

// Whether an entry read or about to be written names its target and time and a reason that its kind can have.
func (self *WakeEnd) valid() bool {
	if self == nil || self.TargetId == (Id{}) || self.TimeMs <= 0 {
		return false
	}
	switch self.Kind {
	case WakeEndProgram:
		return slices.Contains([]string{
			string(ProgramFinishReasonGoalDone), string(ProgramFinishReasonStopped), string(ProgramFinishReasonFailed),
			string(ProgramFinishReasonScheduleFailed), string(ProgramFinishReasonSchedulePaused),
		}, self.Reason)
	case WakeEndSession:
		return slices.Contains([]string{WakeEndReasonAnswered, string(ProgramFinishReasonStopped), string(ProgramFinishReasonFailed)}, self.Reason)
	}
	return false
}

// One device's file.
type wakeEndsFile struct {
	V    int        `json:"v"`
	Ends []*WakeEnd `json:"ends"`
}

// The vault file that holds what ended on one device.
func wakeEndsPath(sidecarId Id) string {
	return wakeEndsDirectory + "/" + sidecarId.String() + ".json"
}

// The vault as the ends need it.
type wakeEndsVault interface {
	// this device's id, and the person's other live devices
	devices() (own Id, others []Id, err error)
	// a device's file with its signer, nil for none
	read(ctx context.Context, sidecarId Id, maxByteCount int) (content []byte, signerId Id, err error)
	write(ctx context.Context, sidecarId Id, content []byte) error
}

// What a device's file holds, the newest first: nothing of one that isn't signed by its device, or can't be read.
func readWakeEnds(ctx context.Context, vault wakeEndsVault, sidecarId Id, settings *WakeEndsSettings, now time.Time) ([]*WakeEnd, error) {
	content, signerId, err := vault.read(ctx, sidecarId, settings.MaxByteCount)
	if err != nil || content == nil {
		return nil, err
	}
	file := &wakeEndsFile{}
	if signerId != sidecarId || json.Unmarshal(content, file) != nil || file.V != 1 {
		return nil, nil
	}
	ends := []*WakeEnd{}
	for _, end := range file.Ends {
		if !end.valid() || now.Add(time.Hour).UnixMilli() < end.TimeMs || settings.Keep <= now.Sub(time.UnixMilli(end.TimeMs)) {
			continue
		}
		end.SidecarId = sidecarId
		ends = append(ends, end)
	}
	return wakeEndsNewest(ends, settings.MaxCount), nil
}

// The entries newest first, at most as many as asked for.
func wakeEndsNewest(ends []*WakeEnd, maxCount int) []*WakeEnd {
	slices.SortStableFunc(ends, func(a *WakeEnd, b *WakeEnd) int {
		if a.TimeMs != b.TimeMs {
			return map[bool]int{true: -1, false: 1}[b.TimeMs < a.TimeMs]
		}
		return strings.Compare(a.Key(), b.Key())
	})
	return ends[:min(len(ends), maxCount)]
}

// Writes down what ended here.
type wakeEndsWriter struct {
	ctx      context.Context
	vault    wakeEndsVault
	store    func() SidecarStore
	settings *WakeEndsSettings
	clock    Clock
	log      Logger

	stateLock sync.Mutex
	pending   []*WakeEnd
	running   bool
	lastWrite time.Time
	begun     map[Id]time.Time
}

// A writer that collects what ends on this device and writes it to the vault.
func newWakeEndsWriter(ctx context.Context, vault wakeEndsVault, store func() SidecarStore, settings *WakeEndsSettings, clock Clock, log Logger) *wakeEndsWriter {
	return &wakeEndsWriter{ctx: ctx, vault: vault, store: store, settings: settings, clock: clock, log: log, begun: map[Id]time.Time{}}
}

// Takes one thing that ended, stamped with the time now, into the next write, dropping the oldest where too many wait.
func (self *wakeEndsWriter) note(end *WakeEnd) {
	if end.TimeMs = self.clock.Now().UnixMilli(); !end.valid() {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settings.MaxCount <= len(self.pending) {
		self.pending = self.pending[1:]
	}
	self.pending = append(self.pending, end)
	if !self.running {
		self.running = true
		go connect.HandleError(self.run)
	}
}

// A program's notice, as the device itself is handed it.
func (self *wakeEndsWriter) programFinished(notice *ProgramFinishNotice) {
	self.note(&WakeEnd{Kind: WakeEndProgram, TargetId: notice.ProgramId, RunId: notice.RunId, Reason: string(notice.Reason), Part: notice.GoalRevision})
}

// Follows the sessions of harness without a program until the answer is called. The entry agents alone: what they
// launched is theirs to tell of.
func (self *wakeEndsWriter) watch(harness *Harness) func() {
	return harness.Subscribe(func(event *HarnessEvent) {
		if event.Type != HarnessEventAgentStart && event.Type != HarnessEventAgentSettled {
			return
		}
		agentId, err := ParseId(event.Agent)
		if err != nil {
			return
		}
		agent, ok := harness.agentOf(agentId)
		if !ok || agent.parent != nil || agent.spec == nil || agent.spec.Program != nil {
			return
		}
		if event.Type == HarnessEventAgentStart {
			self.sessionBegan(agentId)
			return
		}
		stopReason := ""
		event.Decode("stopReason", &stopReason)
		runId := Id{}
		if run := agent.Run(); run != nil {
			runId = run.runId
		}
		self.sessionSettled(agentId, runId, stopReason)
	})
}

// An agent that goes on by itself after a turn has begun once.
func (self *wakeEndsWriter) sessionBegan(agentId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.begun[agentId]; !ok {
		self.begun[agentId] = self.clock.Now()
	}
}

// Notes a session that stopped, where it worked long enough for its person's phone to be told.
func (self *wakeEndsWriter) sessionSettled(agentId Id, runId Id, stopReason string) {
	now := self.clock.Now()
	begunAt, ok := func() (time.Time, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		begunAt, ok := self.begun[agentId]
		delete(self.begun, agentId)
		return begunAt, ok
	}()
	reason := wakeEndReasonOf(stopReason)
	if !ok || reason == "" || now.Sub(begunAt) < self.settings.SessionMinDuration {
		return
	}
	self.note(&WakeEnd{Kind: WakeEndSession, TargetId: agentId, RunId: runId, Reason: reason, Part: uint64(begunAt.UnixMilli())})
}

// Why a session settled, "" for what the person did themselves and for a session that goes on, here or on another device.
func wakeEndReasonOf(stopReason string) string {
	switch stopReason {
	case HarnessStopAborted, HarnessStopBackgrounded, HarnessStopSessionMoved, HarnessStopSessionHeld, HarnessStopPageClosed:
		return ""
	case HarnessStopEnded, HarnessStopPlanPending:
		return WakeEndReasonAnswered
	case HarnessStopError, HarnessStopLostCall, HarnessStopDisclosureRequired, HarnessStopConnectionUnsafe, HarnessStopSessionUnconfirmed,
		HarnessStopSessionNotAsked, HarnessStopAgentRefused:
		return string(ProgramFinishReasonFailed)
	}
	return string(ProgramFinishReasonStopped)
}

// Writes until nothing is pending.
func (self *wakeEndsWriter) run() {
	for {
		wait := func() time.Duration {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.lastWrite.IsZero() {
				return 0
			}
			return self.settings.WriteInterval - self.clock.Now().Sub(self.lastWrite)
		}()
		if 0 < wait {
			select {
			case <-self.ctx.Done():
				return
			case <-self.clock.After(wait):
			}
		}
		ends := func() []*WakeEnd {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			ends := self.pending
			self.pending = nil
			if len(ends) == 0 {
				self.running = false
			}
			self.lastWrite = self.clock.Now()
			return ends
		}()
		if len(ends) == 0 {
			return
		}
		if err := self.write(ends); err != nil {
			if self.ctx.Err() != nil {
				return
			}
			self.log.Infof("[wake]what ended is written later: %s", err)
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.pending = wakeEndsNewest(append(ends, self.pending...), self.settings.MaxCount)
			}()
			select {
			case <-self.ctx.Done():
				return
			case <-self.clock.After(self.settings.RetryInterval):
			}
		}
	}
}

// Writes what ended into this device's file in the vault, where the person has another device to read it, leaving out what was
// written before.
func (self *wakeEndsWriter) write(ends []*WakeEnd) error {
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.Timeout)
	defer cancel()
	own, others, err := self.vault.devices()
	if err != nil {
		return err
	}
	if len(others) == 0 {
		return nil
	}
	written := []string{}
	if _, err := aclPrefixReadStoreJson(self.store(), wakeEndsWrittenName, &written); err != nil {
		// what was written can't be told apart from what wasn't, and a second notice of one end is the smaller harm
		written = []string{}
	}
	kept, err := readWakeEnds(ctx, self.vault, own, self.settings, self.clock.Now())
	if err != nil {
		return err
	}
	isNew := false
	for _, end := range ends {
		if key := end.Key(); !slices.Contains(written, key) {
			written, kept, isNew = append(written, key), append(kept, end), true
		}
	}
	if !isNew {
		return nil
	}
	content, err := json.Marshal(&wakeEndsFile{V: 1, Ends: wakeEndsNewest(kept, self.settings.MaxCount)})
	if err != nil {
		return err
	}
	if err := self.vault.write(ctx, own, content); err != nil {
		return err
	}
	encoded, err := json.Marshal(written[max(0, len(written)-self.settings.WrittenMaxCount):])
	if err == nil {
		err = aclPrefixWriteStoreFile(self.store(), wakeEndsWrittenName, encoded)
	}
	if err != nil {
		self.log.Infof("[wake]what was written isn't remembered: %s", err)
	}
	return nil
}

// The ends over this Sidecar's vault.
type wakeEndsEvsVault struct {
	sidecar *Sidecar
}

// This device and the person's other devices that may still write, so live, neither read-only nor short-lived.
func (self *wakeEndsEvsVault) devices() (own Id, others []Id, err error) {
	devices, err := self.sidecar.Devices()
	if err != nil {
		return Id{}, nil, err
	}
	for _, device := range devices {
		if device.This {
			own = device.SidecarId
		} else if device.State == MemberDeviceLive && !device.ReadOnly && !device.Ephemeral {
			others = append(others, device.SidecarId)
		}
	}
	if own == (Id{}) {
		return Id{}, nil, ErrSidecarActNoAuthority
	}
	return own, others, nil
}

// The person's vault, unavailable where evs isn't.
func (self *wakeEndsEvsVault) repo() (*EvsRepo, error) {
	vaultId, err := self.sidecar.wakeEndsVaultId()
	if err != nil {
		return nil, err
	}
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil, ErrWakeLeasesNoEvs
	}
	return client.Repo(vaultId), nil
}

// One device's file of ends with its version, both empty where it has none.
func (self *wakeEndsEvsVault) read(ctx context.Context, sidecarId Id, maxByteCount int) ([]byte, Id, error) {
	repo, err := self.repo()
	if err != nil {
		return nil, Id{}, err
	}
	buffer := &harnessConfigBuffer{maxByteCount: maxByteCount}
	info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: wakeEndsPath(sidecarId), Fresh: true, MaxByteCount: int64(maxByteCount)}, buffer)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, Id{}, nil
	}
	if err != nil {
		return nil, Id{}, err
	}
	return buffer.data, info.SignerSidecarId, nil
}

// Replaces this device's file of ends, keeping no old versions.
func (self *wakeEndsEvsVault) write(ctx context.Context, sidecarId Id, content []byte) error {
	repo, err := self.repo()
	if err != nil {
		return err
	}
	_, err = repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
		Path: wakeEndsPath(sidecarId), Content: bytes.NewReader(content), Options: &EvsWriteOptions{Versioning: EvsVersioningOff},
	}}})
	return err
}

// The vault of this device's member, ErrHarnessConfigNoVault while they have none.
func (self *Sidecar) wakeEndsVaultId() (Id, error) {
	identity, authority := self.currentIdentity(), self.authority()
	if identity == nil || authority == nil {
		return Id{}, ErrSidecarActNoAuthority
	}
	own := authority.Admission(identity.SidecarId)
	if own == nil || own.Row == nil || 0 < len(own.TagIds) {
		return Id{}, ErrHarnessConfigNoVault
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return Id{}, err
	}
	vaultId, ok := NewRecordAuthView(state).Vault(own.MemberId)
	if !ok {
		return Id{}, ErrHarnessConfigNoVault
	}
	return vaultId, nil
}

// What ended on the person's other devices within WakeEndsSettings.Keep, the newest first. A device whose file can't be read
// now is left out, and its error is joined to the answer's.
func (self *Sidecar) WakeEnds(ctx context.Context) ([]*WakeEnd, error) {
	vault := &wakeEndsEvsVault{sidecar: self}
	return readOthersWakeEnds(ctx, vault, DefaultWakeEndsSettings(), self.clock.Now())
}

// What ended on each of the person's other devices. A device whose file can't be read leaves its error beside the rest.
func readOthersWakeEnds(ctx context.Context, vault wakeEndsVault, settings *WakeEndsSettings, now time.Time) ([]*WakeEnd, error) {
	_, others, err := vault.devices()
	if err != nil {
		return nil, err
	}
	ends, errs := []*WakeEnd{}, []error{}
	for _, sidecarId := range others {
		read, err := readWakeEnds(ctx, vault, sidecarId, settings, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ends = append(ends, read...)
	}
	return wakeEndsNewest(ends, settings.MaxCount), errors.Join(errs...)
}

// Writes down what ends on harness until the answer is called.
func (self *Sidecar) watchWakeEnds(harness *Harness, finishes *ProgramFinishNotifier) func() {
	ctx := self.ctx
	if ctx == nil {
		// a Sidecar that nothing opened, as the other components take one
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	writer := newWakeEndsWriter(ctx, &wakeEndsEvsVault{sidecar: self}, self.LocalStore, DefaultWakeEndsSettings(), self.clock, self.log)
	stops := []func(){cancel, writer.watch(harness)}
	if finishes != nil {
		if remove, err := finishes.AddListener(writer.programFinished); remove != nil {
			stops = append(stops, remove)
		} else if err != nil {
			self.log.Infof("[wake]no program's end is written down: %s", err)
		}
	}
	return func() {
		for _, stop := range stops {
			stop()
		}
	}
}

// Whether state is the lease of the devices' ends.
func evsLeasesEnds(state *evsSubscriptionState) bool {
	return slices.Equal(state.paths, []string{wakeEndsDirectory})
}
