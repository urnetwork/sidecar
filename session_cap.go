//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §24.10's caps (CTXH-M11-06; R-CTXH-8, D-CTXH-8, Q-CTXH-13, Q-CTXH-16): context history stops leaving the
// device at NetworkCapFraction of the network's storage and at the member's share of it, while every call is still
// journaled first (IC-19) and mail, repos and the record's other kinds keep writing.
//
//	read      the network's storage limit from GET /sidecar/limits, through quotaLocalLimit, so the caps ship dark while
//	          enforce_sidecar_limits is off as every local pre-check does; the network's stored bytes as api reports them
//	          (compute-plan-ctxh-stored-count, decided: a field on that route), and until a route reports them the
//	          vault's totals as this device's sync lists them, an underestimate (SessionCapState.NetworkUsedEstimated);
//	          the member's history from the same sync, headers and the padded sizes of their bodies
//	share     the compute block's history.member_share (§16.4; CACL-M12-03 reads it), auto until it does: all of it for a
//	          network of one member and 2/n for one of n; a set share within MemberShareMin and MemberShareMax
//	at a cap  the record holds the vault's session bodies back (SidecarRecord.SetBodyHold): every header leaves in
//	          order, so readers see a body withheld, never a gap; the journal keeps a part that would need a blob by
//	          hash and size, the run's gap oversize, but whole, to wait as a body does, while no check has read the
//	          store in use (partCapped); a body waits in the device's spool budget,
//	          SidecarIngestSettings.SpoolByteCount shared with §16.7's spool, and past it the oldest held bodies are
//	          dropped at each check, one that did not read the store or its limit too, each named in bodies_dropped of a
//	          coverage entry the writer files for its run at the drop, gap spool_drop; once a check finds room the hold lifts and each held body leaves, in a push of its own where
//	          no entry waits to carry it
//	warning   at WarningFraction of the network's storage or of the member's share: the largest runs named, and the bytes
//	          the one tap must free to bring history under ExpiryTargetFraction of that cap (SessionStorage's expiry);
//	          none at the storage of a hosted network whose bytes api reports, which counts erased ones too
//
// On Community (D-CTXH-13; owner decision 816) the store is no plan's storage, and the same caps take its size from its
// holder, whatever the tier's limits say; Pro and Team read as above, unchanged:
//
//	size      the holder's storage service's status (§11.13.1's status row, GET /evs/v1/store/status over the store's
//	          own endpoint: the holder's service in process, or its evs/store socket): the store's size its cap where
//	          its person set one, filled by the store's bytes; on an unbounded store its disk, filled by whatever fills
//	          it, the disk's bytes less its free ones (SessionStoreSizeCap, SessionStoreSizeDisk). Neither GET
//	          /sidecar/limits nor any hosted evs or gkm route is read (D-CCTX-3)
//	queue     what this device has not delivered to the holder counts as pushed: every log's journaled entries not yet
//	          acknowledged, by what their files take here, and the evs write queue's bytes (SessionCapSources'
//	          QueuedBytes), so history never queues past a cap while the holder is away
//	away      an offline holder takes the last status of the same store, kept across restarts. History
//	          waits when there is no usable status for that store or the queue size is unknown. A vault sync that
//	          meets the holder away leaves the vault as this device holds it
//	share     the network's one member's share is all of it, whatever the compute block says
//
// Check runs at each CapCheckInterval on a Sidecar, and shortly while none has read the store in use
// (session_component.go), reading the vault as its reader holds it,
// and after a storage view and an expiry, each syncing it first; the storage limit is read again past
// LimitReadInterval, the holder's status at each check. A run made past a cap continues only on its own device until
// its bodies leave, since its newest nodes are withheld (session_continue.go's tip row).
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/sidecar/protocol"
)

// Which cap a warning names.
const (
	SessionCapNetwork = "network"
	SessionCapMember  = "member"
)

// What a Community store's size is (SessionCapState.StoreSize; D-CTXH-13).
const (
	// The holder's cap, which its person set in the storage settings or with ur storage cap.
	SessionStoreSizeCap = "cap"
	// The holder's disk, on an unbounded store.
	SessionStoreSizeDisk = "disk"
)

// StorageServiceUrl and StorageStatusRoute are absent on some builds with session support.
// Both the local and peer transports use this origin. No other origin may receive a request.
const (
	sessionStoreStatusOrigin = "http://evs-store.invalid"
	sessionStoreStatusRoute  = "/evs/v1/store/status"
)

// The session component's store's file that keeps the holder's last status (the file header's away row).
const sessionCapHolderStatusName = "caps-holder-status"

var (
	// A store's status asked of an endpoint that is no Community store's, a hosted one among them: nothing was sent.
	ErrSessionStoreHosted = errors.New("session caps: the store is hosted, its size the network's storage")
	// The holder has not confirmed a complete count. A partial startup tally cannot open history.
	ErrSessionStoreCounting = errors.New("session caps: the holder has not confirmed a complete store byte count")
)

// A Community store's size as its holder's storage service reported it (§11.13.1's status row; D-CTXH-13).
type SessionStoreStatus struct {
	// The holder: its sidecar_id and its config device name, "" where this device has not read it.
	HolderId Id     `json:"holder_id"`
	Holder   string `json:"holder,omitempty"`
	// Identifies the store generation independently of a display name or a reused holder.
	StoreMode          StorageMode `json:"store_mode,omitempty"`
	StoreGenesisSha256 []byte      `json:"store_genesis_sha256,omitempty"`
	// The store's bytes, the holder's cap (0 for none, the store unbounded), and the holder's disk and its free bytes.
	StoreCounted bool  `json:"store_counted,omitempty"`
	StoreBytes   int64 `json:"store_bytes"`
	CapBytes     int64 `json:"cap_bytes"`
	DiskBytes    int64 `json:"disk_bytes"`
	FreeBytes    int64 `json:"free_bytes"`
	// The free space the holder keeps: under it the store refuses payload as at its cap.
	ReserveBytes int64 `json:"reserve_bytes,omitempty"`
	// When this device read it, Unix milliseconds.
	ReadMillis int64 `json:"read_millis"`
	// The originating store selection. A restart rebinds an offline snapshot only after checking its identity.
	selection uint64
	// This device's cumulative committed history at issue, plus charges carried over
	// from the previous process. Neither value changes the holder's own sample.
	committedAt int64
	carried     int64
}

// The compute block's history.member_share (§16.4): auto, or a share an Owner or Admin set.
type SessionMemberShare struct {
	Auto     bool
	Fraction float64
}

// A member's share of the network's storage (Q-CTXH-16): auto is all of it for a network of one member and 2/n for one
// of n; a set share is held within MemberShareMin and MemberShareMax. Nil reads auto.
func SessionMemberShareOf(share *SessionMemberShare, memberCount int, settings *SessionSettings) float64 {
	if share == nil || share.Auto {
		if memberCount <= 2 {
			return 1
		}
		return 2 / float64(memberCount)
	}
	return min(max(share.Fraction, settings.MemberShareMin), settings.MemberShareMax)
}

// What the caps read, each at its check.
type SessionCapSources struct {
	// The network's storage limit in bytes, -1 for none: QuotaLimits' storage through quotaLocalLimit.
	StorageLimit func(ctx context.Context) (int64, error)
	// The network's stored bytes as api last counted them; false while it has no count. An error leaves the last count
	// standing.
	NetworkStored func(ctx context.Context) (int64, bool, error)
	// The network's members, for auto's 2/n.
	MemberCount func() (int, error)
	// The compute block's history.member_share; nil reads auto.
	MemberShare func(ctx context.Context) (*SessionMemberShare, error)
	// On Community, the store in use's holder and its status (the file header's size row): nil, nil on Pro and Team,
	// whose store is hosted and whose caps read the four sources above. Where the status did not read, the holder away
	// or its store unreachable, the error, beside a status naming the holder alone, whose last status the caps take.
	// Nil reads every store hosted.
	StoreStatus func(ctx context.Context) (*SessionStoreStatus, error)
	// On Community, the bytes this device's evs write queue holds for the store (§11.11), counted as pushed; nil for
	// none.
	QueuedBytes func() (int64, error)
	// The device's current selection, read without making a request.
	storeSelection func() (StorageMode, uint64)
}

// The caps as their last check found them: what the storage view's warning shows (§24.10's see row).
type SessionCapState struct {
	// The network's storage, -1 for none, and the network's cap at NetworkCapFraction of it.
	StorageLimit int64 `json:"storage_limit"`
	NetworkCap   int64 `json:"network_cap"`
	// The network's stored bytes, or the vault's totals where no route reports them.
	NetworkUsed          int64 `json:"network_used"`
	NetworkUsedEstimated bool  `json:"network_used_estimated,omitempty"`
	// The member's share, its cap in bytes (-1 for none), and the member's history in the vault.
	MemberShare float64 `json:"member_share"`
	MemberCap   int64   `json:"member_cap"`
	MemberUsed  int64   `json:"member_used"`
	// History stops leaving the device at either.
	AtNetworkCap bool `json:"at_network_cap,omitempty"`
	AtMemberCap  bool `json:"at_member_cap,omitempty"`
	// At WarningFraction of a cap: which, and the bytes the one tap frees to bring history under ExpiryTargetFraction
	// of it; empty and 0 where none warns, and 0 at a cap whose count keeps erased bytes (expiryUsed).
	Warning    string `json:"warning,omitempty"`
	ExpiryNeed int64  `json:"expiry_need,omitempty"`
	// The person's switch that expires the oldest blobs again at each cap.
	AutoExpire bool `json:"auto_expire,omitempty"`
	// Bodies this device holds back, waiting for room, and their bytes.
	HeldBodyCount int   `json:"held_body_count,omitempty"`
	HeldByteCount int64 `json:"held_byte_count,omitempty"`
	CheckedMillis int64 `json:"checked_millis"`
	// On Community (D-CTXH-13): what the store's size is, SessionStoreSizeCap or SessionStoreSizeDisk, "" on Pro and
	// Team, whose StorageLimit is the network's storage; and "" with StorageLimit -1 where the holder reported neither.
	StoreSize string `json:"store_size,omitempty"`
	// The store's holder, by its sidecar_id and config device name; whether its status did not read now, so the caps
	// counted against its last, read at StatusMillis.
	HolderId     *Id    `json:"holder_id,omitempty"`
	Holder       string `json:"holder,omitempty"`
	HolderAway   bool   `json:"holder_away,omitempty"`
	StatusMillis int64  `json:"status_millis,omitempty"`
	// History is held because the current store's usage or this device's queued bytes could not be checked.
	StatusUnavailable bool `json:"status_unavailable,omitempty"`
	// What this device has not delivered to the holder, in NetworkUsed as pushed.
	QueuedByteCount int64 `json:"queued_byte_count,omitempty"`
	selection       uint64
	committedAt     int64
}

// Whether history stops leaving the device.
func (self *SessionCapState) Capped() bool {
	return self != nil && (self.AtNetworkCap || self.AtMemberCap || self.StatusUnavailable)
}

// What SessionCaps runs on.
type SessionCapsArgs struct {
	Record  *SidecarRecord
	Journal *SessionJournal
	Sources *SessionCapSources
	// The spool whose bytes share the budget held bodies wait in; nil counts none.
	Spool *Spool
	// The session component's sealed store, where the holder's last status is kept on Community; nil keeps it in
	// memory.
	Store    SidecarStore
	Settings *SessionSettings
	Ingest   *SidecarIngestSettings
	Clock    Clock
}

// The caps of one network's history. See the file header.
type SessionCaps struct {
	record   *SidecarRecord
	journal  *SessionJournal
	sources  *SessionCapSources
	spool    *Spool
	store    SidecarStore
	settings *SessionSettings
	ingest   *SidecarIngestSettings
	clock    Clock

	// Serialize saved snapshots with committed history. No network or writer calls under this lock.
	holderLock         sync.Mutex
	holderStatus       *SessionStoreStatus
	holderStatusLoaded bool
	// An unresolved expiry of the single saved file, protected by holderLock.
	holderInvalidation *sessionHolderInvalidation

	checkLock sync.Mutex
	stateLock sync.Mutex
	state     *SessionCapState
	vaultId   Id
	capped    bool
	// Identity of the last admitted private holder sample, under stateLock.
	reservedStore *SessionStoreStatus
	// Monotone during this process, under stateLock.
	committed int64
	// the person's switch, as the storage view last set it
	autoExpire bool
	// the storage limit as last read, and when, kept LimitReadInterval
	limit       int64
	limitMillis int64
	// the network's stored bytes as api last reported them, and whether it has
	stored      int64
	storedKnown bool
}

// Caps over args, installed on the record's writer and the journal: their hold and cut read the caps' last check.
func NewSessionCaps(args *SessionCapsArgs) (*SessionCaps, error) {
	if args == nil || args.Record == nil || args.Sources == nil || args.Sources.StorageLimit == nil {
		return nil, errors.New("session caps need the record and the storage limit")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSessionSettings()
	}
	ingest := args.Ingest
	if ingest == nil {
		ingest = defaultSidecarIngestSettings()
	}
	caps := &SessionCaps{record: args.Record, journal: args.Journal, sources: args.Sources, spool: args.Spool, store: args.Store,
		settings: settings, ingest: ingest, clock: clockOrReal(args.Clock)}
	writer := args.Record.writer
	writer.stateLock.Lock()
	writer.historyRoom = caps.recordHistoryRoom
	writer.historyCommit = caps.historyCommitted
	writer.stateLock.Unlock()
	args.Record.SetBodyHold(caps.holds)
	if args.Journal != nil {
		args.Journal.setPartLimit(caps.partCapped)
	}
	return caps, nil
}

// Whether the next history body must wait.
func (self *SessionCaps) Capped() bool {
	room, _ := self.historyAllowance(nil)
	return room == 0
}

// Whether a part goes by hash and size alone, its bytes lost to every reader: past a cap, or past what may wait here.
// While no check has read the store in use, as in the second after a start or with a holder away that this device never
// asked, nobody knows of a cap, so the part waits with the nodes' bodies.
// The cuts of one node are decided together, before the first blob enters the journal.
// Reserve all its admitted parts so a later part cannot spend the same room twice.
func (self *SessionCaps) partCapped(proposed uint64) bool {
	// asked first: a check that ends in between answers with the store's own room
	read := self.read()
	room, _ := self.historyAllowance(nil)
	if room == 0 && !read {
		room = self.waitingAllowance()
	}
	return room >= 0 && uint64(room) <= proposed
}

// What the budget of the bodies that wait has left beside those held and the entries not yet delivered, their bodies
// included; 0 where either count did not read.
func (self *SessionCaps) waitingAllowance() int64 {
	vaultId, err := self.record.SessionReader().VaultId()
	if err != nil {
		return 0
	}
	held, err := self.record.writer.heldBodies(vaultId)
	if err != nil {
		return 0
	}
	queued, err := self.queuedByteCount()
	if err != nil {
		return 0
	}
	room := self.heldBudget() - queued
	for _, body := range held {
		room -= body.byteCount()
	}
	return max(room, 0)
}

// The writer calls after it journals the candidates, before releasing a body in a push. A body is held for one of two
// reasons, and each ends by itself, with a signal to the writer that then sends what waits (recordWriter.bodiesStay):
//
//	not known   which store is in use, as at a start before the tier was read: until the tracker names it
//	            (sidecarSession.storeKnown)
//	no room     a cap is reached, or a Community holder is away or gives no usable status: until a check finds room.
//	            That the store became known ends none of these
func (self *SessionCaps) holds(logId Id) bool {
	room, _ := self.historyAllowance(&logId)
	return room == 0
}

// Only Community plans require the extra size and replay checks. Hosted writers retain the
// ordinary body hold above and their existing treatment of saved plans.
func (self *SessionCaps) recordHistoryRoom(logId Id) int64 {
	room, community := self.historyAllowance(&logId)
	if !community {
		return -1
	}
	return room
}

// Remaining bytes before the stop threshold, -1 where no limit applies, and whether the
// Community checks apply. Unknown selections and store or counter failures hold history.
func (self *SessionCaps) historyAllowance(logId *Id) (int64, bool) {
	self.stateLock.Lock()
	state, vaultId, capped := self.state, self.vaultId, self.capped
	self.stateLock.Unlock()
	active := self.active(state)
	if active && (state == nil || state.StoreSize == "" && !state.StatusUnavailable) {
		if capped && (logId == nil || *logId == vaultId) {
			return 0, false
		}
		return -1, false
	}
	if logId != nil && *logId != vaultId {
		current, err := self.record.SessionReader().VaultId()
		if err == nil && current != *logId {
			return -1, false
		}
		return 0, true
	}
	if !active || capped || state == nil {
		return 0, true
	}
	queued, err := self.queuedByteCount()
	if err != nil || !self.active(state) {
		return 0, true
	}
	// Under a usable, uncapped snapshot subtraction cannot overflow. The journal already
	// includes own entries and their sealed bodies, including those in the pending plan.
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if state != self.state {
		return 0, true
	}
	room := state.NetworkCap - (state.NetworkUsed - state.QueuedByteCount)
	return max(0, max(0, room-queued)-(self.committed-state.committedAt)), true
}

// A check cannot release a body for a replacement store, even if a move later returned to the first one.
func (self *SessionCaps) active(state *SessionCapState) bool {
	if self.sources.storeSelection == nil {
		return state != nil || self.sources.StoreStatus == nil
	}
	mode, selection := self.sources.storeSelection()
	if mode == StorageModeHosted {
		return state == nil || (state.StoreSize == "" && !state.StatusUnavailable)
	}
	return state != nil && selection != 0 && state.selection == selection
}

// Whether history has what it needs of the store in use: a hosted one before any check, any other once a check read it.
// Until then the bodies wait.
func (self *SessionCaps) read() bool {
	self.stateLock.Lock()
	state := self.state
	self.stateLock.Unlock()
	return self.active(state) && (state == nil || !state.StatusUnavailable)
}

// Whether history waits for a check: none has read the store in use, or none has run here and bodies wait that an
// earlier process held back.
func (self *SessionCaps) awaited() bool {
	if !self.read() {
		return true
	}
	if self.State() != nil {
		return false
	}
	held, err := self.record.writer.holdsBodies()
	return err == nil && held
}

// The last check's state, nil before the first.
func (self *SessionCaps) State() *SessionCapState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.state == nil {
		return nil
	}
	return self.state.clone()
}

// Copies the state so its holder id is independent too.
func (self *SessionCapState) clone() *SessionCapState {
	state := *self
	if state.HolderId != nil {
		holderId := *state.HolderId
		state.HolderId = &holderId
	}
	return &state
}

// Publishes the cap and a snapshot of the state for the storage view and writer.
func (self *SessionCaps) publish(vaultId Id, state *SessionCapState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.publishWithLock(vaultId, state)
}

// publish, the caller holding stateLock: the vault checked, whether history is held, and a clone of state, its
// reserved holder sample cleared.
func (self *SessionCaps) publishWithLock(vaultId Id, state *SessionCapState) {
	self.vaultId = vaultId
	self.capped = state.Capped()
	self.reservedStore = nil
	state.AutoExpire = self.autoExpire
	self.state = state.clone()
}

// Sets the person's switch, which the storage view keeps (SessionStorage.SetAutoExpire).
func (self *SessionCaps) setAutoExpire(on bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.autoExpire = on
	if self.state != nil {
		self.state.AutoExpire = on
	}
}

// Borrow the reader's ordered view for local projections. The callback must not retain reader
// data or call back into the reader. Entries would clone every inline body and signed header.
func sessionReadVault(reader *RecordReader, logId Id, visit func([]*RecordReadEntry)) {
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	if log := reader.logs[logId]; log != nil {
		visit(log.shownWithLock())
	}
}

// Take both totals under the same reader lock, without cloning a log of
// signed headers, copy lists and inline bodies. An ordinary reader counts
// exactly the entries it holds, including a partial or still-empty vault.
func sessionVaultTotals(reader *RecordReader, logId Id) (recordSessionTotals, error) {
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	var totals recordSessionTotals
	log := reader.logs[logId]
	if log == nil {
		return totals, nil
	}
	if log.payloadReserved {
		if log.sessionTotalsWithLock == nil {
			return totals, errRecordPayloadMode
		}
		return log.sessionTotalsWithLock(reader, log)
	}
	for _, entry := range log.shownWithLock() {
		totals.add(entry, sessionEntryByteCount(entry))
	}
	return totals, nil
}

// Counts size into the vault's total, and into history's for a session entry or blob.
func (self *recordSessionTotals) add(entry *RecordReadEntry, size int64) {
	self.vault += min(size, math.MaxInt64-self.vault)
	if entry.Kind() == RecordKindSessionEntry || entry.Kind() == RecordKindSessionBlob {
		self.history += min(size, math.MaxInt64-self.history)
	}
}

// Keep any underlying storage path out of the tick's warning.
type sessionCapReadError struct {
	cause error
}

// A fixed message, so no path or backend detail reaches a display.
func (self *sessionCapReadError) Error() string {
	return "session caps could not read the current vault totals"
}

// The read's cause, for errors.Is and errors.As.
func (self *sessionCapReadError) Unwrap() error {
	return self.cause
}

// An entry's bytes in the vault: its signed header, and its body: a body filed apart by the padded size its listing
// states, none while it is withheld or dropped; an inline body by its stored size while held. An erased entry counts
// its header alone.
func sessionEntryByteCount(entry *RecordReadEntry) int64 {
	return sessionStoredByteCount(entry, len(entry.SignedBytes), entry.CommittedBlob)
}

// Detached entries keep the original signed length and the entire
// commitment, including an agent envelope. Neither needs to be opened.
func sessionStoredByteCount(entry *RecordReadEntry, signed int, committed *Blob) int64 {
	size := int64(signed)
	if entry.State.KeyGone() {
		return size
	}
	if entry.BodyApart {
		for _, entryCopy := range entry.Copies {
			if entryCopy.BodyVersion != 0 {
				return size + int64(min(entryCopy.BodyByteCount, uint64(math.MaxInt64-size)))
			}
		}
		return size
	}
	if committed != nil {
		// past ReadBodyByteCount the body stays in its blob
		return size + min(committed.Size(), math.MaxInt64-size)
	}
	return size + min(int64(len(entry.CommittedBody())), math.MaxInt64-size)
}

// Reads the limits and the vault, sets the hold, and drops the oldest held bodies past the spool's budget: see the file
// header. A limit that cannot be read keeps the last check's caps.
func (self *SessionCaps) Check(ctx context.Context) (*SessionCapState, error) {
	return self.check(ctx, true)
}

// The storage limit: as last read where that was within LimitReadInterval, else read now.
func (self *SessionCaps) storageLimit(ctx context.Context) (int64, error) {
	nowMillis := self.clock.Now().UnixMilli()
	limit, at := func() (int64, int64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.limit, self.limitMillis
	}()
	if at != 0 && nowMillis-at < self.settings.LimitReadInterval.Milliseconds() {
		return limit, nil
	}
	limit, err := self.sources.StorageLimit(ctx)
	if err != nil {
		return 0, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.limit, self.limitMillis = limit, nowMillis
	return limit, nil
}

// The network's stored bytes as api last reported them, and false while it has not.
func (self *SessionCaps) networkStored(ctx context.Context) (int64, bool, error) {
	if self.sources.NetworkStored == nil {
		return 0, false, nil
	}
	stored, ok, err := self.sources.NetworkStored(ctx)
	if err != nil && ctx.Err() != nil {
		return 0, false, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err == nil {
		self.stored, self.storedKnown = stored, ok
	}
	return self.stored, self.storedKnown, nil
}

// Check, the vault synced first where sync is set, else read as the reader holds it: the tick's, which leaves the
// record's syncs to their own schedule.
func (self *SessionCaps) check(ctx context.Context, sync bool) (*SessionCapState, error) {
	self.checkLock.Lock()
	defer self.checkLock.Unlock()
	reader := self.record.SessionReader()
	vaultId, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	// Only a private reader can reserve a log, before publication. An
	// explicit check needs ordinary Sync, even when a holder is away.
	source := self.record.reader
	source.stateLock.Lock()
	log := source.logs[vaultId]
	reserved := log != nil && log.payloadReserved
	source.stateLock.Unlock()
	if reserved && sync {
		return nil, errRecordPayloadMode
	}
	// Ordinary checks need the holder status before Sync to recognize
	// an offline holder. A private tick must admit its sample first.
	var community *sessionStoreRead
	if !reserved {
		community, err = self.readStoreStatus(ctx, false)
		if err != nil {
			return nil, err
		}
	}
	if sync && (community == nil || !community.away && community.statusErr == nil) {
		if err := self.record.reader.Sync(ctx, vaultId); err != nil {
			// a holder away leaves the vault as this device holds it, the queue counted against the holder's last status
			offline, away := EvsHolderOfflineOf(err)
			if community == nil {
				return nil, err
			}
			if !away || offline.HolderId != community.status.HolderId {
				community.statusErr = err
			} else {
				community.away = true
			}
		}
	}
	totals, err := sessionVaultTotals(source, vaultId)
	if err != nil {
		return nil, &sessionCapReadError{cause: err}
	}
	if reserved != (totals.publish != nil) {
		return nil, errRecordPayloadMode
	}
	if reserved {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		community, err = self.readStoreStatus(ctx, true)
		if err != nil {
			return nil, err
		}
	}
	history, vault := totals.history, totals.vault
	var state *SessionCapState
	var stateErr error
	if community != nil {
		if reserved && community.statusErr != nil && !errors.Is(community.statusErr, ErrSessionStoreCounting) {
			self.holdReservedStore(community.status)
		}
		state, stateErr = self.communityState(community, history)
		if reserved && community.statusErr == nil && state.AtNetworkCap {
			self.holdReservedStore(community.status)
		}
	} else if state, err = self.hostedState(ctx, history, vault); err != nil {
		last := self.State()
		if ctx.Err() == nil && last.Capped() {
			// the last check's hold stands, so what waits here under it keeps its bound too
			err = errors.Join(err, self.dropOverflow(ctx, vaultId, last))
			self.countHeld(last)
		}
		if state == nil {
			return nil, err
		}
		return last, err
	}
	if !self.active(state) {
		state.StatusUnavailable = true
		stateErr = errors.Join(stateErr, ErrStorageMoveUnnamed)
	}
	if totals.publish == nil {
		self.publish(vaultId, state)
	} else {
		// Revalidate both the vault and the exact admitted generation
		// before replacing the writer hold or opening the overflow list.
		done := ctx.Done()
		id, routeErr := reader.VaultId()
		if routeErr != nil {
			return nil, routeErr
		}
		if id != vaultId || source != self.record.reader {
			return nil, errRecordPayloadMode
		}
		err = totals.publish(func() error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			select {
			case <-done:
				return context.Canceled
			default:
			}
			self.publishWithLock(vaultId, state)
			if community != nil && !self.capped {
				status := community.status
				self.reservedStore = &SessionStoreStatus{HolderId: status.HolderId, StoreMode: status.StoreMode,
					StoreGenesisSha256: bytes.Clone(status.StoreGenesisSha256), selection: status.selection}
			}
			return nil
		})
		if err != nil {
			if err == context.Canceled && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, &sessionCapReadError{cause: err}
		}
	}
	// the hold reads the new state at the writer's next plan
	self.record.SetBodyHold(self.holds)
	// Also where the store did not read: the headers may land all the same, as at a holder that still counts its store, and
	// each leaves a body here, for as long as that lasts.
	err = stateErr
	if dropErr := self.dropOverflow(ctx, vaultId, state); dropErr != nil {
		err = errors.Join(err, dropErr)
	}
	if totals.publish == nil {
		self.publish(vaultId, state)
	} else {
		// Only overflow accounting changed. The generation admitted
		// one cap decision. Do not republish it after external work.
		self.countHeld(state)
	}
	if 0 < state.HeldBodyCount && !state.Capped() {
		// there is room again: what waited goes now, not beside the writer's next entry
		self.record.writer.releaseBodies(vaultId)
	}
	if community != nil && community.keepErr != nil {
		err = errors.Join(err, fmt.Errorf("session caps: the holder's status was not kept: %w", community.keepErr))
	}
	if err != nil {
		return state, err
	}
	return state, nil
}

// The caps of a hosted store, from the four sources api and the config state answer. Where the storage limit does not
// read the last check's state comes with the error, nil before the first.
func (self *SessionCaps) hostedState(ctx context.Context, history int64, vault int64) (*SessionCapState, error) {
	limit, err := self.storageLimit(ctx)
	if err != nil {
		if last := self.State(); last != nil {
			return last, fmt.Errorf("session caps: the storage limit did not read, so the last check stands: %w", err)
		}
		return nil, err
	}
	state := &SessionCapState{NetworkUsed: vault, NetworkUsedEstimated: true, MemberUsed: history,
		CheckedMillis: self.clock.Now().UnixMilli()}
	stored, ok, err := self.networkStored(ctx)
	if err != nil {
		return nil, err
	}
	if ok {
		// api counts in windows, so its count can lack what a device just pushed, and the network holds the vault
		state.NetworkUsed, state.NetworkUsedEstimated = max(stored, vault), false
	}
	memberCount := 1
	if self.sources.MemberCount != nil {
		if memberCount, err = self.sources.MemberCount(); err != nil {
			return nil, err
		}
	}
	var share *SessionMemberShare
	if self.sources.MemberShare != nil {
		if share, err = self.sources.MemberShare(ctx); err != nil {
			return nil, err
		}
	}
	state.MemberShare = SessionMemberShareOf(share, memberCount, self.settings)
	self.setCaps(state, limit)
	return state, nil
}

// Puts what a drop left held into the published state, whose caps stand, and the person's switch into state.
func (self *SessionCaps) countHeld(state *SessionCapState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.state.HeldBodyCount = state.HeldBodyCount
	self.state.HeldByteCount = state.HeldByteCount
	state.AutoExpire = self.autoExpire
}

// Sets state's caps on a store of limit bytes, -1 for none: the network's cap at NetworkCapFraction of it and the
// member's at its share, whether each is reached, and the warning at WarningFraction of either.
func (self *SessionCaps) setCaps(state *SessionCapState, limit int64) {
	state.StorageLimit, state.NetworkCap, state.MemberCap = limit, -1, -1
	if limit < 0 {
		return
	}
	state.NetworkCap = sessionCapBytes(limit, self.settings.NetworkCapFraction)
	state.MemberCap = sessionCapBytes(limit, state.MemberShare)
	state.AtNetworkCap = state.NetworkCap <= state.NetworkUsed
	state.AtMemberCap = state.MemberCap <= state.MemberUsed
	// the warning names the network's storage where both warn, whose expiry frees the member's share too
	warns := []struct {
		name string
		used int64
		base int64
	}{
		{name: SessionCapNetwork, used: state.NetworkUsed, base: limit},
		{name: SessionCapMember, used: state.MemberUsed, base: state.MemberCap},
	}
	for _, warn := range warns {
		if float64(warn.used) < self.settings.WarningFraction*float64(warn.base) {
			continue
		}
		state.Warning = warn.name
		state.ExpiryNeed = max(state.expiryUsed(warn.name)-int64(self.settings.ExpiryTargetFraction*float64(warn.base)), 0)
		break
	}
}

// The bytes an expiry brings under ExpiryTargetFraction of capName. What api reports of a hosted network keeps erased
// bytes until its store compacts, which nothing schedules (owner decision 247), so there an expiry has nothing to free:
// the tap is not offered, and the person's switch takes no blob.
func (self *SessionCapState) expiryUsed(capName string) int64 {
	switch {
	case capName == SessionCapMember:
		return self.MemberUsed
	case self.StoreSize == "" && !self.NetworkUsedEstimated:
		return 0
	default:
		return self.NetworkUsed
	}
}

// Takes a share of the limit, preserving its exact size when the share is all of it.
func sessionCapBytes(limit int64, fraction float64) int64 {
	if fraction == 1 {
		return limit
	}
	return int64(fraction * float64(limit))
}

// A failed generation check must keep the last displayed totals. A
// contradictory holder observation independently stops the old writer
// allowance until another complete cap decision can be admitted.
func (self *SessionCaps) holdReservedStore(current *SessionStoreStatus) {
	if current == nil {
		return
	}
	selected := self.sources.storeSelection
	if selected != nil {
		mode, selection := selected()
		if mode != current.StoreMode || selection == 0 || selection != current.selection {
			return
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	prior := self.reservedStore
	if self.capped || prior == nil || prior.selection != current.selection ||
		prior.HolderId != current.HolderId || prior.StoreMode != current.StoreMode {
		return
	}
	// A first live sample can precede a named Genesis. Only a matching
	// current selection can bridge that gap, never two different digests.
	if !bytes.Equal(prior.StoreGenesisSha256, current.StoreGenesisSha256) &&
		(selected == nil || len(prior.StoreGenesisSha256) != 0 && len(current.StoreGenesisSha256) != 0) {
		return
	}
	self.capped = true
	// A writer already counting its queue must see a different snapshot.
	self.state = self.state.clone()
}

// What the caps read of a Community store at a check: its holder's status, and whether that holder's status did not
// read now, so it is the last one this device kept.
type sessionStoreRead struct {
	status *SessionStoreStatus
	away   bool
	// Why a usable status could not be found for this store.
	statusErr error
	// why a fresh status was not kept in the store, which the check answers beside its state
	keepErr error
}

// The store's status from its holder (the file header's size and away rows), nil on Pro and Team. A status that does
// not read because that holder is offline takes the same store's last. Other failures hold history.
func (self *SessionCaps) readStoreStatus(ctx context.Context, reserved bool) (*sessionStoreRead, error) {
	if self.sources.StoreStatus == nil {
		return nil, nil
	}
	// A commit concurrent with the request is conservatively charged until a later
	// holder sample. Do not lock the writer while waiting for a remote holder.
	before := self.committedBytes()
	status, err := self.sources.StoreStatus(ctx)
	counting := errors.Is(err, ErrSessionStoreCounting) || err == nil && status != nil && status.CapBytes > 0 && !status.StoreCounted
	if reserved && counting {
		// Stop the writer before any potentially blocking file invalidation.
		self.holdReservedStore(status)
	}
	self.holderLock.Lock()
	defer self.holderLock.Unlock()
	if ctxErr := ctx.Err(); ctxErr != nil && !(reserved && counting) {
		return nil, ctxErr
	}
	switch {
	case err == nil && status == nil:
		return nil, nil
	case counting:
		// A holder that just disclosed a cap invalidates even a prior unbounded snapshot.
		// A later disconnect must not restore the obsolete disk allowance.
		if status == nil {
			status = &SessionStoreStatus{}
		}
		invalidateErr := self.invalidateHolderStatusWithLock(status)
		if reserved && ctx.Err() != nil {
			return nil, errors.Join(ctx.Err(), invalidateErr)
		}
		return &sessionStoreRead{status: status, statusErr: errors.Join(ErrSessionStoreCounting, invalidateErr)}, nil
	case err == nil && !status.usable():
		return &sessionStoreRead{status: status, statusErr: ErrEvsReplyInvalid}, nil
	case err == nil:
		kept := *status
		kept.committedAt, kept.carried = before, 0
		kept.StoreGenesisSha256 = bytes.Clone(kept.StoreGenesisSha256)
		// a status the store could not keep still counts now
		return &sessionStoreRead{status: &kept, keepErr: self.saveHolderStatusWithLock(&kept)}, nil
	case status == nil:
		// An unclassified failure does not identify a hosted store and must not release a prior hold.
		return &sessionStoreRead{status: &SessionStoreStatus{}, statusErr: err}, nil
	}
	// A refusal or an invalid reply does not authorize reuse of yesterday's quota.
	offline, away := EvsHolderOfflineOf(err)
	if !away || offline.HolderId != status.HolderId {
		return &sessionStoreRead{status: status, statusErr: err}, nil
	}
	retryErr := self.retryHolderStatusWithLock(status)
	last, lastErr := self.lastHolderStatus(status)
	if last == nil {
		unavailable := fmt.Errorf("session caps: no saved status for the current store: %w", errors.Join(err, lastErr, retryErr))
		return &sessionStoreRead{status: status, away: true, statusErr: unavailable}, nil
	}
	if status.Holder != "" {
		// the holder's name as the store's ref carries it now
		last.Holder = status.Holder
	}
	last.selection = status.selection
	return &sessionStoreRead{status: last, away: true, keepErr: retryErr}, nil
}

// The caps on Community (the file header's size, queue and share rows): the store's size the holder's cap, or on an
// unbounded store its disk; what fills it the store's bytes, or the disk's whatever filled them; this device's queue
// counted as pushed; the network's one member's share all of it.
func (self *SessionCaps) communityState(read *sessionStoreRead, history int64) (*SessionCapState, error) {
	queued, err := self.queuedByteCount()
	stateErr := errors.Join(read.statusErr, err)
	status := read.status
	state := &SessionCapState{
		MemberShare: 1, MemberUsed: history, Holder: status.Holder, HolderAway: read.away, selection: status.selection,
		StatusMillis: status.ReadMillis, StatusUnavailable: stateErr != nil, QueuedByteCount: queued,
		CheckedMillis: self.clock.Now().UnixMilli(),
	}
	if holderId := status.HolderId; holderId != (Id{}) {
		state.HolderId = &holderId
	}
	limit := int64(-1)
	switch {
	case 0 < status.CapBytes:
		state.StoreSize, limit, state.NetworkUsed = SessionStoreSizeCap, status.CapBytes, max(status.StoreBytes, 0)
	case 0 < status.DiskBytes:
		state.StoreSize, limit = SessionStoreSizeDisk, status.DiskBytes
		state.NetworkUsed = status.DiskBytes - min(max(0, status.FreeBytes), status.DiskBytes)
	}
	state.committedAt = self.committedBytes()
	pending := status.unreported(state.committedAt)
	state.NetworkUsed += min(pending, math.MaxInt64-state.NetworkUsed)
	state.NetworkUsed += min(queued, math.MaxInt64-state.NetworkUsed)
	self.setCaps(state, limit)
	return state, stateErr
}

// What this device has not delivered to its store's holder (the file header's queue row): the record's journal, every
// log's entries signed and not yet acknowledged, with the bodies kept in files beside them, by what their files take,
// which is over what they push, and the evs write queue's bytes.
func (self *SessionCaps) queuedByteCount() (int64, error) {
	total := int64(0)
	counter, ok := self.record.writer.store.(sessionJournalCounter)
	if !ok || self.settings.JournalCountBatch <= 0 {
		return 0, errors.New("session caps: bounded journal count unavailable")
	}
	for _, directory := range []string{recordJournalDirectory, recordJournalBodyDirectory} {
		size, err := counter.CountJournalBytes(directory, self.settings.JournalCountBatch)
		if err != nil {
			return 0, err
		}
		if size < 0 {
			return 0, errors.New("session caps: invalid journal byte count")
		}
		total += min(size, math.MaxInt64-total)
	}
	if self.sources.QueuedBytes != nil {
		queued, err := self.sources.QueuedBytes()
		if err != nil {
			return 0, err
		}
		if queued < 0 {
			return 0, errors.New("session caps: invalid write queue byte count")
		}
		total += min(queued, math.MaxInt64-total)
	}
	return total, nil
}

// Capacity must describe an actual store or disk. An empty protobuf also decodes successfully.
func (self *SessionStoreStatus) usable() bool {
	return self.StoreBytes >= 0 && self.CapBytes >= 0 && self.DiskBytes >= 0 &&
		self.FreeBytes >= 0 && self.FreeBytes <= self.DiskBytes && (self.CapBytes > 0 || self.DiskBytes > 0) &&
		(self.CapBytes == 0 || self.StoreCounted)
}

// Reuse requires provenance for the exact generation. First-use stores can still report a live status.
func (self *SessionStoreStatus) identified() bool {
	return self.HolderId != (Id{}) && len(self.StoreGenesisSha256) == sha256.Size &&
		(self.StoreMode == StorageModeIsland || self.StoreMode == StorageModeNetwork)
}

// Whether current is a status of the same store generation: its holder, mode and genesis, never its device name.
func (self *SessionStoreStatus) sameStore(current *SessionStoreStatus) bool {
	return self.HolderId == current.HolderId && self.StoreMode == current.StoreMode &&
		bytes.Equal(self.StoreGenesisSha256, current.StoreGenesisSha256)
}

// A successful push frees journal files, but those bytes now occupy the holder's store.
// Keep that charge until a status requested after the commit supersedes it.
func (self *SessionCaps) committedBytes() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.committed
}

// The history bytes this device committed that the holder's sample does not count yet: those carried over from the
// previous process, and those since the sample was issued, saturating.
func (self *SessionStoreStatus) unreported(committed int64) int64 {
	return self.carried + min(max(0, committed-self.committedAt), math.MaxInt64-self.carried)
}

// Called before local acknowledgement removes the journal files. A snapshot write failure
// cannot undo a remote commit. Invalidate the older on-disk allowance in that case.
func (self *SessionCaps) historyCommitted(count int64) {
	self.holderLock.Lock()
	defer self.holderLock.Unlock()
	self.stateLock.Lock()
	self.committed += min(count, math.MaxInt64-self.committed)
	self.stateLock.Unlock()
	if self.holderStatus != nil {
		if err := self.keepHolderStatus(self.holderStatus); err != nil {
			if self.store != nil {
				err = errors.Join(err, self.store.Remove(sessionCapHolderStatusName))
			}
			self.record.writer.log.Warningf("[session]could not save the committed history count: %s", err)
		}
	}
}

// The holder's last status as the store keeps it.
type sessionHolderStatusDocument struct {
	Version     int                 `json:"version"`
	Status      *SessionStoreStatus `json:"status"`
	Unreported  int64               `json:"unreported,omitempty"`
	Invalidated bool                `json:"invalidated,omitempty"`
}

// A replacement for a failed removal carries no status or charge. Older readers refuse the null status.
func (self *sessionHolderStatusDocument) valid() bool {
	if self.Version != 1 {
		return false
	}
	if self.Invalidated {
		return self.Status == nil && self.Unreported == 0
	}
	return self.Status != nil && self.Unreported >= 0
}

// The same file holds every generation. If invalidations for different stores both fail, a
// rename or unlink may have become visible without a successful directory sync. Only a
// durable mutation can retire the uncertainty about that file.
type sessionHolderInvalidation struct {
	first    SessionStoreStatus
	multiple bool
}

// A later offline check can finish an interrupted invalidation if the local store recovered.
// A newer usable sample takes precedence, even if its first save also failed. Save it with
// its original identity. The caller still checks the current store before using any sample.
func (self *SessionCaps) retryHolderStatusWithLock(current *SessionStoreStatus) error {
	pending := self.holderInvalidation
	if pending == nil || !current.identified() {
		return nil
	}
	live := self.holderStatus
	if !pending.multiple && !pending.first.sameStore(current) && (live == nil || !live.sameStore(current)) {
		return nil
	}
	if live != nil {
		return self.saveHolderStatusWithLock(live)
	}
	return self.expireSavedHolderStatusWithLock(nil)
}

// A committed save retires the expired file. If the save fails or persistence is disabled,
// removal can still succeed. Preserve the usable sample in memory and report both failures.
func (self *SessionCaps) saveHolderStatusWithLock(live *SessionStoreStatus) error {
	err := self.keepHolderStatus(live)
	if self.holderInvalidation == nil || !live.identified() {
		return err
	}
	return errors.Join(err, self.expireSavedHolderStatusWithLock(nil))
}

// Clear the live allowance before expiring the saved one.
func (self *SessionCaps) invalidateHolderStatusWithLock(current *SessionStoreStatus) error {
	self.holderStatus, self.holderStatusLoaded = nil, true
	return self.expireSavedHolderStatusWithLock(current)
}

// Only a newly observed incomplete count can add a source. Retries pass nil and preserve
// the live sample. A restart can still find old bytes until a durable operation succeeds.
func (self *SessionCaps) expireSavedHolderStatusWithLock(incomplete *SessionStoreStatus) error {
	if self.store == nil {
		return nil
	}
	removeErr := self.store.Remove(sessionCapHolderStatusName)
	if removeErr == nil {
		self.holderInvalidation = nil
		return nil
	}
	if incomplete != nil && incomplete.identified() {
		if pending := self.holderInvalidation; pending == nil {
			self.holderInvalidation = &sessionHolderInvalidation{first: SessionStoreStatus{
				HolderId: incomplete.HolderId, StoreMode: incomplete.StoreMode, StoreGenesisSha256: bytes.Clone(incomplete.StoreGenesisSha256),
			}}
		} else if !pending.first.sameStore(incomplete) {
			pending.multiple = true
		}
	}
	if self.settings.HolderStatusByteCount <= 0 {
		return errors.Join(removeErr, errors.New("session caps: cannot replace saved holder status while persistence is disabled"))
	}
	if err := self.writeHolderStatusWithLock(&sessionHolderStatusDocument{Version: 1, Invalidated: true}); err != nil {
		return errors.Join(removeErr, fmt.Errorf("session caps: could not invalidate saved holder status: %w", err))
	}
	return removeErr
}

// Keeps status as its holder's last, in memory and then in the store, answering why the store did not keep it. Called
// under holderLock.
func (self *SessionCaps) keepHolderStatus(status *SessionStoreStatus) error {
	if !status.identified() {
		return nil
	}
	self.holderStatus, self.holderStatusLoaded = status, true
	if self.store == nil || self.settings.HolderStatusByteCount <= 0 {
		return nil
	}
	return self.writeHolderStatusWithLock(&sessionHolderStatusDocument{
		Version: 1, Status: status, Unreported: status.unreported(self.committedBytes()),
	})
}

// Save a bounded snapshot or its invalidation under the same name.
func (self *SessionCaps) writeHolderStatusWithLock(document *sessionHolderStatusDocument) error {
	content, err := json.Marshal(document)
	if err != nil {
		return err
	}
	if int64(len(content)) > self.settings.HolderStatusByteCount {
		return errors.New("session caps: saved holder status exceeds its size limit")
	}
	writer, err := self.store.Create(sessionCapHolderStatusName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	if err := writer.Commit(); err != nil {
		return err
	}
	// Both a committed marker and a committed fresh sample supersede the stale file.
	self.holderInvalidation = nil
	return nil
}

// A copy of the same store's last status. A snapshot of a different store on the same holder cannot be reused.
// Called under holderLock.
func (self *SessionCaps) lastHolderStatus(current *SessionStoreStatus) (*SessionStoreStatus, error) {
	if !current.identified() {
		return nil, nil
	}
	if !self.holderStatusLoaded && self.store != nil && self.settings.HolderStatusByteCount > 0 {
		reader, err := self.store.Open(sessionCapHolderStatusName)
		switch {
		case errors.Is(err, ErrSidecarStoreAbsent):
		case err != nil:
			return nil, err
		default:
			content, more, err := readSidecarApiBody(reader, self.settings.HolderStatusByteCount)
			reader.Close()
			if err != nil {
				return nil, err
			}
			if more {
				return nil, errors.New("session caps: saved holder status exceeds its size limit")
			}
			document := &sessionHolderStatusDocument{}
			if err := json.Unmarshal(content, document); err != nil || !document.valid() {
				return nil, errors.New("session caps: the holder's last status kept in the store does not read")
			}
			self.holderStatus = document.Status
			if self.holderStatus != nil {
				self.holderStatus.carried = document.Unreported
			}
		}
	}
	self.holderStatusLoaded = true
	if self.holderStatus == nil || !self.holderStatus.usable() || !self.holderStatus.sameStore(current) {
		return nil, nil
	}
	status := *self.holderStatus
	return &status, nil
}

// GET /evs/v1/store/status over endpoint (§11.13.1's status row): the store's bytes, cap and disk as its holder's
// storage service reports them, at most settings' ReplyMaxByteCount within its RequestTimeout on clock. A Community
// store's endpoint alone, peer-authenticated, so no token is minted or sent; any other, a hosted one among them,
// answers ErrSessionStoreHosted with nothing sent (D-CCTX-3). A holder away answers as the endpoint's transport does,
// *EvsHolderOfflineError for a network store another device holds. HolderId and Holder are the caller's to set.
// Supply the session store to spill replies larger than the in-memory Blob budget.
func SessionStoreStatusOf(ctx context.Context, endpoint StorageEndpoint, settings *EvsSettings, clock Clock, scratch ...SidecarStore) (*SessionStoreStatus, error) {
	if !endpoint.PeerAuthenticated || endpoint.Transport == nil || endpoint.Url != sessionStoreStatusOrigin ||
		endpoint.Token != nil || endpoint.GrantedToken != nil || endpoint.ForgetToken != nil {
		return nil, ErrSessionStoreHosted
	}
	if settings == nil {
		settings = DefaultEvsSettings()
	}
	clock = clockOrReal(clock)
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := clock.AfterFunc(settings.RequestTimeout, cancel)
	defer stop()
	request, err := http.NewRequestWithContext(callCtx, http.MethodGet, endpoint.Url+sessionStoreStatusRoute, nil)
	if err != nil {
		return nil, fmt.Errorf("session caps: the store's status: a request that does not build: %w", err)
	}
	response, err := endpoint.Transport.RoundTrip(request)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("session caps: the store's status: %w", err)
	}
	if response == nil || response.Body == nil {
		return nil, ErrEvsReplyInvalid
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		// This route sends plain HTTP errors. No push outcome or move claim may come from it.
		return nil, fmt.Errorf("session caps: the store's status: %w", evsErrorOfAnswer(response, nil))
	}
	if settings.ReplyMaxByteCount <= 0 || response.ContentLength > settings.ReplyMaxByteCount {
		return nil, fmt.Errorf("%w: the store's status exceeds its size limit", ErrEvsReplyInvalid)
	}
	var store SidecarStore
	if len(scratch) != 0 {
		store = scratch[0]
	}
	body, err := CopyToBlob(store, NewBlobBudget(settings.DeltaBaseMemoryByteCount), response.Body, settings.ReplyMaxByteCount)
	if err != nil {
		return nil, fmt.Errorf("%w: the store's status: %w", ErrEvsReplyInvalid, err)
	}
	defer body.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	counted := response.Header.Values("X-Urnetwork-Store-Counted")
	status, err := sessionReadStoreStatus(body, len(counted) == 1 && counted[0] == "1")
	if err != nil {
		return nil, err
	}
	status.ReadMillis = clock.Now().UnixMilli()
	return status, nil
}

// Keep the five counters of EvsStoreStatus. The migration list may fill the entire reply.
// Validate its framing one row at a time and keep no migration objects.
func sessionReadStoreStatus(body *Blob, counted bool) (*SessionStoreStatus, error) {
	reader := body.Reader()
	defer reader.Close()
	wire := recordWireReader{source: reader, window: make([]byte, recordWireWindowByteCount)}
	status := &SessionStoreStatus{StoreCounted: counted}
	err := wire.walk(0, body.Size(), true, func(field *recordWireField) error {
		if field.number == 6 && field.wireType == protowire.BytesType {
			return wire.walk(field.value, field.end, true, func(*recordWireField) error { return nil })
		}
		if field.wireType != protowire.VarintType {
			return nil
		}
		count := int64(min(field.varint, uint64(math.MaxInt64)))
		switch field.number {
		case 1:
			status.StoreBytes = count
		case 2:
			status.CapBytes = count
		case 3:
			status.DiskBytes = count
		case 4:
			status.FreeBytes = count
		case 5:
			status.ReserveBytes = count
		}
		return nil
	})
	if err == nil && status.CapBytes > 0 && !status.StoreCounted {
		return nil, ErrSessionStoreCounting
	}
	if err != nil || !status.usable() {
		return nil, fmt.Errorf("%w: the store's status does not describe a usable capacity", ErrEvsReplyInvalid)
	}
	return status, nil
}

// Reads the generation selected by the storage tracker. An unknown tier is never evidence of hosted storage.
func (self *Sidecar) sessionStoreSelection() (StorageMode, uint64) {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	if !tracker.initialized || tracker.provisional {
		return "", 0
	}
	return tracker.inUse.Mode, tracker.selection
}

// SessionCapSources.StoreStatus on a Sidecar: the store in use's holder and its status, read over the store's own
// endpoint, the holder's service in process or its evs/store socket (SessionStoreStatusOf). A hosted store in use
// reads the hosted limits even when a tier change has opened a move that is still pending.
func (self *Sidecar) sessionStoreStatus(ctx context.Context) (*SessionStoreStatus, error) {
	handle := self.CurrentStore()
	ref := handle.Ref()
	if ref.Mode == StorageModeHosted && handle.selection != 0 && self.storageModeKnown() {
		return nil, nil
	}
	named := &SessionStoreStatus{Holder: ref.Name, StoreMode: ref.Mode, StoreGenesisSha256: ref.GenesisSha256,
		selection: handle.selection}
	if ref.HolderId == nil {
		return named, fmt.Errorf("%w: the store's holder is not known", ErrStorageStoreUnreachable)
	}
	named.HolderId = *ref.HolderId
	if err := handle.Err(); err != nil {
		return named, err
	}
	store, err := self.LocalStore().Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		return named, err
	}
	status, err := SessionStoreStatusOf(ctx, handle.Evs(), self.settings.Evs, self.clock, store)
	if current, active := self.storeTracker().activeSelection(handle.selection, false); !active {
		// A delayed result cannot change the cap of a replacement store.
		return &SessionStoreStatus{StoreMode: current.Mode}, ErrStorageMoveUnnamed
	}
	if err != nil {
		return named, err
	}
	status.selection = handle.selection
	status.HolderId, status.Holder = named.HolderId, named.Holder
	status.StoreMode, status.StoreGenesisSha256 = named.StoreMode, named.StoreGenesisSha256
	return status, nil
}

// An absent EVS client cannot confirm that an earlier process left no queued writes.
func (self *Sidecar) sessionQueuedBytes() (int64, error) {
	client := self.EvsClient()
	if client == nil {
		return 0, ErrRecordStreamsUnavailable
	}
	usage, err := client.CacheUsage()
	if err != nil {
		return 0, err
	}
	return usage.QueuedByteCount, nil
}

// The held bodies' budget: the spool's byte count, what §16.7's spool holds now, shared.
func (self *SessionCaps) heldBudget() int64 {
	budget := self.ingest.SpoolByteCount
	if self.spool != nil {
		budget -= self.spool.ByteCount()
	}
	return budget
}

// Drops the oldest bodies the writer holds past the budget, each run's named in bodies_dropped of a coverage entry its
// writer files for the run at the drop, gap spool_drop (§24.10's caps row); counts what is still held into state.
func (self *SessionCaps) dropOverflow(ctx context.Context, vaultId Id, state *SessionCapState) error {
	held, err := self.record.writer.heldBodies(vaultId)
	if err != nil {
		return err
	}
	total := int64(0)
	for _, body := range held {
		// in its document or its own file (owner decision 815)
		total += body.byteCount()
	}
	budget := self.heldBudget()
	dropping := []*recordHeldBody{}
	// held is by counter, oldest first
	for _, body := range held {
		if total <= budget {
			break
		}
		dropping = append(dropping, body)
		total -= body.byteCount()
	}
	state.HeldBodyCount = len(held) - len(dropping)
	state.HeldByteCount = total
	if len(dropping) == 0 {
		return nil
	}
	seqs := []uint64{}
	for _, body := range dropping {
		seqs = append(seqs, body.Seq)
	}
	dropped, err := self.record.DropHeldBodies(vaultId, seqs)
	if err != nil {
		return err
	}
	runSeqs := map[Id][]uint64{}
	runOrder := []Id{}
	for _, body := range dropping {
		if !slices.Contains(dropped, body.Seq) {
			continue
		}
		runId := self.heldRunId(vaultId, body)
		if _, ok := runSeqs[runId]; !ok {
			runOrder = append(runOrder, runId)
		}
		runSeqs[runId] = append(runSeqs[runId], body.Seq)
	}
	errs := []error{}
	for _, runId := range runOrder {
		seqs := runSeqs[runId]
		slices.Sort(seqs)
		gap := RecordCoverageGapSpoolDrop
		if 1 < len(seqs) {
			gap = fmt.Sprintf("%s:%d", RecordCoverageGapSpoolDrop, len(seqs))
		}
		coverage := &protocol.Coverage{RunId: runId.Bytes(), Gaps: []string{gap}, FirstSeq: seqs[0], LastSeq: seqs[len(seqs)-1],
			BodiesDropped: sessionSeqRanges(seqs)}
		run := runId
		if _, err := self.record.Writer().Append(&RecordDraft{Kind: RecordKindCoverage, Source: RecordSourceObserved, RunId: &run, Body: coverage}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// The run a held body's entry is of: as the writer kept it, else as this device's reader holds its header.
func (self *SessionCaps) heldRunId(vaultId Id, body *recordHeldBody) Id {
	if len(body.RunId) == len(Id{}) {
		return recordIdOf(body.RunId)
	}
	// The writer has already dropped this sequence. Attribute it to
	// the first verified header in read order, including a partial
	// sync's headers. The signed IDs survive erasure and retirement.
	// No decision here depends on a payload or archive publication.
	sidecarId := self.record.writer.sidecarId
	reader := self.record.reader
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	log := reader.logs[vaultId]
	if log == nil {
		return Id{}
	}
	compact := 0
	for _, entry := range log.ordered {
		header := entry.Header.Header
		seq := header.GetSeq()
		if notes := log.notes; notes != nil && entry.Header == notes.header {
			seq = notes.seqs[compact]
			compact++
		}
		if recordIdOf(header.GetWriterSidecarId()) == sidecarId && seq == body.Seq {
			return recordIdOf(header.GetRunId())
		}
	}
	return Id{}
}

// seqs, ascending, as bodies_dropped's ranges: each run of consecutive seqs one range.
func sessionSeqRanges(seqs []uint64) []*protocol.SeqRange {
	ranges := []*protocol.SeqRange{}
	for _, seq := range seqs {
		if last := len(ranges) - 1; 0 <= last && ranges[last].GetLast()+1 == seq {
			ranges[last].Last = seq
			continue
		}
		ranges = append(ranges, &protocol.SeqRange{First: seq, Last: seq})
	}
	return ranges
}
