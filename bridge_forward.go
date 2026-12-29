// The Forwarder (BRIDGE-M8-05; DESIGN-DETAILS 4.2.4, 4.2.5, 12.7; owner decision 197; QD-620, QD-621, QD-641): a VPN
// component's forwarding role for one network, which follows the authorization log and compiles its bridge state while
// no sidecar role runs. It is tier 2 of 4.2.1's two tiers. Tier 1, the posture behind ForwarderSink, verifies what it is
// handed and applies every revocation it can check as a denial at once; the Forwarder fetches the log into its sealed
// store, hands each page to the sink, and when a page held anything a denial does not cover runs a transient compile:
// the rows-only ConfigLog as the judge, the config's generations opened by DelegationWrap under the forwarding reader
// key, the head the base names, CompileBridgeState for its sidecar, and the state handed to the sink with the log run
// that vouches for it. It signs no statement and holds no identity key.
//
// One goroutine, run, owns every call into the sink and the store:
//
//	follow    at start, on a hint above the newest stored entry, each FollowInterval, at a witness, and
//	          FollowRetryInterval after one that left entries unread (bridge_forward_follow.go)
//	compile   wanted by the follow, coalesced for CompileDelay, never within CompileMinInterval of the last, one at a
//	          time; a hint during a compile is followed after it and wants at most one more (bridge_forward_compile.go)
//	alarms    the sink's decision names the next time its posture raises an alarm, and the loop reads the decision
//	          then
//	bindings  each held binding again BindingRefreshInterval after api last answered for it, and a peer's at once when
//	          the device role refused what a client it replaced would explain (ReadBindingAgain); a changed one wants a
//	          compile (bridge_forward_compile.go)
//
// Those times are the wall clock's: the next follow FollowInterval after the last, a compile's due time, a binding's
// refresh, and the posture's overdue-alarm points (DESIGN-DETAILS 4.2.5's narrowing_overdue, at 10 min of an entry's
// age and at the repeats), and the loop waits for the earliest on a runtime timer, which stops while the device sleeps,
// so a phone that slept past one would follow, compile or raise the alarm only when the timer's remaining awake time
// ran out (§17.8's after sleep or a clock step, owner decision 789's seam; QD-1422). CheckClock has the loop read the
// clock again at once: it does what has come due and arms its wait anew from now. The VPN component's
// DeviceLocal.CheckClock calls it at each wake and clock change, and on a desktop at the bridges' ClockCheckInterval
// (the sdk's forwarding roles). A revocation needs none: the posture applies what it can check as a denial as each page
// arrives.
//
// Each of those times is dated by a reading of the clock taken before what caused it could be seen, never after: a
// compile a page wants before the sink takes the page, which shows its new pin before ApplyDeltas returns; one a
// fork's end wants before SetFork; a retry, or the compile one more wants, before the compile's outcome is counted
// or handed; the next follow before Status counts the last. Whoever sees the cause may move a test's clock at once,
// and a reading after that move would date the time past it by the move, which a clock moved once to the time it
// expects never reaches (wantCompileAt; QD-1425's race one step earlier).
//
// head_alarm is raised once per condition (§17.8; owner decision 716): each is keyed by what it is about, a generation
// gkm lists off the held chain, a GroupForm, a GenRotate or a DelegationWrap pinned off the judged one, a head served for
// a base that names another, a genesis or a page api serves off the anchored chain, a pin the app's sidecar role
// witnessed, and stands from its first raise until the read that met it finds it gone, so a retry, a later compile or a
// repeated witness that meets it again raises nothing, and one that ended and comes back is raised again. What stands
// is held in memory, as the posture's raises are: a restart raises a standing condition once more at its first meeting.
//
// Between compiles nothing of the network stays in memory but the pin, the timers, the settings, the last compile's
// link targets, the standing head_alarm conditions, the binding cache and the ids of the peers whose binding is missing or
// to be read again: rows, entries, heads and generation keys are records in the store.
//
// A compile runs only when CompileAdmission passes. The estimate of a compile's memory is CompileEstimateRowsFactor
// times the rows' bytes, since a row decodes into a struct and a separate allocation for each id, key and hash it
// holds, CompileEstimateHeadFactor times the head's bytes, the newest base's tail bytes, CompileEstimateStateFactor
// times the last compiled state's size (12.7, stricter than QD-620's rule) and CompileEstimateOverheadByteCount. Past
// CompileMemoryMaxByteCount the compile never runs on this device (compile_over_budget); under it, with the process's
// heap in use the estimate must fit under CompileHeapCeilingByteCount, or the compile is deferred and retried
// (compile_deferred). Either way the last verified state stays in force and nothing goes pending (QD-621). A judge
// that restores at the base before the newest, so it judges back as far as a long-running member does
// (bridge_forward_compile.go), holds both bases' rows, and its estimate counts both; where that one is not admitted and
// the newest base's alone is, the compile restores at the newest base, as a new device does.
//
// Logs and alarms name opaque ids and positions, never a prefix, an address, a name or a key (I-13). On every leg,
// with no connect import: an app's VPN component links this file (DESIGN-DETAILS 4.2.3).
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The Forwarder is closed, or was built over nothing to follow.
var ErrForwarderClosed = errors.New("forwarder closed")

// Zones a role's names cannot answer under (CheckForwarderNameZones): the zones held stand. Its text names none of them,
// since the network's label is in each (I-13).
var ErrForwarderNameZones = errors.New("name zones refused")

// Where a forwarding role runs, which sets its memory bounds (DESIGN-DETAILS 4.2.5's settings).
type ForwarderHostClass string

const (
	// An Apple network extension: the tunnel's 32 MiB soft limit bounds it.
	ForwarderHostApple ForwarderHostClass = "apple"
	// An Android VPN service.
	ForwarderHostAndroid ForwarderHostClass = "android"
	// A desktop service: Windows, Linux, macOS outside an extension.
	ForwarderHostDesktop ForwarderHostClass = "desktop"
)

// The bridge_alarm reasons a forwarding role raises (DESIGN-DETAILS 4.2.5; QD-621).
const (
	// A compile's estimate is past CompileMemoryMaxByteCount: it never runs on this device.
	ForwarderAlarmCompileOverBudget = "compile_over_budget"
	// A compile the heap ceiling has deferred for CompileDeferredAlarmTimeout.
	ForwarderAlarmCompileDeferred = "compile_deferred"
	// A generation a compile wants whose key has not opened, whether or not gkm lists it (QD-1210): no wrap has reached
	// the forwarding reader key yet, gkm lists no such generation to this component, or the config's GroupForms or a
	// listing do not lead to it.
	ForwarderAlarmConfigKeyWaiting = "config_key_waiting"
	// The forwarding client's credential lapsed.
	ForwarderAlarmForwardClientLapsed = "forward_client_lapsed"
	// A narrowing entry the posture cannot check has waited past its timeout (the posture's PostureAlarmCompileOverdue).
	ForwarderAlarmNarrowingOverdue = "narrowing_overdue"
)

// The families of the Forwarder's head_alarm conditions (the file's comment), each a prefix and what names one
// condition after it.
const (
	// + g: a listed GenRotate at generation g off the held chain (bridge_forward_keys.go)
	forwarderConditionGeneration = "generation/"
	// + the hex SHA-256 of the Signed GroupForm: a form the walk to the config's newest group met pinned off the
	// judged chain (bridge_forward_keys.go)
	forwarderConditionForm = "form/"
	// + g + "/" + the hex SHA-256 of the Signed GenRotate or DelegationWrap: a statement of generation g that §10.9's
	// checks found pinned off the judged chain (bridge_forward_keys.go)
	forwarderConditionStatement = "statement/"
	// the head's record name, head/<v>-<sha>, itself: a head the reader was served for a base that names another
	// (bridge_forward_compile.go)
	forwarderConditionHead = forwarderHeadPrefix
	// a genesis api served that is not the anchor's (bridge_forward_follow.go)
	forwarderConditionGenesis = "genesis"
	// + n: a page whose entry at n does not chain onto the one before (bridge_forward_follow.go)
	forwarderConditionPage = "page/"
	// a pin the app's sidecar role witnessed off this chain, or past what api serves (bridge_forward_follow.go)
	forwarderConditionWitnessFork     = "witness/fork"
	forwarderConditionWitnessWithheld = "witness/withheld"
)

// Tunables of a forwarding role.
type ForwarderSettings struct {
	// How long a compile waits for further hints to coalesce: 2 s.
	CompileDelay time.Duration
	// The least time between one compile's start and the next: 10 s.
	CompileMinInterval time.Duration
	// How long a deferred or failed compile waits before it tries again: 30 s, doubling to CompileRetryMaxInterval,
	// 10 min.
	CompileRetryInterval    time.Duration
	CompileRetryMaxInterval time.Duration
	// How long the heap ceiling may defer a compile before compile_deferred is raised: 10 min.
	CompileDeferredAlarmTimeout time.Duration
	// The most a compile's estimated memory may be: 10 MiB in an Apple extension, 16 MiB on Android, 64 MiB on a
	// desktop service. Non-positive refuses every compile.
	CompileMemoryMaxByteCount int64
	// The most the process's heap in use plus a compile's estimate may be: 30 MiB in an Apple extension, under the
	// tunnel's 32 MiB soft limit; 0 for no ceiling.
	CompileHeapCeilingByteCount int64
	// The estimate's terms (the file's comment): 5, 2, 2 and 1 MiB.
	CompileEstimateRowsFactor        int64
	CompileEstimateHeadFactor        int64
	CompileEstimateStateFactor       int64
	CompileEstimateOverheadByteCount int64
	// How many entries a compile applies at a time after its base: 256.
	CompileApplyRunCount int
	// How often the role follows the log with no hint: 1 h.
	FollowInterval time.Duration
	// How many pages one follow reads before it yields to the loop's other work, the rest read FollowRetryInterval on:
	// 64.
	FollowPageMaxCount int
	// How often config_key_waiting is raised while a generation's key is missing: 10 min.
	KeyWaitAlarmInterval time.Duration
	// How many opened heads stay cached on storage: 2.
	HeadCacheCount int
	// Whether a compile returns its memory to the OS when it ends (debug.FreeOSMemory): the mobile classes.
	FreeMemoryAfterCompile bool
	// The longest one follow runs, and the wait after a failed one, doubling to FollowInterval, or after one that left
	// entries unread: 60 s and 10 s.
	FollowTimeout       time.Duration
	FollowRetryInterval time.Duration
	// The longest one read of gkm, of a head or of a binding runs inside a compile: 30 s.
	FetchTimeout time.Duration
	// The most GroupForms of the config repo a compile reads to follow a re-form of its group: 1000, evs's
	// GroupFormMaxCount. A list past it is not followed, and generations stay listed in the group held.
	ConfigFormMaxCount int
	// How long a client id stays among a subject's after it stopped being current, the most kept a subject, and the
	// most bindings fetched after one compile, and at one of the loop's turns between compiles: 7 days (QD-161), 16
	// and 64. A compile that waits for more goes on from where the last one's fetch stopped.
	BindingRetainTimeout time.Duration
	BindingMaxCount      int
	BindingFetchMaxCount int
	// How long after api last answered for a held binding it is read again, and the most peers whose binding waits to be
	// read again because the device role refused a client or a link of its own failed: 6 h and 64, as a daemon's component
	// has them (BridgeComponentSettings). A read api did not answer is tried again as a failed compile is.
	BindingRefreshInterval time.Duration
	RefusedClientMaxCount  int
	// The most zones a role's names answer under, and the most bytes of one: 4, the network's label and its alias with
	// room for the set to grow, and 253, DNS's longest name.
	NameZoneMaxCount     int
	NameZoneMaxByteCount int
	// The judge's, the ledger's, the compile's and gkm's own settings. Nil is each one's defaults. The judge's
	// BridgeBodyJudge is the Forwarder's, over the generations its store holds, whatever this names.
	ConfigLog *ConfigLogSettings
	Ledger    *BridgeLedgerSettings
	Compile   *BridgeCompileSettings
	Gkm       *GkmSettings
	// The key store's (signingKeys): on the mobile classes 64 keys in memory, about 124 KiB of double keys, every one
	// sealed in the store, since its memory is the tunnel's and a compile reads the keys it needs from the store
	// (4.2.4's plan: nothing of the network stays in memory between compiles; QD-641); nil, a desktop service's, is
	// DefaultSidecarSigningKeySettings, 1,024 keys.
	SigningKeys *SidecarSigningKeySettings
}

// The settings for a host class; an unknown class takes the Apple extension's, the tightest.
func DefaultForwarderSettings(hostClass ForwarderHostClass) *ForwarderSettings {
	settings := &ForwarderSettings{
		CompileDelay:                     2 * time.Second,
		CompileMinInterval:               10 * time.Second,
		CompileRetryInterval:             30 * time.Second,
		CompileRetryMaxInterval:          10 * time.Minute,
		CompileDeferredAlarmTimeout:      10 * time.Minute,
		CompileMemoryMaxByteCount:        10 * 1024 * 1024,
		CompileHeapCeilingByteCount:      30 * 1024 * 1024,
		CompileEstimateRowsFactor:        6,
		CompileEstimateHeadFactor:        2,
		CompileEstimateStateFactor:       2,
		CompileEstimateOverheadByteCount: 1024 * 1024,
		CompileApplyRunCount:             256,
		FollowInterval:                   time.Hour,
		FollowPageMaxCount:               64,
		KeyWaitAlarmInterval:             10 * time.Minute,
		HeadCacheCount:                   2,
		FreeMemoryAfterCompile:           true,
		FollowTimeout:                    60 * time.Second,
		FollowRetryInterval:              10 * time.Second,
		FetchTimeout:                     30 * time.Second,
		ConfigFormMaxCount:               1000,
		BindingRetainTimeout:             7 * 24 * time.Hour,
		BindingMaxCount:                  16,
		BindingFetchMaxCount:             64,
		BindingRefreshInterval:           6 * time.Hour,
		RefusedClientMaxCount:            64,
		NameZoneMaxCount:                 4,
		NameZoneMaxByteCount:             253,
	}
	settings.SigningKeys = DefaultSidecarSigningKeySettings()
	settings.SigningKeys.MemoryKeyCount = 64
	switch hostClass {
	case ForwarderHostAndroid:
		settings.CompileMemoryMaxByteCount = 16 * 1024 * 1024
		settings.CompileHeapCeilingByteCount = 0
	case ForwarderHostDesktop:
		settings.CompileMemoryMaxByteCount = 64 * 1024 * 1024
		settings.CompileHeapCeilingByteCount = 0
		settings.FreeMemoryAfterCompile = false
		settings.SigningKeys = nil
	}
	return settings
}

// Refuses settings a forwarding role cannot run by.
func (self *ForwarderSettings) Validate() error {
	switch {
	case self.CompileDelay < 0 || self.CompileMinInterval < 0:
		return fmt.Errorf("%w: a forwarder's compile delay or interval is negative", errInvalidSettings)
	case self.CompileRetryInterval <= 0 || self.CompileRetryMaxInterval < self.CompileRetryInterval:
		return fmt.Errorf("%w: a forwarder's compile retry interval", errInvalidSettings)
	case self.CompileEstimateRowsFactor < 1 || self.CompileEstimateHeadFactor < 1 || self.CompileEstimateStateFactor < 0 || self.CompileEstimateOverheadByteCount < 0:
		return fmt.Errorf("%w: a forwarder's compile estimate", errInvalidSettings)
	case self.CompileHeapCeilingByteCount < 0:
		return fmt.Errorf("%w: a forwarder's heap ceiling is negative", errInvalidSettings)
	case self.CompileApplyRunCount <= 0 || self.FollowPageMaxCount <= 0 || self.HeadCacheCount <= 0 || self.ConfigFormMaxCount <= 0:
		return fmt.Errorf("%w: a forwarder's run, page, cache or form count", errInvalidSettings)
	case self.FollowInterval <= 0 || self.KeyWaitAlarmInterval <= 0 || self.CompileDeferredAlarmTimeout <= 0:
		return fmt.Errorf("%w: a forwarder's follow or alarm interval", errInvalidSettings)
	case self.FollowTimeout <= 0 || self.FollowRetryInterval <= 0 || self.FetchTimeout <= 0:
		return fmt.Errorf("%w: a forwarder's follow or fetch timeout", errInvalidSettings)
	case self.BindingRetainTimeout <= 0 || self.BindingMaxCount <= 0 || self.BindingFetchMaxCount < 0 || self.BindingRefreshInterval <= 0 ||
		self.RefusedClientMaxCount < 0:
		return fmt.Errorf("%w: a forwarder's binding bounds", errInvalidSettings)
	case self.NameZoneMaxCount <= 0 || self.NameZoneMaxByteCount <= 0:
		return fmt.Errorf("%w: a forwarder's name zone bounds", errInvalidSettings)
	case self.SigningKeys != nil && (self.SigningKeys.MemoryKeyCount <= 0 || self.SigningKeys.FetchTimeout <= 0):
		return fmt.Errorf("%w: a forwarder's key store", errInvalidSettings)
	}
	return nil
}

// What a compile would read, in bytes, as the store holds it.
type ForwarderCompileSize struct {
	// The rows-only log's rows at its newest base, and at the base before it where the judge restores there.
	RowsByteCount int64
	// The head the compile reads.
	HeadByteCount int64
	// The entries after the newest base.
	TailByteCount int64
	// The last compiled state, 0 before the first.
	StateByteCount int64
}

// What the admission rule decides for one compile.
type ForwarderCompileAdmission int

const (
	// The compile may run now.
	ForwarderCompileAdmitted ForwarderCompileAdmission = iota + 1
	// The heap ceiling defers it: retried at CompileRetryInterval, compile_deferred after CompileDeferredAlarmTimeout.
	ForwarderCompileDeferred
	// Its estimate is past the cap: it never runs on this device, compile_over_budget.
	ForwarderCompileOverBudget
)

// A compile's estimated memory (the file's comment). A negative size, or a sum past int64, is the largest estimate, so
// a size nothing could hold is refused.
func (self *ForwarderSettings) CompileEstimate(size ForwarderCompileSize) int64 {
	const most = int64(1<<63 - 1)
	estimate := self.CompileEstimateOverheadByteCount
	for _, term := range [][2]int64{
		{self.CompileEstimateRowsFactor, size.RowsByteCount},
		{self.CompileEstimateHeadFactor, size.HeadByteCount},
		{1, size.TailByteCount},
		{self.CompileEstimateStateFactor, size.StateByteCount},
	} {
		factor, byteCount := term[0], term[1]
		if byteCount < 0 || factor < 0 || estimate < 0 {
			return most
		}
		if factor != 0 && (most-estimate)/factor < byteCount {
			return most
		}
		estimate += factor * byteCount
	}
	return estimate
}

// The admission rule for one compile, with the process's heap in use now: over budget past the cap whatever the
// heap, deferred where the heap and the estimate together pass the ceiling, else admitted.
func (self *ForwarderSettings) CompileAdmission(size ForwarderCompileSize, heapInUseByteCount int64) ForwarderCompileAdmission {
	estimate := self.CompileEstimate(size)
	if self.CompileMemoryMaxByteCount < estimate {
		return ForwarderCompileOverBudget
	}
	if 0 < self.CompileHeapCeilingByteCount && (heapInUseByteCount < 0 || self.CompileHeapCeilingByteCount-estimate < heapInUseByteCount) {
		return ForwarderCompileDeferred
	}
	return ForwarderCompileAdmitted
}

// How long a compile waits before its retryCount-th retry, from 0: CompileRetryInterval doubling to
// CompileRetryMaxInterval.
func (self *ForwarderSettings) CompileRetryTimeout(retryCount int) time.Duration {
	timeout := self.CompileRetryInterval
	for range max(retryCount, 0) {
		if self.CompileRetryMaxInterval <= timeout {
			break
		}
		timeout *= 2
	}
	return min(timeout, self.CompileRetryMaxInterval)
}

// What the sink's posture has in force, as its producer reads it.
type BridgeSinkState int

const (
	// No Pending yet: today's behavior.
	BridgeSinkLegacy BridgeSinkState = iota + 1
	// Anchored and denying every private destination and exit, with no verified state, or forked.
	BridgeSinkPending
	// A verified state in force.
	BridgeSinkEnforcing
)

// A narrowing entry the sink's posture could not check and no compile has judged within its timeout (DESIGN-DETAILS
// 4.2.5; QD-621, QD-696): a report, which nothing enforces.
type BridgeSinkOverdue struct {
	// The oldest waiting entry's position, or at an entry's own alarm that entry's.
	N uint64
	// How long it has waited.
	Age time.Duration
	// Whether the Decision call that answered this raised the posture's alarm for it, so its reader raises
	// bridge_alarm narrowing_overdue once.
	Raised bool
}

// What the sink holds, which its producer's catch-up, follows and compiles read.
type BridgeSinkDecision struct {
	State BridgeSinkState
	// The newest verified pin the sink holds: its state's, or past it the newest entry it applied. Nil before one.
	Pin *bridge.AuthPin
	// The pin of the state in force, nil before one.
	StatePin *bridge.AuthPin
	// Whether the sink holds a fork the sidecar role reported.
	Fork bool
	// Whether the sink's last ApplyDeltas took an entry it did not apply as a denial, an opening, a neutral or a
	// waiting one, which only a compile can judge. A sink whose producer judges every entry itself leaves it false.
	CompileWanted bool
	// How many narrowing entries above the state's pin wait for a compile.
	WaitingCount int
	// When the sink's posture next raises an alarm if no state has judged what waits by then, zero for never: its
	// producer reads Decision again at that time.
	NextAlarmAt time.Time
	// Set while a waiting entry is past its timeout.
	Overdue *BridgeSinkOverdue
}

// A run of the authorization log, device.PostureLog's shape at the root, which never links device/ (§4.4).
type BridgeStateLog struct {
	// AuthEntry bytes, verbatim, at consecutive positions, oldest first.
	Entries [][]byte
	// Streams the ProjectionRows a base among Entries names. Nil when no base is among them.
	OpenRows func(rowsSha256 []byte) (io.ReadCloser, error)
}

// What device.Bridge is to the Forwarder, through sdk (DESIGN-DETAILS 4.2.5): the posture's five calls. The Forwarder
// calls it from one goroutine. Decision is where the posture raises a narrowing entry's alarm, so the Forwarder reads
// it at each NextAlarmAt.
type ForwarderSink interface {
	// legacy -> pending, with the anchor a hand-off carried.
	SetPending(pending *bridge.Pending) error
	// A compiled state, with the log run from its newest base through its pin. A state below the one in force is
	// dropped, which is no error.
	SetState(state *bridge.BridgeState, log *BridgeStateLog) error
	// The entries after the sink's pin, which it verifies and applies as denials where it can.
	ApplyDeltas(log *BridgeStateLog) error
	// The app's sidecar role, a full reader, found a base that does not compile from its head, or cleared it.
	SetFork(fork bool) error
	// The app's sidecar role refused the base at from: a state compiled at or past it is dropped, and the role stays
	// pending until SetState brings another.
	DropState(from uint64) error
	Decision() BridgeSinkDecision
	// A sink that also is a BridgeShareResigner signs a share's links again when a compile brings its new signer.
}

// One network's forwarding records, sealed, in the VPN component's own container (DESIGN-DETAILS 4.2.2's store):
// SidecarStore's calls without its directories, so a SidecarStore is one. A name is a relative path with / between
// segments of lowercase letters, digits and dashes, all that the app's store takes, and the Forwarder owns the layout
// under it (bridge_forward_follow.go). Open answers ErrSidecarStoreAbsent,
// bare or wrapped, only when nothing is stored under the name. Safe for concurrent use.
type ForwarderStore interface {
	Open(name string) (io.ReadCloser, error)
	// Starts replacing name; nothing shows until Commit, so a kill leaves the old record or the new one.
	Create(name string) (SidecarStoreWriter, error)
	// Absent is not an error.
	Remove(name string) error
	// Each record whose name starts with prefix, sorted by name.
	List(prefix string) ([]SidecarStoreEntry, error)
}

// A ForwarderStore that makes many records durable at one sync (QD-1837), which the Forwarder writes a head's signing
// keys through: one drive flush a head, not two a key. Optional: the Forwarder writes each record durably at its
// Commit through a store without it.
type ForwarderBatchStore interface {
	ForwarderStore
	// Starts replacing name as Create does, so Commit still swaps the whole record in and a kill leaves the old record
	// or the new one; but the record is durable only once a SyncBatch called after its Commit returns nil, so a power
	// cut before that may lose it or leave it torn.
	CreateBatched(name string) (SidecarStoreWriter, error)
	// Makes every record committed so far durable, those CreateBatched wrote among them, whether this process or an
	// earlier one committed them: one sync of the store (darwin: each file's data handed to the drive by fsync(2) at
	// its Commit, then one F_FULLFSYNC; Linux and Android: one syncfs; Windows: FlushFileBuffers on each file at its
	// Commit).
	SyncBatch() error
}

// A writer that replaces name in store at Commit, durable only at the next forwarderSyncBatch where store batches
// (ForwarderBatchStore), else at its Commit.
func forwarderCreateBatched(store ForwarderStore, name string) (SidecarStoreWriter, error) {
	if batched, ok := store.(ForwarderBatchStore); ok {
		return batched.CreateBatched(name)
	}
	return store.Create(name)
}

// Makes every record committed to store so far durable: its SyncBatch, or nothing for a store whose every Commit is
// durable already.
func forwarderSyncBatch(store ForwarderStore) error {
	if batched, ok := store.(ForwarderBatchStore); ok {
		return batched.SyncBatch()
	}
	return nil
}

// One reader key of the component's: the X-Wing private key a forwarding Delegation's DelegationWraps are sealed to.
type ForwarderReaderKey struct {
	// The forwarding Delegation that names the key's public half.
	DelegationId [sha256.Size]byte
	PrivateKey   hpke.PrivateKey
}

// The component's forwarding key sets as the Forwarder uses them (DESIGN-DETAILS 4.2.2's key store, 4.2.6's slots). The
// private halves stay behind it: nothing here crosses to the sidecar role (KeysStayPut). Safe for concurrent use.
type ForwarderKeys interface {
	// The current slot's forwarding Delegation and the public key it names, a double signing key's 1,984 bytes (§6.9;
	// owner decision 821); false while no key set is current, which signs nothing.
	Delegation() (delegationId [sha256.Size]byte, publicKey []byte, ok bool)
	// The current slot's forwarding key's double signature over bridge.SignedBytes(purpose, signedType, body),
	// bridge.SigningSignatureSize bytes, which the key's holder makes through bridge.SigningKey's Sign.
	Sign(purpose string, signedType bridge.SignedType, body []byte) ([]byte, error)
	// The reader keys handed off so far, the current slot's first and then the next slot's, which a newer Delegation
	// names before it is promoted (4.2.6's C7 to C8). None before the first hand-off.
	ReaderKeys() ([]ForwarderReaderKey, error)
}

// What the Forwarder reads of gkm, with the forwarding client's token: *GkmApi is one.
type ForwarderGkm interface {
	// The Signed GenRotates after a generation, in order.
	Generations(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error)
	// A recipient's deliveries of one generation.
	Wraps(ctx context.Context, repoId Id, groupId Id, generation uint64, query *GkmWrapsQuery) (*protocol.GkmWrapsReply, error)
	// The repo's Signed GroupForms, oldest first (QD-156), which a re-form of the config's group is followed by
	// (bridge_forward_keys.go).
	Forms(ctx context.Context, repoId Id) (*protocol.GkmFormsReply, error)
}

// What a Forwarder is built over.
type ForwarderArgs struct {
	NetworkId Id
	// S: the sidecar whose forwarding role this is, which every state is compiled for.
	SidecarId Id
	// The anchor a hand-off carried (4.2.6's C7): the sink is set pending with it while it is legacy, and a genesis
	// api serves must hash to its genesis_sha256. Required.
	Pending *bridge.Pending
	// The config repo and the group at gkm the hand-off named, which the repo's GroupForms lead on from past a re-form
	// (bridge_forward_keys.go).
	ConfigRepoId  Id
	ConfigGroupId Id
	// GET /network/config/projection with the forwarding client's token. Required.
	Projection ConfigProjectionReader
	// Reads the config head a base names, with the keys RepoKeyAt answers. One that reads anchors
	// (ConfigHeadAnchorReader) reads it at the state at that base, since each compile starts there (QD-814). Nil
	// reads none: since every base names a head, base 1's included, nothing then compiles, and the sink stays as its
	// posture has it.
	Heads ConfigHeadReader
	// Nil opens no generation, so every sealed body stays pending.
	Gkm ForwarderGkm
	// What the sidecar role handed for a Community network (bridge_forward_community.go), whose readers stand as
	// Projection, Heads and Gkm, and whose tier and paired devices go into each compile. Nil is Pro's and Team's: no
	// paired device, and api's tier.
	Community *ForwarderCommunity
	// GET /sidecar/identity/<sidecar_id>'s current binding as api signed it, which the Forwarder verifies under the
	// identity key its judged state admits. Nil fetches none, so every link waits.
	Binding func(ctx context.Context, sidecarId Id) ([]byte, error)
	// Whether the forwarding client's credential has lapsed (4.2.6's lapsed): read when a follow fails, on the loop's
	// goroutine with no lock of the Forwarder's held, so it may call into the sink. A true answer raises
	// forward_client_lapsed, so a host answers true only once its sink holds the lapse's pending, and no status reports
	// a lapse while the posture still serves its state. Nil never.
	ClientLapsed func() bool
	// Hears the status that shows a compile the sink took, after each and once at the start for one in force since
	// before a restart: on the loop's goroutine with no lock of the Forwarder's held, so it may call into the sink and
	// the keys. The sink has its new state before any status shows its compile, so what a host does by a status, a key
	// set's promotion (4.2.6's C8), it does from here and not from its sink. Nil tells no one.
	Compiled func(status ForwarderStatus)
	Store    ForwarderStore
	Keys     ForwarderKeys
	Sink     ForwarderSink
	// The zones the private names answer under and the labels the network's zone publishes (§12.9), as the component kept
	// them from the app's last hand-over, until SetNameZones gives others. Nil answers no name: a forwarding token may not
	// read the network's label, so only the app can tell.
	NameZones *BridgeNameZones
	// The process's heap in use, for the admission rule. Nil reads the runtime's.
	HeapInUse func() int64
	// Raises bridge_alarm and head_alarm. Nil drops them.
	Emit     SidecarEventFunction
	Clock    Clock
	Log      Logger
	Settings *ForwarderSettings
}

// What a status reads of the Forwarder.
type ForwarderStatus struct {
	// The sink's decision as the Forwarder last read it.
	Decision BridgeSinkDecision
	// The newest entry in the store, nil before one.
	Tip *bridge.AuthPin
	// The newest compile the sink took: its pin, its digest, and its sidecar's forwarding Delegation live at that
	// state, which a key set is promoted by (4.2.6's C8). Nil and zero before one.
	CompiledPin         *bridge.AuthPin
	Digest              [sha256.Size]byte
	ForwardDelegationId []byte
	// What the newest compile waited for, and the alarms standing now.
	Waits  []BridgeCompileWait
	Alarms []BridgeAlarm
	// The newest compile's admission, zero before one, and the generations the store holds a key of.
	Admission       ForwarderCompileAdmission
	GenerationCount int
	// Follows and compiles since the Forwarder started: compiles handed to the sink, compiles that failed, and
	// compiles the admission rule refused or deferred.
	FollowCount         uint64
	CompileCount        uint64
	CompileErrorCount   uint64
	CompileRefusedCount uint64
	// The zones its names answer under from the next compile on; they hold the network's label, so no log names them.
	NameZones []string
}

// A hint as the loop reads it: each one moves seq, position is the highest named, and zeroSeq the seq of the last
// that named none.
type forwarderHint struct {
	seq      uint64
	position uint64
	zeroSeq  uint64
}

// How long a generation's key has been missing, and why, as config_key_waiting's detail says it.
type forwarderKeyWait struct {
	since     time.Time
	alarmedAt time.Time
	cause     string
}

// The Forwarder (the file's comment).
type Forwarder struct {
	args     *ForwarderArgs
	settings *ForwarderSettings
	clock    Clock
	log      Logger

	ctx    context.Context
	cancel context.CancelFunc
	// closed when run returns
	done chan struct{}

	// work a caller hands the loop: a witness
	requests chan func()
	// has the loop read the clock again at once (CheckClock), holding one check, so checks that come while one waits
	// are one
	clockCheck chan struct{}
	hint       *MonitorValue[forwarderHint]
	// has the loop compile again for the zones SetNameZones gave, holding one wake
	nameZonesChanged chan struct{}
	records          *forwarderRecords
	// the head the newest compile read, as the Forwarder records it, its keys/<hex hash> files in signingKeys' records
	// rather than in it (compileHead), so a look-up the rows-only log makes by hash (§6.9's keys row; D-TEAM-44) finds
	// in it only a key file a head held past that; run stores it, and a state's look-up reads it from any goroutine
	signingHead atomic.Pointer[ConfigHead]
	// the keys every compile's log keeps and finds by hash (§6.9's keys row; D-TEAM-44), as readers keep the keys they
	// have used: ForwarderSettings.SigningKeys' MemoryKeyCount of them in memory and every one sealed in the store under
	// forwarderSigningKeyPrefix, where a head's keys/ files go as the head is recorded (compileHead), so no compile
	// holds a network's keys in memory with its head; at a miss, signingHead's keys/<hex hash>, then api's GET
	// /sidecar/signing-key where the projection reader answers it (ForwardingClient does, on F's allowlist), so a
	// compile judging from a base past an admission, after a restart or a fold, finds the key its rows name
	signingKeys *SigningKeyStore
	// the api look-up signingKeys asks, which a compile asks once a hash (forwarderKeyFetcher); nil for none
	keyFetcher *forwarderKeyFetcher
	bindings   *BridgeBindingCache
	lateAsks   *GkmLateAsks
	// the signers of the shares the state in force links over (bridge_forward_share.go)
	shares bridgeComponentShares

	stateLock sync.Mutex
	// what run owns, read by Status, LinkTargets and RepoKeyAt under stateLock
	decision    BridgeSinkDecision
	tip         *bridge.AuthPin
	compiled    *forwarderCompiled
	waits       []BridgeCompileWait
	alarms      []BridgeAlarm
	admission   ForwarderCompileAdmission
	generations int
	// the private names' zones the next compile takes, args' until SetNameZones gives others; replaced, never changed
	nameZones      *BridgeNameZones
	followCount    uint64
	compileCount   uint64
	compileErrors  uint64
	compileRefused uint64
	// the peers ReadBindingAgain named that run has not taken yet, oldest first
	refusedPeers []Id

	// owned by run alone
	hintSeen     uint64
	followWanted bool
	// the first of the entries up to the tip that api served while it had not shown its log to be the anchored one, 0
	// for none (noteServedAnchor)
	servedFrom       uint64
	followAt         time.Time
	followRetryCount int
	// the last follow ended while its log's reader still had entries past it
	followMore bool
	// the last follow brought none of the entries its log's reader said it still had
	followStalled bool
	// the witnessed pin the follows have not come to while there is more to read or api is not reached, judged at the end
	// of the next one, nil for none, and whether the follow it was last judged at stalled (judgeWitness)
	witnessPin        *bridge.AuthPin
	witnessStalled    bool
	compileWanted     bool
	compileWantedAt   time.Time
	compileLastAt     time.Time
	compileRetryAt    time.Time
	compileRetryCount int
	// what follows a compile is dated by, its retry or the compile it wants again: a reading of the clock taken before
	// the compile's outcome could first be seen (markCompileOutcome), zero until then
	compileOutcomeAt time.Time
	// when the heap ceiling first deferred the compile now wanted, zero while none is deferred
	deferredSince time.Time
	keyWaits      map[uint64]*forwarderKeyWait
	// the generations the last compile waited for beside its unopened bodies, and whether the head's read lacked a
	// generation's key, which has the next compile list gkm past the generations held
	wantedGenerations []uint64
	headKeysWanted    bool
	// the sink's next alarm time not yet read at
	sinkAlarmAt time.Time
	// whether a compile has loaded the binding cache from the store, and whether one is wanted to load it, since a
	// binding held there is to be read again (readBindingsAgain)
	bindingsLoaded     bool
	bindingsLoadWanted bool
	// when the first held binding is to be read again, zero for none held
	bindingsRefreshAt time.Time
	// the refused peers whose binding waits to be read again, oldest first
	bindingsWanted []Id
	// when the bindings are read again after a read api did not answer, zero for none, and how many such in a row
	bindingsRetryAt    time.Time
	bindingsRetryCount int
	// the peers whose binding the last compile waited for and no read has brought, by sidecar_id
	bindingWaits []forwarderBindingWait
	// the last of the peers a compile's fetch asked for, which the next one's goes on from
	bindingsFetchedId Id
	// the alarms the last compile's state raised, so a repeat is not raised again
	raisedCompileAlarms []BridgeAlarm
	// the head_alarm conditions standing, by their names (the file's comment), each with the kind it was raised as
	headConditions map[string]SidecarHeadAlarm
}

// A Forwarder over args, its goroutine started, following at once. The network, the sidecar, the anchor, the
// projection reader, the store, the keys and the sink are required.
func NewForwarder(ctx context.Context, args *ForwarderArgs) (*Forwarder, error) {
	if args == nil || args.NetworkId == (Id{}) || args.SidecarId == (Id{}) || args.Pending == nil || args.Projection == nil ||
		args.Store == nil || args.Keys == nil || args.Sink == nil {
		return nil, fmt.Errorf("%w: a forwarder needs its network, sidecar, anchor, projection, store, keys and sink", errInvalidSettings)
	}
	if !slices.Equal(args.Pending.GetNetworkId(), args.NetworkId.Bytes()) || len(args.Pending.GetGenesisSha256()) != sha256.Size {
		return nil, fmt.Errorf("%w: a forwarder's anchor names another network or no genesis", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultForwarderSettings(ForwarderHostApple)
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &Forwarder{
		args:       args,
		settings:   settings,
		clock:      clockOrReal(args.Clock),
		log:        loggerOrDefault(args.Log),
		ctx:        cancelCtx,
		cancel:     cancel,
		done:       make(chan struct{}),
		requests:   make(chan func()),
		clockCheck: make(chan struct{}, 1),
		hint:       NewMonitorValue(forwarderHint{}),
		nameZones:  args.NameZones,
		records:    &forwarderRecords{store: args.Store},
		bindings:   NewBridgeBindingCache(settings.BindingRetainTimeout, settings.BindingMaxCount),
		lateAsks:   NewGkmLateAsks(settings.Gkm),
		keyWaits:   map[uint64]*forwarderKeyWait{},

		nameZonesChanged: make(chan struct{}, 1),
		headConditions:   map[string]SidecarHeadAlarm{},
	}
	var api SigningKeyFetcher
	if fetcher, ok := args.Projection.(SigningKeyFetcher); ok {
		self.keyFetcher = &forwarderKeyFetcher{api: fetcher, missed: map[[bridge.SigningKeyHashSize]byte]error{}}
		api = self.keyFetcher
	}
	signingKeys, err := newSigningKeyStore(settings.SigningKeys, &forwarderCommunityPrefixStore{store: args.Store, prefix: forwarderSigningKeyPrefix},
		func() SigningKeyConfigReader {
			if head := self.signingHead.Load(); head != nil {
				return head
			}
			return nil
		}, api)
	if err != nil {
		cancel()
		return nil, err
	}
	self.signingKeys = signingKeys
	self.openShares()
	go self.run()
	return self, nil
}

// api's GET /sidecar/signing-key as a compile asks it (Forwarder.signingKeys): a hash it did not answer, unknown or
// unreachable, is not asked again until the next compile (forget), so a state's many reads of a key api does not hold
// cost one request a compile. Safe for concurrent use.
type forwarderKeyFetcher struct {
	api SigningKeyFetcher

	stateLock sync.Mutex
	missed    map[[bridge.SigningKeyHashSize]byte]error
}

// api's answer for keyHash, or what it answered when this compile last asked and it gave no key.
func (self *forwarderKeyFetcher) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	self.stateLock.Lock()
	err, missed := self.missed[keyHash]
	self.stateLock.Unlock()
	if missed {
		return nil, err
	}
	publicKey, err := self.api.GetSigningKey(ctx, keyHash)
	if err != nil {
		self.stateLock.Lock()
		self.missed[keyHash] = err
		self.stateLock.Unlock()
	}
	return publicKey, err
}

// Asks again, at a compile's start, each hash api did not answer before.
func (self *forwarderKeyFetcher) forget() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.missed)
}

// A team hint: the log holds an entry at position, 0 for one that names none. Never blocks.
func (self *Forwarder) ReceiveHint(position uint64) {
	self.hint.Update(func(hint forwarderHint) forwarderHint {
		hint.seq += 1
		hint.position = max(hint.position, position)
		if position == 0 {
			hint.zeroSeq = hint.seq
		}
		return hint
	})
}

// Has the loop read the clock again at once after a sleep or a clock step (the file's comment): it follows, compiles
// or reads the sink's decision, where the posture raises narrowing_overdue, for each time that has passed, and arms
// its wait again from now. Hands the check to the loop and returns at once, so it never blocks and is safe from any
// goroutine; checks that come while one waits are one, and after Close it does nothing.
func (self *Forwarder) CheckClock() {
	select {
	case self.clockCheck <- struct{}{}:
	default:
	}
}

// Takes the zones the private names answer under and the labels the network's zone publishes, which the app learned
// (§12.9), in place of the ones held, and wants a compile where they differ, whose state answers the new ones and no
// longer those gone. Nil is ignored: what is unknown takes away nothing. So are zones CheckForwarderNameZones refuses,
// which a caller that has to tell checks first. Never blocks, and the caller must not change names after.
func (self *Forwarder) SetNameZones(names *BridgeNameZones) {
	if names == nil {
		return
	}
	if err := CheckForwarderNameZones(names.Zones, self.settings); err != nil {
		self.log.Warningf("[forward]%s the name zones handed over were not taken: %v", self.args.NetworkId, err)
		return
	}
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if names.equal(self.nameZones) {
			return false
		}
		self.nameZones = names
		return true
	}()
	if !changed {
		return
	}
	select {
	case self.nameZonesChanged <- struct{}{}:
	default:
	}
}

// The private names' zones the next compile takes, nil for none known. Not to be changed.
func (self *Forwarder) NameZones() *BridgeNameZones {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.nameZones
}

// Has the binding of a peer read again at once (DESIGN-DETAILS 12.2.4): the device role met what a client the peer has
// replaced would explain, a contract sealed to a client the state binds to no device under a delegation of the peer's, or
// a link of its own to the peer that was refused or got no session. A peer that pairs again takes a new client, and no
// entry of the log says so. The read is verified as every binding is: the same one again, or one that does not verify,
// changes nothing, and nothing is raised, since the device role's status shows what it refused. At most
// RefusedClientMaxCount peers wait: one past it is dropped, and its next refusal names it again. Hands the peer to the
// loop and returns at once, so it never blocks and is safe from any goroutine, a contract's own included; after Close it
// does nothing.
func (self *Forwarder) ReadBindingAgain(sidecarId Id) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if len(self.refusedPeers) < self.settings.RefusedClientMaxCount && !slices.Contains(self.refusedPeers, sidecarId) {
			self.refusedPeers = append(self.refusedPeers, sidecarId)
		}
	}()
	self.CheckClock()
}

// The app's sidecar role, a full reader, witnessed pin, and found a fork or none (DESIGN-DETAILS 4.2.5's Witness): the
// Forwarder follows up to it, raises head_alarm where the pin is off its chain or api serves less, and sets the
// sink's fork, which holds it pending with no compile until a witness with fork false. Returns once the loop has
// applied it, which waits behind a compile in flight.
func (self *Forwarder) Witness(pin *bridge.AuthPin, fork bool) error {
	return self.onRun(func() {
		self.witness(pin, fork)
	})
}

// The app's sidecar role refused the base refused names, which its full reading found false. What this device compiled at
// or past that base is dropped, so the end of the fork brings none of it back: the sink is pending until a compile after
// it. A state compiled before the base stays, held by the fork. The stored log stays too, since each compile judges it
// again. The app tells it again until this answers without an error.
func (self *Forwarder) WitnessRefused(refused *bridge.AuthPin) error {
	var dropErr error
	if err := self.onRun(func() { dropErr = self.dropRefused(refused) }); err != nil {
		return err
	}
	return dropErr
}

// Refuses zones a forwarding role's names cannot answer under: more than NameZoneMaxCount of them, one named twice, or
// one that is not <label>.<root> as the network's label table writes it, lowercase with no trailing dot. None passes:
// the network's label may not be known yet. Nil settings take the Apple extension's.
func CheckForwarderNameZones(zones []string, settings *ForwarderSettings) error {
	if settings == nil {
		settings = DefaultForwarderSettings(ForwarderHostApple)
	}
	if settings.NameZoneMaxCount < len(zones) {
		return fmt.Errorf("%w: %d of them, over the %d a role takes", ErrForwarderNameZones, len(zones), settings.NameZoneMaxCount)
	}
	for i, zone := range zones {
		label, root, _ := strings.Cut(zone, ".")
		if settings.NameZoneMaxByteCount < len(zone) || !isDnsLowerLdhLabel(label) || !isNetworkLabelRoot(root) {
			return fmt.Errorf("%w: one is not a label under a root", ErrForwarderNameZones)
		}
		if slices.Contains(zones[:i], zone) {
			return fmt.Errorf("%w: one is named twice", ErrForwarderNameZones)
		}
	}
	return nil
}

// What the Forwarder holds, for a status.
func (self *Forwarder) Status() ForwarderStatus {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	status := ForwarderStatus{
		Decision:            self.decision,
		Tip:                 self.tip,
		Waits:               slices.Clone(self.waits),
		Alarms:              slices.Clone(self.alarms),
		Admission:           self.admission,
		GenerationCount:     self.generations,
		FollowCount:         self.followCount,
		CompileCount:        self.compileCount,
		CompileErrorCount:   self.compileErrors,
		CompileRefusedCount: self.compileRefused,
	}
	if self.nameZones != nil {
		status.NameZones = slices.Clone(self.nameZones.Zones)
	}
	if self.compiled != nil {
		status.CompiledPin = &bridge.AuthPin{Version: self.compiled.PinVersion, Chain: slices.Clone(self.compiled.PinChain)}
		copy(status.Digest[:], self.compiled.Digest)
		status.ForwardDelegationId = slices.Clone(self.compiled.ForwardDelegationId)
	}
	return status
}

// The sidecars the state in force links to, and false while none the Forwarder compiled is in force: what its
// signer signs for (ForwardingSignerArgs.LinkTargets).
func (self *Forwarder) LinkTargets() ([]Id, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.compiledInForceWithLock() {
		return nil, false
	}
	return slices.Clone(self.compiled.LinkTargets), true
}

// Whether the newest compile the sink took is the state it has in force, as the Forwarder last read its decision.
func (self *Forwarder) compiledInForceWithLock() bool {
	statePin := self.decision.StatePin
	return self.compiled != nil && self.decision.State == BridgeSinkEnforcing && !self.decision.Fork &&
		statePin.GetVersion() == self.compiled.PinVersion && slices.Equal(statePin.GetChain(), self.compiled.PinChain)
}

// Stops the Forwarder and waits for its goroutine. The sink keeps what it has in force.
func (self *Forwarder) Close() {
	self.cancel()
	<-self.done
}

// Runs work on the loop's goroutine and waits for it.
func (self *Forwarder) onRun(work func()) error {
	ran := make(chan struct{})
	select {
	case self.requests <- func() {
		defer close(ran)
		work()
	}:
	case <-self.ctx.Done():
		return ErrForwarderClosed
	}
	select {
	case <-ran:
		return nil
	case <-self.done:
		return ErrForwarderClosed
	}
}

// The loop that owns every call into the sink and the store (the file's comment).
func (self *Forwarder) run() {
	defer close(self.done)
	self.start()
	for {
		hint, hintChanged := self.hint.Get()
		if hint.seq != self.hintSeen {
			if self.hintSeen < hint.zeroSeq || self.tipVersion() < hint.position {
				self.followWanted = true
			}
			self.hintSeen = hint.seq
		}
		self.takeRefusedPeers()
		if self.ctx.Err() != nil {
			return
		}
		now := self.clock.Now()
		if self.followWanted || !self.followAt.After(now) {
			self.followWanted = false
			self.followNow()
			continue
		}
		wake := self.followAt
		if self.compileWanted {
			due := self.compileDueAt()
			if !due.After(now) {
				self.compileNow()
				continue
			}
			wake = earlierTime(wake, due)
		}
		if !self.sinkAlarmAt.IsZero() {
			if !self.sinkAlarmAt.After(now) {
				// where the posture raises its alarm (4.2.5); a time it answers again that has passed is not read at twice
				self.sinkAlarmAt = time.Time{}
				if decision := self.readDecision(); !decision.NextAlarmAt.After(now) {
					self.sinkAlarmAt = time.Time{}
				}
				continue
			}
			wake = earlierTime(wake, self.sinkAlarmAt)
		}
		if due := self.bindingsDueAt(now); !due.IsZero() {
			if !due.After(now) {
				self.readBindingsAgain(now)
				continue
			}
			wake = earlierTime(wake, due)
		}
		// select takes any of its ready cases at random, and every case but the end's goes back to the loop's top,
		// which reads the hint and checks the context before it steps; a request is handed only while the loop lives,
		// since onRun selects on the same end
		select {
		case <-self.ctx.Done():
			return
		case work := <-self.requests:
			work()
		case <-hintChanged:
		case <-self.nameZonesChanged:
			if self.nameZonesUncompiled() {
				self.wantCompileAt(self.clock.Now())
			}
		case <-self.clockCheck:
			// the next turn reads the clock again and arms the wait anew from it
		case <-ClockAfterAt(self.clock, wake):
			// set for wake itself (QD-1425), so a move of the clock between the reading and the wait cannot leave it
			// late
		}
	}
}

// When the wanted compile may start: CompileDelay after it was wanted, CompileMinInterval after the last one started,
// and no sooner than a retry's wait.
func (self *Forwarder) compileDueAt() time.Time {
	due := self.compileWantedAt.Add(self.settings.CompileDelay)
	due = laterTime(due, self.compileLastAt.Add(self.settings.CompileMinInterval))
	return laterTime(due, self.compileRetryAt)
}

// The later of two times.
func laterTime(a time.Time, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// The earlier of two times.
func earlierTime(a time.Time, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// Before the first follow: the sink anchored while it is legacy, and the last compile the store records, which a
// restart signs by once the sink shows its state in force. A compile it wants is wanted from its start, before Status
// shows what the store records.
func (self *Forwarder) start() {
	startedAt := self.clock.Now()
	if decision := self.readDecision(); decision.State == BridgeSinkLegacy {
		testHookBarrier("bridge_forward.pending.before", self.args.NetworkId.String())
		if err := self.args.Sink.SetPending(self.args.Pending); err != nil {
			self.log.Warningf("[forward]%s the device role refused its anchor: %v", self.args.NetworkId, err)
		}
		self.readDecision()
	}
	compiled, err := self.records.compiled()
	if err != nil {
		self.log.Warningf("[forward]%s the last compile's record did not read: %v", self.args.NetworkId, err)
	}
	// A compile over other paired answers than the ones kept is no record of the state in force: a previous build
	// could compile answers nothing had signed, and a kill can fall between a page and its compile.
	if compiled != nil && len(compiled.CommunityPairedDigest) != 0 {
		if digest, err := self.args.Community.pairedDigest(); err != nil || !slices.Equal(compiled.CommunityPairedDigest, digest) {
			compiled = nil
		}
	}
	tip, err := self.records.tip()
	if err != nil {
		self.log.Warningf("[forward]%s the stored log did not read: %v", self.args.NetworkId, err)
	}
	generations, err := self.records.generations()
	if err != nil {
		self.log.Warningf("[forward]%s the stored generations did not list: %v", self.args.NetworkId, err)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.compiled = compiled
		self.tip = tip
		self.generations = len(generations)
	}()
	if self.args.Binding != nil {
		if self.bindingsRefreshAt, err = bridgeBindingStoredRefreshAt(forwarderBindingStore{ForwarderStore: self.args.Store}, self.settings.BindingRefreshInterval); err != nil {
			self.log.Warningf("[forward]%s the binding cache did not read: %v", self.args.NetworkId, err)
		}
	}
	self.followWanted = true
	self.followAt = startedAt.Add(self.settings.FollowInterval)
	decision := self.readDecision()
	switch {
	case decision.State == BridgeSinkEnforcing && !self.compiledInForce():
		// a state in force with no record of its compile, as a kill between the two leaves: compiled again, so the
		// signer has a state to sign by
		self.wantCompileAt(startedAt)
	case decision.State == BridgeSinkEnforcing && decision.StatePin.GetVersion() < decision.Pin.GetVersion():
		// entries the sink took past its state before the restart: whether one wanted a compile went with the
		// process, and the next follow hands the sink nothing it holds, so an opening among them would wait for the
		// next entry that wants one (BRIDGE-M8-07's schedules found a grant waiting so)
		self.wantCompileAt(startedAt)
	case decision.State == BridgeSinkEnforcing && self.nameZonesUncompiled():
		// zones handed while no Forwarder ran, or taken just before a kill: the state in force answers the old ones
		self.wantCompileAt(startedAt)
	case decision.State == BridgeSinkEnforcing && self.args.Binding != nil && compiled.BindingsUnanswered:
		// a binding the state in force lacks, which api had not answered for before the restart: which peers' went with
		// the process, so one compile asks for it, and waits for the next read as any compile does
		self.wantCompileAt(startedAt)
	case decision.State == BridgeSinkEnforcing && self.shareSignersUnread():
		// the shares' signers went with the process
		self.wantCompileAt(startedAt)
	}
	if self.args.Compiled != nil && self.compiledInForce() {
		self.args.Compiled(self.Status())
	}
}

// Whether the newest compile the sink took had other private names' zones than the ones held, or none was taken.
func (self *Forwarder) nameZonesUncompiled() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.compiled == nil || !slices.Equal(self.compiled.NameZonesDigest, self.nameZones.digest())
}

// compiledInForceWithLock, taking the lock.
func (self *Forwarder) compiledInForce() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.compiledInForceWithLock()
}

// The newest stored entry's position, 0 for none.
func (self *Forwarder) tipVersion() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tip.GetVersion()
}

// Reads the sink's decision, keeps it for Status and the signer, and raises what it reports: every read of the
// decision goes through here, since a read is where the posture raises a narrowing entry's alarm. On run's goroutine.
func (self *Forwarder) readDecision() BridgeSinkDecision {
	decision := self.args.Sink.Decision()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.decision = decision
	}()
	self.sinkAlarmAt = decision.NextAlarmAt
	if overdue := decision.Overdue; overdue != nil && overdue.Raised {
		self.emitAlarm(BridgeAlarm{
			Reason: SidecarBridgeAlarm(ForwarderAlarmNarrowingOverdue),
			N:      overdue.N,
			Detail: fmt.Sprintf("a narrowing entry has waited %s for a compile", overdue.Age),
		})
	}
	if decision.Overdue == nil {
		self.clearAlarm(SidecarBridgeAlarm(ForwarderAlarmNarrowingOverdue))
	}
	return decision
}

// Marks a compile wanted from at, coalescing with one already wanted. at is a reading of the clock taken before
// anything that caused the want could be seen: the sink's take of a page, the store's tip, a fork's end. Whoever saw
// it may move a test's clock next, and a reading taken after that move would put the compile CompileDelay past the
// move rather than past the want, a time a clock moved once to the want's due time never reaches (QD-1425's race, one
// step earlier). On run's goroutine.
func (self *Forwarder) wantCompileAt(at time.Time) {
	if !self.compileWanted {
		self.compileWanted = true
		self.compileWantedAt = at
	}
}

// Raises one bridge_alarm, and holds it standing for Status until cleared.
func (self *Forwarder) emitAlarm(alarm BridgeAlarm) {
	self.log.Warningf("[forward]%s %s at %d: %s", self.args.NetworkId, alarm.Reason, alarm.N, alarm.Detail)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.alarms = slices.DeleteFunc(self.alarms, func(standing BridgeAlarm) bool { return standing.Reason == alarm.Reason })
		self.alarms = append(self.alarms, alarm)
	}()
	if self.args.Emit == nil {
		return
	}
	event := SidecarEvent{Kind: SidecarEventBridgeAlarm, BridgeAlarm: alarm.Reason}
	if alarm.SidecarId != (Id{}) {
		sidecarId := alarm.SidecarId
		event.SidecarId = &sidecarId
	}
	self.args.Emit(event)
}

// Raises alarm unless one of its reason stands already.
func (self *Forwarder) raiseAlarm(alarm BridgeAlarm) {
	if !self.alarmStanding(alarm.Reason) {
		self.emitAlarm(alarm)
	}
}

// Whether an alarm of the reason stands.
func (self *Forwarder) alarmStanding(reason SidecarBridgeAlarm) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.alarms, func(standing BridgeAlarm) bool { return standing.Reason == reason })
}

// The condition behind an alarm ended.
func (self *Forwarder) clearAlarm(reason SidecarBridgeAlarm) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.alarms = slices.DeleteFunc(self.alarms, func(standing BridgeAlarm) bool { return standing.Reason == reason })
}

// Raises head_alarm for a condition that does not stand, and holds it standing until endHeadConditions ends it: one met
// again while it stands raises nothing (the file's comment). On run's goroutine.
func (self *Forwarder) raiseHeadAlarm(condition string, kind SidecarHeadAlarm, local *bridge.AuthPin, remote *bridge.AuthPin) {
	if _, standing := self.headConditions[condition]; standing {
		if self.log.V(1).Enabled() {
			self.log.Infof("[forward]%s head_alarm %s stands for %s: not raised again", self.args.NetworkId, kind, condition)
		}
		return
	}
	self.headConditions[condition] = kind
	self.emitHeadAlarm(kind, local, remote)
}

// Ends each standing head_alarm condition of a family, a prefix of their names, that keep does not hold, nil keeping
// none: the read that met it found it gone, so a later meeting raises it again. On run's goroutine.
func (self *Forwarder) endHeadConditions(family string, keep func(condition string) bool) {
	for condition := range self.headConditions {
		if strings.HasPrefix(condition, family) && (keep == nil || !keep(condition)) {
			delete(self.headConditions, condition)
		}
	}
}

// Raises head_alarm with this device's pin and the other, as §6.5 encodes them. Every raise goes through
// raiseHeadAlarm, once per condition.
func (self *Forwarder) emitHeadAlarm(kind SidecarHeadAlarm, local *bridge.AuthPin, remote *bridge.AuthPin) {
	self.log.Errorf("[forward]%s head_alarm %s: this device at %d, the other at %d", self.args.NetworkId, kind, local.GetVersion(), remote.GetVersion())
	if self.args.Emit == nil {
		return
	}
	event := SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: kind}
	event.Evidence[0], _ = forwarderMarshal(local)
	event.Evidence[1], _ = forwarderMarshal(remote)
	self.args.Emit(event)
}

// The process's heap in use: the host's reading, or the runtime's.
func (self *Forwarder) heapInUse() int64 {
	if self.args.HeapInUse != nil {
		return self.args.HeapInUse()
	}
	stats := &runtime.MemStats{}
	runtime.ReadMemStats(stats)
	return int64(min(stats.HeapInuse, uint64(1<<63-1)))
}

// What the Forwarder holds, for a log line: never a prefix, an address, a name or a key.
func (self *Forwarder) String() string {
	status := self.Status()
	return fmt.Sprintf("forwarder{network %s, tip %d, compiled %d, %d compiles}", self.args.NetworkId, status.Tip.GetVersion(), status.CompiledPin.GetVersion(), status.CompileCount)
}
