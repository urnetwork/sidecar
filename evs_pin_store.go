// The client's durable evs state (§11.9, I-16): ref pins and a head reader's per-path read records, in the evs
// component's sealed directory (§5.9's <component>/), so nothing reaches the disk in the clear and a cut or swapped
// file fails rather than reads as absent (SidecarStore's rule).
//
// A pin is (ref, v, C_v), the newest head this device verified, written before any read it backs is shown. It never
// falls and never forks: a raise to a lower version, or to the same version with another chain, is refused, and only
// a verified EvsReseed lowers one, which is kept as a loss (§11.13, §19.10). A pin re-raised past §11.9's catch-up
// budget keeps the time of that re-pin, which VerifiedSince reports (g0-recheck-0-head-reader-read-paths#3). What lies
// at or below a pin is what this device verified when it was new, each statement judged at its own authorization pin
// then; once two bases pass that pin the config no longer retains it, and the reader takes such a statement on its
// signature rather than judge it again (QD-1178; EvsVerifier.VerifyStatement).
//
// A read record is (ref_id, path, entry version, pin at last read), one per path a head reader read, at most
// EvsSettings.HeadReadRecordCount for the network, least recently used out (g0-recheck-0-head-reader-read-paths#1). A
// path whose record was evicted counts as never read, as does one whose record a gap head dropped, its pin passed by
// the re-pin and the path served absent or its removal (QD-1041, QD-1055). Paths are this device's own plaintext,
// held only in the sealed store and never logged (I-13). A record also keeps the path's floor and the ref's current
// epoch at its pin (DESIGN-DETAILS 9.2.2, 9.2.3): a floor only falls, and a record stored without them reads as no
// floor, which only sends less.
//
// A record also keeps the ref version its entry was committed at (QD-816): exact where the read walked the statement
// that wrote it, else evs's word, as what a never-read path holds below a pin is (Q-EVS-6). A verified EvsReseed,
// which lowers the ref's pin to a re-seeded head h, takes the ref's records with it:
//
//	lost      a record whose entry was committed above h is dropped: the incident lost that entry, so the path's
//	          surviving version reads as part of the ref's loss, never as a rollback refused and alarmed
//	kept      any other keeps its entry version, so the path's rollback check stands, with its pin lowered to h, C_h
//	          and h's current epoch where it lay above h
//	before    a record stored before the field holds no commit version: dropped when its pin lies above h, since
//	          which entry it read cannot be told, else kept as it is
//	floors    a kept record's floor above h's current epoch is lowered to it: a floor holds no commit version either,
//	          and a path that stands at h was named there, by the map that cut the ref over to that epoch or by a
//	          push in it
//
// The records are durable before the pin is written, so a kill between the two leaves the pin above h, the next read
// meets h again under the same EvsReseed, and that changes nothing twice. A read whose head the pin fell below while
// it ran raises no record (RaiseReadRecords), and a read in flight loads its records again when the ref's count of
// reseeds moves (reseedCount).
//
// A path's record is newer than another by where its entry committed once both hold that, else by its entry version.
// The two agree for a file, whose versions only rise (§11.7's 5g); a directory's do not, since its deltas merge
// without a path-level CAS, each at the version its writer read plus one (§11.7's directory row), so a delta its
// writer based on an older table commits a lower version after a higher one, while where each committed only rises.
//
// Overlapping reads of one client (the e2e-client-origins bug): a read asks at the pin it holds then (ask), and its
// answer is judged against that, never against a pin another of the client's calls raised since; the pin only rises.
//
//	ask       the ref's pin and count of reseeds when the read asks, which its head is checked against (EvsVerifier)
//	raise     raiseRead judges a head verified from an ask against the pin as it then stands, under writeLock, so
//	          nothing raises between the judgment and the raise: a walk that crosses the pin's version, the asked
//	          pin's or a kept chain's with another chain is a fork; a head below the pin it was asked at, or below
//	          its own walk's start, a regression; a head at or above the pin raises it
//	passed    a head another raise passed while the read was in flight stands as read, the pin unmoved, when the
//	          chain at its version is one this store holds, the pin it was asked at or a kept one
//	stale     else, and after a reseed while it was in flight, it is a stale read: read again, fresh, never a fork
//	kept      while a read of a ref is in flight (beginRead), each raise keeps C at every version its walk verified,
//	          at most EvsSettings.PinChainCount a ref, the oldest out, in memory only and gone once no read of the ref
//	          is in flight. The raises during a read's flight walk every version from its ask to the pin, each
//	          crossing the pin it met, so a head between them is judged unless a gap head re-pinned past the budget,
//	          whose versions are evs's word, or the count ran out: such a head is stale. Only a walk something this
//	          store held placed, or one raised with no pin standing, is kept
//	own       a reader that walks a ref's statements itself, from C_0 or from its own verified state, a copy's, a
//	          mirror's, a mount's or a replay's, asks and raises so too (evs_pin_walk.go). A walk from its own state
//	          above the pin that nothing this store holds places raises as Raise raises one, keeping its own chains
//	          and dropping those kept of the history below, which are not known to be its history
//	page      a page of a history, a walk that stops short of its ref's head, raises the pin to its end where that
//	          stands above it and else raises nothing, keeping its chains only where something places it; below the
//	          pin it was asked at it is no regression, only a head is
//
// Layout: pin-authority holds the sealed random namespace id a client's first open establishes.
// imports/<repo_id> holds the imports of the repo this device settled (evs_imported.go).
// pins/<repo_id> and reads/<repo_id> each hold the repo's records as JSON, and beside each, in a store with a log, the
// changes since (state_document.go), so a raise writes the records it raises and not the rest of the repo's.
//
// Writes are made in order under writeLock and waited for outside it, so the reads waiting at once share one sync
// (DESIGN-COMPUTE §53.2). Memory has a change from its append on, for the next one to build on, and every answer of
// this store waits first for the append of what it names: nothing a caller is told of is less durable than when each
// write was waited for under the lock. A sync that fails takes its changes back, and memory is read from the files
// again.
//
// A read that finds the head where its pin is, and its paths' records as they would be raised, writes nothing: the
// times they were last pinned and used stay in memory until the record next changes or the file is written whole. The
// records are kept in the order of their use, so a read past the bound takes the first ones out and sorts nothing
// (§53.7). Only a start sorts, once. Safe for concurrent use.

package sidecar

import (
	"container/list"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol"
)

// The directories of the pins and the read records.
const (
	evsPinDirectory  = "pins/"
	evsReadDirectory = "reads/"
)

var (
	// A pin raise below the pin held (I-16): a rollback, which only a verified EvsReseed may make.
	ErrEvsPinLower = errors.New("evs: head below the pin")
	// A pin raise at the pin's version with another chain: a fork.
	ErrEvsPinFork = errors.New("evs: head forks from the pin")
)

// One ref's pin.
type EvsPin struct {
	RepoId  Id
	RefId   Id
	Version uint64
	Chain   [sha256.Size]byte
	// The §10 group its repo seals under, which HeadCheck's ref rows carry; zero until a read learns it.
	GroupId Id
	// When it was last raised.
	PinnedAt time.Time
	// The newest re-pin past the catch-up budget: zero when nothing was skipped since the first pin.
	VerifiedSince time.Time
	// The newest verified EvsReseed that lowered it, nil when none did.
	Loss *EvsPinLoss
	// The mode that the statement at it signs, unspecified where none told it, and whether the ref is its repository's main,
	// false where no read has told (evs_signed_mode.go).
	RefMode protocol.EvsRefMode
	IsMain  bool
	// In the store's memory alone: the append it waits for, nil once it is durable, and the newest durable pin before
	// it, nil for none.
	appended *SidecarStoreCommit
	before   *EvsPin
}

// What a verified EvsReseed took from a pin: shown to the person as a loss (§11.13).
type EvsPinLoss struct {
	IncidentId []byte
	// The pin it lowered from.
	FromVersion uint64
	// The head it lowered to, whose history stands; 0 in a loss stored before this was kept.
	ToVersion uint64
	At        time.Time
}

// The file version actually returned, at the ref and policy the reader verified. No file body is retained.
type evsSearchObservation struct {
	RefName   string            `json:"ref_name,omitempty"`
	Version   uint64            `json:"version"`
	Commit    uint64            `json:"commit"`
	Push      Id                `json:"push"`
	Signer    Id                `json:"signer"`
	TimeMs    int64             `json:"time_ms"`
	Head      uint64            `json:"head"`
	Chain     [sha256.Size]byte `json:"chain"`
	AuthChain []byte            `json:"auth_chain"`
	Tainted   bool              `json:"tainted,omitempty"`
	Outside   bool              `json:"outside,omitempty"`
}

// One path's read record.
type EvsReadRecord struct {
	search *evsSearchObservation
	// In the store's memory alone: its place in the order of use, and the append it waits for, nil once it is durable.
	element  *list.Element
	appended *SidecarStoreCommit
	RepoId   Id
	RefId    Id
	// The path as this device names it, raw names joined by /.
	Path string
	// The entry version last read, and the ref version its push committed at, 0 for a record stored before that was
	// kept (QD-816).
	EntryVersion  uint64
	CommitVersion uint64
	// The ref pin the read verified against, and C there, so the next read of the path checks every statement since.
	PinVersion uint64
	PinChain   *[sha256.Size]byte
	UsedAt     time.Time
	// The lowest epoch in which this device holds evidence evs was shown the path's token, 0 none (DESIGN-DETAILS
	// 9.2.3), and the ref's current epoch at PinVersion, whose statements the next read walks from.
	Floor    uint64
	PinEpoch uint64
	// Under a repo's prefix write rules (DESIGN-DETAILS 16.2.5): the newest version of the path this device does not
	// ignore, nil for none held, and the newest version of the path it ignored, 0 for none. A read whose newest
	// version is at or below IgnoredThrough returns Accepted with no walk and no alarm. They say what this reader
	// believes; the fields above say what evs was shown, and move at every verified read, ignored or not. A record
	// stored before these were kept reads as none, which only walks again.
	Accepted       *EvsReadAccepted
	IgnoredThrough uint64
}

// The newest version of a path a reader of a ruled repo does not ignore (DESIGN-DETAILS 16.2.5's Accepted).
type EvsReadAccepted struct {
	// The path's version and the ref version its push committed at; both 0 where Absent.
	Version       uint64
	CommitVersion uint64
	PushId        Id
	// The path is effectively absent: every version evs holds of it is ignored, or its removal is allowed.
	Absent bool
	// The ignored versions over it when it was accepted, which a read from the record reports.
	IgnoredAbove int
}

// A pin's stored form.
type evsPinRecord struct {
	RefId         string `json:"ref_id"`
	Version       uint64 `json:"version"`
	Chain         string `json:"chain"`
	GroupId       string `json:"group_id,omitempty"`
	PinnedAtMs    int64  `json:"pinned_at_ms"`
	VerifiedSince int64  `json:"verified_since_ms,omitempty"`
	LossIncident  string `json:"loss_incident,omitempty"`
	LossFrom      uint64 `json:"loss_from,omitempty"`
	LossTo        uint64 `json:"loss_to,omitempty"`
	LossAtMs      int64  `json:"loss_at_ms,omitempty"`
	RefMode       int32  `json:"ref_mode,omitempty"`
	IsMain        bool   `json:"is_main,omitempty"`
}

// A read record's stored form. A field added later is optional, so a record stored before it opens with its zero.
type evsReadRecordRecord struct {
	Search        *evsSearchObservation `json:"search,omitempty"`
	RefId         string                `json:"ref_id"`
	Path          string                `json:"path"`
	EntryVersion  uint64                `json:"entry_version"`
	CommitVersion uint64                `json:"commit_version,omitempty"`
	PinVersion    uint64                `json:"pin_version"`
	PinChain      string                `json:"pin_chain,omitempty"`
	UsedAtMs      int64                 `json:"used_at_ms"`
	Floor         uint64                `json:"floor,omitempty"`
	PinEpoch      uint64                `json:"pin_epoch,omitempty"`
	// DESIGN-DETAILS 16.2.5's Accepted and IgnoredThrough: accepted is set by any of the first four
	Accepted        bool   `json:"accepted,omitempty"`
	AcceptedVersion uint64 `json:"accepted_version,omitempty"`
	AcceptedCommit  uint64 `json:"accepted_commit,omitempty"`
	AcceptedPushId  string `json:"accepted_push_id,omitempty"`
	AcceptedAbsent  bool   `json:"accepted_absent,omitempty"`
	IgnoredAbove    int    `json:"ignored_above,omitempty"`
	IgnoredThrough  uint64 `json:"ignored_through,omitempty"`
}

// A change of a repo's pins, as their file's changes hold it.
type evsPinsChange struct {
	Set []*evsPinRecord `json:"set"`
}

// A change of a repo's read records, as their file's changes hold it: those set, and those taken out.
type evsReadsChange struct {
	Set    []*evsReadRecordRecord `json:"set,omitempty"`
	Remove []*evsReadRemoval      `json:"remove,omitempty"`
}

// A read record taken out.
type evsReadRemoval struct {
	RefId string `json:"ref_id"`
	Path  string `json:"path"`
}

// One repo's state as memory holds it. A pin or record in it is never changed but for its time, its place and its
// append, so a pointer names what it was.
type evsRepoState struct {
	refIdPins map[Id]*EvsPin
	// the ref whose pin says that it is main, zero for none
	mainRefId Id
	// path key (ref id, path) to record
	reads map[evsReadKey]*EvsReadRecord
	// the two files, under writeLock
	pinsDocument  *storeDocument
	readsDocument *storeDocument
}

// An empty repo's state.
func newEvsRepoState(repoId Id) *evsRepoState {
	return &evsRepoState{
		refIdPins:     map[Id]*EvsPin{},
		reads:         map[evsReadKey]*EvsReadRecord{},
		pinsDocument:  &storeDocument{name: evsPinDirectory + repoId.String(), inMemory: true},
		readsDocument: &storeDocument{name: evsReadDirectory + repoId.String(), inMemory: true},
	}
}

// A read record's key.
type evsReadKey struct {
	refId Id
	path  string
}

// The pins and read records of one network.
type EvsPinStore struct {
	store    SidecarStore
	settings *EvsSettings

	// Once bound, the authority is immutable. HeadCheck never initiates I/O.
	bound atomic.Bool
	*evsPinAuthority
}

// The live pins and read records shared by EVS clients of one sealed directory.
// Each client continues to use its own storage handle and settings.
type evsPinAuthority struct {
	// orders every change, outside stateLock, and is let go before a change's sync. What the files hold is changed in
	// memory under both locks, so a holder of either may read it
	writeLock sync.Mutex

	stateLock sync.Mutex
	loaded    bool
	// what memory was read from: another instance, or a failed sync since, has it read again
	loadedInstance *SidecarInstance
	loadedEpoch    uint64
	repoIdRepos    map[Id]*evsRepoState
	// every repo's read records, the least recently used first
	readOrder *list.List
	// per ref, the verified EvsReseeds this store took since it opened, in memory only: a read in flight that loaded
	// the ref's records loads them again when it moves
	refReseedCounts map[evsRefKey]uint64
	// per ref, the reads in flight and, while any is, the chains raises walked (see the file header's kept row)
	refReadCounts map[evsRefKey]int
	refChains     map[evsRefKey]*evsRefChains
	// per repo, the imports this device settled, and the repos evs answered of, in memory only, that it keeps none to
	// take (evs_imported.go)
	repoIdImports     map[Id][]*EvsImportTaken
	repoIdImportAsked map[Id]bool
	// per repo, in memory only, the last ask that had no answer; and until its import is judged, since when that is signed
	// above this device's log, and how long the asks that ended with their callers stood open in all
	repoIdImportUnanswered map[Id]*evsImportUnanswered
	repoIdImportAhead      map[Id]time.Time
	repoIdImportLeft       map[Id]time.Duration
	// how often a client reached another store: what an ask under way then learns is not noted
	importStoreCount uint64
	// per repo, a channel that holds one while a read settles the repo's import, made on first use
	repoIdImportTurn map[Id]chan struct{}
	// The ERASEs held for an import (evs_erase_kept.go): their files' names per repo, under erasureLock with the files,
	// and each repo's due ones, under stateLock.
	erasureLock        sync.Mutex
	repoIdHeldErasures map[Id]map[string]bool
	repoIdDueErasures  map[Id]*evsDueErasures
}

// C at the versions raises walked while a read of the ref was in flight: by version, and the versions in the order
// they were kept, the oldest out first past EvsSettings.PinChainCount.
type evsRefChains struct {
	versionChains map[uint64][sha256.Size]byte
	order         []uint64
}

// A read's view of a ref's pin as it asked (EvsPinStore.ask): what its answer is judged against.
type evsPinAsk struct {
	// The pin, nil when none was held.
	pin *EvsPin
	// The ref's count of reseeds then.
	reseeds uint64
}

// Where a head verified from an ask stands against the ref's pin (see the file header).
type evsPinStanding int

const (
	// At or above the pin, its walk crossing the pin on the pin's chain: a raise takes it.
	evsPinAbove evsPinStanding = iota
	// Below the pin, on the pinned history: it stands as read and the pin does not move.
	evsPinPassed
	// Below the pin, its place on the pinned history unknown here, or the pin fell under it: read again.
	evsPinStale
)

// A fresh, independent pin store, also used to reopen and check durable state.
func NewEvsPinStore(store SidecarStore, settings *EvsSettings) *EvsPinStore {
	pins := &EvsPinStore{store: store, settings: settings, evsPinAuthority: newEvsPinAuthority()}
	pins.bound.Store(true)
	return pins
}

// One empty set of live pins and in-flight walks.
func newEvsPinAuthority() *evsPinAuthority {
	return &evsPinAuthority{
		repoIdRepos:     map[Id]*evsRepoState{},
		readOrder:       list.New(),
		refReseedCounts: map[evsRefKey]uint64{},
		refReadCounts:   map[evsRefKey]int{},
		refChains:       map[evsRefKey]*evsRefChains{},

		repoIdImports:     map[Id][]*EvsImportTaken{},
		repoIdImportAsked: map[Id]bool{},

		repoIdImportUnanswered: map[Id]*evsImportUnanswered{},
		repoIdImportAhead:      map[Id]time.Time{},
		repoIdImportLeft:       map[Id]time.Duration{},
		repoIdImportTurn:       map[Id]chan struct{}{},

		repoIdHeldErasures: map[Id]map[string]bool{},
		repoIdDueErasures:  map[Id]*evsDueErasures{},
	}
}

var evsClientPinStores = struct {
	sync.Mutex
	byKey map[[sha256.Size]byte]weak.Pointer[evsPinAuthority]
}{byKey: map[[sha256.Size]byte]weak.Pointer[evsPinAuthority]{}}

// Bind on first use, when the sealed store can open. Constructing a client does no I/O.
func sharedEvsClientPinStore(store SidecarStore, settings *EvsSettings) *EvsPinStore {
	return &EvsPinStore{store: store, settings: settings}
}

// A sealed namespace id lets two independent adapter handles see one another's raises.
// Provisioning and registration serialize, so concurrent first opens choose the same id.
func (self *EvsPinStore) bind() error {
	if self.bound.Load() {
		return nil
	}
	evsClientPinStores.Lock()
	defer evsClientPinStores.Unlock()
	if self.bound.Load() {
		return nil
	}
	const name = "pin-authority"
	var key [sha256.Size]byte
	reader, err := self.store.Open(name)
	switch {
	case errors.Is(err, ErrSidecarStoreAbsent):
		if _, err := cryptorand.Read(key[:]); err != nil {
			return err
		}
		if err := self.writeFile(name, key[:]); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		defer reader.Close()
		value, err := io.ReadAll(io.LimitReader(reader, int64(len(key)+1)))
		if err != nil {
			return err
		}
		if len(value) != len(key) {
			return fmt.Errorf("%w: invalid EVS pin namespace", ErrSidecarStoreFailed)
		}
		copy(key[:], value)
	}
	authority := evsClientPinStores.byKey[key].Value()
	if authority == nil {
		authority = newEvsPinAuthority()
		pointer := weak.Make(authority)
		evsClientPinStores.byKey[key] = pointer
		runtime.AddCleanup(authority, func(key [sha256.Size]byte) {
			evsClientPinStores.Lock()
			defer evsClientPinStores.Unlock()
			if evsClientPinStores.byKey[key] == pointer {
				delete(evsClientPinStores.byKey, key)
			}
		}, key)
	}
	self.evsPinAuthority = authority
	self.bound.Store(true)
	return nil
}

// Whether memory is what the store's files hold with every change since; under stateLock.
func (self *EvsPinStore) isLoadedWithLock() bool {
	sealed, ok := self.store.(*sealedStore)
	return self.loaded && (!ok || self.loadedInstance == sealed.instance && self.loadedEpoch == SidecarStoreEpoch(self.store))
}

// Loads every repo's files once, and again after a failed sync took changes back. A file that fails to open is an
// error, never read as empty (D-CORE-15).
func (self *EvsPinStore) load() error {
	if err := self.bind(); err != nil {
		return err
	}
	loaded := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.isLoadedWithLock()
	}
	if loaded() {
		return nil
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	if loaded() {
		return nil
	}
	epoch := SidecarStoreEpoch(self.store)
	repoIdRepos := map[Id]*evsRepoState{}
	for _, directory := range []string{evsPinDirectory, evsReadDirectory} {
		entries, err := self.store.List(directory)
		if err != nil {
			return err
		}
		documentNames := map[string][]string{}
		for _, entry := range entries {
			name, _, _ := strings.Cut(strings.TrimPrefix(entry.Name, directory), ".")
			documentNames[name] = append(documentNames[name], entry.Name)
		}
		for name, names := range documentNames {
			repoId, err := ParseId(name)
			if err != nil {
				continue
			}
			state := repoIdRepos[repoId]
			if state == nil {
				state = newEvsRepoState(repoId)
				repoIdRepos[repoId] = state
			}
			if directory == evsPinDirectory {
				state.pinsDocument, err = openStoreDocument(self.store, directory+name, names, 0, func(content []byte, isChange bool) error {
					return state.readPins(repoId, content, isChange)
				})
			} else {
				state.readsDocument, err = openStoreDocument(self.store, directory+name, names, 0, func(content []byte, isChange bool) error {
					return state.readReads(repoId, content, isChange)
				})
			}
			if err != nil {
				return err
			}
			state.pinsDocument.inMemory, state.readsDocument.inMemory = true, true
		}
	}
	records := []*EvsReadRecord{}
	for _, state := range repoIdRepos {
		for _, record := range state.reads {
			records = append(records, record)
		}
	}
	slices.SortStableFunc(records, func(a *EvsReadRecord, b *EvsReadRecord) int { return a.UsedAt.Compare(b.UsedAt) })
	readOrder := list.New()
	for _, record := range records {
		record.element = readOrder.PushBack(record)
	}
	repoIdImports, err := self.loadImports()
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoIdRepos, self.readOrder, self.repoIdImports = repoIdRepos, readOrder, repoIdImports
	self.loaded, self.loadedEpoch, self.loadedInstance = true, epoch, nil
	if sealed, ok := self.store.(*sealedStore); ok {
		self.loadedInstance = sealed.instance
	}
	// what raises kept may be of a pin that is gone: a read in flight past it reads again
	clear(self.refChains)
	return nil
}

// Takes the pins of a file or of a change to it.
func (self *evsRepoState) readPins(repoId Id, content []byte, isChange bool) error {
	change := &evsPinsChange{}
	var err error
	if isChange {
		err = json.Unmarshal(content, change)
	} else {
		err = json.Unmarshal(content, &change.Set)
	}
	if err != nil {
		return fmt.Errorf("%w: evs pins do not parse", ErrSidecarStoreFailed)
	}
	for _, record := range change.Set {
		pin, err := record.pin(repoId)
		if err != nil {
			return err
		}
		self.refIdPins[pin.RefId] = pin
		if pin.IsMain {
			self.mainRefId = pin.RefId
		}
	}
	return nil
}

// Takes the read records of a file or of a change to it.
func (self *evsRepoState) readReads(repoId Id, content []byte, isChange bool) error {
	change := &evsReadsChange{}
	var err error
	if isChange {
		err = json.Unmarshal(content, change)
	} else {
		err = json.Unmarshal(content, &change.Set)
	}
	if err != nil {
		return fmt.Errorf("%w: evs read records do not parse", ErrSidecarStoreFailed)
	}
	for _, record := range change.Set {
		read, err := record.record(repoId)
		if err != nil {
			return err
		}
		self.reads[evsReadKey{refId: read.RefId, path: read.Path}] = read
	}
	for _, removal := range change.Remove {
		refId, err := ParseId(removal.RefId)
		if err != nil {
			return fmt.Errorf("%w: an evs read record's ref", ErrSidecarStoreFailed)
		}
		delete(self.reads, evsReadKey{refId: refId, path: removal.Path})
	}
	return nil
}

// Reads a whole file of the store.
func (self *EvsPinStore) readFile(name string) ([]byte, error) {
	return readStoreDocumentFile(self.store, name, 0)
}

// Replaces a file durably.
func (self *EvsPinStore) writeFile(name string, data []byte) error {
	writer, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// The read record a stored one gives.
func (self *evsReadRecordRecord) record(repoId Id) (*EvsReadRecord, error) {
	refId, err := ParseId(self.RefId)
	if err != nil {
		return nil, fmt.Errorf("%w: an evs read record's ref", ErrSidecarStoreFailed)
	}
	read := &EvsReadRecord{
		search:        self.Search,
		RepoId:        repoId,
		RefId:         refId,
		Path:          self.Path,
		EntryVersion:  self.EntryVersion,
		CommitVersion: self.CommitVersion,
		PinVersion:    self.PinVersion,
		UsedAt:        time.UnixMilli(self.UsedAtMs),
		Floor:         self.Floor,
		PinEpoch:      self.PinEpoch,
	}
	if self.Accepted {
		accepted := &EvsReadAccepted{
			Version:       self.AcceptedVersion,
			CommitVersion: self.AcceptedCommit,
			Absent:        self.AcceptedAbsent,
			IgnoredAbove:  self.IgnoredAbove,
		}
		if !accepted.Absent {
			if accepted.PushId, err = ParseId(self.AcceptedPushId); err != nil {
				return nil, fmt.Errorf("%w: an evs read record's accepted push", ErrSidecarStoreFailed)
			}
		}
		read.Accepted, read.IgnoredThrough = accepted, self.IgnoredThrough
	}
	if self.PinChain != "" {
		chainBytes, err := hex.DecodeString(self.PinChain)
		if err != nil || len(chainBytes) != sha256.Size {
			return nil, fmt.Errorf("%w: an evs read record's chain", ErrSidecarStoreFailed)
		}
		chain := [sha256.Size]byte(chainBytes)
		read.PinChain = &chain
	}
	return read, nil
}

// The stored form of a read record.
func evsReadRecordRecordOf(record *EvsReadRecord) *evsReadRecordRecord {
	stored := &evsReadRecordRecord{
		Search:        record.search,
		RefId:         record.RefId.String(),
		Path:          record.Path,
		EntryVersion:  record.EntryVersion,
		CommitVersion: record.CommitVersion,
		PinVersion:    record.PinVersion,
		UsedAtMs:      record.UsedAt.UnixMilli(),
		Floor:         record.Floor,
		PinEpoch:      record.PinEpoch,
	}
	if record.PinChain != nil {
		stored.PinChain = hex.EncodeToString(record.PinChain[:])
	}
	if accepted := record.Accepted; accepted != nil {
		stored.Accepted, stored.IgnoredThrough = true, record.IgnoredThrough
		stored.AcceptedVersion, stored.AcceptedCommit = accepted.Version, accepted.CommitVersion
		stored.AcceptedAbsent, stored.IgnoredAbove = accepted.Absent, accepted.IgnoredAbove
		if !accepted.Absent {
			stored.AcceptedPushId = accepted.PushId.String()
		}
	}
	return stored
}

// Whether two records of a path say the same, whenever each was used.
func (self *EvsReadRecord) says(other *EvsReadRecord) bool {
	sameChain := self.PinChain == other.PinChain || self.PinChain != nil && other.PinChain != nil && *self.PinChain == *other.PinChain
	sameAccepted := self.Accepted == other.Accepted || self.Accepted != nil && other.Accepted != nil && *self.Accepted == *other.Accepted
	return sameChain && sameAccepted && self.search == other.search && self.EntryVersion == other.EntryVersion &&
		self.CommitVersion == other.CommitVersion && self.PinVersion == other.PinVersion && self.Floor == other.Floor &&
		self.PinEpoch == other.PinEpoch && self.IgnoredThrough == other.IgnoredThrough
}

// Whether two pins of a ref say the same, whenever each was raised.
func (self *EvsPin) says(other *EvsPin) bool {
	sameLoss := self.Loss == other.Loss || self.Loss != nil && other.Loss != nil && self.Loss.FromVersion == other.Loss.FromVersion &&
		self.Loss.ToVersion == other.Loss.ToVersion && self.Loss.At.Equal(other.Loss.At) && slices.Equal(self.Loss.IncidentId, other.Loss.IncidentId)
	return sameLoss && self.Version == other.Version && self.Chain == other.Chain && self.GroupId == other.GroupId &&
		self.VerifiedSince.Equal(other.VerifiedSince) && self.RefMode == other.RefMode && self.IsMain == other.IsMain
}

// The pin a stored record gives.
func (self *evsPinRecord) pin(repoId Id) (*EvsPin, error) {
	refId, err := ParseId(self.RefId)
	if err != nil {
		return nil, fmt.Errorf("%w: an evs pin's ref", ErrSidecarStoreFailed)
	}
	chainBytes, err := hex.DecodeString(self.Chain)
	if err != nil || len(chainBytes) != sha256.Size {
		return nil, fmt.Errorf("%w: an evs pin's chain", ErrSidecarStoreFailed)
	}
	pin := &EvsPin{
		RepoId:   repoId,
		RefId:    refId,
		Version:  self.Version,
		Chain:    [sha256.Size]byte(chainBytes),
		PinnedAt: time.UnixMilli(self.PinnedAtMs),
		RefMode:  protocol.EvsRefMode(self.RefMode),
		IsMain:   self.IsMain,
	}
	if self.GroupId != "" {
		groupId, err := ParseId(self.GroupId)
		if err != nil {
			return nil, fmt.Errorf("%w: an evs pin's group", ErrSidecarStoreFailed)
		}
		pin.GroupId = groupId
	}
	if self.VerifiedSince != 0 {
		pin.VerifiedSince = time.UnixMilli(self.VerifiedSince)
	}
	if self.LossAtMs != 0 {
		incident, err := hex.DecodeString(self.LossIncident)
		if err != nil {
			return nil, fmt.Errorf("%w: an evs pin's loss", ErrSidecarStoreFailed)
		}
		pin.Loss = &EvsPinLoss{IncidentId: incident, FromVersion: self.LossFrom, ToVersion: self.LossTo, At: time.UnixMilli(self.LossAtMs)}
	}
	return pin, nil
}

// The stored form of a pin.
func evsPinRecordOf(pin *EvsPin) *evsPinRecord {
	record := &evsPinRecord{
		RefId:      pin.RefId.String(),
		Version:    pin.Version,
		Chain:      hex.EncodeToString(pin.Chain[:]),
		PinnedAtMs: pin.PinnedAt.UnixMilli(),
		RefMode:    int32(pin.RefMode),
		IsMain:     pin.IsMain,
	}
	if pin.GroupId != (Id{}) {
		record.GroupId = pin.GroupId.String()
	}
	if !pin.VerifiedSince.IsZero() {
		record.VerifiedSince = pin.VerifiedSince.UnixMilli()
	}
	if pin.Loss != nil {
		record.LossIncident = hex.EncodeToString(pin.Loss.IncidentId)
		record.LossFrom = pin.Loss.FromVersion
		record.LossTo = pin.Loss.ToVersion
		record.LossAtMs = pin.Loss.At.UnixMilli()
	}
	return record
}

// A copy of a pin, for a caller.
func (self *EvsPin) clone() *EvsPin {
	clone := *self
	clone.appended, clone.before = nil, nil
	if self.Loss != nil {
		loss := *self.Loss
		loss.IncidentId = slices.Clone(self.Loss.IncidentId)
		clone.Loss = &loss
	}
	return &clone
}

// The repo's state, created empty; under stateLock.
func (self *EvsPinStore) repoWithLock(repoId Id) *evsRepoState {
	state := self.repoIdRepos[repoId]
	if state == nil {
		state = newEvsRepoState(repoId)
		self.repoIdRepos[repoId] = state
	}
	return state
}

// Runs look on memory under stateLock, and once more should an append it names have failed: look answers what it named,
// and what it learned is durable when this returns nil.
func (self *EvsPinStore) look(look func() []*SidecarStoreCommit) error {
	for {
		if err := self.load(); err != nil {
			return err
		}
		appended := func() []*SidecarStoreCommit {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return look()
		}()
		if waitEvsAppends(appended) == nil {
			return nil
		}
	}
}

// Waits for each append, nil ones passed over.
func waitEvsAppends(appended []*SidecarStoreCommit) error {
	for i, commit := range appended {
		if commit == nil || i != 0 && commit == appended[i-1] {
			continue
		}
		if err := commit.Wait(); err != nil {
			return err
		}
	}
	return nil
}

// The pin of a ref, false when none is held.
func (self *EvsPinStore) Pin(repoId Id, refId Id) (*EvsPin, bool, error) {
	var pin *EvsPin
	err := self.look(func() []*SidecarStoreCommit {
		pin = nil
		state := self.repoIdRepos[repoId]
		if state == nil || state.refIdPins[refId] == nil {
			return nil
		}
		pin = state.refIdPins[refId].clone()
		return []*SidecarStoreCommit{state.refIdPins[refId].appended}
	})
	return pin, pin != nil && err == nil, err
}

// The refs of these repos whose pins say that they are main.
func (self *EvsPinStore) mainRefIds(repoIds []Id) map[Id]Id {
	mainRefIds := map[Id]Id{}
	if err := self.look(func() []*SidecarStoreCommit {
		clear(mainRefIds)
		appended := []*SidecarStoreCommit{}
		for _, repoId := range repoIds {
			if state := self.repoIdRepos[repoId]; state != nil && state.refIdPins[state.mainRefId] != nil {
				mainRefIds[repoId] = state.mainRefId
				appended = append(appended, state.refIdPins[state.mainRefId].appended)
			}
		}
		return appended
	}); err != nil {
		return nil
	}
	return mainRefIds
}

// Every pin of one repo, by ref id; every repo's for the zero id.
func (self *EvsPinStore) Pins(repoId *Id) ([]*EvsPin, error) {
	var pins []*EvsPin
	err := self.look(func() []*SidecarStoreCommit {
		pins = []*EvsPin{}
		appended := []*SidecarStoreCommit{}
		for stateRepoId, state := range self.repoIdRepos {
			if repoId != nil && stateRepoId != *repoId {
				continue
			}
			for _, pin := range state.refIdPins {
				pins = append(pins, pin.clone())
				appended = append(appended, pin.appended)
			}
		}
		return appended
	})
	if err != nil {
		return nil, err
	}
	slices.SortFunc(pins, func(a *EvsPin, b *EvsPin) int {
		if c := a.RepoId.Cmp(b.RepoId); c != 0 {
			return c
		}
		return a.RefId.Cmp(b.RefId)
	})
	return pins, nil
}

// Raises a ref's pin to pin, durably, before the caller shows anything it backs. Refuses a lower version
// (ErrEvsPinLower) and the same version with another chain (ErrEvsPinFork); the same pin again changes nothing but
// its time, its group and a gap mark the raise carries.
func (self *EvsPinStore) Raise(pin *EvsPin) error {
	return self.change(func(change *evsPinChange) error {
		if held := change.pin(pin.RepoId, pin.RefId); held != nil {
			if pin.Version < held.Version {
				return ErrEvsPinLower
			}
			if pin.Version == held.Version && pin.Chain != held.Chain {
				return ErrEvsPinFork
			}
		}
		change.raisePin(pin)
		return nil
	})
}

// The ref's pin and count of reseeds as a read asks at them (see the file header's ask row).
func (self *EvsPinStore) ask(repoId Id, refId Id) (*evsPinAsk, error) {
	var ask *evsPinAsk
	err := self.look(func() []*SidecarStoreCommit {
		ask = &evsPinAsk{reseeds: self.refReseedCounts[evsRefKey{repoId: repoId, refId: refId}]}
		state := self.repoIdRepos[repoId]
		if state == nil || state.refIdPins[refId] == nil {
			return nil
		}
		ask.pin = state.refIdPins[refId].clone()
		return []*SidecarStoreCommit{state.refIdPins[refId].appended}
	})
	if err != nil {
		return nil, err
	}
	return ask, nil
}

// Notes a read of a ref in flight until the function it returns is called, which may be called more than once: while
// one is, raises keep their walks' chains (see the file header's kept row).
func (self *EvsPinStore) beginRead(repoId Id, refId Id) func() {
	if err := self.bind(); err != nil {
		// The read's ask checks the store and reports its failure.
		return func() {}
	}
	key := evsRefKey{repoId: repoId, refId: refId}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.refReadCounts[key] += 1
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.refReadCounts[key] -= 1
			if self.refReadCounts[key] <= 0 {
				delete(self.refReadCounts, key)
				delete(self.refChains, key)
			}
		})
	}
}

// Where a head verified from its ask stands against held, the ref's pin as it stands (nil for none), and the chains
// kept, under stateLock (see the file header), and whether a version its walk verified is one this store holds, which
// places the walk on the pinned history: a regression is ErrEvsPinLower and a fork ErrEvsPinFork, each with the RefHead
// this device holds that the head contradicts, for the alarm's evidence. A page of a history (EvsVerifiedHead.page)
// below the pin it was asked at is no regression, and one the pin stands past raises nothing whether or not anything
// places it; a walk from its reader's own state (ownStart) above the pin raises where nothing places it.
func (self *EvsPinStore) standingWithLock(verified *EvsVerifiedHead, held *EvsPin) (evsPinStanding, bool, *EvsPin, error) {
	ask := verified.ask
	key := evsRefKey{repoId: verified.RepoId, refId: verified.RefId}
	if ask.reseeds != self.refReseedCounts[key] || (ask.pin != nil && held == nil) {
		// a verified EvsReseed lowered the pin while the read was in flight, which may have read the history lost, or
		// a shred forgot it
		return evsPinStale, false, nil, nil
	}
	switch {
	case !verified.page && ask.pin != nil && verified.Version < ask.pin.Version:
		return 0, false, ask.pin.clone(), ErrEvsPinLower
	case verified.Version < verified.FromVersion:
		return 0, false, &EvsPin{RepoId: verified.RepoId, RefId: verified.RefId, Version: verified.FromVersion, Chain: verified.fromChain}, ErrEvsPinLower
	}
	kept := self.refChains[key]
	// the chain this store holds at version, from the pin, the asked pin or a kept one, false for none
	holds := func(version uint64) ([sha256.Size]byte, bool) {
		for _, pin := range []*EvsPin{held, ask.pin} {
			if pin != nil && pin.Version == version {
				return pin.Chain, true
			}
		}
		if kept != nil {
			chain, ok := kept.versionChains[version]
			return chain, ok
		}
		return [sha256.Size]byte{}, false
	}
	placed := false
	check := func(version uint64, chain [sha256.Size]byte) *EvsPin {
		holdsChain, ok := holds(version)
		switch {
		case !ok:
			return nil
		case holdsChain != chain:
			return &EvsPin{RepoId: verified.RepoId, RefId: verified.RefId, Version: version, Chain: holdsChain}
		}
		placed = true
		return nil
	}
	if !verified.Gap {
		// the walk's start and every version it verified; a gap head's carried statements are not chained
		if mine := check(verified.FromVersion, verified.fromChain); mine != nil {
			return 0, false, mine, ErrEvsPinFork
		}
		for version, chain := range verified.walked {
			if mine := check(version, chain); mine != nil {
				return 0, false, mine, ErrEvsPinFork
			}
		}
	}
	if mine := check(verified.Version, verified.Chain); mine != nil {
		return 0, false, mine, ErrEvsPinFork
	}
	switch {
	case held == nil, held.Version == verified.Version:
		return evsPinAbove, placed, nil, nil
	case held.Version < verified.Version:
		if !verified.Gap && held.Version < verified.FromVersion && !verified.ownStart {
			// a walk that starts above the pin crosses nothing: the pin fell, which the reseed count shows first
			return evsPinStale, false, nil, nil
		}
		return evsPinAbove, placed, nil, nil
	}
	if _, ok := holds(verified.Version); ok {
		return evsPinPassed, true, nil, nil
	}
	if verified.page {
		// a page of the history below the pin, its rest read later: nothing to raise
		return evsPinPassed, placed, nil, nil
	}
	return evsPinStale, false, nil, nil
}

// standingWithLock against the pin as it stands now, which a raise judges again: what a read asks of a head it has
// verified before it reads its paths, and what a page of a walk that raises nothing is held to.
func (self *EvsPinStore) standing(verified *EvsVerifiedHead) (evsPinStanding, *EvsPin, error) {
	var standing evsPinStanding
	var mine *EvsPin
	var standingErr error
	err := self.look(func() []*SidecarStoreCommit {
		var held *EvsPin
		if state := self.repoIdRepos[verified.RepoId]; state != nil {
			held = state.refIdPins[verified.RefId]
		}
		standing, _, mine, standingErr = self.standingWithLock(verified, held)
		if held == nil {
			return nil
		}
		return []*SidecarStoreCommit{held.appended}
	})
	if err != nil {
		return 0, nil, err
	}
	return standing, mine, standingErr
}

// Raises the ref's pin to pin, the head verified from its ask, durably, judged against the pin as it stands under
// writeLock, which every pin write takes, so the judgment holds until the raise (see the file header's raise row):
// above, raised as Raise raises; passed or stale, nothing moves; a regression or a fork refuses, with the RefHead it
// contradicts. A head above or passed keeps its walk's chains while reads of the ref are in flight, where something
// the store held placed its walk or there was no pin; a raise from a reader's own start that nothing placed keeps its
// own alone, since what was kept of the history below the pin it moved off is not known to be its history.
func (self *EvsPinStore) raiseRead(pin *EvsPin, verified *EvsVerifiedHead) (evsPinStanding, *EvsPin, error) {
	var standing evsPinStanding
	var mine *EvsPin
	err := self.change(func(change *evsPinChange) error {
		// the pin the head is judged against, which is durable before the answer
		held := change.pin(pin.RepoId, pin.RefId)
		var placed bool
		var err error
		standing, placed, mine, err = self.standingWithLock(verified, held)
		if err != nil || standing == evsPinStale {
			return err
		}
		switch {
		case placed, held == nil, verified.Gap:
			// kept where something the store held placed the walk or no pin stood; a gap head keeps its own chain alone
			// (keepChainsWithLock), its walk being evs's word
			change.keepChains(verified, false)
		case standing == evsPinAbove:
			// a reader's own start above the pin that nothing places: the pin moves onto it as Raise moves one, and what
			// was kept of the history it moves off goes first
			change.keepChains(verified, true)
		}
		if standing == evsPinAbove {
			change.raisePin(pin)
		}
		return nil
	})
	if err != nil {
		if mine == nil {
			standing = 0
		}
		return standing, mine, err
	}
	return standing, nil, nil
}

// Keeps C at every version a head's walk verified while a read of its ref is in flight, at most PinChainCount, the
// oldest out; under stateLock.
func (self *EvsPinStore) keepChainsWithLock(verified *EvsVerifiedHead) {
	key := evsRefKey{repoId: verified.RepoId, refId: verified.RefId}
	if self.refReadCounts[key] <= 0 {
		return
	}
	kept := self.refChains[key]
	if kept == nil {
		kept = &evsRefChains{versionChains: map[uint64][sha256.Size]byte{}}
		self.refChains[key] = kept
	}
	keep := func(version uint64, chain [sha256.Size]byte) {
		if _, ok := kept.versionChains[version]; ok {
			return
		}
		kept.versionChains[version] = chain
		kept.order = append(kept.order, version)
		for self.settings.PinChainCount < len(kept.order) {
			delete(kept.versionChains, kept.order[0])
			kept.order = kept.order[1:]
		}
	}
	if !verified.Gap {
		keep(verified.FromVersion, verified.fromChain)
		for version, chain := range verified.walked {
			keep(version, chain)
		}
	}
	keep(verified.Version, verified.Chain)
}

// Lowers a ref's pin to pin, the re-seeded head a verified EvsReseed names (§11.13): the only way a pin falls, kept
// as a loss, and the ref's read records with it, headEpoch being that head's current path epoch (QD-816; see the file
// header). The records are durable first. The pin keeps the group and gap mark held, and the same head again keeps
// the loss already held.
func (self *EvsPinStore) lowerByReseed(pin *EvsPin, incidentId []byte, at time.Time, headEpoch uint64) error {
	return self.change(func(change *evsPinChange) error {
		// the records are first in the batch, so a store that keeps no batch whole has them durable first
		for key, record := range self.repoWithLock(pin.RepoId).reads {
			if key.refId != pin.RefId {
				continue
			}
			if lowered := evsReseedReadRecord(record, pin, headEpoch); lowered == nil {
				change.removeRead(pin.RepoId, key)
			} else if lowered != record {
				change.setRead(pin.RepoId, lowered)
			}
		}
		change.reseeded = &evsRefKey{repoId: pin.RepoId, refId: pin.RefId}
		held := change.pin(pin.RepoId, pin.RefId)
		lowered := pin.clone()
		if held != nil {
			if pin.Version < held.Version {
				lowered.Loss = &EvsPinLoss{IncidentId: slices.Clone(incidentId), FromVersion: held.Version, ToVersion: pin.Version, At: at}
			} else if lowered.Loss == nil {
				// a second read that met the same head before the first lowered the pin
				lowered.Loss = held.Loss
			}
			if lowered.GroupId == (Id{}) {
				lowered.GroupId = held.GroupId
			}
			if lowered.VerifiedSince.IsZero() {
				lowered.VerifiedSince = held.VerifiedSince
			}
		}
		change.setPin(lowered)
		return nil
	})
}

// What a verified EvsReseed to head, its version and chain, at headEpoch leaves of one of the ref's read records (see
// the file header): nil when it drops it, record itself when nothing changes, else a lowered copy.
func evsReseedReadRecord(record *EvsReadRecord, head *EvsPin, headEpoch uint64) *EvsReadRecord {
	switch {
	case record.CommitVersion != 0 && head.Version < record.CommitVersion:
		// the incident lost the entry read
		return nil
	case record.CommitVersion == 0 && head.Version < record.PinVersion:
		// stored before the commit version was kept, and read above the head
		return nil
	case record.PinVersion <= head.Version && record.Floor <= headEpoch:
		return record
	}
	lowered := *record
	lowered.search = nil
	if lowered.Accepted != nil && head.Version < lowered.PinVersion {
		// what was accepted or ignored above the re-seeded head may be part of the loss: the next read walks again
		lowered.Accepted, lowered.IgnoredThrough = nil, 0
	}
	if head.Version < lowered.PinVersion {
		chain := head.Chain
		lowered.PinVersion, lowered.PinChain, lowered.PinEpoch = head.Version, &chain, headEpoch
	}
	if headEpoch < lowered.Floor {
		lowered.Floor = headEpoch
	}
	return &lowered
}

// How many verified EvsReseeds this store took for a ref since it opened.
func (self *EvsPinStore) reseedCount(repoId Id, refId Id) uint64 {
	if !self.bound.Load() {
		return 0
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refReseedCounts[evsRefKey{repoId: repoId, refId: refId}]
}

// How often history of the repo that this device knew went since the store opened: each time an EvsReseed or an import
// lowered one of its refs, and each import it took, which may lower none. What a reader keeps of the repo in memory is
// of a history that may be gone once this moved.
func (self *EvsPinStore) repoLossCount(repoId Id) uint64 {
	if !self.bound.Load() {
		return 0
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := uint64(len(self.repoIdImports[repoId]))
	for key, reseeds := range self.refReseedCounts {
		if key.repoId == repoId {
			count += reseeds
		}
	}
	return count
}

// Whether a verified EvsReseed or an import lowered the ref's pin since ask: a head below the pin asked at is no fork then,
// and the read is stale.
func (self *EvsPinStore) fellSince(repoId Id, refId Id, ask *evsPinAsk) bool {
	return self.reseedCount(repoId, refId) != ask.reseeds
}

// Drops every pin and read record of a repo, as a shred does (§11.12).
func (self *EvsPinStore) Forget(repoId Id) error {
	return retryStaleSidecarStore(context.Background(), self.store, func() error {
		batch := NewSidecarStoreBatch(self.store)
		if err := self.load(); err != nil {
			return err
		}
		if err := self.forgetErasures(repoId); err != nil {
			return err
		}
		err := func() error {
			self.writeLock.Lock()
			defer self.writeLock.Unlock()
			pins, reads := func() (*storeDocument, *storeDocument) {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				state := self.repoWithLock(repoId)
				return state.pinsDocument, state.readsDocument
			}()
			pins.remove(batch, self.store)
			reads.remove(batch, self.store)
			batch.Remove(self.store, evsImportDirectory+repoId.String())
			if err := batch.Commit(); err != nil {
				return err
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			for _, record := range self.repoIdRepos[repoId].reads {
				self.readOrder.Remove(record.element)
			}
			delete(self.repoIdRepos, repoId)
			delete(self.repoIdImports, repoId)
			for key := range self.refChains {
				if key.repoId == repoId {
					delete(self.refChains, key)
				}
			}
			return nil
		}()
		if err != nil {
			return err
		}
		// the paths the log still holds go with the files
		return CheckpointSidecarStore(self.store)
	})
}

// Drops the ERASEs kept of a repo (evs_erase_kept.go).
func (self *EvsPinStore) forgetErasures(repoId Id) error {
	self.erasureLock.Lock()
	defer self.erasureLock.Unlock()
	for _, directory := range []string{evsHeldErasureDirectory, evsDueErasureDirectory} {
		entries, err := self.store.List(directory + repoId.String() + "/")
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := self.store.Remove(entry.Name); err != nil {
				return err
			}
		}
	}
	delete(self.repoIdHeldErasures, repoId)
	self.dueErasuresAnew(repoId)
	return nil
}

// Has the repo's due ERASEs looked for again at its next read: more came due, or all went with the repo.
func (self *EvsPinStore) dueErasuresAnew(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.repoIdDueErasures, repoId)
}

// One change of the store as change's caller makes it: pins and records to set, records to take out, and what it was
// judged by. Its calls are made under stateLock, and what they set is not in memory yet.
type evsPinChange struct {
	store *EvsPinStore
	repos map[Id]*evsRepoChange
	// how many records the change leaves beside those there are, and the records it uses, in order
	readDelta int
	used      []evsReadUse
	// the appends of the pins and records it read, which the caller's answer rests on
	appended []*SidecarStoreCommit
	// a verified EvsReseed's ref
	reseeded *evsRefKey
	// the head whose walk's chains are kept, and whether what was kept goes first
	verified   *EvsVerifiedHead
	dropChains bool
}

// One repo's part of a change.
type evsRepoChange struct {
	pins map[Id]*EvsPin
	// nil for a record taken out
	reads map[evsReadKey]*EvsReadRecord
}

// A record a read used, and when.
type evsReadUse struct {
	repoId Id
	key    evsReadKey
	at     time.Time
}

// The repo's part, made at its first use.
func (self *evsPinChange) repo(repoId Id) *evsRepoChange {
	repo := self.repos[repoId]
	if repo == nil {
		repo = &evsRepoChange{pins: map[Id]*EvsPin{}, reads: map[evsReadKey]*EvsReadRecord{}}
		self.repos[repoId] = repo
	}
	return repo
}

// The ref's pin with the change made, nil for none.
func (self *evsPinChange) pin(repoId Id, refId Id) *EvsPin {
	if pin := self.repo(repoId).pins[refId]; pin != nil {
		return pin
	}
	pin := self.store.repoWithLock(repoId).refIdPins[refId]
	if pin != nil && pin.appended != nil {
		self.appended = append(self.appended, pin.appended)
	}
	return pin
}

// Sets a pin, or only the time of one that says the same. What is known of the ref stays, and the mode where the head does.
func (self *evsPinChange) setPin(pin *EvsPin) {
	if held := self.pin(pin.RepoId, pin.RefId); held != nil {
		pin.IsMain = pin.IsMain || held.IsMain
		if pin.RefMode == protocol.EvsRefMode_EVS_REF_MODE_UNSPECIFIED && pin.Version == held.Version && pin.Chain == held.Chain {
			pin.RefMode = held.RefMode
		}
		if held.says(pin) {
			held.PinnedAt = pin.PinnedAt
			return
		}
	}
	self.repo(pin.RepoId).pins[pin.RefId] = pin
}

// Sets a pin over the one held, keeping of it the gap mark, loss and group the raise does not carry.
func (self *evsPinChange) raisePin(pin *EvsPin) {
	raised := pin.clone()
	if held := self.pin(pin.RepoId, pin.RefId); held != nil {
		if raised.VerifiedSince.IsZero() {
			raised.VerifiedSince = held.VerifiedSince
		}
		if raised.Loss == nil {
			raised.Loss = held.Loss
		}
		if raised.GroupId == (Id{}) {
			raised.GroupId = held.GroupId
		}
	}
	self.setPin(raised)
}

// Keeps a head's walk's chains once the change is in memory.
func (self *evsPinChange) keepChains(verified *EvsVerifiedHead, dropsKept bool) {
	self.verified, self.dropChains = verified, dropsKept
}

// The path's record with the change made, nil for none.
func (self *evsPinChange) read(repoId Id, key evsReadKey) *EvsReadRecord {
	if record, ok := self.repo(repoId).reads[key]; ok {
		return record
	}
	record := self.store.repoWithLock(repoId).reads[key]
	if record != nil && record.appended != nil {
		self.appended = append(self.appended, record.appended)
	}
	return record
}

// Sets a record.
func (self *evsPinChange) setRead(repoId Id, record *EvsReadRecord) {
	key := evsReadKey{refId: record.RefId, path: record.Path}
	if self.read(repoId, key) == nil {
		self.readDelta += 1
	}
	self.repo(repoId).reads[key] = record
}

// Takes a record out.
func (self *evsPinChange) removeRead(repoId Id, key evsReadKey) {
	if self.read(repoId, key) != nil {
		self.readDelta -= 1
	}
	self.repo(repoId).reads[key] = nil
}

// Notes a record as used at, the newest of all.
func (self *evsPinChange) useRead(repoId Id, key evsReadKey, at time.Time) {
	self.used = append(self.used, evsReadUse{repoId: repoId, key: key, at: at})
}

// Takes the least recently used records out past the bound: those the change does not use first, then its own in the
// order it used them.
func (self *evsPinChange) evictReads() {
	excess := self.store.readOrder.Len() + self.readDelta - self.store.settings.HeadReadRecordCount
	if excess <= 0 {
		return
	}
	isUsed := map[Id]map[evsReadKey]bool{}
	for _, use := range self.used {
		if isUsed[use.repoId] == nil {
			isUsed[use.repoId] = map[evsReadKey]bool{}
		}
		isUsed[use.repoId][use.key] = true
	}
	for element := self.store.readOrder.Front(); element != nil && 0 < excess; element = element.Next() {
		record := element.Value.(*EvsReadRecord)
		key := evsReadKey{refId: record.RefId, path: record.Path}
		if isUsed[record.RepoId][key] || self.read(record.RepoId, key) == nil {
			continue
		}
		self.removeRead(record.RepoId, key)
		excess -= 1
	}
	for _, use := range self.used {
		if excess <= 0 {
			return
		}
		if self.read(use.repoId, use.key) != nil {
			self.removeRead(use.repoId, use.key)
			excess -= 1
		}
	}
}

// Makes edit's change in memory and in the files, in the order of the calls, and returns once it is durable, or, where
// it changes nothing, once what it read is. edit runs under stateLock on the state as it stands, and again should a
// sync that failed meanwhile have taken some of that back. A refusal changes nothing.
func (self *EvsPinStore) change(edit func(change *evsPinChange) error) error {
	return retryStaleSidecarStore(context.Background(), self.store, func() error {
		batch := NewSidecarStoreBatch(self.store)
		if err := self.load(); err != nil {
			return err
		}
		change, commit, err := self.appendChange(batch, edit)
		if waitEvsAppends(change.appended) != nil {
			// what it was judged by is gone, and its own append with it
			return ErrSidecarStoreBatchStale
		}
		if err != nil {
			return err
		}
		if err := commit.Wait(); err != nil {
			// memory is read from the files again, now rather than at the next call: some readers take it as it is
			return errors.Join(err, self.load())
		}
		self.settleChange(change, commit)
		return nil
	})
}

// Judges and appends a change, and takes it into memory, all under writeLock. The change is answered with a refusal too.
func (self *EvsPinStore) appendChange(batch *SidecarStoreBatch, edit func(change *evsPinChange) error) (*evsPinChange, *SidecarStoreCommit, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	change := &evsPinChange{store: self, repos: map[Id]*evsRepoChange{}}
	if err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return edit(change)
	}(); err != nil {
		return change, nil, err
	}
	documents := map[**storeDocument]*storeDocument{}
	for repoId, repo := range change.repos {
		if len(repo.pins) == 0 && len(repo.reads) == 0 {
			continue
		}
		state := func() *evsRepoState {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.repoWithLock(repoId)
		}()
		if len(repo.reads) != 0 {
			next, err := self.putReads(batch, state, repo.reads)
			if err != nil {
				return change, nil, err
			}
			documents[&state.readsDocument] = next
		}
		if len(repo.pins) != 0 {
			next, err := self.putPins(batch, state, repo.pins)
			if err != nil {
				return change, nil, err
			}
			documents[&state.pinsDocument] = next
		}
	}
	commit, err := batch.Append()
	if err != nil {
		return change, nil, err
	}
	for document, next := range documents {
		*document = next
		keepStoreDocumentFold(self.store, next, self.fold)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.installWithLock(change, commit)
	return change, commit, nil
}

// Takes an appended change into memory.
func (self *EvsPinStore) installWithLock(change *evsPinChange, commit *SidecarStoreCommit) {
	for repoId, repo := range change.repos {
		state := self.repoWithLock(repoId)
		for refId, pin := range repo.pins {
			pin.appended = commit
			if held := state.refIdPins[refId]; held != nil {
				pin.before = held
				if held.appended != nil {
					pin.before = held.before
				}
			}
			state.refIdPins[refId] = pin
			if pin.IsMain {
				state.mainRefId = refId
			}
		}
		for key, record := range repo.reads {
			held := state.reads[key]
			if record == nil {
				if held != nil {
					self.readOrder.Remove(held.element)
					delete(state.reads, key)
				}
				continue
			}
			record.appended = commit
			if held != nil {
				record.element = held.element
				record.element.Value = record
			} else {
				record.element = self.readOrder.PushBack(record)
			}
			state.reads[key] = record
		}
	}
	for _, use := range change.used {
		if record := self.repoWithLock(use.repoId).reads[use.key]; record != nil {
			record.UsedAt = use.at
			self.readOrder.MoveToBack(record.element)
		}
	}
	if change.reseeded != nil {
		self.refReseedCounts[*change.reseeded] += 1
		// what raises kept is of the history the incident lost, above the re-seeded head or not
		delete(self.refChains, *change.reseeded)
	}
	if change.verified != nil {
		if change.dropChains {
			delete(self.refChains, evsRefKey{repoId: change.verified.RepoId, refId: change.verified.RefId})
		}
		self.keepChainsWithLock(change.verified)
	}
}

// Marks what a change set as durable, where nothing has replaced it since.
func (self *EvsPinStore) settleChange(change *evsPinChange, commit *SidecarStoreCommit) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, repo := range change.repos {
		for _, pin := range repo.pins {
			pin.appended, pin.before = nil, nil
		}
		for _, record := range repo.reads {
			if record != nil {
				record.appended = nil
			}
		}
	}
}

// Puts a repo's changed pins in batch; under writeLock.
func (self *EvsPinStore) putPins(batch *SidecarStoreBatch, state *evsRepoState, changed map[Id]*EvsPin) (*storeDocument, error) {
	change := &evsPinsChange{Set: evsPinRecordsOf(changed)}
	encoded, err := json.Marshal(change)
	if err != nil {
		return nil, err
	}
	return state.pinsDocument.put(batch, self.store, encoded, func() ([]byte, error) {
		pins := maps.Clone(state.refIdPins)
		maps.Copy(pins, changed)
		return json.Marshal(evsPinRecordsOf(pins))
	})
}

// The stored form of pins, by ref.
func evsPinRecordsOf(pins map[Id]*EvsPin) []*evsPinRecord {
	records := []*evsPinRecord{}
	for _, pin := range pins {
		records = append(records, evsPinRecordOf(pin))
	}
	slices.SortFunc(records, func(a *evsPinRecord, b *evsPinRecord) int { return strings.Compare(a.RefId, b.RefId) })
	return records
}

// Puts a repo's changed read records in batch, nil for one taken out; under writeLock.
func (self *EvsPinStore) putReads(batch *SidecarStoreBatch, state *evsRepoState, changed map[evsReadKey]*EvsReadRecord) (*storeDocument, error) {
	change := &evsReadsChange{Set: evsReadRecordRecordsOf(changed)}
	for key, record := range changed {
		if record == nil {
			change.Remove = append(change.Remove, &evsReadRemoval{RefId: key.refId.String(), Path: key.path})
		}
	}
	encoded, err := json.Marshal(change)
	if err != nil {
		return nil, err
	}
	return state.readsDocument.put(batch, self.store, encoded, func() ([]byte, error) {
		reads := maps.Clone(state.reads)
		maps.Copy(reads, changed)
		return json.Marshal(evsReadRecordRecordsOf(reads))
	})
}

// The stored form of the read records there are, by ref and path.
func evsReadRecordRecordsOf(reads map[evsReadKey]*EvsReadRecord) []*evsReadRecordRecord {
	records := []*evsReadRecordRecord{}
	for _, record := range reads {
		if record != nil {
			records = append(records, evsReadRecordRecordOf(record))
		}
	}
	slices.SortFunc(records, func(a *evsReadRecordRecord, b *evsReadRecordRecord) int {
		if c := strings.Compare(a.RefId, b.RefId); c != 0 {
			return c
		}
		return strings.Compare(a.Path, b.Path)
	})
	return records
}

// Writes every repo's file that has changes whole, as an older version reads it (state_document.go).
func (self *EvsPinStore) fold() error {
	return retryStaleSidecarStore(context.Background(), self.store, func() error {
		batch := NewSidecarStoreBatch(self.store)
		if err := self.load(); err != nil {
			return err
		}
		commit, err := self.appendFold(batch)
		if err != nil {
			return err
		}
		return commit.Wait()
	})
}

// Appends every file that has changes, whole.
func (self *EvsPinStore) appendFold(batch *SidecarStoreBatch) (*SidecarStoreCommit, error) {
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	documents := map[**storeDocument]*storeDocument{}
	for _, state := range self.repoIdRepos {
		if state.pinsDocument.hasChanges() {
			content, err := json.Marshal(evsPinRecordsOf(state.refIdPins))
			if err != nil {
				return nil, err
			}
			documents[&state.pinsDocument] = state.pinsDocument.putWhole(batch, self.store, content)
		}
		if state.readsDocument.hasChanges() {
			content, err := json.Marshal(evsReadRecordRecordsOf(state.reads))
			if err != nil {
				return nil, err
			}
			documents[&state.readsDocument] = state.readsDocument.putWhole(batch, self.store, content)
		}
	}
	commit, err := batch.Append()
	if err != nil {
		return nil, err
	}
	for document, next := range documents {
		*document = next
	}
	return commit, nil
}

// Every pin, from memory alone: none before the store has loaded, so a caller that must not block or do I/O, as
// HeadCheck's reads must not, gets what is there.
func (self *EvsPinStore) loadedPins() []*EvsPin {
	if !self.bound.Load() {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.loaded {
		return nil
	}
	pins := []*EvsPin{}
	for _, state := range self.repoIdRepos {
		for _, pin := range state.refIdPins {
			if pin.appended != nil {
				// not durable yet, and this may not wait: the one before it
				pin = pin.before
			}
			if pin != nil {
				pins = append(pins, pin.clone())
			}
		}
	}
	slices.SortFunc(pins, func(a *EvsPin, b *EvsPin) int {
		if c := a.RepoId.Cmp(b.RepoId); c != 0 {
			return c
		}
		return a.RefId.Cmp(b.RefId)
	})
	return pins
}

// The read record of one path, false when none is held.
func (self *EvsPinStore) ReadRecord(repoId Id, refId Id, path string) (*EvsReadRecord, bool, error) {
	var found *EvsReadRecord
	err := self.look(func() []*SidecarStoreCommit {
		found = nil
		state := self.repoIdRepos[repoId]
		if state == nil {
			return nil
		}
		record := state.reads[evsReadKey{refId: refId, path: path}]
		if record == nil {
			return nil
		}
		copied := *record
		copied.element, copied.appended = nil, nil
		found = &copied
		return []*SidecarStoreCommit{record.appended}
	})
	return found, found != nil && err == nil, err
}

// Raises the read records of one repo's reads, each to its entry version, with that entry's commit version, and pin,
// its floor to the lower of the two, and evicts the network's least recently used past HeadReadRecordCount. One that
// would say what it says already is only used again, in memory. A record never falls: an older entry is the caller's
// refusal, which it makes before calling this, unless another read raised the record past it meanwhile, which keeps
// the newer entry and pin. A record pinned above its ref's pin raises nothing: a verified EvsReseed lowered the pin
// after the read pinned a head of the history the incident lost, and a record of it would hold that history's entry
// over the re-seeded one (QD-816).
func (self *EvsPinStore) RaiseReadRecords(repoId Id, records []*EvsReadRecord) error {
	if len(records) == 0 {
		return nil
	}
	return self.change(func(change *evsPinChange) error {
		for _, record := range records {
			if pin := change.pin(repoId, record.RefId); pin != nil && pin.Version < record.PinVersion {
				continue
			}
			key := evsReadKey{refId: record.RefId, path: record.Path}
			raised := *record
			raised.RepoId, raised.element, raised.appended = repoId, nil, nil
			held := change.read(repoId, key)
			change.useRead(repoId, key, record.UsedAt)
			if held == nil {
				raised.Accepted, raised.IgnoredThrough = nil, 0
				change.setRead(repoId, &raised)
				continue
			}
			switch {
			case raised.CommitVersion != 0 && held.CommitVersion != 0:
				// where each committed orders them, a directory's merged deltas among them (see the file header)
				if raised.CommitVersion < held.CommitVersion {
					raised.EntryVersion, raised.CommitVersion = held.EntryVersion, held.CommitVersion
				}
			case raised.EntryVersion < held.EntryVersion:
				raised.EntryVersion, raised.CommitVersion = held.EntryVersion, held.CommitVersion
			case raised.EntryVersion == held.EntryVersion && held.CommitVersion != 0:
				// an entry version commits once, and the first read of it knew its commit as well as any later one
				raised.CommitVersion = held.CommitVersion
			}
			if raised.PinVersion < held.PinVersion {
				raised.PinVersion, raised.PinChain, raised.PinEpoch = held.PinVersion, held.PinChain, held.PinEpoch
			}
			raised.Floor = evsLowerFloor(raised.Floor, held.Floor)
			// what the reader believes moves only through NoteAccepted
			raised.Accepted, raised.IgnoredThrough = held.Accepted, held.IgnoredThrough
			if raised.PinVersion == held.PinVersion && raised.EntryVersion == held.EntryVersion {
				raised.search = held.search
			}
			if !raised.says(held) {
				change.setRead(repoId, &raised)
			}
		}
		change.evictReads()
		return nil
	})
}

// Drops the read records a read loaded, each only while the store holds it as loaded, at the same entry version and
// pin: one a later read raised, or a reseed lowered, since then stays. A gap head drops the record of a path it
// served absent or its removal whose pin the gap passed, so the path reads as a never-read one does (QD-1041,
// QD-1055; evs_epoch_read.go's finishRead).
func (self *EvsPinStore) DropReadRecords(repoId Id, records []*EvsReadRecord) error {
	if len(records) == 0 {
		return nil
	}
	return self.change(func(change *evsPinChange) error {
		for _, record := range records {
			key := evsReadKey{refId: record.RefId, path: record.Path}
			held := change.read(repoId, key)
			if held != nil && held.EntryVersion == record.EntryVersion && held.PinVersion == record.PinVersion {
				change.removeRead(repoId, key)
			}
		}
		return nil
	})
}

// Sets what a reader of a ruled repo believes of one path (DESIGN-DETAILS 16.2.5): the version it accepts and the
// newest it ignored, or with accepted nil clears both, the path's newest version being one it follows. Only a path
// that holds a record takes it: the record's entry, pin, floor and epoch are a verified read's, which this never
// moves, and a path with none is walked again at its next read.
func (self *EvsPinStore) NoteAccepted(repoId Id, refId Id, path string, accepted *EvsReadAccepted, ignoredThrough uint64) error {
	return self.change(func(change *evsPinChange) error {
		held := change.read(repoId, evsReadKey{refId: refId, path: path})
		if held == nil || accepted == nil && held.Accepted == nil {
			return nil
		}
		noted := *held
		noted.Accepted, noted.IgnoredThrough = nil, 0
		if accepted != nil {
			copied := *accepted
			noted.Accepted, noted.IgnoredThrough = &copied, ignoredThrough
		}
		if !noted.says(held) {
			change.setRead(repoId, &noted)
		}
		return nil
	})
}
