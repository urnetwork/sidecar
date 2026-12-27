//go:build !ios_extension && !sidecar_http

// Context history's component on a Sidecar (CTXH-M11-03, CTXH-M11-06; DESIGN-COMPUTE §3.3, CONTRACTS C-38): every Sidecar on
// a compute leg constructs it, and its session journal is built at its first use from what the network holds then, the
// record, the spool's redactor and the session directory, since a Sidecar constructs its components before it knows
// its network. HARN-M11-08 wires the Harness's journal source through Sidecar.SessionJournal, as the gateway's recorder
// does (CTXH-M12-01).
//
// With the journal come §24.10's caps (session_cap.go), installed on the record's writer and the journal, which read
// the network's storage limit from GET /sidecar/limits, the member count from the config state and the compute block's
// history.member_share once CACL-M12-03 reads it (auto until then), and are checked at each
// SessionSettings.CapCheckInterval while the component lives; and the storage view (session_storage.go), whose live-path
// hold retention's expiry takes. The network's stored bytes come from no route yet (compute-plan-ctxh-stored-count's
// answer, a field on GET /sidecar/limits, is not built), so the caps read the vault's totals, an underestimate. On
// Community they read the store in use's holder's status instead, and count the evs write queue as pushed (D-CTXH-13),
// the holder's last status kept in the component's store.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"sync"
)

// The component's name, and its sealed directory's.
const sessionComponentName = "session"

// The component: the journal, its caps and the storage view once built, and the caps' tick.
type sidecarSession struct {
	sidecar *Sidecar

	stateLock sync.Mutex
	journal   *SessionJournal
	caps      *SessionCaps
	storage   *SessionStorage
	// stops the caps' tick; nil while none runs
	stopTick func() bool
	// ends the check of the tick that runs now, which arms the next one itself; nil while none runs
	cancelTick context.CancelFunc
	// the checks in a row that history still waited for once they ended
	unreadCount int
	// ends the store's listeners; nil before the first build
	removeStore func()
	closed      bool
}

// Registers the component, which every Sidecar on a compute leg then constructs.
func init() {
	recordSidecarHistoryRoom = func(sidecar *Sidecar, logId Id) int64 {
		if mode, _ := sidecar.sessionStoreSelection(); mode == StorageModeHosted {
			return -1
		}
		// A saved plan can precede the first fresh session. Starting its storage view
		// installs the normal callback and arms the first holder check.
		storage, err := sidecar.SessionStorage()
		if err != nil {
			return 0
		}
		return storage.caps.recordHistoryRoom(logId)
	}
	recordSidecarBodiesHeld = func(sidecar *Sidecar) {
		// built, the component arms its first check
		if _, err := sidecar.SessionStorage(); err != nil {
			sidecar.log.Warningf("[session]what an earlier start held back waits for the next chat: %s", err)
		}
	}
	registerComputeComponent(sessionComponentName, func(sidecar *Sidecar) (*sidecarSession, error) {
		return &sidecarSession{sidecar: sidecar}, nil
	}, (*sidecarSession).close)
}

// Ends the caps' checks, the one under way too.
func (self *sidecarSession) close() {
	removeStore := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		if self.stopTick != nil {
			self.stopTick()
			self.stopTick = nil
		}
		if self.cancelTick != nil {
			self.cancelTick()
		}
		return self.removeStore
	}()
	if removeStore != nil {
		removeStore()
	}
}

// The network's session journal: built at the first call from its record, its spool's redactor, its settings and the
// session directory, the record's gaps counted against each run, with its caps installed. ErrSidecarStoreLocked before
// enrollment, and the component's error where it did not construct.
func (self *Sidecar) SessionJournal() (*SessionJournal, error) {
	component, err := sidecarComputeComponent[sidecarSession](self, sessionComponentName)
	if err != nil {
		return nil, err
	}
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	if err := component.buildWithLock(); err != nil {
		return nil, err
	}
	return component.journal, nil
}

// The network's storage view of its history, built with the journal.
func (self *Sidecar) SessionStorage() (*SessionStorage, error) {
	component, err := sidecarComputeComponent[sidecarSession](self, sessionComponentName)
	if err != nil {
		return nil, err
	}
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	if err := component.buildWithLock(); err != nil {
		return nil, err
	}
	return component.storage, nil
}

// Builds the journal, the caps and the storage view where they are not built yet, and starts the caps' tick.
func (self *sidecarSession) buildWithLock() error {
	if self.journal != nil {
		return nil
	}
	sidecar := self.sidecar
	record, err := sidecar.Record()
	if err != nil {
		return err
	}
	spool, err := sidecar.Spool()
	if err != nil {
		return err
	}
	store, err := sidecar.LocalStore().Directory(sessionComponentName, sessionComponentName)
	if err != nil {
		return err
	}
	settings := sidecar.settings.Session
	if settings == nil {
		settings = DefaultSessionSettings()
	}
	args := &SessionJournalArgs{
		Record:   record,
		Store:    store,
		Redactor: spool.Redactor(),
		Settings: settings,
		Ingest:   sidecar.settings.Ingest,
		Clock:    sidecar.settings.ClockOrReal(),
	}
	if runs, err := sidecar.Runs(); err == nil {
		args.Gap = func(runId Id, code string) {
			if err := runs.AddGap(context.Background(), runId, code); err != nil {
				sidecar.log.Warningf("[session]a coverage gap was not counted: %s", err)
			}
		}
	}
	journal, err := NewSessionJournal(args)
	if err != nil {
		return err
	}
	caps, err := NewSessionCaps(&SessionCapsArgs{
		Record: record, Journal: journal, Spool: spool, Store: store, Settings: settings, Ingest: sidecar.settings.Ingest, Clock: args.Clock,
		Sources: &SessionCapSources{
			// on Community the store's size is its holder's, and this device's evs write queue counts as pushed
			StoreStatus:    sidecar.sessionStoreStatus,
			QueuedBytes:    sidecar.sessionQueuedBytes,
			storeSelection: sidecar.sessionStoreSelection,
			StorageLimit: func(ctx context.Context) (int64, error) {
				limits, err := sidecar.sidecarApi.Limits(ctx)
				if err != nil {
					return 0, err
				}
				return quotaLocalLimit(limits, sessionStorageLimitKey), nil
			},
			// api leaves the count out until the network has one (QD-1240)
			NetworkStored: func(ctx context.Context) (int64, bool, error) {
				limits, err := sidecar.sidecarApi.Limits(ctx)
				if err != nil {
					return 0, false, err
				}
				return limits.StoredByteCount, 0 < limits.StoredByteCount, nil
			},
			MemberCount: func() (int, error) {
				state, err := sidecar.configState()
				if err != nil {
					// a sidecar with no config state is a network of one member's
					return 1, nil
				}
				return max(len(state.MemberIds()), 1), nil
			},
			// the compute block's history.member_share (CACL-M12-03), auto where the device has read no head yet, as
			// before the block was read
			MemberShare: func(ctx context.Context) (*SessionMemberShare, error) {
				view, err := sidecar.ComputePolicy()
				if err != nil {
					return nil, nil
				}
				return view.MemberShare(), nil
			},
		},
	})
	if err != nil {
		return err
	}
	storage, err := NewSessionStorage(&SessionStorageArgs{Record: record, Caps: caps, Store: store, Settings: settings,
		Live: &sidecarSessionLiveness{sidecar: sidecar},
		// read at use, never here: the Harness reaches this component in turn as it starts
		Harness: func() *Harness {
			harness, err := sidecar.Harness()
			if err != nil {
				return nil
			}
			return harness
		},
	})
	if err != nil {
		return err
	}
	record.Retention().SetHold(storage.LiveHold)
	// what this device writes and shows of its runs stays on it, so a thread opens and pages back from here
	// (session_local_copy.go)
	record.KeepSessionText(store, settings)
	self.journal, self.caps, self.storage = journal, caps, storage
	// before the check is armed, so a store that changes or becomes known now is either read here or heard of
	removeStore := sidecar.AddStoreListener(func(*StorageStoreHandle) { self.storeChanged(args.Clock, settings) })
	sidecar.storeTracker().setKnownListener(func() { self.storeKnown(args.Clock, settings, record) })
	self.removeStore = func() {
		sidecar.storeTracker().setKnownListener(nil)
		removeStore()
	}
	self.armTickWithLock(args.Clock, settings)
	return nil
}

// Session text waits on this device while the store in use is not known (SessionCaps.holds). Now it is, or it is another
// one. On a hosted store that no check asked about yet the text goes at once. Elsewhere it goes once the check that is due
// soon found room: on Community, and on a hosted store after a check that ran before the store was known, whose answer
// holds until the next one.
func (self *sidecarSession) storeKnown(clock Clock, settings *SessionSettings, record *SidecarRecord) {
	self.storeChanged(clock, settings)
	record.writer.signal()
}

// The storage limit's key in QuotaLimits (§20.4's storage).
const sessionStorageLimitKey = "storage"

// The next check of the caps: at CapCheckInterval, but shortly while history waits for one: no check has read the store
// in use, or none has run since this start and an earlier one held bodies back. That is HolderCheckDelay after startup
// and after a change of store, then twice as long after each check that ends none of it. A person may keep a tab open
// for less than one CapCheckInterval.
func (self *sidecarSession) armTickWithLock(clock Clock, settings *SessionSettings) {
	if self.closed || settings.CapCheckInterval <= 0 {
		return
	}
	delay := settings.CapCheckInterval
	// A nonpositive delay may invoke the callback inline, while this lock is held.
	if settings.HolderCheckDelay > 0 && self.caps.awaited() {
		early := settings.HolderCheckDelay
		for range self.unreadCount {
			if delay <= early {
				break
			}
			early *= 2
		}
		delay = min(delay, early)
	}
	self.stopTick = clock.AfterFunc(delay, func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		storage := func() *SessionStorage {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.closed {
				return nil
			}
			self.cancelTick = cancel
			return self.storage
		}()
		if storage == nil {
			// the component closed as this check fell due, and nothing is left that would end it
			return
		}
		_, err := storage.Tick(ctx)
		left := ctx.Err() != nil
		if err != nil && !left {
			self.sidecar.log.Warningf("[session]the history caps' check: %s", err)
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.cancelTick = nil
		if self.caps.awaited() && !left {
			self.unreadCount += 1
		} else {
			self.unreadCount = 0
		}
		self.armTickWithLock(clock, settings)
	})
}

// The store in use changed: what the last check read is of the store before it, so history waits, and the check that
// lets it go again comes HolderCheckDelay from now. One under way ends first: it may be asking the holder of the store
// that was left, who answers no more, for as long as a request waits.
func (self *sidecarSession) storeChanged(clock Clock, settings *SessionSettings) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.stopTick == nil {
		return
	}
	if self.cancelTick != nil {
		// it arms the next one as it ends, and reads then whether history waits
		self.cancelTick()
		return
	}
	if !self.caps.awaited() {
		return
	}
	self.unreadCount = 0
	if !self.stopTick() {
		// it has fired and is about to run: it reads this store
		return
	}
	self.armTickWithLock(clock, settings)
}
