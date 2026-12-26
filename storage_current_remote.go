//go:build !sidecar_http && !ios_extension

// The network store another device holds, as this device's clients reach it (STORAGE-814 T43; D-ARCH-5, D-EVS-74;
// §11.13.1's socket and caller rows, §9.9): every endpoint of its handle, evs, gkm and the log, is one RoundTripper
// over evs/store streams to the holder (NewStorageTransport) at StorageServiceUrl, with no token minted or sent. The
// holder judges each stream by its verified Hello, and every check of the clients' own, verified heads, signed
// statements and segment seals, is unchanged: a holder is as untrusted as hosted evs is.
//
//	holder    the store's holder as the dial checks it (StorageHolder): the sidecar_id the tier's designation names,
//	          the mark network, and the store's Genesis hash, which is the ref's where the device read or joined it
//	          and else its anchor's, the Genesis this device trusts for its network. A device that can name neither
//	          dials nothing: the handle is unreachable. A listener whose signed claim shows another Genesis or mark is
//	          refused before OPEN (storage_dial.go), so a listing's word alone reaches no store
//	link      one StorageHolderLink per store, which redials a holder that is away in the background
//	          (HolderRetryInterval, 30 s, doubling to HolderRetryMaxInterval, 10 min) and keeps the store's one hints
//	          stream (KeepHints). Every stream, the routes', the hints' and the link's own redials, is dialed through
//	          it, and each dial's outcome is read here, so one place reads the holder's reachability
//	offline   a dial that fails, for a holder that is away or for any other reason, answers *EvsHolderOfflineError
//	          naming the holder, its config device name and since when (EVS_HOLDER_OFFLINE; D-SDK-37, D-EVS-76),
//	          whichever client asked: the evs, gkm and log clients hand a transport's error on as it came. Since is
//	          the first failure after the holder's last answer. A caller's own cancellation is no failure of the
//	          holder's. A request on a stream the holder fell silent on (RST_PEER_TIMEOUT) asks by one dial more, and
//	          one that only reads goes once more itself (askStoreAgain, evs_http.go), as the holder may have restarted
//	status    §5.4's HolderReachable reads true once the holder answered a dial and until one fails, each change
//	          raising the storage event (StorageChanged)
//	          and StoreBytes, CapBytes, DiskBytes, FreeBytes and Full read as the holder last reported them
//	          (storage_holder_status.go)
//	hints     the transport is the store's StorageHintSource: the evs component keeps the link's one kind 2 stream
//	          open into its generation's push feed (StorageHolderLink.KeepHints, storage_hints.go), where evs's and
//	          gkm's subscribers hear the holder's hints, the stream waiting out the link's offline state. A holder that
//	          answers again after a failure ends the stream's retry wait at once, as RetryStoreHolder does at a
//	          foreground or the person's retry
//	follow    it ends the retry wait of the config's follow too: the log is in the same store, a write waits for the
//	          state the log verifies, and that wait doubles up to an hour while the holder is away
//	life      a store is dialed from its first handle until InUse names another store (storage_current_switch.go) or
//	          the Sidecar closes; a handle taken before then keeps its transport, whose later dials still go out
//
// Relayed bytes debit transfer as any relayed stream's do (D-QUOTA-15); nothing here counts bytes. Nothing here logs
// a name, an id or a digest (I-13). Safe for concurrent use.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol"
)

// Gives the store handle its dialer on the legs that dial evs/store: without it a network store another device holds
// stays unreachable.
func init() {
	storageRemoteStoreHandle = storageRemoteHandle
	storageHolderReconnected = (*Sidecar).redialStoreHolder
	storagePeerHeard = (*Sidecar).storeHolderHeard
}

// A dial of holder's evs/store in place of the socket's: a test's holder.
type storageRemoteDial func(holder *StorageHolder) StorageHolderDial

// Dials every remote store made from now on through dial in place of the socket (a test's seam, as
// setStorageHolderSource is); nil dials the socket again.
func (self *Sidecar) setStorageRemoteDial(dial storageRemoteDial) {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	tracker.remoteDial = dial
}

// The holder ref names as a dial checks it (the file header's holder row), or ErrStorageStoreUnreachable where this
// device can name no Genesis for the store.
func (self *Sidecar) storageRemoteHolder(ref StorageStoreRef) (*StorageHolder, error) {
	if ref.HolderId == nil {
		return nil, ErrStorageStoreUnreachable
	}
	genesisSha256 := ref.GenesisSha256
	if len(genesisSha256) != sha256.Size {
		anchor, err := self.Anchor()
		if err != nil {
			return nil, fmt.Errorf("%w: the store's genesis is not known", ErrStorageStoreUnreachable)
		}
		genesisSha256 = anchor.GenesisSha256
	}
	holder := &StorageHolder{
		SidecarId:    *ref.HolderId,
		Mark:         SocketStoreAppModeNetwork,
		StoreGenesis: bytes.Clone(genesisSha256),
	}
	if err := holder.check(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStorageStoreUnreachable, err)
	}
	return holder, nil
}

// The handle to the network store ref names, which another device holds: see the file header.
func storageRemoteHandle(sidecar *Sidecar, ref StorageStoreRef) *StorageStoreHandle {
	holder, err := sidecar.storageRemoteHolder(ref)
	if err != nil {
		return unreachableStoreHandle(ref, err)
	}
	store, err := sidecar.storeTracker().remoteStore(sidecar, holder, ref.Name)
	if err != nil {
		return unreachableStoreHandle(ref, fmt.Errorf("%w: %w", ErrStorageStoreUnreachable, err))
	}
	endpoint := StorageEndpoint{Url: StorageServiceUrl, Transport: store.transport, PeerAuthenticated: true}
	logSettings := DefaultStorageLogClientSettings()
	logSettings.Clock = store.clock
	return &StorageStoreHandle{
		ref:       ref.clone(),
		evs:       endpoint,
		gkm:       endpoint,
		log:       endpoint,
		logClient: NewStorageLogClient(StorageServiceUrl, store.transport, logSettings),
	}
}

// The store this tracker dials for holder, made at first use and at the first use after it closed; name is the
// holder's config device name as the ref carries it now.
func (self *storageStoreTracker) remoteStore(sidecar *Sidecar, holder *StorageHolder, name string) (*storageRemoteStore, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.remotes[:0:0]
	var found *storageRemoteStore
	for _, remote := range self.remotes {
		store, ok := remote.(*storageRemoteStore)
		switch {
		case ok && store.isClosed():
			// the Sidecar's close, or a cleanup, ended it
		case ok && found == nil && store.dials(holder):
			found = store
			kept = append(kept, remote)
		default:
			kept = append(kept, remote)
		}
	}
	self.remotes = kept
	if found != nil {
		found.setName(name)
		return found, nil
	}
	dial, _ := self.remoteDial.(storageRemoteDial)
	store, err := newStorageRemoteStore(sidecar, holder, name, dial)
	if err != nil {
		return nil, err
	}
	self.remotes = append(self.remotes, store)
	if !self.remoteStatus {
		// one source for every store this tracker dials, for the Sidecar's life: a store keeps no reference its
		// Sidecar could be held alive by, a source's removal among them
		self.remoteStatus = true
		sidecar.RegisterStorageStatusSource("holder", self.fillRemoteStatus)
	}
	return store, nil
}

// §5.4's HolderReachable from the remote store that dials state's holder, where one does.
func (self *storageStoreTracker) fillRemoteStatus(state *SidecarStorageState) {
	if state.HolderId == nil || state.HolderThis {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if found := self.holderStoreWithLock(*state.HolderId); found != nil {
		state.HolderReachable = found.reachable()
		found.fillReport(state)
	}
}

// The store by which this device knows how holderId stands, nil where it dials none of that holder's: the store in use
// where two are dialed, as under its anchor's Genesis and the one a join read, and one still dialed before one closed.
func (self *storageStoreTracker) holderStoreWithLock(holderId Id) *storageRemoteStore {
	var found *storageRemoteStore
	for _, remote := range self.remotes {
		store, ok := remote.(*storageRemoteStore)
		if !ok || store.holder.SidecarId != holderId {
			continue
		}
		if found == nil || found.isClosed() || (self.initialized && !store.isClosed() && store.serves(self.inUse)) {
			found = store
		}
	}
	return found
}

// The remote store InUse names, nil where the store in use is hosted or this device's own, or was not dialed yet.
func (self *Sidecar) storageRemoteInUse() *storageRemoteStore {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	if !tracker.initialized {
		return nil
	}
	for _, remote := range tracker.remotes {
		if store, ok := remote.(*storageRemoteStore); ok && !store.isClosed() && store.serves(tracker.inUse) {
			return store
		}
	}
	return nil
}

// Redials the holder of the store in use at once, at a foreground or the person's retry (§11.13.1's offline row): nil
// once the holder answered, and where the store in use is hosted or this device's own; *EvsHolderOfflineError while
// the holder is still away or its dial still fails. The hints stream's retry wait ends with it.
func (self *Sidecar) RetryStoreHolder(ctx context.Context) error {
	store := self.storageRemoteInUse()
	if store == nil {
		return nil
	}
	return store.retry(ctx)
}

// This device's client connected. A holder that read away may never have been: the device itself was offline, and by then
// the link's next redial can be HolderRetryMaxInterval off. One dial goes at once, and where the holder does not answer it
// the redials go as for somebody who waits, and the store is looked for where it may have gone meanwhile: the look before
// this one had no network, and the next is as far off as the holder was silent. A holder that answers is not asked.
func (self *Sidecar) redialStoreHolder() {
	store := self.storageRemoteInUse()
	if store == nil || !store.link.Offline() {
		return
	}
	store.link.Await()
	go store.retryOrLook()
}

// A peer of this network spoke on its verified session (SubprotocolEnv.PeerHeard). Where it is the holder of the store in
// use, and the link takes it for away, the link redials as its schedule for a holder that speaks allows
// (StorageHolderLink.heard). A holder that speaks and serves no store may have given it away: where the word began the
// schedules anew and the redial still fails, the store is looked for at once, since the next look is as far off as the
// holder was silent. The words that follow tell nothing new, and bring redials alone. A device that held the store
// before, and every other peer, moves nothing.
func (self *Sidecar) storeHolderHeard(sidecarId Id, answer bool) {
	store := self.storageRemoteInUse()
	if store == nil || store.holder.SidecarId != sidecarId {
		return
	}
	switch redials, anew := store.link.heard(answer); {
	case anew:
		go store.retryOrLook()
	case redials:
		go store.retry(store.link.ctx)
	}
}

// One network store another device holds: see the file header.
type storageRemoteStore struct {
	// weak, as the tracker's is: the store must not keep its Sidecar alive
	sidecar weak.Pointer[Sidecar]
	holder  *StorageHolder
	link    *StorageHolderLink
	clock   Clock
	// the handle's RoundTripper, and the store's StorageHintSource
	transport *storageRemoteTransport

	stateLock sync.Mutex
	// end the store's ties to its Sidecar's end and to its collection, nil until set
	stopAfter   func() bool
	stopCleanup func()
	// the holder's config device name, "" where the device has not read it
	name string
	// the holder answered a dial or a request, and no dial that began since failed
	answered bool
	// how often it answered a dial or a request, by which a dial that fails knows whether it did since the dial began
	answers uint64
	// the first failed dial since the holder's last answer; zero while it answers and before any dial
	offlineSince time.Time
	// the link's hints stream as KeepHints last answered it, nil before any
	hints  *StorageHintDialer
	closed bool
	// a storage event is owed, and the goroutine that raises them runs
	announceOwed bool
	announcing   bool
	// what the holder last reported of the store, and its reading (storage_holder_status.go)
	report storageHolderReport
	// the store's format 2 as the holder's newest answer said it, nil before one (storage_format2.go)
	heldFormat2 *StorageFormat2
}

// The store's format 2 as the holder's newest answer said it, known once one answered.
func (self *storageRemoteStore) format2() (format2 StorageFormat2, known bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.heldFormat2 == nil {
		return StorageFormat2{}, false
	}
	return *self.heldFormat2, true
}

// Takes what one of the holder's answers says of format 2, raising the storage event where it moved. An answer the
// service refused before it judged this device says nothing.
func (self *storageRemoteStore) noteFormat2(response *http.Response) {
	values := response.Header.Values(StorageFormat2Header)
	if len(values) == 0 && http.StatusBadRequest <= response.StatusCode {
		return
	}
	format2 := parseStorageFormat2Header(values)
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		before := self.heldFormat2
		self.heldFormat2 = &format2
		return before == nil && format2.On || before != nil && *before != format2
	}()
	if changed {
		self.announce()
	}
}

// A store dialing holder, through dial where a test gives one and else through sidecar's socket.
func newStorageRemoteStore(sidecar *Sidecar, holder *StorageHolder, name string, dial storageRemoteDial) (*storageRemoteStore, error) {
	settings := sidecar.storageSettings()
	weakSidecar := weak.Make(sidecar)
	holderDial := StorageHolderDial(nil)
	if dial != nil {
		holderDial = dial(holder.clone())
	} else {
		dialed := holder.clone()
		holderDial = func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
			sidecar := weakSidecar.Value()
			if sidecar == nil {
				return nil, &net.OpError{Op: "dial", Net: "ur", Err: ErrSidecarClosed}
			}
			return sidecar.DialStoreHolder(ctx, dialed, kind)
		}
	}
	if holderDial == nil {
		return nil, errors.New("storage remote: no dial")
	}
	self := &storageRemoteStore{
		sidecar: weakSidecar,
		holder:  holder.clone(),
		clock:   clockOrReal(sidecar.clock),
		name:    name,
	}
	self.report.init(sidecar.settings.Evs, settings)
	// every dial the link makes, its background redials and the hints stream's among them, is read as the holder's
	// answer or its failure; a dial its caller cancelled says nothing of the holder. An answer is noted once the link is
	// online: whoever asks the holder as it is noted would else meet the link that is offline still, and leave the store
	// offline over a link that redials no more
	link, err := NewStorageHolderLink(&StorageHolderLinkArgs{
		Dial: func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
			answers := self.answerCount()
			conn, err := holderDial(ctx, kind)
			if err != nil && ctx.Err() == nil {
				self.noteFailedSince(answers, err)
			}
			return conn, err
		},
		Answered: self.noteAnswered,
		Settings: settings,
		Clock:    sidecar.clock,
	})
	if err != nil {
		return nil, err
	}
	self.link = link
	// the store's own transport over the link, so every route's failure answers the offline error
	transport, err := NewStorageTransport(&StorageTransportArgs{Dial: self.dial, Settings: settings})
	if err != nil {
		link.Close()
		return nil, err
	}
	self.transport = &storageRemoteTransport{store: self, transport: transport}
	// a Sidecar dropped unclosed ends its stores too, and one that closes ends them with it
	cleanup := runtime.AddCleanup(sidecar, func(store *storageRemoteStore) { store.close() }, self)
	self.stateLock.Lock()
	self.stopCleanup = cleanup.Stop
	self.stateLock.Unlock()
	if sidecar.ctx != nil {
		stopAfter := context.AfterFunc(sidecar.ctx, self.close)
		self.stateLock.Lock()
		self.stopAfter = stopAfter
		self.stateLock.Unlock()
	}
	return self, nil
}

// Whether this store dials holder: its sidecar, mark and Genesis.
func (self *storageRemoteStore) dials(holder *StorageHolder) bool {
	return self.holder.SidecarId == holder.SidecarId && self.holder.Mark == holder.Mark &&
		bytes.Equal(self.holder.StoreGenesis, holder.StoreGenesis)
}

// Whether ref names this store: a network store of this holder, under this Genesis where ref names one.
func (self *storageRemoteStore) serves(ref StorageStoreRef) bool {
	if ref.Mode != StorageModeNetwork || ref.HolderId == nil || *ref.HolderId != self.holder.SidecarId {
		return false
	}
	return len(ref.GenesisSha256) == 0 || bytes.Equal(ref.GenesisSha256, self.holder.StoreGenesis)
}

// Keeps the holder's config device name as the newest ref carries it.
func (self *storageRemoteStore) setName(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.name = name
}

// The holder's device name as the network's config has it now or gave it last, else as the newest ref carried it.
func (self *storageRemoteStore) holderName() string {
	if sidecar := self.sidecar.Value(); sidecar != nil {
		if name := sidecar.storageHolderName(self.holder.SidecarId); name != "" {
			return name
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.name
}

// Whether close was called.
func (self *storageRemoteStore) isClosed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.closed
}

// One stream of kind to the holder through the link: any failure but the caller's own cancellation answers
// *EvsHolderOfflineError (the file header's offline row), the link's own at once while it is offline among them.
func (self *storageRemoteStore) dial(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
	answers := self.answerCount()
	conn, err := self.link.Dial(ctx, kind)
	if err == nil {
		return conn, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	return nil, self.noteFailedSince(answers, err)
}

// The holder answered a dial or a request: it is reachable, and nothing is held against it. Where it had not answered, the hints
// stream's wait after a failure ends at once.
func (self *storageRemoteStore) noteAnswered() {
	changed, failed, hints := func() (bool, bool, *StorageHintDialer) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		changed, failed := !self.answered, !self.offlineSince.IsZero()
		self.answered = true
		self.answers += 1
		self.offlineSince = time.Time{}
		return changed, failed, self.hints
	}()
	if !changed {
		return
	}
	if hints != nil {
		hints.Retry()
	}
	if sidecar := self.sidecar.Value(); failed && sidecar != nil {
		if follower := sidecar.ConfigFollower(); follower != nil {
			follower.followAgain()
		}
	}
	self.announce()
	self.askReport()
}

// The holder answered a request. A stream outlives an outage shorter than its silence, so a device whose network comes
// back hears its holder on one that was open all along, with no dial answered: that says it is reachable as a dial does.
func (self *storageRemoteStore) noteHeard() {
	self.link.noteAnswer()
	self.noteAnswered()
}

// How often the holder answered a dial or a request.
func (self *storageRemoteStore) answerCount() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.answers
}

// A dial that began just now failed with err (noteFailedSince).
func (self *storageRemoteStore) noteFailed(err error) *EvsHolderOfflineError {
	return self.noteFailedSince(self.answerCount(), err)
}

// A dial that began after answers answers failed with err: the holder is unreachable since the first such failure, and
// the answer is the error every client hands its caller. Where the holder answered anything since, the failure is
// the caller's alone and says nothing of the holder now.
func (self *storageRemoteStore) noteFailedSince(answers uint64, err error) *EvsHolderOfflineError {
	now := self.clock.Now()
	name := self.holderName()
	offline, changed := func() (*EvsHolderOfflineError, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.answers != answers {
			return &EvsHolderOfflineError{HolderId: self.holder.SidecarId, Holder: name, Since: now, Err: err}, false
		}
		changed := self.answered || self.offlineSince.IsZero()
		if self.offlineSince.IsZero() {
			self.offlineSince = now
		}
		self.answered = false
		return &EvsHolderOfflineError{
			HolderId: self.holder.SidecarId,
			Holder:   name,
			Since:    self.offlineSince,
			Err:      err,
		}, changed
	}()
	if changed {
		self.announce()
	}
	return offline
}

// What a request that got no answer hands its caller. A holder that is switched off sends no end of its streams: a request
// on one open since before ends as the holder's silence does, which alone does not tell an absent holder from a stream the
// holder gave up. One dial asks, and its failure is the answer; a holder that takes it leaves the request's own error.
// Somebody who waits for a holder that is away has it redialed soon.
func (self *storageRemoteStore) unanswered(ctx context.Context, err error) error {
	err = self.unansweredError(ctx, err)
	if errors.Is(err, ErrEvsHolderOffline) && HolderWaited(ctx) {
		self.link.Await()
	}
	return err
}

// unanswered's error.
func (self *storageRemoteStore) unansweredError(ctx context.Context, err error) error {
	var ended *SocketCodeError
	if errors.Is(err, ErrEvsHolderOffline) || !errors.As(err, &ended) || ended.ResetCode != protocol.StreamResetCode_RST_PEER_TIMEOUT {
		return err
	}
	conn, dialErr := self.dial(ctx, protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if dialErr == nil {
		conn.Close()
		return err
	}
	offline, away := EvsHolderOfflineOf(dialErr)
	if !away {
		return err
	}
	// this request did reach a stream of the holder's, unlike the dial that failed now
	sent := *offline
	sent.Unanswered = true
	return &sent
}

// Raises the storage event for a change of the holder's reachability, on a goroutine of its own and never on the
// dial's, whose event callbacks might wait on a stream this dial gives: the store's events are raised one at a time,
// and each change is followed by one that reads the state after it, so the last event says how the holder stands.
func (self *storageRemoteStore) announce() {
	start := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.announceOwed = true
		if self.announcing {
			return false
		}
		self.announcing = true
		return true
	}()
	if !start {
		return
	}
	go func() {
		for {
			owed := func() bool {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				owed := self.announceOwed
				self.announceOwed = false
				self.announcing = owed
				return owed
			}()
			if !owed {
				return
			}
			if sidecar := self.sidecar.Value(); sidecar != nil {
				sidecar.StorageChanged()
				if _, remote := sidecar.remoteStoreBeforeUpgrade(); remote != nil {
					// the plan names the hosted store, so the one this device uses may have moved there, and a holder that
					// is back from an older copy of it does not say so
					sidecar.storageJoin().signal(false)
					sidecar.startStorageJoin()
				} else if _, silentFor := sidecar.silentNetworkStore(); silentFor != nil {
					// its holder may have taken it back into its own island, which only its list shows
					sidecar.storageJoin().signal(false)
				}
			}
		}
	}()
}

// Whether the holder answered a dial and none failed since, while the store is open.
func (self *storageRemoteStore) reachable() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.answered && !self.closed
}

// How long the holder has not answered, none for one not dialed yet; nil while it answers, or once the store is closed.
func (self *storageRemoteStore) silentFor() *time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.answered || self.closed {
		return nil
	}
	silentFor := time.Duration(0)
	if !self.offlineSince.IsZero() {
		silentFor = max(0, self.clock.Now().Sub(self.offlineSince))
	}
	return &silentFor
}

// RetryStoreHolder's: the link redials at once where it is offline, and its hints stream's wait ends. Where the link
// stood online and the holder does not read reachable, after a dial that failed for another reason than its absence
// or before any dial, one stream's open, closed at once, says whether the holder answers now.
func (self *storageRemoteStore) retry(ctx context.Context) error {
	answers := self.answerCount()
	if err := self.link.Retry(ctx); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return self.noteFailedSince(answers, err)
	}
	if self.reachable() {
		self.askReport()
		return nil
	}
	conn, err := self.dial(ctx, protocol.StoreOpenKind_STORE_OPEN_HTTP)
	if err != nil {
		return err
	}
	conn.Close()
	return nil
}

// Redials the holder at once, and where it does not answer has the join look where its store may have gone. The dial's end
// is the link's state, and the link's close ends the dial.
func (self *storageRemoteStore) retryOrLook() {
	if err := self.retry(self.link.ctx); err == nil || self.link.ctx.Err() != nil {
		return
	}
	if sidecar := self.sidecar.Value(); sidecar != nil {
		sidecar.storageJoin().signal(false)
	}
}

// The link's one hints stream to the holder, read into lane until ctx ends, stop, or the store closes
// (StorageHintSource.FeedHints, StorageHolderLink.KeepHints): a call with a new lane, a new generation's, ends the
// stream an older lane had.
func (self *storageRemoteStore) feedHints(ctx context.Context, lane *PushHolderLane, opened func()) (func(), error) {
	if self.isClosed() {
		return nil, ErrStorageStoreUnreachable
	}
	dialer, err := self.link.KeepHints(ctx, lane, opened)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.hints = dialer
	self.stateLock.Unlock()
	return dialer.Close, nil
}

// Ends the link's redials, its hints stream and its idle streams, and takes the store's status away. Safe to call
// again. It waits for nothing: the link's close waits for its hints stream to end, and the tracker closes a store while
// it serializes its listeners, so it runs on a goroutine of its own.
func (self *storageRemoteStore) close() {
	self.stateLock.Lock()
	if self.closed {
		self.stateLock.Unlock()
		return
	}
	self.closed = true
	stopAfter, stopCleanup := self.stopAfter, self.stopCleanup
	self.stateLock.Unlock()
	if stopAfter != nil {
		stopAfter()
	}
	self.endReport()
	go func() {
		if stopCleanup != nil {
			stopCleanup()
		}
		self.link.Close()
		self.transport.CloseIdleConnections()
		self.announce()
	}()
}

// A remote store's RoundTripper: NewStorageTransport's over the store's dial, and the store's hints beside it.
type storageRemoteTransport struct {
	store     *storageRemoteStore
	transport http.RoundTripper
}

var _ StorageHintSource = (*storageRemoteTransport)(nil)

// See http.RoundTripper: one request over an evs/store stream to the holder, stripped of every token.
func (self *storageRemoteTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if owner := storageReadOwner(request.Context()); owner != nil {
		response, err := owner.roundTrip(self.transport, request, true)
		if err != nil {
			return nil, self.store.unanswered(request.Context(), err)
		}
		self.store.noteHeard()
		self.store.noteFormat2(response)
		return response, nil
	}
	response, err := self.transport.RoundTrip(request)
	if err != nil {
		return nil, self.store.unanswered(request.Context(), err)
	}
	self.store.noteHeard()
	self.store.noteFormat2(response)
	if storageAnswerMayBeFull(request, response) {
		self.store.askReport()
	}
	return response, nil
}

// Closes the idle streams.
func (self *storageRemoteTransport) CloseIdleConnections() {
	if closer, ok := self.transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// The store's holder.
func (self *storageRemoteTransport) HintHolderId() Id {
	return self.store.holder.SidecarId
}

// The immutable store Genesis authenticated by the remote holder's claim.
func (self *storageRemoteTransport) StorageGenesisSha256() [sha256.Size]byte {
	return self.HintStoreGenesis()
}

// See StorageHintSource.
func (self *storageRemoteTransport) FeedHints(ctx context.Context, lane *PushHolderLane, opened func()) (func(), error) {
	return self.store.feedHints(ctx, lane, opened)
}
