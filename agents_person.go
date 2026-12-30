//go:build !ios_extension && !sidecar_http

// The person's live view of the member's agents (DESIGN-COMPUTE §20.7's person in a thread and where agents wait rows,
// §20.8's graph, §15.3's Agents().AddListener; SKILL-M11-08): what the apps' sidecar view, threads view and agents' feed
// hear as it happens, on every device of the member.
//
//	leases    inbox/ of the member's agents repo and of each card's agent repo, me's among them, since a reply to the
//	          person lands in the thread the person opened, in the recipient's repo (§20.7's open row: the sender
//	          listens on the dir it created); and the agents repo's cards/, status/ and summary/ (DESIGN §11.10)
//	messages  each message that lands, once (a device's own seen record in its sealed store, as the taken record is),
//	          as the thread_message payload (AgentThreadMessage), never to a model: the person's view shows it all
//	notify    for a message another sender wrote to the person's me, to one of the member's agents or to every agent,
//	          a notification's payload whose sender and subject this device read from the message and its push's
//	          provenance (AgentNotification), never from a wake push (§20.7: "never carried in the push"); the person's
//	          own words and support's notices notify nothing here
//	changed   a card, status or summary changed, or the active count moved at a status's freshness deadline; or a card
//	          its store would not give is left out from now on, or given again (SkillSettings.CardUnreadTimeout): the
//	          lists answer anew then, and so does the trust of its agent's messages told before
//	baseline  a device's first view takes what stands as seen, telling none of it, so a new phone is not flooded
//
// Passes run at most once a SkillSettings.WatchPassMinInterval, and again after WatchRetryWait where one fails. A repo that
// evs gives no lease of yet is read all the same and asked for again, soon at first and up to WatchRetryWait apart
// (agentsWatchPause), since no change there would tell the watch; the repos that it hears wait for none of that.
// An accepted callback whose marker failed leaves an in-memory receipt for this client to retry. Only committed
// seen records and the committed baseline survive process restart.
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// The record name a device keeps the person's view's seen messages under: no agent's name, so no agent's record.
const agentsPersonSeenName = AgentName("_person")

// The file whose presence says a device's person view has taken its baseline.
const agentsPersonBaselineFile = "baseline"

// Authenticated with the seen files, unchanged when the same network keychain is closed and reopened.
const agentsPersonSeenWitnessFile = "store-scope"

// The agents repo's paths besides inbox/ whose changes the person's view hears.
var agentsPersonChangePaths = []string{agentCardDirectory, "status", agentSummaryDirectory}

// A local notification's payload (§20.7's where agents wait row): who wrote a message and its subject as this device
// read them, never as a push carried them.
type AgentNotification struct {
	Thread string `json:"thread"`
	Repo   string `json:"repo"`
	Id     string `json:"id"`
	// The verified sender: an agent's name, or the signing sidecar's id where from does not hold.
	Sender string `json:"sender"`
	// The agent it is to, "*" for every agent.
	To      string `json:"to"`
	Subject string `json:"subject,omitempty"`
	// person, member_run or untrusted (§20.7's trust).
	Trust string `json:"trust"`
	// The message is to the person's me.
	ToPerson bool `json:"to_person,omitempty"`
}

// What a person's watch tells and where.
type AgentPersonWatchArgs struct {
	// Each new message of the member's threads, in order, with its notification where it gives one. Nil for none.
	Message func(message *AgentThreadMessage, notification *AgentNotification)
	// An acknowledged delivery in place of Message. Return nil once the listener has accepted the message, or an
	// error before delivery to leave it unread.
	Deliver func(message *AgentThreadMessage, notification *AgentNotification) error
	// A card, a status or a summary changed, or the active count needs another read. Nil for none.
	Changed func()
	// Called after each pass with its error: a test's. Nil for none.
	Passed func(err error)
	// A watch owner's lifetime, canceled on shutdown. Nil for a watch owned solely through Close.
	Lifetime context.Context
	// Publishes a prepared watch to its owner before its goroutine starts. Return an error to refuse it.
	Admit func(watch *AgentPersonWatch) error
}

// One person's watch: see the file header. Close ends it.
type AgentPersonWatch struct {
	client *AgentsClient
	args   *AgentPersonWatchArgs
	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	done   chan struct{}

	// The active count observation and its next deadline, owned by the watch's goroutine.
	stateStarting    bool
	stateCheckAt     time.Time
	stateObservation *agentsStateObservation

	// When the agents repo's refused lease is asked for again, zero while it stands, and the pauses between, owned by the
	// watch's goroutine.
	stateLeaseRetryAt time.Time
	stateLeasePause   *agentsWatchPause

	// Successful native control confirmations for the current directory, owned by the watch's goroutine.
	seenControls agentsPersonSeenControls

	// What the last passes went on without (noteWithout), owned by the watch's goroutine.
	without map[agentsUnreadKey]bool

	stateLock     sync.Mutex
	subscriptions map[Id]*EvsSubscription
	changed       bool
}

// Starts the person's watch. The startup read ends on ctx or the owner's cancellation.
func (self *AgentsClient) WatchPerson(ctx context.Context, args *AgentPersonWatchArgs) (*AgentPersonWatch, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: a person's watch", errInvalidSettings)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lifetime := args.Lifetime
	if lifetime == nil {
		lifetime = context.Background()
	} else {
		if err := lifetime.Err(); err != nil {
			return nil, err
		}
		startupCtx, cancelStartup := context.WithCancel(ctx)
		defer cancelStartup()
		stop := context.AfterFunc(lifetime, cancelStartup)
		defer stop()
		ctx = startupCtx
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	var observation *agentsStateObservation
	if args.Changed != nil {
		// Reconcile the member's accepted state after the lease starts. A push in between must still invalidate it.
		observation, _ = self.observeState(ctx, place, true)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	watchCtx, cancel := context.WithCancel(lifetime)
	if err := watchCtx.Err(); err != nil {
		cancel()
		return nil, err
	}
	watch := &AgentPersonWatch{client: self, args: args, ctx: watchCtx, cancel: cancel, wake: make(chan struct{}, 1),
		done: make(chan struct{}), subscriptions: map[Id]*EvsSubscription{},
		stateStarting: args.Changed != nil, stateObservation: observation, stateLeasePause: &agentsWatchPause{settings: self.settings}}
	if args.Admit != nil {
		if err := args.Admit(watch); err != nil {
			cancel()
			close(watch.done)
			return nil, err
		}
	}
	watch.signal()
	go watch.run()
	return watch, nil
}

// Ends the watch and its leases, waiting for its goroutine.
func (self *AgentPersonWatch) Close() {
	self.cancel()
	<-self.done
}

// Takes the watch's repo subscriptions and closes each, as its goroutine ends.
func (self *AgentPersonWatch) closeSubscriptions() {
	self.stateLock.Lock()
	subscriptions := self.subscriptions
	self.subscriptions = nil
	self.stateLock.Unlock()
	for _, subscription := range subscriptions {
		subscription.Close()
	}
}

// Reads again now.
func (self *AgentPersonWatch) Poke() {
	self.signal()
}

// Wakes the goroutine without waiting.
func (self *AgentPersonWatch) signal() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// The watch's rounds: a pass at each signal, at most once a WatchPassMinInterval, WatchRetryWait after a failure, and one
// for the leases that the last lacked (agentsWatchPause). No pass starts once the watch has ended, a signal or a pause's
// end taken as it ended included, so nothing is told to the person's view or recorded seen past the end, and an ended
// watch asks the clock for nothing.
func (self *AgentPersonWatch) run() {
	defer close(self.done)
	defer self.closeSubscriptions()
	defer self.dropMessageWaits()
	if self.ctx.Err() != nil {
		return
	}
	if self.client.args.teamChanges != nil {
		stop := self.client.args.teamChanges(self.signal)
		if stop != nil {
			defer stop()
		}
	}
	settings := self.client.settings
	leasePause := &agentsWatchPause{settings: settings}
	// ends the wait for the read after a pass that went on without a card its store would not give, or a lease
	stopAgain := func() bool { return false }
	defer func() { stopAgain() }()
	for self.wait(self.wake, nil) {
		stopAgain()
		started := self.client.clock.Now()
		place, err := self.client.placeWithRepo()
		leased := false
		if self.args.Changed != nil {
			leased = self.leaseState(place)
		}
		if err == nil {
			err = self.pass(place)
		}
		// a pass that only lacks a lease read all there is
		var unleased *agentsUnleasedError
		whole := err == nil || errors.As(err, &unleased)
		// A failing inbox must still drain the member's repo changes and reconcile the startup snapshot.
		changed := self.takeChanged()
		changed = self.noteWithout(started, whole) || changed
		if self.args.Changed != nil && (self.stateStarting || !leased || changed) && self.ctx.Err() == nil {
			changed = self.refreshState(place, leased) || changed
		}
		self.tellChanged(changed)
		if self.args.Passed != nil {
			self.args.Passed(err)
		}
		if self.ctx.Err() != nil {
			// a watch that ended as the pass ran asks the clock for nothing
			return
		}
		wait := settings.WatchPassMinInterval
		var changes <-chan struct{}
		if !whole {
			// the next pass tries again, after the retry wait
			wait = settings.WatchRetryWait
			if self.args.Changed != nil {
				changes = self.wake
			}
		} else if again := leasePause.after(err); err != nil {
			stopAgain = self.client.clock.AfterFunc(again, self.signal)
		} else if 0 < len(self.without) {
			stopAgain = self.client.clock.AfterFunc(settings.WatchRetryWait, self.signal)
		}
		if 0 < wait {
			paused := make(chan struct{})
			stop := self.client.clock.AfterFunc(wait, func() { close(paused) })
			resumed := self.wait(paused, changes)
			stop()
			if !resumed {
				return
			}
		}
		if !whole {
			self.signal()
		}
	}
}

// Waits for a normal inbox pass or the end of its pause. State deadlines, lease retries and repo wakes during an
// inbox retry are serviced without an inbox pass. The watch serializes every callback.
func (self *AgentPersonWatch) wait(ready, changes <-chan struct{}) bool {
	for self.ctx.Err() == nil {
		var stateReady <-chan struct{}
		stop := func() bool { return false }
		checkAt := self.stateCheckAt
		if !self.stateLeaseRetryAt.IsZero() && (checkAt.IsZero() || self.stateLeaseRetryAt.Before(checkAt)) {
			checkAt = self.stateLeaseRetryAt
		}
		if !checkAt.IsZero() {
			due := make(chan struct{})
			stop = ClockAfterFuncAt(self.client.clock, checkAt, func() { close(due) })
			stateReady = due
		}
		select {
		case <-self.ctx.Done():
			stop()
			return false
		case <-ready:
			stop()
			return self.ctx.Err() == nil
		case <-changes:
			stop()
			if self.ctx.Err() != nil {
				return false
			}
			if self.takeChanged() {
				self.refreshState(nil, false)
				self.tellChanged(true)
			}
		case <-stateReady:
			stop()
			if self.ctx.Err() != nil {
				return false
			}
			// Coalesce changes already known when the reread starts. A later change stays queued.
			changed := self.takeChanged()
			self.tellChanged(self.refreshState(nil, false) || changed)
		}
	}
	return false
}

// Starts or retries the primary repo subscription. A live local subscription owes its own EVS lease renewals.
func (self *AgentPersonWatch) leaseState(place *agentsPlace) bool {
	if self.ctx.Err() != nil {
		return false
	}
	if !self.stateLeaseRetryAt.IsZero() && self.client.clock.Now().Before(self.stateLeaseRetryAt) {
		return false
	}
	if place != nil {
		if leased, _ := self.lease(place.agentsRepoId, place.agentsRepo, true); leased {
			self.stateLeaseRetryAt = time.Time{}
			self.stateLeasePause.after(nil)
			return true
		}
	}
	if self.ctx.Err() == nil {
		wait := self.stateLeasePause.after(errAgentsPersonStateUnleased)
		if wait <= 0 {
			wait = DefaultSkillSettings().WatchRetryWait
		}
		self.stateLeaseRetryAt = self.client.clock.Now().Add(wait)
	}
	return false
}

// Reads the current verified count. Startup reconciliation stays pending until a subscription and a verified
// comparison both succeed. An unresolved count is retried on the watch clock.
func (self *AgentPersonWatch) refreshState(place *agentsPlace, leased bool) bool {
	var err error
	if place == nil {
		place, err = self.client.placeWithRepo()
		late := !self.stateLeaseRetryAt.IsZero()
		if leased = self.leaseState(place); leased && late {
			// nothing told of what came to the repo's inbox before
			self.signal()
		}
	}
	var observation *agentsStateObservation
	if err == nil {
		observation, err = self.client.observeState(self.ctx, place, self.stateStarting)
	}
	if self.ctx.Err() != nil {
		return false
	}
	if err != nil {
		observation = nil
	}
	previous, starting := self.stateObservation, self.stateStarting
	self.stateObservation = observation
	self.stateStarting = starting && (!leased || observation == nil)
	self.stateCheckAt = time.Time{}
	if observation != nil {
		self.stateCheckAt = observation.expiresAt
	} else if wait := self.client.settings.WatchRetryWait; 0 < wait {
		self.stateCheckAt = self.client.clock.Now().Add(wait)
	}
	if previous == nil || observation == nil {
		return (previous == nil) != (observation == nil)
	}
	return previous.state.ActiveCount != observation.state.ActiveCount ||
		(starting && !slices.Equal(previous.revisions, observation.revisions))
}

// Notes what the pass begun at started went on without, and whether that differs from before: a card its store gives no
// more leaves the lists and its agent's messages read unverified, and both answer anew once it is given again. A whole
// pass, one that did not fail, asks for each it still needs: one it did not ask for is waited for no more, as a card of a
// repo the member left, since the watch would otherwise read again for as long as it runs.
func (self *AgentPersonWatch) noteWithout(started time.Time, whole bool) bool {
	changed := false
	gone := self.client.goneWithout(started)
	for key := range self.without {
		if !self.client.isWithout(key) || (whole && !slices.Contains(gone, key)) {
			delete(self.without, key)
			changed = true
		}
	}
	for _, key := range gone {
		if !self.without[key] {
			if self.without == nil {
				self.without = map[agentsUnreadKey]bool{}
			}
			self.without[key] = true
			changed = true
		}
	}
	return changed
}

// Takes the outstanding repo change, leaving later changes for the next read.
func (self *AgentPersonWatch) takeChanged() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	changed := self.changed
	self.changed = false
	return changed
}

// Invalidates the person's view while its watch is open.
func (self *AgentPersonWatch) tellChanged(changed bool) {
	if changed && self.args.Changed != nil && self.ctx.Err() == nil {
		self.args.Changed()
	}
}

// Leases repoId's paths once, each change signalling the watch, a change to the agents repo's cards, status or
// summary marking the view changed. Reports whether a local subscription is held, and the error of one that was refused.
func (self *AgentPersonWatch) lease(repoId Id, repo AgentsRepoAccess, agentsRepo bool) (bool, error) {
	self.stateLock.Lock()
	_, leased := self.subscriptions[repoId]
	self.stateLock.Unlock()
	if leased {
		return true, nil
	}
	subscriber, ok := repo.(agentsRepoSubscriber)
	if !ok {
		return false, nil
	}
	paths := []string{agentInboxDirectory}
	if agentsRepo {
		paths = append(paths, agentsPersonChangePaths...)
	}
	subscription, err := subscriber.Subscribe(self.ctx, &EvsSubscribeArgs{
		Paths: paths,
		Changes: func(change *EvsRepoChange) {
			if agentsRepo && (change.Gap || change.WholeRef || slices.ContainsFunc(change.Paths, func(path string) bool {
				return slices.Contains(agentsPersonChangePaths, path)
			})) {
				func() {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					self.changed = true
				}()
			}
			self.signal()
		},
	})
	if err != nil || subscription == nil {
		subscription.Close()
		return false, err
	}
	self.stateLock.Lock()
	standing := self.subscriptions[repoId] != nil
	if standing || self.ctx.Err() != nil {
		self.stateLock.Unlock()
		subscription.Close()
		return standing, nil
	}
	self.subscriptions[repoId] = subscription
	self.stateLock.Unlock()
	return true, nil
}

// The agents repo has no lease, as the pauses before it is asked for again take it.
var errAgentsPersonStateUnleased = errors.New("agents: no change of the agents repo is heard yet")

var errAgentsPersonSeenOwnerChanged = errors.New("agents: the inbox seen records lost their verified owner")

// A verified generation of one member's inbox and the durable store containing its seen records.
type agentsPersonSeenOwner struct {
	network    Id
	sidecar    Id
	member     Id
	repo       Id
	client     Id
	generation int64
	instance   *SidecarInstance
	witness    [sha256.Size]byte
}

// One pass's seen records: the verified owner they were captured for and the store holding them.
type agentsPersonSeen struct {
	owner agentsPersonSeenOwner
	store agentsStoreTaken
}

// What the watch last confirmed of its native seen directory: the open keychain and directory it pinned, the
// witness read there, and whether the baseline's publication was synced.
type agentsPersonSeenControls struct {
	keychain  *keychain
	directory string
	witness   [sha256.Size]byte
	baselined bool
}

// Whether directory is the one these controls confirmed: the same open keychain, directory and witness.
func (self agentsPersonSeenControls) matches(directory agentsPersonSeenDirectory) bool {
	return self.keychain == directory.keychain && self.directory == directory.store.directory && self.witness == directory.witness
}

// Pins a directory to one open keychain and the signed generation installed in it.
type agentsPersonSeenDirectory struct {
	store        *sealedStore
	keychain     *keychain
	identity     *SidecarIdentity
	identityHash [sha256.Size]byte
	witness      [sha256.Size]byte
}

// Opens a seen file, once the pinned signed enrollment is rechecked under the keychain's persist lock.
func (self agentsPersonSeenDirectory) Open(name string) (io.ReadCloser, error) {
	self.keychain.persistLock.Lock()
	defer self.keychain.persistLock.Unlock()
	if err := self.checkEnrollmentWithLock(); err != nil {
		return nil, err
	}
	path, err := self.store.networkPath(name)
	if err != nil {
		return nil, err
	}
	return self.keychain.openSealed(self.store.class, path)
}

// A writer for a seen file, made once the pinned signed enrollment is rechecked; its Commit rechecks it again.
func (self agentsPersonSeenDirectory) Create(name string) (SidecarStoreWriter, error) {
	self.keychain.persistLock.Lock()
	defer self.keychain.persistLock.Unlock()
	if err := self.checkEnrollmentWithLock(); err != nil {
		return nil, err
	}
	path, err := self.store.networkPath(name)
	if err != nil {
		return nil, err
	}
	writer, err := self.keychain.createSealed(self.store.class, path)
	if err != nil {
		return nil, err
	}
	return agentsPersonSeenWriter{sealedFileWriter: writer, directory: self}, nil
}

// A sealed seen-file writer whose commit is fenced at its directory's pinned enrollment.
type agentsPersonSeenWriter struct {
	*sealedFileWriter
	directory agentsPersonSeenDirectory
}

// Publishes the file only while the pinned signed enrollment is still the installed one, checked under the persist
// lock identity persistence holds through its swap and publication.
func (self agentsPersonSeenWriter) Commit() error {
	testHookBarrier("state.commit.before", self.keychain.hookKey)
	err := func() error {
		// Identity persistence uses this same lock through both its durable swap and in-memory publication.
		self.keychain.persistLock.Lock()
		defer self.keychain.persistLock.Unlock()
		if err := self.directory.checkEnrollmentWithLock(); err != nil {
			return err
		}
		return self.sealedFileWriter.commitFile()
	}()
	testHookBarrier("state.commit.after", self.keychain.hookKey)
	return err
}

// The keychain's encoded identity record from the core's secrets namespace; ErrAgentsUnavailable when there is none.
// The caller clears it.
func agentsPersonSeenIdentityRecord(keychain *keychain) ([]byte, error) {
	encoded, err := keychain.getRecord(sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrAgentsUnavailable
	}
	return encoded, err
}

// A prior capture authenticated the signed bytes. Serialize both their recheck and every file swap with a
// signed replacement, including the interval before the running sidecar adopts its new identity.
func (self agentsPersonSeenDirectory) checkEnrollmentWithLock() error {
	encoded, err := agentsPersonSeenIdentityRecord(self.keychain)
	if err != nil {
		return err
	}
	defer clear(encoded)
	if self.identityHash != sha256.Sum256(encoded) {
		return ErrAgentsUnavailable
	}
	document := self.store.instance.currentDocument()
	if document == nil || !slices.ContainsFunc(document.NetworkRecords, func(record SidecarNetworkRecord) bool {
		return !record.ReplaceRequired && record.NetworkId == self.identity.NetworkId && record.SidecarId == self.identity.SidecarId &&
			record.ClientId == self.identity.ClientId && (record.Generation == 0 || record.Generation == self.identity.Generation)
	}) {
		return ErrAgentsUnavailable
	}
	return nil
}

// Syncs the directory holding a seen file, once the pinned enrollment is rechecked, so a visible rename is durable.
func (self agentsPersonSeenDirectory) syncFile(name string) error {
	self.keychain.persistLock.Lock()
	defer self.keychain.persistLock.Unlock()
	if err := self.checkEnrollmentWithLock(); err != nil {
		return err
	}
	path, err := self.store.networkPath(name)
	if err != nil {
		return err
	}
	return self.syncPathWithLock(path)
}

// A sealed writer syncs its bytes before the rename. A successful directory sync confirms the name even
// if the previous writer failed after making the file readable. The pinned handle keeps this sync before a wipe.
func (self agentsPersonSeenDirectory) syncPathWithLock(path string) error {
	self.keychain.commitLock.RLock()
	defer self.keychain.commitLock.RUnlock()
	if err := self.keychain.requireOpen(); err != nil {
		return err
	}
	return self.store.instance.backend.SyncDirectory(networkFilePath(self.keychain.networkId, path))
}

// This random value is encrypted with the seen files, so a lock or root reseal preserves it while wiping
// the network removes it. A reopened keychain must read it before it can resume a receipt from the old handle.
func (self *agentsPersonSeenDirectory) confirmWitnessWithLock(confirmed agentsPersonSeenControls) error {
	path, err := self.store.networkPath(agentsPersonSeenWitnessFile)
	if err != nil {
		return err
	}
	reader, err := self.keychain.openSealed(self.store.class, path)
	if err == nil {
		defer reader.Close()
		encoded, err := io.ReadAll(io.LimitReader(reader, sha256.Size+1))
		if err != nil {
			return err
		}
		if len(encoded) != len(self.witness) {
			return ErrSidecarStoreFailed
		}
		copy(self.witness[:], encoded)
		if self.witness == ([sha256.Size]byte{}) {
			return ErrSidecarStoreFailed
		}
		if confirmed.matches(*self) {
			return nil
		}
		return self.syncPathWithLock(path)
	}
	if !errors.Is(err, ErrSidecarStoreAbsent) {
		return err
	}
	if _, err := io.ReadFull(rand.Reader, self.witness[:]); err != nil {
		return err
	}
	writer, err := self.keychain.createSealed(self.store.class, path)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(self.witness[:]); err != nil {
		return err
	}
	return writer.commitFile()
}

// Pins the agents store's seen directory to its open keychain and to the identity record installed there, whose
// binding must verify and name identity exactly, then reads or makes the directory's witness. ErrAgentsUnavailable
// for a store or record that does not match.
func pinAgentsPersonSeenDirectory(store *sealedStore, identity *SidecarIdentity, confirmed agentsPersonSeenControls) (agentsPersonSeenDirectory, error) {
	if identity.NetworkId == (Id{}) || store.networkId == nil || *store.networkId != identity.NetworkId || store.instance == nil ||
		store.class != agentsStoreName || store.scratch {
		return agentsPersonSeenDirectory{}, ErrAgentsUnavailable
	}
	keychain, err := store.openKeychain()
	if err != nil {
		return agentsPersonSeenDirectory{}, err
	}
	encoded, err := agentsPersonSeenIdentityRecord(keychain)
	if err != nil {
		return agentsPersonSeenDirectory{}, err
	}
	defer clear(encoded)
	record, err := decodeSidecarIdentityRecord(encoded)
	if err != nil {
		return agentsPersonSeenDirectory{}, err
	}
	defer record.keys.erase()
	binding, err := VerifySidecarIdentityBinding(record.binding)
	if err != nil {
		return agentsPersonSeenDirectory{}, err
	}
	if !sameAgentsPersonSeenIdentity(record.identity, identity) || binding.NetworkId != identity.NetworkId ||
		binding.SidecarId != identity.SidecarId || binding.ClientId != identity.ClientId ||
		binding.Generation != identity.Generation || !bytes.Equal(binding.ClientPublicKey, identity.ClientPublicKey) ||
		!bytes.Equal(binding.IdentityPublicKey, identity.IdentityPublicKey) {
		return agentsPersonSeenDirectory{}, ErrAgentsUnavailable
	}
	pinned := agentsPersonSeenDirectory{store: store, keychain: keychain, identity: identity, identityHash: sha256.Sum256(encoded)}
	keychain.persistLock.Lock()
	defer keychain.persistLock.Unlock()
	if err := pinned.checkEnrollmentWithLock(); err != nil {
		return agentsPersonSeenDirectory{}, err
	}
	if err := pinned.confirmWitnessWithLock(confirmed); err != nil {
		return agentsPersonSeenDirectory{}, err
	}
	return pinned, nil
}

// Whether both identities are present and name the same network, sidecar, client, generation and keys.
func sameAgentsPersonSeenIdentity(a, b *SidecarIdentity) bool {
	return a != nil && b != nil && a.NetworkId == b.NetworkId && a.SidecarId == b.SidecarId &&
		a.ClientId == b.ClientId && a.Generation == b.Generation && bytes.Equal(a.ClientPublicKey, b.ClientPublicKey) &&
		bytes.Equal(a.IdentityPublicKey, b.IdentityPublicKey)
}

// The enrolled identity agrees with the member's verified config and the EVS client on this instance.
func agentsPersonSeenIdentity(place *agentsPlace, instance *SidecarInstance) *SidecarIdentity {
	authority, verified := place.authority.(*agentsStateAuthority)
	repo, native := place.agentsRepo.(*EvsRepo)
	if !verified || !native || repo.RepoId() != place.agentsRepoId {
		return nil
	}
	client := repo.Client()
	networkId := authority.state.NetworkId()
	transportStore, local := client.args.Store.(*sealedStore)
	if !local || transportStore.instance != instance || client.NetworkId() != networkId || client.args.Identity == nil {
		return nil
	}
	identity := client.args.Identity()
	if identity == nil || identity.NetworkId != networkId || identity.SidecarId != place.sidecarId ||
		identity.ClientId == (Id{}) || identity.Generation <= 0 ||
		!authority.state.IdentityKeyMatches(place.sidecarId, identity.IdentityPublicKey) {
		return nil
	}
	return identity
}

// Captures one pass's seen directory for its authenticated actor. Alternate AgentsClient backends supply
// their own verified placement and a directory capability, which is kept through any retry.
func (self *AgentPersonWatch) personSeen(place *agentsPlace) (*agentsPersonSeen, error) {
	store := agentsStoreTaken{client: self.client}
	directory, err := store.file(agentsPersonSeenName)
	if err != nil {
		return nil, err
	}
	owner := agentsPersonSeenOwner{sidecar: place.sidecarId, member: place.memberId, repo: place.agentsRepoId}
	if owner.sidecar == (Id{}) || owner.member == (Id{}) || owner.repo == (Id{}) {
		return nil, ErrAgentsUnavailable
	}
	sealed, nativeStore := directory.(*sealedStore)
	_, nativeAuthority := place.authority.(*agentsStateAuthority)
	_, nativeRepo := place.agentsRepo.(*EvsRepo)
	if nativeStore || nativeAuthority || nativeRepo {
		if !nativeStore {
			return nil, ErrAgentsUnavailable
		}
		before := agentsPersonSeenIdentity(place, sealed.instance)
		if before == nil {
			return nil, ErrAgentsUnavailable
		}
		pinned, err := pinAgentsPersonSeenDirectory(sealed, before, self.seenControls)
		if err != nil {
			return nil, err
		}
		after := agentsPersonSeenIdentity(place, sealed.instance)
		if !sameAgentsPersonSeenIdentity(before, after) {
			return nil, ErrAgentsUnavailable
		}
		owner.network = before.NetworkId
		owner.client = before.ClientId
		owner.generation = before.Generation
		owner.instance = sealed.instance
		owner.witness = pinned.witness
		if !self.seenControls.matches(pinned) {
			self.seenControls = agentsPersonSeenControls{
				keychain: pinned.keychain, directory: sealed.directory, witness: pinned.witness,
			}
		}
		directory = pinned
	}
	store.directory = directory
	return &agentsPersonSeen{owner: owner, store: store}, nil
}

// Rechecks ownership before making a captured claim current. It does not choose another store for the claim.
func (self *AgentPersonWatch) checkSeenOwner(owner agentsPersonSeenOwner) error {
	place, err := self.client.placeWithRepo()
	if err != nil {
		return err
	}
	if place.sidecarId != owner.sidecar || place.memberId != owner.member || place.agentsRepoId != owner.repo {
		return ErrAgentsUnavailable
	}
	if owner.instance != nil {
		identity := agentsPersonSeenIdentity(place, owner.instance)
		if identity == nil || identity.NetworkId != owner.network || identity.ClientId != owner.client ||
			identity.Generation != owner.generation {
			return ErrAgentsUnavailable
		}
	}
	return nil
}

// Whether the directory holds the inbox's baseline marker; ErrSidecarStoreFailed for a marker that says anything else.
func agentsPersonBaselineExists(directory agentsTakenDirectoryAccess) (bool, error) {
	reader, err := directory.Open(agentsPersonBaselineFile)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	payload, err := io.ReadAll(io.LimitReader(reader, 2))
	if err != nil {
		return false, err
	}
	if string(payload) != "1" {
		return false, ErrSidecarStoreFailed
	}
	return true, nil
}

// Confirms a visible baseline's publication before using it to decide what to deliver. A custom store
// exposes only Commit, so a failed publication there leaves one receipt in the client's claims.
func (self *AgentPersonWatch) confirmBaselineWithLock(owner agentsPersonSeenOwner, directory agentsTakenDirectoryAccess, baselined bool) (bool, error) {
	if native, ok := directory.(agentsPersonSeenDirectory); ok {
		confirmed := self.seenControls.matches(native)
		if baselined && (!confirmed || !self.seenControls.baselined) {
			if err := native.syncFile(agentsPersonBaselineFile); err != nil {
				return false, err
			}
		}
		if confirmed {
			self.seenControls.baselined = baselined
		}
		return baselined, nil
	}
	key := agentsPersonMessageKey{owner: owner, baseline: true}
	pending := self.client.personMessageClaims[key]
	if pending == nil {
		return baselined, nil
	}
	visible, err := agentsPersonBaselineExists(pending.directory)
	if err != nil {
		return false, err
	}
	if !visible {
		// A failure before a visible rename leaves the next pass to finish baselining.
		delete(self.client.personMessageClaims, key)
		return agentsPersonBaselineExists(directory)
	}
	if err := self.checkSeenOwner(owner); err != nil {
		return false, err
	}
	if err := self.commitBaselineWithLock(owner, pending.directory); err != nil {
		return false, err
	}
	return agentsPersonBaselineExists(directory)
}

// Writes and commits the baseline marker. A native directory's outcome goes to the watch's controls; a custom
// store's failed commit stays one pending receipt in the client's claims, until a commit succeeds.
func (self *AgentPersonWatch) commitBaselineWithLock(owner agentsPersonSeenOwner, directory agentsTakenDirectoryAccess) error {
	writer, err := directory.Create(agentsPersonBaselineFile)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write([]byte("1")); err != nil {
		return err
	}
	if err := self.ctx.Err(); err != nil {
		return err
	}
	err = writer.Commit()
	if native, ok := directory.(agentsPersonSeenDirectory); ok {
		if self.seenControls.matches(native) {
			self.seenControls.baselined = err == nil
		}
		return err
	}
	key := agentsPersonMessageKey{owner: owner, baseline: true}
	if err == nil {
		delete(self.client.personMessageClaims, key)
	} else {
		if self.client.personMessageClaims == nil {
			self.client.personMessageClaims = map[agentsPersonMessageKey]*agentsPersonMessageClaim{}
		}
		self.client.personMessageClaims[key] = &agentsPersonMessageClaim{directory: directory}
	}
	return err
}

// Publishes the first baseline once the admitted silent seen write has committed.
func (self *AgentPersonWatch) finishBaseline(seen *agentsPersonSeen) error {
	if err := self.retrySeenMarkers(seen); err != nil {
		return err
	}
	client := self.client
	client.takenLock.Lock()
	defer client.takenLock.Unlock()
	if err := self.ctx.Err(); err != nil {
		return err
	}
	if err := self.checkSeenOwner(seen.owner); err != nil {
		return err
	}
	directory := seen.store.directory
	baselined, err := agentsPersonBaselineExists(directory)
	if err != nil {
		return err
	}
	baselined, err = self.confirmBaselineWithLock(seen.owner, directory, baselined)
	if err != nil || baselined {
		return err
	}
	if pending := client.baselineMessageWithLock(seen.owner); pending != nil {
		self.waitForSeenWrite(pending)
		return nil
	}
	return self.commitBaselineWithLock(seen.owner, directory)
}

// An inbox pass reads every thread of the member's repos. Their new messages are told or, at baseline, marked seen. A repo
// without a lease is read all the same, and an *agentsUnleasedError says so where nothing else failed.
func (self *AgentPersonWatch) pass(place *agentsPlace) error {
	ctx := self.ctx
	if err := ctx.Err(); err != nil {
		return err
	}
	client := self.client
	seen, err := self.personSeen(place)
	if err != nil {
		return err
	}
	baselined, err := agentsPersonBaselineExists(seen.store.directory)
	if err != nil {
		return err
	}
	client.takenLock.Lock()
	baselined, err = self.confirmBaselineWithLock(seen.owner, seen.store.directory, baselined)
	client.takenLock.Unlock()
	if err != nil {
		return err
	}
	if err := self.retireOtherSeenOwners(seen); err != nil {
		return err
	}
	if err := self.retrySeenMarkers(seen); err != nil {
		return err
	}
	repoIds, err := agentsMemberRepos(ctx, client, place)
	if err != nil {
		return err
	}
	person := agentsPersonName(ctx, client)
	var firstErr, leaseErr error
	waitingForDelivery := false
	for _, repoId := range repoIds {
		repo := client.args.Repo(repoId)
		if repo == nil {
			continue
		}
		if self.args.Changed == nil || repoId != place.agentsRepoId {
			if _, err := self.lease(repoId, repo, repoId == place.agentsRepoId); err != nil && leaseErr == nil {
				leaseErr = &agentsUnleasedError{err: err}
			}
		}
		threads, err := client.threadIds(ctx, place, repoId, repo)
		if err != nil {
			firstErr = errors.Join(firstErr, err)
			continue
		}
		for _, threadId := range threads {
			thread, err := client.readThread(ctx, place, repoId, repo, threadId)
			if err != nil {
				firstErr = errors.Join(firstErr, err)
				continue
			}
			for _, message := range thread.Messages {
				waiting, err := self.takeMessage(seen, message, person, baselined)
				if err != nil {
					return err
				}
				if waiting {
					waitingForDelivery = true
					break
				}
			}
		}
	}
	if !baselined && firstErr == nil && !waitingForDelivery {
		firstErr = self.finishBaseline(seen)
	}
	if firstErr == nil {
		return leaseErr
	}
	return firstErr
}

// The same thread and message identity the durable seen record uses. A baseline publication uses only the owner.
type agentsPersonMessageKey struct {
	owner    agentsPersonSeenOwner
	thread   AgentThreadId
	message  AgentMessageId
	baseline bool
}

// A watch owns the callback or seen write while busy. A failed seen write remembers how the message was taken.
type agentsPersonMessageClaim struct {
	busy          bool
	delivered     bool
	baselineWrite bool
	retired       bool
	directory     agentsTakenDirectoryAccess
	waiters       map[*AgentPersonWatch]struct{}
}

// Registers a pass to wake once the claim settles, with takenLock held.
func (self *agentsPersonMessageClaim) addWaiter(watch *AgentPersonWatch) {
	if self.waiters == nil {
		self.waiters = map[*AgentPersonWatch]struct{}{}
	}
	self.waiters[watch] = struct{}{}
}

// An authenticated replacement retires old claims explicitly. A temporarily unavailable place or store never
// reaches this point. A callback there can return, but its claim can no longer commit.
func (self *AgentPersonWatch) retireOtherSeenOwners(seen *agentsPersonSeen) error {
	client := self.client
	client.takenLock.Lock()
	defer client.takenLock.Unlock()
	if err := self.ctx.Err(); err != nil {
		return err
	}
	if err := self.checkSeenOwner(seen.owner); err != nil {
		return err
	}
	if directory, native := seen.store.directory.(agentsPersonSeenDirectory); native {
		directory.keychain.persistLock.Lock()
		defer directory.keychain.persistLock.Unlock()
		if err := directory.checkEnrollmentWithLock(); err != nil {
			return err
		}
	}
	replaced := false
	for key, claim := range client.personMessageClaims {
		if key.owner == seen.owner || claim.retired {
			continue
		}
		replaced = true
		if claim.busy {
			claim.retired = true
		} else {
			delete(client.personMessageClaims, key)
		}
		for waiter := range claim.waiters {
			waiter.signal()
		}
		claim.waiters = nil
	}
	if replaced {
		return errAgentsPersonSeenOwnerChanged
	}
	return nil
}

// Reads the durable marker and takes the delivery claim together, so watches cannot both take an unread message.
func (self *AgentPersonWatch) claimMessage(seen *agentsStoreTaken, key agentsPersonMessageKey) (*agentsPersonMessageClaim, bool, error) {
	client := self.client
	client.takenLock.Lock()
	defer client.takenLock.Unlock()
	if err := self.checkSeenOwner(key.owner); err != nil {
		return nil, false, err
	}
	claim := client.personMessageClaims[key]
	if claim != nil {
		if claim.retired {
			return nil, false, errAgentsPersonSeenOwnerChanged
		}
		if claim.busy {
			claim.addWaiter(self)
			return nil, true, nil
		}
		if key.owner.instance != nil {
			// A native owner includes the unchanged sealed store witness as well as the signed generation.
			claim.directory = seen.directory
		}
	} else {
		taken, err := seen.readWithLock(agentsPersonSeenName, key.thread)
		if err != nil || taken[key.message.String()] {
			return nil, false, err
		}
		// A delivered marker failure stops new admissions until it settles. Only callbacks that already
		// hold a claim can add debt now, so it cannot grow with subsequent unread messages.
		for pendingKey, pending := range client.personMessageClaims {
			if pendingKey.owner == key.owner && pending.delivered && !pending.retired {
				self.waitForSeenWrite(pending)
				return nil, true, nil
			}
		}
		claim = &agentsPersonMessageClaim{directory: seen.directory}
		if client.personMessageClaims == nil {
			client.personMessageClaims = map[agentsPersonMessageKey]*agentsPersonMessageClaim{}
		}
		client.personMessageClaims[key] = claim
	}
	claim.busy = true
	return claim, false, nil
}

// The client admits one silent seen write at a time while its baseline is missing.
func (self *AgentsClient) baselineMessageWithLock(owner agentsPersonSeenOwner) *agentsPersonMessageClaim {
	for key, claim := range self.personMessageClaims {
		if key.owner == owner && claim.baselineWrite && !claim.retired {
			return claim
		}
	}
	return nil
}

// An active write will wake this watch. An unowned write must be picked up on the next pass.
// The caller holds takenLock.
func (self *AgentPersonWatch) waitForSeenWrite(claim *agentsPersonMessageClaim) {
	if claim.busy {
		claim.addWaiter(self)
	} else {
		self.signal()
	}
}

// Rechecks the baseline after the message was read and admits a silent write before publication.
func (self *AgentPersonWatch) baselineForMessage(key agentsPersonMessageKey, claim *agentsPersonMessageClaim) (baselined, waiting bool, err error) {
	self.client.takenLock.Lock()
	defer self.client.takenLock.Unlock()
	if claim.retired {
		return false, false, errAgentsPersonSeenOwnerChanged
	}
	baselined, err = agentsPersonBaselineExists(claim.directory)
	if err != nil {
		return false, false, err
	}
	baselined, err = self.confirmBaselineWithLock(key.owner, claim.directory, baselined)
	if err != nil || baselined {
		return baselined, false, err
	}
	if pending := self.client.baselineMessageWithLock(key.owner); pending != nil {
		self.waitForSeenWrite(pending)
		return false, true, nil
	}
	claim.baselineWrite = true
	return false, false, nil
}

// Settles an owed seen write by identity, even if its message is absent from the list. A freshly authenticated
// handle to the same durable native store can finish work that began before a lock.
func (self *AgentPersonWatch) retrySeenMarkers(seen *agentsPersonSeen) error {
	client := self.client
	for {
		if err := self.ctx.Err(); err != nil {
			return err
		}
		var key agentsPersonMessageKey
		var claim *agentsPersonMessageClaim
		client.takenLock.Lock()
		for pendingKey, pending := range client.personMessageClaims {
			if pendingKey.owner == seen.owner && !pending.busy && !pending.retired && (pending.delivered || pending.baselineWrite) {
				key, claim = pendingKey, pending
				claim.busy = true
				if seen.owner.instance != nil {
					claim.directory = seen.store.directory
				}
				break
			}
		}
		client.takenLock.Unlock()
		if claim == nil {
			return nil
		}
		if err := self.releaseMessage(key, claim, claim.delivered, true); err != nil {
			return err
		}
	}
}

// Completes the claim without changing stores. A failed commit and the debt it creates are published together.
func (self *AgentPersonWatch) releaseMessage(key agentsPersonMessageKey, claim *agentsPersonMessageClaim, delivered, write bool) error {
	client := self.client
	client.takenLock.Lock()
	var err error
	if claim.retired {
		err = errAgentsPersonSeenOwnerChanged
	} else if write {
		err = self.checkSeenOwner(key.owner)
		if err == nil {
			seen := &agentsStoreTaken{client: client, directory: claim.directory}
			err = seen.takeWithLock(agentsPersonSeenName, key.thread, key.message, delivered || claim.baselineWrite)
		}
	}
	waiters := claim.waiters
	claim.waiters = nil
	if !claim.retired && (!write || err != nil) && (delivered || claim.baselineWrite) {
		claim.busy = false
		claim.delivered = delivered
	} else {
		delete(client.personMessageClaims, key)
	}
	client.takenLock.Unlock()
	for waiter := range waiters {
		waiter.signal()
	}
	return err
}

// A closed watch no longer needs another pass after a competing callback finishes.
func (self *AgentPersonWatch) dropMessageWaits() {
	self.client.takenLock.Lock()
	defer self.client.takenLock.Unlock()
	for _, claim := range self.client.personMessageClaims {
		delete(claim.waiters, self)
	}
}

// Delivers one claimed message and commits its seen marker. A concurrent claim holds the rest of this thread.
func (self *AgentPersonWatch) takeMessage(seen *agentsPersonSeen, read *AgentMessageRead, person AgentName, baselined bool) (bool, error) {
	if err := self.ctx.Err(); err != nil {
		return false, err
	}
	key := agentsPersonMessageKey{owner: seen.owner, thread: read.Message.Thread, message: read.Message.Id}
	claim, waiting, err := self.claimMessage(&seen.store, key)
	if claim == nil {
		return waiting, err
	}
	delivered, finished := claim.delivered, false
	defer func() {
		if !finished {
			self.releaseMessage(key, claim, delivered, false)
		}
	}()
	if !delivered && !baselined && !claim.baselineWrite {
		baselined, waiting, err = self.baselineForMessage(key, claim)
		if waiting || err != nil {
			return waiting, err
		}
	}
	if err := self.ctx.Err(); err != nil {
		return false, err
	}
	if !delivered && baselined && !claim.baselineWrite {
		if self.args.Deliver != nil {
			if err := self.args.Deliver(agentThreadMessageOf(read), agentsNotificationOf(read, person)); err != nil {
				return false, err
			}
			delivered = true
		} else if self.args.Message != nil {
			self.args.Message(agentThreadMessageOf(read), agentsNotificationOf(read, person))
			delivered = true
		}
	}
	if !delivered && self.ctx.Err() != nil {
		return false, self.ctx.Err()
	}
	finished = true
	return false, self.releaseMessage(key, claim, delivered, true)
}

// The notification a message gives: another sender's message to the person's me, to one of the member's agents or to
// every agent; nil for the person's own words and support's notices.
func agentsNotificationOf(read *AgentMessageRead, person AgentName) *AgentNotification {
	trust := read.Trust
	if read.isOwnPerson() || trust.Class == AgentMessageTrustSupport || read.Message.Kind == AgentMessageKindSupport {
		return nil
	}
	message := read.Message
	notification := &AgentNotification{
		Thread: message.Thread.String(), Repo: agentCardIdText(read.RepoId), Id: message.Id.String(), To: agentMessageToAll,
		Subject: message.Subject, Trust: string(trust.Class),
	}
	if trust.FromVerified && trust.Sender.Name != "" {
		notification.Sender = string(trust.Sender.Name)
	} else {
		notification.Sender = "sidecar " + trust.Sender.SidecarId.String()
	}
	if message.To != nil {
		notification.To = string(message.To.Name)
		notification.ToPerson = message.To.Name == person
	}
	return notification
}

// What the person sends (§20.7's kind (a)): a message, a broadcast, a reply or a close.
type AgentPersonSendArgs struct {
	// The recipient's name, "*" in a thread to all; "" for a broadcast, or for a reply to the thread's last sender.
	To      string
	Subject string
	Body    string
	// The thread to continue or close.
	Thread string
	// Opens a thread to every agent.
	Broadcast bool
	// Scope of a new broadcast, empty or mine for this member, team for the Team inbox.
	Scope string
	// Writes kind close in Thread.
	Close bool
	Refs  []*AgentToolRef
}

// Writes the person's own message (§20.7's kind (a)): a push bound to no run, from an untagged consented device of the
// member, the person's me registered first so replies have its repo to land in. Only the device's input path calls it:
// the sdk's Agents().Send, Broadcast and a remote app's agents.send, and ur agents send, broadcast and reply confirmed
// on /dev/tty with no harness among the caller's ancestors (agents_daemon.go); never a tool. A reply with no to answers
// the thread's last other sender by its verified provenance, a thread to all's opener first.
func (self *AgentsClient) SendAsPerson(ctx context.Context, args *AgentPersonSendArgs) (*AgentSendToolResult, error) {
	if args == nil || (!args.Close && args.Body == "") {
		return nil, fmt.Errorf("%w: a message's body", ErrAgentToolArguments)
	}
	if err := agentsCheckBroadcastScope(args.Scope, args.Broadcast && args.Thread == "" && args.To == "" && !args.Close); err != nil {
		return nil, err
	}
	var teamInboxId Id
	if args.Scope == AgentFindScopeTeam {
		place, err := self.place()
		if err != nil {
			return nil, err
		}
		if !place.authority.UntaggedConsented(place.sidecarId, place.memberId) {
			return nil, ErrAgentsNotWriter
		}
		if teamInboxId, err = self.EnsureTeamInbox(ctx); err != nil {
			return nil, err
		}
	}
	refs, err := agentToolRefs(args.Refs)
	if err != nil {
		return nil, err
	}
	if _, err := self.RegisterMe(ctx, &AgentRegisterMeArgs{}); err != nil {
		return nil, err
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	send := &AgentSendArgs{Person: true, Subject: args.Subject, Body: args.Body, Refs: refs, teamInboxId: teamInboxId}
	toAll := args.To == agentMessageToAll
	var sent *AgentSendResult
	switch {
	case args.Thread == "" && (args.Close || toAll):
		return nil, fmt.Errorf("%w: a close or a message to all continues a thread", ErrAgentToolArguments)
	case args.Thread == "" && args.Broadcast:
		sent, err = self.Broadcast(ctx, send)
	case args.Thread == "":
		if send.To, err = ParseAgentName(args.To, self.settings); err != nil {
			return nil, fmt.Errorf("%w: to is an agent's name", ErrAgentToolArguments)
		}
		sent, err = self.Send(ctx, send)
	default:
		sent, err = self.personContinue(ctx, place, args, send, toAll)
	}
	if err != nil {
		return nil, agentToolSendError(err)
	}
	return agentSendToolResultOf(sent), nil
}

// The person's reply, answer to all or close in args.Thread: the thread found in the member's repos, its recipient
// named, or taken from the replied message's provenance (agentsReplyRecipient), and written as the person's.
func (self *AgentsClient) personContinue(ctx context.Context, place *agentsPlace, args *AgentPersonSendArgs, send *AgentSendArgs,
	toAll bool) (*AgentSendResult, error) {
	thread, err := ParseAgentThreadId(args.Thread)
	if err != nil {
		return nil, fmt.Errorf("%w: the thread", ErrAgentToolArguments)
	}
	repoId, read, err := agentsThreadRepo(ctx, self, "", thread)
	if err != nil {
		return nil, err
	}
	// a thread to every agent: the agents repo's, or the Team inbox's
	inAgentsRepo := repoId == place.agentsRepoId || (repoId == place.teamInboxId && repoId != (Id{}))
	if toAll && !inAgentsRepo {
		return nil, fmt.Errorf("%w: to \"*\" continues a thread to every agent", ErrAgentToolArguments)
	}
	send.Thread, send.ThreadRepoId = thread, repoId
	switch {
	case toAll:
	case args.To != "":
		if send.To, err = ParseAgentName(args.To, self.settings); err != nil {
			return nil, fmt.Errorf("%w: to is an agent's name", ErrAgentToolArguments)
		}
		if repoId == place.teamInboxId {
			// in the Team inbox a named recipient is this member's agent, by its address
			address := agentsMemberAddress(ctx, self, send.To)
			if address == nil {
				return nil, fmt.Errorf("%w: %s", ErrAgentCardAbsent, send.To)
			}
			send.To, send.ToAddress = "", address
		}
	case !args.Close || !inAgentsRepo:
		// a close in a thread to all goes to all; any other answer goes to the thread's other side, by its address
		// where it is another member's
		target, err := agentsReplyRecipient(ctx, self, "", true, read, inAgentsRepo)
		if err != nil {
			return nil, err
		}
		agentsSetRecipient(place, send, target)
	}
	if args.Close {
		return self.Close(ctx, &AgentCloseArgs{Person: true, Thread: thread, RepoId: repoId, To: send.To, ToAddress: send.ToAddress})
	}
	if toAll {
		return self.Broadcast(ctx, send)
	}
	return self.Send(ctx, send)
}

// Whether read is a thread to every agent: one of the agents repo or the Team inbox, unless it was opened there to one
// agent, as the person's to an agent with no repo is (personMessageRepo).
func agentsThreadToAll(place *agentsPlace, read *AgentThreadRead) bool {
	if read.RepoId != place.agentsRepoId && read.RepoId != place.teamInboxId {
		return false
	}
	return !slices.ContainsFunc(read.Messages, func(message *AgentMessageRead) bool {
		return message.Message.Seq == 1 && message.Message.To != nil
	})
}

// What the person's inbox reads.
type AgentPersonInboxArgs struct {
	// One thread; empty for the person's threads.
	Thread string
	// The answer may feed a model: a message that taints has its text withheld unless Include, which taints first.
	ForModel   bool
	Include    bool
	TaintFirst func(ctx context.Context) error
}

// One thread of the person's inbox.
type AgentPersonThread struct {
	Thread string `json:"thread"`
	Repo   string `json:"repo"`
	Closed bool   `json:"closed,omitempty"`
	// A thread to every agent.
	ToAll    bool                 `json:"to_all,omitempty"`
	Messages []*AgentInboxMessage `json:"messages"`
	// The newest message's time, which the threads are ordered by, newest first.
	Latest string `json:"latest"`
	latest time.Time
}

// The person's inbox.
type AgentPersonInbox struct {
	Threads []*AgentPersonThread `json:"threads"`
	// Messages past the answer's bounds, counted and not listed.
	More int `json:"more,omitempty"`
	// Messages not shown yet, each written over more often than one read walks: the next read goes on with them.
	NotRead int `json:"not_read,omitempty"`
	// Messages whose text was withheld from a caller that may feed a model.
	Withheld int `json:"withheld,omitempty"`
	// The answer holds a message that taints: the caller's runs were tainted first.
	Untrusted bool `json:"untrusted,omitempty"`
}

// The person's threads (§20.7's person in a thread): each thread of the member's repos the person wrote in, one to the
// person's me, or one to every agent, every message of it, newest thread first, within SkillSettings'
// InboxResultMessageCount and InboxResultByteCount; or the one thread asked for. The threads of an agent whose repo's
// first key this device waits for come with the key (agentsRepoKeyless). The person's view shows every text; a
// caller that may feed a model (ForModel) gets a message that taints withheld, or its text once TaintFirst tainted its
// runs (Include).
func (self *AgentsClient) PersonInbox(ctx context.Context, args *AgentPersonInboxArgs) (*AgentPersonInbox, error) {
	if args == nil {
		args = &AgentPersonInboxArgs{}
	}
	if args.ForModel && args.Include && args.TaintFirst == nil {
		return nil, ErrAgentsTaintFirst
	}
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	person := agentsPersonName(ctx, self)
	threads := []*AgentThreadRead{}
	notRead := 0
	if args.Thread != "" {
		thread, err := ParseAgentThreadId(args.Thread)
		if err != nil {
			return nil, fmt.Errorf("%w: the thread", ErrAgentToolArguments)
		}
		_, read, err := agentsThreadRepo(ctx, self, "", thread)
		if err != nil {
			return nil, err
		}
		threads = append(threads, read)
		notRead = read.NotRead
	} else {
		repoIds, err := agentsMemberRepos(ctx, self, place)
		if err != nil {
			return nil, err
		}
		for _, repoId := range repoIds {
			repo := self.args.Repo(repoId)
			if repo == nil {
				continue
			}
			threadIds, err := self.listedThreadIds(ctx, place, repoId, repo)
			if err != nil {
				return nil, err
			}
			for _, threadId := range threadIds {
				read, err := self.readThread(ctx, place, repoId, repo, threadId)
				if err != nil {
					return nil, err
				}
				notRead += read.NotRead
				if slices.ContainsFunc(read.Messages, func(message *AgentMessageRead) bool {
					to := message.Message.To
					return message.isOwnPerson() || (to == nil && (repoId == place.agentsRepoId || repoId == place.teamInboxId)) ||
						(to != nil && to.MemberId == place.memberId && to.Name == person)
				}) {
					threads = append(threads, read)
				}
			}
		}
	}
	inbox := &AgentPersonInbox{Threads: []*AgentPersonThread{}, NotRead: notRead}
	type pair struct {
		thread *AgentPersonThread
		read   *AgentThreadRead
	}
	pairs := []*pair{}
	for _, read := range threads {
		thread := &AgentPersonThread{Thread: read.Thread.String(), Repo: agentCardIdText(read.RepoId), Closed: read.Closed,
			ToAll: agentsThreadToAll(place, read), Messages: []*AgentInboxMessage{}}
		for _, message := range read.Messages {
			if message.Time.After(thread.latest) {
				thread.latest = message.Time
			}
		}
		thread.Latest = agentCardTimeText(thread.latest)
		pairs = append(pairs, &pair{thread: thread, read: read})
	}
	slices.SortFunc(pairs, func(a *pair, b *pair) int {
		if !a.thread.latest.Equal(b.thread.latest) {
			return b.thread.latest.Compare(a.thread.latest)
		}
		return strings.Compare(a.thread.Thread+a.thread.Repo, b.thread.Thread+b.thread.Repo)
	})
	// the bounds, newest threads first, one message always
	count, byteCount := 0, 0
	taints := false
	for _, pair := range pairs {
		thread, read := pair.thread, pair.read
		for _, message := range read.Messages {
			size := len(message.Message.Subject) + len(message.Message.Body)
			if 0 < count && (self.settings.InboxResultMessageCount <= count || self.settings.InboxResultByteCount < byteCount+size) {
				inbox.More += 1
				continue
			}
			count, byteCount = count+1, byteCount+size
			out := agentInboxMessageOf(message)
			if out.Taints {
				taints = true
				if args.ForModel && !args.Include {
					out.Subject, out.Body, out.Withheld = "", "", true
					inbox.Withheld += 1
				}
			}
			thread.Messages = append(thread.Messages, out)
		}
		if 0 < len(thread.Messages) {
			inbox.Threads = append(inbox.Threads, thread)
		}
	}
	if args.ForModel && args.Include && taints {
		// the taint goes first, write-ahead: a failure returns nothing
		if err := args.TaintFirst(ctx); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAgentsTaintFirst, err)
		}
		inbox.Untrusted = true
	}
	return inbox, nil
}
