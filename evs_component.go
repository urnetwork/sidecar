//go:build !sidecar_http && !ios_extension

// The evs SidecarComponent (§5.4): an EvsClient on a Sidecar's client generations. The client itself lives for the
// network, holding its pins and read records across generations; the component follows each generation's env so a
// hint on evs:<repo_id> (§11.10) reaches the client through the generation's own queue, with zero wait on the way in
// (D-CORE-3), and ends with it.
//
// Hints arrive through the generation's Subprotocol.Subscribe on the evs: family (§6.8): a notice carrying an
// EvsHeadChanged goes to ReceiveHint, and a reset's notice to receiveResync, each through the generation's queue, and
// the client's subscriptions read what they call for (evs_hint.go). What every read relies on of a notice is taken as it
// arrives, before the queue and before any other subscriber of the feed hears of it (subscribeFirst), since what that
// one wakes may read the ref at once; a reconnect, a new generation and a holder's stream that opens are taken so too,
// for the notices lost before them. Hints carry no authority either way: every read verifies whatever it finds. A
// hint's work on the queue does no I/O: the mapper's tick it asks for runs on the mapper's loop (runMapper), since a
// tick reads the head fresh and may build, upload and commit a map, which on the queue would hold every later hint
// behind it until the bounded queue dropped them, each a commit no subscriber heard of until a later hint or the hourly
// resync. Whichever call raises the pin first, the tick's read or the subscriber's, the subscriptions raise the changes
// it passed (evs_subscribe.go's marks row).
//
// The repo's prefix write rules (EVS1-M6-04, EVS1-M6-05): each generation runs the prefix timer, which on a device
// whose composition repairs passes the repair runner and the owed pin pushes every RepairPassInterval; the Sidecar
// files a next rule set through `ur evs rules` (FilePrefixRules), reading the subjects it names against its verified
// state and config head, and sends the filer's pin pushes once its log holds the set. All of it is dark at launch
// (QD-1032): with the client's prefix settings off, the defaults, no timer runs and FilePrefixRules files nothing,
// answering ErrAclPrefixRulesDeferred.
//
// A store a device holds raises its own hints (§6.8's Local stores, §9.9's kind 2; STORAGE-814 T43): where the
// transport the client reaches its store over carries a hints stream (StorageHintSource: the holder's evs/store, or
// this device's own service in process), each generation keeps that stream open into a holder lane of its push feed
// (EvsClient.runHolderHints, evs_holder_hints.go), so the subscription above hears the holder's hints as it hears the resident's, and so do gkm's
// hints and every other subscriber of the feed. A swap of the client's store (SetStoreEndpoint) closes the old
// store's stream and opens the new one's. The hosted store carries none, its hints being api's, but for that of a store
// that still moves up to it (storage_follow.go's hints row). A holder keeps its leases in memory, lost at its restart, so
// each time the stream's reset completes the subscriptions re-create theirs at once (holderHintsOpened; §11.10's Local
// stores).
//
// connect legs only: the sidecar_http leg runs no component (§18.10). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The evs component.
type EvsComponent struct {
	client *EvsClient
	// removes the storage status's sources the client fills, nil where the composition registers none
	removeStatus func()

	stateLock sync.Mutex
	// the running generation, nil between generations
	attachment          *evsComponentAttachment
	removeEffectLookups func()
	closed              bool
}

// One generation the component follows, and how many of its notices stand in its queue, taken and not yet run.
type evsComponentAttachment struct {
	env         *SidecarEnv
	queuedCount atomic.Int64
}

// The component of client, which AddComponent or NewSidecar attaches. A client the composition did not enable the
// repo's prefix write rules on is enabled here with the defaults (EVS1-M6-04; DESIGN-DETAILS 16.2.5): a ruled repo is
// read through the judge on every composition that runs evs once the rules run, and the defaults keep them dark
// (QD-1032). A judge a composition installed stays as it was, its settings and repairs with it.
func NewEvsComponent(client *EvsClient) *EvsComponent {
	if client.installedPrefixJudge() == nil {
		client.EnablePrefixRules(nil)
	}
	component := &EvsComponent{client: client}
	if register := client.args.RegisterStatus; register != nil {
		// the storage status's fields this client fills, once for the client's life (§5.4): the write queue's count,
		// the quiet sync status (evs_queue.go), the cache's bytes (evs_mirror_cache.go), and what an
		// import took (evs_imported_aside.go)
		removeQueue := register("queue", client.fillQueueStatus)
		removeCache := register("cache", client.FillCacheStatus)
		removeImport := register("import", client.fillImportStatus)
		component.removeStatus = func() {
			removeQueue()
			removeCache()
			removeImport()
		}
	}
	return component
}

// "evs".
func (self *EvsComponent) Name() string {
	return evsComponentName
}

// The component's client.
func (self *EvsComponent) Client() *EvsClient {
	return self.client
}

// Installs this component's approval lookups before its host publishes it as
// the network's EVS client. Clients without the host binding keep their
// explicit lookup registrations.
func (self *EvsComponent) bindSidecar(running *Sidecar) error {
	owner := func() *Sidecar {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		return self.client.effectLookupSidecar
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.removeEffectLookups != nil {
		return fmt.Errorf("%w: the EVS component was already used", errInvalidSettings)
	}
	if owner == nil {
		return nil
	}
	if owner != running {
		return fmt.Errorf("%w: the EVS client is bound to another sidecar", errInvalidSettings)
	}
	lookup := NewEvsEffectLookup(self.client)
	self.removeEffectLookups = registerEvsEffectLookups(running, func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error) {
		if running.EvsClient() != self.client || !running.matchesEvsIdentity(self.client) {
			return nil, ErrEvsNoConfig
		}
		return lookup(ctx, canonical, effectKey)
	}, true)
	return nil
}

// The enrolled member's verified client, or the daemon's current EVS component. A stopped replica withholds both.
func (self *Sidecar) EvsClient() *EvsClient {
	if (self.ctx != nil && self.ctx.Err() != nil) || self.StorageJoinRebinding() {
		return nil
	}
	if replica := self.registeredMemberReplica(); replica != nil {
		return replica.Evs()
	}
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return nil
	}
	for _, component := range leg.componentList() {
		if evs, ok := component.(*EvsComponent); ok {
			return evs.Client()
		}
	}
	return nil
}

// Tells the client of repos that came to the hosted service, so that it asks there next.
func init() {
	sidecarHostedReposCame = func(sidecar *Sidecar) {
		if client := sidecar.EvsClient(); client != nil {
			client.renewLeases()
		}
	}
}

// Has the next round lease every subscription again where its repo's store holds none, and read each repo fresh. A lease
// still owed is in no listing's comparison and is asked for at once too (evs_holder_hints.go's holderHintsOpened).
func (self *EvsClient) renewLeases() {
	self.notices.noteAll()
	subscriber := self.subscriber
	owed := func() bool {
		subscriber.stateLock.Lock()
		defer subscriber.stateLock.Unlock()
		if len(subscriber.subscriptions) == 0 {
			return false
		}
		now := self.clock.Now()
		for _, state := range subscriber.subscriptions {
			if state.leasedAt.IsZero() {
				state.leaseDueAt = time.Time{}
			}
		}
		if subscriber.resetResyncAt.IsZero() || now.Before(subscriber.resetResyncAt) {
			subscriber.resetResyncAt = now
		}
		return true
	}()
	if owed {
		subscriber.wakeRounds()
	}
}

// Follows one generation: subscribes to its push feed's evs: family, whose hints its queue carries until env.Ctx
// ends, and which first tells of each repo it saw move before this ran. A generation whose dispatcher has no push
// client yet attaches without hints.
func (self *EvsComponent) Attach(env *SidecarEnv) error {
	attachment := &evsComponentAttachment{env: env}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.attachment = attachment
	}()
	remove := func() {}
	if env.Subprotocol != nil {
		receive := func(notice PushNotice) {
			switch {
			case notice.Kind == uint32(protocol.MessageType_EVS_HEAD_CHANGED):
				self.ReceiveHint(notice.Topic, notice.Version, notice.Hint)
			case notice.Resync:
				self.receiveResync(notice.Topic, notice.Version)
			}
		}
		// told ahead of every other subscriber, and then of what the feed applied before this ran, whose own
		// subscription ends at once
		if unsubscribe, err := env.Subprotocol.subscribeFirst(PushTopicEvsPrefix, receive, self.client.notices.noteAll); err == nil {
			remove = unsubscribe
			if caughtUp, err := env.Subprotocol.subscribeCaughtUp(PushTopicEvsPrefix, receive); err == nil {
				caughtUp()
			}
		}
	}
	// what came between the last generation's feed and this one's was heard by neither
	self.client.notices.noteAll()
	// the subscriptions' rounds, once for the network: a reconnect starts nothing again, and renews nothing
	if err := self.client.StartSubscriptions(); err != nil {
		self.client.log.Warningf("[evs]subscriptions did not start: %v", err)
	}
	go self.runMapper(env.Ctx)
	// the hints of a store a device holds, into this generation's push feed
	go self.client.runHolderHints(env.Ctx, env.Subprotocol)
	// the prefix rules' repairs and owed pin pushes, on a device whose composition repairs (DESIGN-DETAILS 16.2.8)
	go self.runPrefixRepair(env.Ctx)
	// the write queue's delivery, where a store another device holds is reached (evs_queue_deliver.go)
	go self.client.runQueue(env.Ctx)
	// what the network's ERASEs name, out of this device's cache (evs_mirror_cache_erased.go)
	go self.client.runCacheErasures(env.Ctx)
	// the packing and pruning of the bundled git's stores (git_store_directory.go)
	go self.client.runGitStores(env.Ctx)
	// a cap the person chose while no component of this client was there to hear it, or that couldn't be read then
	go func() {
		if err := self.client.followCacheCap(); err != nil {
			self.client.log.Warningf("[evs]the cache's cap: %v", err)
		}
	}()
	// this device's file erasures cut off part way (evs_file_erase_journal.go)
	go self.client.runFileErasures(env.Ctx)
	// a Team's directory and team record, which its first Owner device files (team_repos.go)
	if runTeamRepos := self.client.args.runTeamRepos; runTeamRepos != nil {
		go runTeamRepos(env.Ctx, self.client)
	}
	// the merged repos whose EvsMoved a device that is gone signed (sidecar_moved_again.go)
	if runMovedAgain := self.client.args.runMovedAgain; runMovedAgain != nil {
		go runMovedAgain(env.Ctx, self.client)
	}
	// a reconnect: the owned refs' queues held for want of an enrolled client build on this generation (DESIGN-DETAILS
	// 8.2.8's offline row; evs_local_receive.go)
	localTier := func() interface{ reconnected() } {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		localTier, _ := self.client.localTier.(interface{ reconnected() })
		return localTier
	}()
	if localTier != nil {
		localTier.reconnected()
	}
	go func() {
		<-env.Ctx.Done()
		remove()
		if 0 < attachment.queuedCount.Load() {
			// a queue drops what still stands in it as its generation ends
			self.client.NoteIncompleteReset()
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.attachment == attachment {
			self.attachment = nil
		}
	}()
	return nil
}

// Ends the component: no generation follows, and the subscriptions' rounds end, their records kept for the next
// start.
func (self *EvsComponent) Close() {
	removeEffectLookups := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.attachment = nil
		self.closed = true
		remove := self.removeEffectLookups
		self.removeEffectLookups = nil
		return remove
	}()
	if removeEffectLookups != nil {
		removeEffectLookups()
	}
	if self.removeStatus != nil {
		self.removeStatus()
	}
	self.client.Close()
}

// A reset's notice on evs:<repo_id>: counted at once (evs_hint.go's joined row), then handed to the running
// generation's queue without waiting, as a hint is, false when there is none or the topic is not an evs repo's. One on
// evs: alone says that any repo may have moved, and every subscribed one is read.
func (self *EvsComponent) receiveResync(topic string, version uint64) bool {
	if topic == PushTopicEvsPrefix {
		self.client.NoteIncompleteReset()
		return true
	}
	idText, found := strings.CutPrefix(topic, PushTopicEvsPrefix)
	if !found {
		return false
	}
	repoId, err := ParseId(idText)
	if err != nil || repoId.String() != idText {
		return false
	}
	self.client.notices.noteRepo(repoId)
	return self.enqueueNotice(0, func() {
		self.client.subscriber.noteResync(repoId, version)
	})
}

// Hands run, one notice's work, to the running generation's queue without waiting, false when there is none or the
// queue refuses it. The push client keeps a version as applied once it gave the notice, so no later page names what a
// queue dropped: the subscriptions then read every repo, as after a reset that did not complete.
func (self *EvsComponent) enqueueNotice(byteCount int, run func()) bool {
	attachment := func() *evsComponentAttachment {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.attachment
	}()
	if attachment == nil {
		self.client.NoteIncompleteReset()
		return false
	}
	attachment.queuedCount.Add(1)
	taken := attachment.env.Enqueue(byteCount, func(ctx context.Context) {
		run()
		attachment.queuedCount.Add(-1)
	})
	if !taken {
		attachment.queuedCount.Add(-1)
	}
	if !taken || attachment.env.Ctx.Err() != nil {
		self.client.NoteIncompleteReset()
	}
	return taken
}

// A hint on evs:<repo_id>: topic, PushHint.version and its delta. Takes what reads rely on of it at once
// (EvsClient.takeHint), then hands it to the running generation's queue without waiting, false when there is none, the
// topic is not an evs repo's, or the queue is full, in which case it is dropped and counted there, and every subscribed
// repo is read (enqueueNotice; §11.10's gap row).
func (self *EvsComponent) ReceiveHint(topic string, version uint64, delta []byte) bool {
	idText, found := strings.CutPrefix(topic, PushTopicEvsPrefix)
	if !found {
		return false
	}
	repoId, err := ParseId(idText)
	if err != nil || repoId.String() != idText {
		return false
	}
	refId, named := self.client.takeHint(repoId, delta)
	deltaCopy := append([]byte{}, delta...)
	return self.enqueueNotice(len(deltaCopy), func() {
		if named {
			self.client.followHint(repoId, version, refId)
		}
		self.askMapper(repoId, deltaCopy)
	})
}

// The mapper's tick on a hint's ref (DESIGN-DETAILS 9.2.7), asked of the mapper's loop and never run on the queue
// (see the file header): a ref whose epoch is due maps on this device when it is eligible. An ask the mapper drops,
// its ref's tick running or its loop full, and anything that waits tick again on the next hint or the timer.
func (self *EvsComponent) askMapper(repoId Id, delta []byte) {
	changed := &protocol.EvsHeadChanged{}
	if err := proto.Unmarshal(delta, changed); err != nil {
		return
	}
	refId, err := IdFromBytes(changed.GetRefId())
	if err != nil {
		return
	}
	self.client.mapper().wake(repoId, refId, changed.GetVersion())
}

// The mapper's loop until ctx ends: a tick of each ref a hint (askMapper), a verified head, a new generation or this
// device's own rotation asks one of (evs_epoch_map.go's wake row), and every MapperSpread a tick of each ref this
// client pins.
func (self *EvsComponent) runMapper(ctx context.Context) {
	mapper := self.client.mapper()
	timer := self.client.clock.After(self.client.settings.MapperSpread)
	for {
		select {
		case <-ctx.Done():
			return
		case key := <-mapper.wakeups:
			self.tickRef(ctx, key.repoId, key.refId)
		case <-timer:
			timer = self.client.clock.After(self.client.settings.MapperSpread)
			for _, pin := range self.client.pins.loadedPins() {
				self.tickRef(ctx, pin.RepoId, pin.RefId)
			}
		}
	}
}

// One tick of a ref's mapper, what it did not finish logged.
func (self *EvsComponent) tickRef(ctx context.Context, repoId Id, refId Id) {
	if err := self.client.Repo(repoId).TickMapper(ctx, refId); err != nil && self.client.log.V(1).Enabled() {
		self.client.log.Infof("[evs]mapper on repo %s ref %s: %v", repoId, refId, err)
	}
}

// Installs the local application's presence prompt for acts whose verified policy requires it.
func (self *MemberReplica) SetPresenceCheck(check SidecarPresenceCheck) {
	self.presenceLock.Lock()
	defer self.presenceLock.Unlock()
	self.presence = check
}

// Files this device's repo statements as the person's: an app's calls are made in its UI.
func (self *MemberReplica) setStatementPoster(args *EvsClientArgs) {
	args.FileStatement = self.running.StatementPoster(&StatementPosterArgs{
		Config: self.Config,
		Origin: func(ctx context.Context) SidecarActOrigin { return SidecarActConfirmed },
		Presence: func() SidecarPresenceCheck {
			self.presenceLock.Lock()
			defer self.presenceLock.Unlock()
			return self.presence
		},
	})
}

// Files the statements of one act a person confirmed, as a daemon's command does for `ur mount add` and `ur evs
// delete`: each signed at the installed authority and followed to before it answers. check is the presence prompt an
// act takes where the verified policy asks for one. A daemon's EvsClient files each as whoever asked for it
// (evs_statement_poster.go), so nothing its components do unasked files a statement, but that file's upkeep, the
// RepoCreate of an agent's registration (fileAgentRepo), those of a Team's directory and team record
// (fileTeamRepoCreate), those of the repos an island starts with (fileLeftRepo), and this device's RepoAdmin of its
// member's mailbox (fileMailboxAdmin).
func (self *Sidecar) ConfirmedStatements(check SidecarPresenceCheck) EvsFileStatementFunction {
	return func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		return self.fileConfirmedStatement(ctx, self.followedConfigClient(), check, kind, body)
	}
}

// The client of the config this Sidecar follows, nil for none.
func (self *Sidecar) followedConfigClient() *ConfigClient {
	if follower := self.ConfigFollower(); follower != nil {
		return follower.Client()
	}
	return nil
}

// Files the RepoCreate of the member's agents repo or an agent's own, as registering an agent does on any device
// (DESIGN-COMPUTE §20.4, §20.5): an act nobody confirmed, which takes no other statement and answers no presence check.
func (self *Sidecar) fileAgentRepo(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
	return self.fileStatement(ctx, self.followedConfigClient(), SidecarActUnconfirmed, nil, kind, body)
}

// Files the RepoCreate of a Team's directory or team record, as §7.5 has a config writer's device do with nobody asked: an
// act that takes no other statement and answers no presence check.
func (self *Sidecar) fileTeamRepoCreate(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
	client := self.followedConfigClient()
	if client == nil {
		return ErrEvsNoConfig
	}
	act, err := self.newAct(SidecarActUnconfirmed)
	if err != nil {
		return err
	}
	act.teamRepo = true
	return runStatementAct(ctx, client, act, nil, kind, body)
}

// Files this device as an admin of its member's mailbox, as §15.7 has each consented device do once it is seated, with
// nobody asked: an act that takes no other statement and answers no presence check.
func (self *Sidecar) fileMailboxAdmin(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
	return self.fileOwnAdmin(ctx, func(act *sidecarAct) { act.mailboxAdmin = true }, kind, body)
}

// Files this device as an admin of a merged repo that lost its last one, to sign for what was moved in there: §11.13.1's
// vouch row has it do so with nobody asked, the removal's review having said so to whoever confirmed that.
func (self *Sidecar) fileMovedAdmin(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
	return self.fileOwnAdmin(ctx, func(act *sidecarAct) { act.movedAdmin = true }, kind, body)
}

// Files this device's own RepoAdmin{add} of a repo, in the act that mark marks as such a filing, and files it once. Who
// asks judged by a state that may lag the log, and a generation may have ended while the post of one was on its way. So
// one this device signed that has not landed yet is posted again first, the same bytes, since one that met the store's
// holder away may wait long for its next post (retryPendingStatements): ErrSidecarActPending while it
// still waits, and one past its not_after is over. Nothing is filed where the log's newest state holds this device's
// row already, nor in a mailbox whose member took the row away since, which only an act of theirs puts back.
func (self *Sidecar) fileOwnAdmin(ctx context.Context, mark func(act *sidecarAct), kind bridge.SignedType, body proto.Message) error {
	client, identity := self.followedConfigClient(), self.currentIdentity()
	switch {
	case client == nil:
		return ErrEvsNoConfig
	case identity == nil:
		return ErrSidecarNoIdentity
	case !sidecarMailboxAdminAdd(kind, body, identity.SidecarId):
		return ErrSidecarActMode
	}
	repoId, err := IdFromBytes(body.(*protocol.RepoAdmin).GetRepoId())
	if err != nil {
		return err
	}
	// before the state: one that lands in between has left the pending records, and the state read after them holds it
	pending, err := self.ownAdminPending(repoId, identity.SidecarId)
	if err != nil {
		return err
	}
	if pending {
		postErr := self.PostPendingStatements(ctx)
		if pending, err = self.ownAdminPending(repoId, identity.SidecarId); err != nil {
			return err
		}
		if pending {
			return errors.Join(fmt.Errorf("%w: this device's RepoAdmin of the repo", ErrSidecarActPending), postErr)
		}
	}
	state, err := client.newestState(ctx)
	if err != nil {
		return err
	}
	if evsRepoAdminRowStands(state.Repo(repoId), identity.SidecarId) {
		return nil
	}
	act, err := self.newAct(SidecarActUnconfirmed)
	if err != nil {
		return err
	}
	mark(act)
	if act.mailboxAdmin && evsRepoAdminRowRemoved(state.Repo(repoId), identity.SidecarId) {
		return fmt.Errorf("%w: this device's row in the mailbox was taken away", ErrSidecarActMode)
	}
	return runStatementAct(ctx, client, act, nil, kind, body)
}

// Whether repo keeps a RepoAdmin row of sidecarId that a RepoAdmin{remove} ended, and none that stands.
func evsRepoAdminRowRemoved(repo *protocol.AclRepo, sidecarId Id) bool {
	return !evsRepoAdminRowStands(repo, sidecarId) && slices.ContainsFunc(repo.GetAdmins(), func(admin *protocol.AclRepoAdminRow) bool {
		return bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes())
	})
}

// Whether a RepoAdmin{add} of this device in the repo is signed here and has not landed yet.
func (self *Sidecar) ownAdminPending(repoId Id, sidecarId Id) (bool, error) {
	pendings, err := self.pendingStatements()
	if err != nil {
		return false, err
	}
	for _, pending := range pendings {
		signed, admin := &bridge.Signed{}, &protocol.RepoAdmin{}
		if proto.Unmarshal(pending.signed, signed) != nil || bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_REPO_ADMIN ||
			proto.Unmarshal(signed.GetBody(), admin) != nil {
			continue
		}
		if sidecarMailboxAdminAdd(bridge.SignedType_SIGNED_REPO_ADMIN, admin, sidecarId) && bytes.Equal(admin.GetRepoId(), repoId.Bytes()) {
			return true, nil
		}
	}
	return false, nil
}

// Files the RepoCreate of a repo the island of a device that a store left starts with (DESIGN 11.13.1's move row): the
// review of the removal said so to the person who confirmed it, and the log is this device's own. It takes no other
// statement, and none on a store another device holds.
func (self *Sidecar) fileLeftRepo(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
	if !self.storageTakesLeft() {
		return fmt.Errorf("%w: only a device's own island starts with what it held waiting", ErrSidecarActMode)
	}
	client := self.followedConfigClient()
	if client == nil {
		return ErrEvsNoConfig
	}
	act, err := self.newAct(SidecarActUnconfirmed)
	if err != nil {
		return err
	}
	act.leftRepo = true
	return runStatementAct(ctx, client, act, nil, kind, body)
}

// Files one statement as an act its person confirms, and waits until client has read the config that holds it.
func (self *Sidecar) fileConfirmedStatement(ctx context.Context, client *ConfigClient, check SidecarPresenceCheck, kind bridge.SignedType, body proto.Message) error {
	return self.fileStatement(ctx, client, SidecarActConfirmed, check, kind, body)
}

// Files one statement as an act of origin, and waits until client has read the config that holds it.
func (self *Sidecar) fileStatement(ctx context.Context, client *ConfigClient, origin SidecarActOrigin, check SidecarPresenceCheck, kind bridge.SignedType, body proto.Message) error {
	if client == nil {
		return ErrEvsNoConfig
	}
	act, err := self.newAct(origin)
	if err != nil {
		return err
	}
	return runStatementAct(ctx, client, act, check, kind, body)
}

// Runs act over the one statement, and waits until client has read the config that holds it.
func runStatementAct(ctx context.Context, client *ConfigClient, act *sidecarAct, check SidecarPresenceCheck, kind bridge.SignedType, body proto.Message) error {
	if err := act.Add(kind, body); err != nil {
		return err
	}
	pins, err := act.Run(ctx, check)
	if err != nil {
		return err
	}
	if len(pins) == 0 {
		return ErrSidecarActState
	}
	if err := client.CatchUp(ctx); err != nil {
		return err
	}
	_, err = client.WaitFor(ctx, pins[len(pins)-1].GetVersion())
	return err
}

// A native host can file the protected private marker when a repo is created, and keeps a write queue where its store
// is another device's (evs_queue.go): its changes raise the quiet sync status, a revocation this device signed goes
// ahead of it, and its count joins the storage status. Its cache is held to the person's cap. A repo that evs deleted for
// good leaves the log (evs_repo_ended.go).
func (self *Sidecar) setMemberEvsHooks(args *EvsClientArgs) {
	args.fileAgentRepo = self.fileAgentRepo
	args.runTeamRepos = self.runTeamRepos
	args.runMovedAgain = self.runMovedAgain
	args.fileMovedAdmin = self.fileMovedAdmin
	args.PrivateCreate = self.readyPrivateRepo
	args.QueueChanged = self.StorageChanged
	args.QueueRepoName = func(repoId Id) string {
		names, _ := self.RepoNames()
		return names[repoId]
	}
	args.QueueFirst = self.postQueuedRevocations
	args.RegisterStatus = self.RegisterStorageStatusSource
	args.CacheCap = self.storageCacheCap
	args.Metered = self.meteredForMoves
	args.RepoEnded = self.noteEndedRepo
}

// Has the evs component's client take the cache cap in force, evicting at once what a lower one has no room for. Found by
// the component and not by EvsClient, which answers none while the clients change stores.
func (self *Sidecar) applyStorageCache() error {
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok {
		return nil
	}
	var applyErr error
	for _, component := range leg.componentList() {
		if evs, ok := component.(*EvsComponent); ok {
			applyErr = errors.Join(applyErr, evs.client.followCacheCap())
		}
	}
	return applyErr
}

// What a prefix rule subject's text is read against: the verified state's members and rows, and the names the
// config head's tables give their atoms (AclLocalPolicy.Names), nil where this device opens no head.
func (self *Sidecar) evsPrefixNames() (*ConfigState, *AclLocalPolicy, error) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, nil, fmt.Errorf("%w: no config follower stands", ErrEvsNoConfig)
	}
	state := follower.VerifiedState()
	if state == nil {
		return nil, nil, fmt.Errorf("%w: no verified state yet", ErrEvsNoConfig)
	}
	return state, follower.AclLocal(), nil
}

// The atom a subject's text names in a prefix rule, read against this Sidecar's verified state and config head
// (evsPrefixSubjectOf): what `ur evs rules` files a rule for.
func (self *Sidecar) PrefixRuleSubject(text string) (Id, error) {
	state, local, err := self.evsPrefixNames()
	if err != nil {
		return Id{}, err
	}
	return evsPrefixSubjectOf(state, local, text)
}

// A rule's subject as `ur evs rules show` prints it (evsPrefixSubjectText): id:<id> where this Sidecar holds no state.
func (self *Sidecar) PrefixRuleSubjectText(subject Id) string {
	state, local, err := self.evsPrefixNames()
	if err != nil {
		return "id:" + subject.String()
	}
	return evsPrefixSubjectText(state, local, subject)
}

// One `ur evs rules` filing and what followed it (DESIGN-DETAILS 16.2.9).
type EvsPrefixRulesFiling struct {
	// The set's entry, the set as filed, and the standing admins it names in no rule.
	Filed *AclPrefixRulesFiled
	// The repo held no set before: devices older than the release that carries the rules do not follow them, which
	// the command says once (16.2.12).
	FirstSet bool
	// Each shared ref after the filer's pin pushes.
	Refs []*EvsPrefixRef
}

// Files the repo's next prefix rule set as the person confirmed it (origin; never MCP or a hook) through
// AclPrefixRulesFiler, sealed under client's current repo key and built from the sets client holds, then sends the
// filer's pin push to each shared ref of the repo once this device's log holds the set (EvsClient.PinPushRules). A
// pin push that fails stays owed in the journal, and the filing stands: its error is the ref's, not the filing's.
// While client's prefix rules are dark, the launch default, nothing is filed: ErrAclPrefixRulesDeferred (QD-1032).
func (self *Sidecar) FilePrefixRules(ctx context.Context, client *EvsClient, request *AclPrefixRulesRequest, origin SidecarActOrigin) (*EvsPrefixRulesFiling, error) {
	if !client.PrefixRulesEnabled() {
		return nil, ErrAclPrefixRulesDeferred
	}
	follower := self.ConfigFollower()
	if follower == nil || follower.Client() == nil {
		return nil, ErrSidecarActNoAuthority
	}
	judge := client.prefixJudge()
	if judge == nil {
		return nil, &EvsPrefixRuleError{Detail: EvsPrefixDetailPending}
	}
	config := follower.Client()
	firstSet := false
	if state := config.State(); state != nil {
		if repo := state.Repo(request.RepoId); repo != nil {
			firstSet = len(repo.GetPrefixRules()) == 0
		}
	}
	filer := NewAclPrefixRulesFiler(&AclPrefixRulesFilerArgs{
		Sidecar: self,
		Config:  config,
		RepoKey: client.args.Gkm.CurrentRepoKey,
		Sets: func(ctx context.Context, state *ConfigState, repoId Id) ([]*AclPrefixRuleSet, error) {
			return judge.setsOf(ctx, repoId, state)
		},
		Settings: judge.settings,
	})
	filed, err := filer.File(ctx, request, origin, nil)
	if err != nil {
		return nil, err
	}
	filing := &EvsPrefixRulesFiling{Filed: filed, FirstSet: firstSet}
	refs, err := client.PinPushRules(ctx, request.RepoId, filed.Pin.GetVersion())
	if err != nil {
		self.log.Warningf("[evs]the pin pushes after a prefix rule set on repo %s: %v", request.RepoId, err)
	}
	filing.Refs = refs
	return filing, nil
}

// The prefix rules' loop until ctx ends (DESIGN-DETAILS 16.2.8, 16.2.9): every RepairPassInterval, on a device whose
// composition repairs, one pass of the repair runner over each repo whose mirror journalled an ignored event, and the
// pin pushes the journal owes. What a pass leaves waits for the next. None runs while the client's rules are dark
// (QD-1032), since prefixJudge answers no judge. No pass starts once ctx has ended, the interval's end taken as it
// ended included, since a pass removes from the sealed journal what it settles with no read, whatever its reads meet,
// and an ended ctx asks the clock for nothing.
func (self *EvsComponent) runPrefixRepair(ctx context.Context) {
	judge := self.client.prefixJudge()
	if judge == nil || !judge.args.Repair || judge.settings.RepairPassInterval <= 0 {
		return
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-self.client.clock.After(judge.settings.RepairPassInterval):
		}
		// select takes either of its ready cases at random: the interval's end taken as ctx ended reads as the end
		if ctx.Err() != nil {
			return
		}
		self.client.passPrefixRepair(ctx)
	}
}

// One erasure that isn't done, in its repo.
type SidecarStandingErasure struct {
	RepoId  Id
	Erasure *SidecarErasure
}

// The erasures of the network's repos that this process ran or tried and that aren't done, as their last try left them,
// by repo and erasure id: none after a restart until the first try.
func (self *Sidecar) StandingErasures() []*SidecarStandingErasure {
	client := self.EvsClient()
	if client == nil {
		return nil
	}
	standing := []*SidecarStandingErasure{}
	func() {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		for repoId, erasures := range client.standingErasures {
			for _, erasure := range erasures {
				copied := *erasure
				standing = append(standing, &SidecarStandingErasure{RepoId: repoId, Erasure: &copied})
			}
		}
	}()
	slices.SortFunc(standing, func(a *SidecarStandingErasure, b *SidecarStandingErasure) int {
		return cmp.Or(bytes.Compare(a.RepoId[:], b.RepoId[:]), bytes.Compare(a.Erasure.ErasureId[:], b.Erasure.ErasureId[:]))
	})
	return standing
}
