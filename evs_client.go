// EvsClient (§11.20): one network's client of evs, the only caller of evs on a device (git never reaches it, §11.11).
// It owns the transport (evs_http.go), the pins and read records (evs_pin_store.go), the verifying reader
// (evs_verify.go) and the hints evs raises (§11.10), and hands out an EvsRepo per repo. One directory is one repo is
// one key domain (R-EVS-1): every key an EvsRepo uses comes from GkmClient for that repo alone.
//
// Lifecycle calls stay thin (§11.12's log first row): CreateRepo, Delete, Restore and Shred each file §8.8's statement
// first, through the core's statement poster, then call the route, which evs refuses without that statement in its
// projection (409 STATEMENT_MISSING); a create whose id another creator placed first (409 REPO_PLACED) files and places
// again under another id. CreateRepo runs KF1's GkmClient.CreateGroup and activation between the create and the first
// write, and asks EvsClientArgs.PrivateCreate before it files a create marked private (QD-748). A device killed
// between the statement and the route leaves a state the log records, which taskworker's reconciler applies, so a
// retry is safe.
//
// The config kind's first head is the exception to sealing on a repo that stands: its push is sealed and signed before
// its network's base 1, under generation 1 as KF1's bootstrap draft holds it, and sent once the repo is active
// (PrepareConfigHead and CommitConfigHead, evs_config_push.go; QD-824).
//
// What the client runs on comes in EvsClientArgs as seams, so a test builds one on fakes (§23.5): Sidecar.ServiceToken,
// Sidecar.Sign, GkmClient (sidecartest.FakeGkm until gkm lands), the component's SidecarStore, the newest verified
// config state, and the core's statement poster, which CORE-M2-02 provides; until it does, FileStatement is nil and
// every create, delete and restore refuses before anything is sent.
//
// On every leg: no connect type. evs_component.go attaches it to a Sidecar's client generations. Safe for concurrent
// use.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The evs component's name: its keychain namespace and its sealed directory (§5.9).
const evsComponentName = "evs"

var (
	// The core's statement poster is not wired (CORE-M2-02), so no access-log statement can be filed and nothing
	// that needs one is sent.
	ErrEvsNoStatementPoster = errors.New("evs: no statement poster")
	// A deletion that can't be taken back, since the storage has moved on without the repo. Nothing was filed.
	ErrEvsRestoreMoved = errors.New("evs: the storage in use has nothing of this repo, so it can't be restored: what is deleted stays behind when the storage moves")
	// The client has no verified config state to judge statements at, so nothing reads as verified.
	ErrEvsNoConfig = errors.New("evs: no verified config state")
	// A repo this sidecar, which is no member device, created waits keying for a member device to form its group and
	// wrap generation 1 to it (QD-638): the repo is made and stays keying, and CreateRepo with ResumeRepoId waits
	// again.
	ErrEvsRepoKeying = errors.New("evs: the repo waits keying for a member device to form its group")
	// A create marked private found no PrivateCreate to ask whether the network's directory stands, so nothing would
	// keep the choice: nothing is filed (QD-748).
	ErrEvsPrivateUnchecked = errors.New("evs: nothing checks a private repo's directory")
)

// Files one of §8.8's access-log statements (RepoCreate, RepoDelete, RepoRestore): the core's poster builds its
// StatementHeader, signs it, posts it and retries the same bytes until it lands (CORE-M2-02's sidecarAct, C-02). body
// is the statement without its header. It answers once the statement has landed.
type EvsFileStatementFunction func(ctx context.Context, signedType bridge.SignedType, body proto.Message) error

// The newest verified config state, which statements are judged at (§7.9, §8.12), or nil before one verifies.
type EvsConfigFunction func() GkmAuthView

// Waits until the authorization log whose state an EvsConfigFunction gives has applied position n, or ctx ends
// (ConfigClient.WaitForPin): what a reader asks of a statement pinned above the newest state it holds, so it judges
// the statement at its own pin once its log is there (QD-1202). n is a pin evs served, not yet verified, so it is no
// proof api serves n. An error, or an answer while the state still lies below n, leaves the statement withheld.
type EvsConfigWaitFunction func(ctx context.Context, n uint64) error

// What an EvsClient runs on.
type EvsClientArgs struct {
	// The local support ring. Nil records no events.
	SupportLog SupportLogWriter
	NetworkId  Id
	// SidecarSettings.EvsUrl: absolute, no trailing slash.
	EvsUrl string
	// SidecarApi's transport: the client strategy's on a connect leg, fetch on sidecar_http. Nil refuses every call.
	Transport http.RoundTripper
	// Sidecar.ServiceToken.
	ServiceToken EvsServiceTokenFunction
	// Sidecar.ForgetServiceToken: drops the token evs answered 401 UNAUTHENTICATED, so the call's one retry presents a
	// new one (evs_http.go). Nil for a ServiceToken that keeps no token, as an exchange each call does, whose retry
	// mints a new one anyway; beside a ServiceToken that keeps one, nil retries with the token refused.
	ForgetServiceToken EvsForgetServiceTokenFunction
	// The store handle's endpoint is peer-authenticated (sidecar_store_handle.go): no token is minted or sent, a 401
	// re-mints nothing, and ServiceToken and ForgetServiceToken may be nil. False on Pro and Team.
	PeerAuthenticated bool
	// The current store selection's typed refusal observer.
	observeStoreMove func(error)
	// The repos of the store in use that are with the hosted store by now.
	repoRoute        storageRepoRoute
	observeStoreStop func(repoId Id)
	// Sidecar.Sign: the identity key, which signs every statement.
	Sign EvsSignFunction
	// This sidecar's ids and current client now.
	Identity func() *SidecarIdentity
	// Whether this device knows that it is out of the network (Sidecar.out): away from the store's holder it then neither
	// shows what its cache and queue hold nor queues a change. Nil is never.
	Out func() bool
	Gkm GkmClient
	// The evs component's sealed directory.
	Store SidecarStore
	// The absolute directory the network's plaintext git repositories sit in on this device (DESIGN §11.11, DESIGN-COMPUTE
	// §52.2), a mount's and the bundled git's store of a repo being one: "" on a leg with no disk of its own.
	GitDirectory string
	// How those repositories are packed and pruned, nil for DefaultGitSettings.
	Git *GitSettings
	// The absolute directory a write at a tip makes its scratch repository in, "" for the system's temporary one
	// (SidecarInstance.temporaryDirectory).
	TemporaryDirectory string
	// Nil: no state verifies, so every read refuses.
	Config EvsConfigFunction
	// Waits for Config's log to reach a statement's pin above the state Config gives, within
	// EvsSettings.AuthPinWaitTimeout and the read's ctx, after which the statement is judged at its own pin (QD-1202).
	// Nil, on a leg or for a client whose Config no follower moves, withholds such a statement at once,
	// ErrConfigPinAhead.
	ConfigWait EvsConfigWaitFunction
	// Nil until CORE-M2-02: every create, delete and restore refuses, but a create fileAgentRepo files.
	FileStatement EvsFileStatementFunction
	// Files the RepoCreate of the member's agents repo or an agent's own where FileStatement is nil: a registration's,
	// which waits for nobody (DESIGN-COMPUTE §20.4, §20.5). Nil refuses those too.
	fileAgentRepo EvsFileStatementFunction
	// Files a Team's directory and team record where this device is to and none stands, and goes on with one it filed,
	// until ctx ends (team_repos.go): run on each generation of the client's component. Nil runs none.
	runTeamRepos func(ctx context.Context, client *EvsClient)
	// Signs what a device that is gone moved into a repo again, until ctx ends (sidecar_moved_again.go): run as
	// runTeamRepos is. Nil runs none.
	runMovedAgain func(ctx context.Context, client *EvsClient)
	// Files this device's RepoAdmin{add} of a merged repo that lost its last repo admin, with nobody asked. Nil is
	// FileStatement.
	fileMovedAdmin EvsFileStatementFunction
	// Sidecar.SignProvenance: an agent's subkey signs a push made for it (evs_provenance.go). Nil names the agent
	// alone, agent_asserted.
	SignProvenance EvsSignProvenanceFunction
	// The format's bound a reader holds agent certificates to (SidecarSettings.AgentSubkeys); nil its defaults.
	AgentSubkeys *SidecarAgentSubkeySettings
	// A replaying reader's committer check for a new commit (owner decision 81; plan-CORE-client-to-sidecar-lookup):
	// SidecarCommitter.Check. Nil takes only a committer that is the push's own client, as SidecarCommitter with no
	// lookup does, and refuses every other.
	Committer func(ctx context.Context, claim *SidecarCommitterClaim) error
	// Raises events; nil drops them.
	Emit     SidecarEventFunction
	Clock    Clock
	Log      Logger
	Settings *EvsSettings
	// Called once a repo CreateRepo made is active, before CreateRepo answers: a team network's directory announces a
	// general or record repo there, or writes its private marker (§16.11's default and private rows, RECORD-M6-15). A
	// failure answers CreateRepo's error with the repo made, and a retry with ResumeRepoId calls it again. Nil for
	// none.
	RepoCreated func(ctx context.Context, created *EvsRepoCreated) error
	// Called with this client before a create marked Private files its RepoCreate (QD-748): the repo's private marker
	// needs the network's directory standing, so the Sidecar's refuses where none stands, naming it, or files it first
	// where this device may (directory_private.go). An error refuses the create with nothing of it filed. A create
	// resumed by its id filed its RepoCreate already and is not asked again. Nil refuses every private create, with
	// ErrEvsPrivateUnchecked.
	PrivateCreate func(ctx context.Context, client *EvsClient, args *EvsCreateRepoArgs) error
	// One follow of the authorization log now, answering once it ran (ConfigClient.CatchUp, within its FollowTimeout
	// and ctx): what the push sender asks once after evs's gate refuses a push that creates or re-creates a shared
	// ref, whose pin evs holds at or above the repo's newest rule set (DESIGN-DETAILS 16.2.9, 8.2.5; QD-803). It runs
	// with the write's locks held and applies entries on the caller's goroutine, so no entry callback may wait on
	// that write. Nil on a leg with no follower, which skips the follow.
	ConfigFollow func(ctx context.Context) error
	// The write queue's seams (evs_queue.go; §11.11's queue row, §7.10's queued revocation). QueueChanged is called
	// after the queue's count or an outcome changed, never under a lock: the Sidecar's StorageChanged, which raises the
	// quiet sync status. QueueFirst runs before each queued change: the device's pending statements posted again, and
	// an error while a revocation it signed is still pending, so no queued write goes ahead of it. RegisterStatus adds
	// the storage status's sources this client fills, "queue" and "cache" (EvsComponent), answering their removal:
	// the Sidecar's RegisterStorageStatusSource. Each nil for none.
	QueueChanged func()
	// The name a repo has here, "" for none known, which a queued change keeps: should the store it waits for leave this
	// device while it is off, no head is read any more that names the repo (evs_queue_leave.go). Nil for none.
	QueueRepoName  func(repoId Id) string
	QueueFirst     func(ctx context.Context) error
	RegisterStatus func(name string, source StorageStatusSource) func()
	// The cache cap in force on this device now, 0 for none (Sidecar.storageCacheCap): the person's choice, else the
	// storage settings'. The client starts at it, the cache reads it as it opens, and the client takes it again when it
	// changes (evs_mirror_cache.go's cap row). Nil, or an error, keeps EvsSettings.CacheByteCount.
	CacheCap func() (int64, error)
	// Whether this device's connection costs by the byte now (Sidecar.SetMetered), on which a mount's trim reads nothing
	// back (evs_local_trim.go). Nil for one that does not.
	Metered func() bool
	// Called with each repo that the hosted evs answers 409 SHREDDING for, on the caller's goroutine, so it must not
	// block (evs_repo_ended.go). Nil for none.
	RepoEnded func(repoId Id)
}

// A repo CreateRepo made, as EvsClientArgs.RepoCreated takes it.
type EvsRepoCreated struct {
	RepoId        Id
	Kind          protocol.RepoKind
	OwnerMemberId *Id
	// EvsCreateRepoArgs'.
	DisplayName string
	Private     bool
	GroupInbox  bool
	Confirmed   bool
	unshown     bool
}

// What asks to see a file an ordinary read shows, of the head or of one version.
type evsOpenedCheck struct {
	// Whether it waits for a read of this file, and the most bytes of it to copy.
	wants func(repoId Id, refId Id, path string) (int, bool)
	// The version shown and its content, whose bytes it keeps, and whether the read asked for that version by its
	// number, which says nothing of the head's. It returns at once.
	opened func(info *EvsFileInfo, repoId Id, numbered bool, content []byte)
}

// One network's client of evs.
type EvsClient struct {
	// Serialize local names cache replacement and eviction across this network's refs.
	namesCacheLock sync.Mutex
	searchNames    atomic.Bool
	// Holds a hit a person opens against what an indexer said of it (search_remote_opened.go). Nil while no remote
	// search is bound.
	openedCheck atomic.Pointer[evsOpenedCheck]
	args        *EvsClientArgs
	settings    *EvsSettings
	clock       Clock
	log         Logger
	http        *evsHttp
	pins        *EvsPinStore
	// what this device knows of merged repos whose EvsMoved another device has to sign again (sidecar_moved_again.go)
	movedAgain evsMovedAgainState
	verifier   *EvsVerifier

	// The pushes past each ref's names partition that a find read, by evsRefKey (evs_index_names_since.go): a map of no
	// type, since the extension's legs build no names.
	namesSince sync.Map
	// The names a find read last of each ref, by evsRefKey, within EvsSettings.NamesHeldCount (file_names_cache.go):
	// of no type for the same reason. namesCacheLock serializes its writers.
	namesHeld sync.Map

	stateLock sync.Mutex
	// the newest ref version a hint named, per repo and ref, which sends the next read past evs's head cache
	hintedVersions map[evsRefKey]uint64
	// each repo's erasures this device runs or may finish that aren't done, as last raised (state_search_delete.go)
	standingErasures map[Id]map[Id]*SidecarErasure
	// the notices received that a ref may have moved, under their own lock (evs_hint.go)
	notices *evsNoticeCounts
	// what search does with a hinted repo (search_member_host.go), nil for none; never blocks
	searchHint func(repoId Id)
	// what search lets go of at an ERASE, by the slot keys it destroyed (search_lost_read.go), nil for none; never blocks
	searchErased func(repoId Id, keys []*EvsErasedKey)
	// what search counts of each ref's pushes, ascending by version (evs_search_notes.go)
	searchNotes map[evsRefKey][]*evsSearchNote
	// Who hears of each push of a git ref, an *evsGitPublished (repo_index.go, which the forwarding leg links none of).
	gitPublished func(ctx context.Context, push any)
	// each ref's epoch state as the last verified head gave it, and the listings, alarms and waits beside it
	// (evs_epoch_read.go), under their own lock
	refEpochs map[evsRefKey]*evsRefEpoch
	epochs    *evsClientEpochs
	// each repo's main, once its name was resolved (evs_signed_mode.go)
	mainRefIds map[Id]Id
	// each repo's newest push time that a read verified (evs_push_time.go)
	repoIdPushTimes map[Id]time.Time
	// how far each index settings path was walked, an *indexSettingsWalks on the legs with an index
	// (evs_index_settings_walk.go), nil until the first read
	indexSettings any
	// the checked file versions its searches read at each ref's head (evs_file_version_cache.go), under their own lock
	fileVersions *evsFileVersionCache
	// the merged index of each ref's head its searches read (evs_index_cache.go), under its own lock
	searchIndexes *evsIndexCache
	// holds one while this device files a Team's directory or team record (lockTeamRepos)
	teamRepoFiling chan struct{}
	// the reads its searches make at once, each made by one of them (evs_shared_read.go), under their own lock
	sharedReads *evsSharedReads
	// the text of the files its reads showed, for its searches (evs_search_text.go), under its own lock
	searchTexts *evsSearchTexts
	// the receipt gate, nil for the default that refuses (evs_read.go)
	preDecryptHook EvsPreDecryptFunction
	// One private installer, including its last admitted call during retirement.
	receiptOwner *evsReceiptOwner
	// RefHeads' rotation (evs_witness.go)
	witnessCursors evsWitnessCursors
	// the local tier's mount registry, an *EvsMounts on desktop legs (evs_local_mount.go), nil in head mode
	localTier any
	// The write queue and the mirror cache, an *evsQueue and an *evsMirrorCache made at first use (evs_queue.go,
	// evs_mirror_cache.go), of no type since the extension's legs link neither. The client holds its own and no table of
	// the process does: each leads back to the client or its Sidecar, so a table would keep every closed one.
	partsLock sync.Mutex
	queue     any
	cache     any
	// each repo's sealed mirror, one per repo so its puts serialize (evs_mirror_layout.go)
	repoIdMirrors      map[Id]*EvsMirrorStore
	mirrorSegmentCache *evsClientSegmentCache
	// format 2's reader, set once at construction, nil on the ios_extension leg (evs_verify_format2.go), and each repo's
	// ur/index and ur/lfs ref ids, derived once
	format2Reads       evsFormat2Reader
	repoIdReservedRefs map[Id]*evsReservedRefIds
	// where M10's index writer joins each write's plan (evs_plan.go), nil until then
	writeHook EvsWritePlanHook
	// what this device judged of each repo's ERASEs on the legs that read them, an *evsErasureJudges made on first use
	// (evs_erase_judged.go)
	erasureJudges any
	// what reads do once and share (evs_read_shared.go), nil where each works alone
	sharing evsReadSharing
	// follows the executed drops of what this device holds (evs_drop_executed.go), nil where no host is bound
	dropFollow evsDropFollow
	// the cap the cache starts at when it is first used (evs_mirror_cache.go), set once by NewEvsClient
	cacheCapByteCount int64
	// a guard every plan passes after the inbox refusal (evs_plan.go's SetWriteGuard), nil for none
	writeGuard EvsWriteGuard
	// The first host of the client's own device to bind it, which owns the component's approval lookups (BindEvs).
	effectLookupSidecar *Sidecar
	// a new path's versioning rules, from the composition's config state (evs_write_versionless.go); nil reads as
	// no rule
	versioningRules func(repoId Id, filePath string, size uint64) (uint32, error)
	// subscriptions and catch-up (evs_subscribe.go), with its own lock
	subscriber *evsSubscriber
	// what a person's looks are answered from (evs_look.go), with its own lock
	looks *evsLooks
	// the signatures of statements this client found good (evs_verified_signatures.go)
	signatures *evsVerifiedSignatures
	// the prefix write rules' reader, nil until a composition enables it (EnablePrefixRules, evs_prefix.go)
	prefixReads evsPrefixReader
	// each ref whose creating push evs's gate refused, with that statement's pin and generation: no second statement
	// is built for the ref on them (evs_push.go; QD-803)
	gateRefusals map[evsRefKey]*evsGateRefusal
	// the drop engine's state on the legs that drop, an *evsDropClient made on first use (evs_drop_push.go): the
	// completed dry runs DropHistory may name, the DROP index hook, and the checked DROP bodies this device keeps
	drops any
	// each mail repo's erasure lock, a *sync.Mutex by repo id, which this device's erasers of it share (mail_erase.go)
	mailEraseLocks sync.Map
	// what peers named in HeadCheck, an *evsPeerRefs made on first use on the legs that list an erasure's holders
	// (evs_peer_refs.go)
	peerRefs any
}

// A creating push's 412 GATE_CLOSED as the sender keeps it for its ref: the refused statement's auth pin and
// generation, and evs's answer.
type evsGateRefusal struct {
	pinVersion uint64
	generation uint64
	err        error
}

// A ref of a repo.
type evsRefKey struct {
	repoId Id
	refId  Id
}

// A client on args. Refuses args missing a seam it cannot run without: the transport, the token, the signer, gkm,
// the store and the settings.
func NewEvsClient(args *EvsClientArgs) (*EvsClient, error) {
	switch {
	case args == nil:
		return nil, fmt.Errorf("%w: no evs client args", errInvalidSettings)
	case args.Transport == nil || (args.ServiceToken == nil && !args.PeerAuthenticated) || args.Sign == nil || args.Identity == nil:
		return nil, fmt.Errorf("%w: an evs client needs a transport, tokens, a signer and an identity", errInvalidSettings)
	case args.Gkm == nil || args.Store == nil || args.Settings == nil:
		return nil, fmt.Errorf("%w: an evs client needs gkm, a store and settings", errInvalidSettings)
	}
	if err := checkServiceUrl("EvsUrl", args.EvsUrl, "http", "https"); err != nil {
		return nil, err
	}
	if err := checkSettingsNumbers("EvsSettings", reflect.ValueOf(args.Settings).Elem(), false); err != nil {
		return nil, err
	}
	clock := clockOrReal(args.Clock)
	self := &EvsClient{
		args:     args,
		settings: args.Settings,
		clock:    clock,
		log:      loggerOrDefault(args.Log),
		http: &evsHttp{
			baseUrl:            args.EvsUrl,
			transport:          wrapSidecarApiTransport(args.Transport),
			serviceToken:       args.ServiceToken,
			forgetServiceToken: args.ForgetServiceToken,
			settings:           args.Settings,
			clock:              clock,
			fetches:            runtime.GOOS == "js",
			offline:            browserOffline,
			repoEnded:          args.RepoEnded,
		},
		pins:           sharedEvsClientPinStore(args.Store, args.Settings),
		hintedVersions: map[evsRefKey]uint64{},
		notices:        newEvsNoticeCounts(),
		searchNotes:    map[evsRefKey][]*evsSearchNote{},
		gateRefusals:   map[evsRefKey]*evsGateRefusal{},
		refEpochs:      map[evsRefKey]*evsRefEpoch{},
		epochs:         newEvsClientEpochs(),
		fileVersions:   newEvsFileVersionCache(),
		searchIndexes:  newEvsIndexCache(clock),
		searchTexts:    newEvsSearchTexts(clock),
		sharedReads:    newEvsSharedReads(),
		repoIdMirrors:  map[Id]*EvsMirrorStore{},
		teamRepoFiling: make(chan struct{}, 1),
	}
	if args.PeerAuthenticated || args.observeStoreMove != nil || args.observeStoreStop != nil {
		self.http.setEndpoint(StorageEndpoint{
			Url: args.EvsUrl, Transport: args.Transport, Token: args.ServiceToken, ForgetToken: args.ForgetServiceToken,
			PeerAuthenticated: args.PeerAuthenticated, observeStoreMove: args.observeStoreMove, repoRoute: args.repoRoute,
			observeStoreStop: args.observeStoreStop,
		})
	}
	if evsNewFormat2Reader != nil {
		self.format2Reads = evsNewFormat2Reader()
	}
	self.cacheCapByteCount = args.Settings.CacheByteCount
	if args.CacheCap != nil {
		byteCount, err := args.CacheCap()
		if err != nil {
			// nothing goes for a cap nobody could read, until it is read (followCacheCap)
			self.log.Warningf("[evs]the cache's cap: %v", err)
			byteCount = 0
		}
		self.cacheCapByteCount = byteCount
	}
	self.verifier = newEvsVerifier(self)
	self.subscriber = newEvsSubscriber(self)
	if newEvsReadSharing != nil {
		self.sharing = newEvsReadSharing(self)
	}
	self.looks = newEvsLooks(self)
	self.signatures = newEvsVerifiedSignatures(self.settings.VerifiedSignatureCount)
	return self, nil
}

// Swaps the store the client reaches (the store handle's Evs()), atomically for every later attempt: a call already
// sent ends where it went. A peer-authenticated endpoint sends no Authorization and re-mints nothing on 401.
func (self *EvsClient) SetStoreEndpoint(endpoint StorageEndpoint) error {
	if endpoint.Transport == nil || (!endpoint.PeerAuthenticated && endpoint.Token == nil) {
		return fmt.Errorf("%w: an evs endpoint needs a transport and, unless peer-authenticated, a token", errInvalidSettings)
	}
	if err := checkServiceUrl("EvsUrl", endpoint.Url, "http", "https"); err != nil {
		return err
	}
	held := self.http.currentEndpoint().peerAuthenticated
	self.http.setEndpoint(endpoint)
	self.pins.forgetImportAsked()
	if held && !endpoint.PeerAuthenticated {
		self.subscriber.leaseAgain()
	}
	return nil
}

// Whether the store this client reaches now is the hosted store, which a service token authorizes, and not a local
// store judged by its peer (StorageEndpoint.PeerAuthenticated): what a downgrade's grace makes read-only.
func (self *EvsClient) ReachesHostedStore() bool {
	return !self.http.currentEndpoint().peerAuthenticated
}

// The network the client serves.
func (self *EvsClient) NetworkId() Id {
	return self.args.NetworkId
}

// The client's pins and read records.
func (self *EvsClient) Pins() *EvsPinStore {
	return self.pins
}

// The client's verifying reader.
func (self *EvsClient) Verifier() *EvsVerifier {
	return self.verifier
}

// The repo's sealed mirror in the evs component's directory (the sealed mirror layout, evs_mirror_layout.go), the same
// one for every caller. Nothing is written until a change.
func (self *EvsClient) Mirror(repoId Id) (*EvsMirrorStore, error) {
	held := func() *EvsMirrorStore {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.repoIdMirrors[repoId]
	}()
	if held != nil {
		return held, nil
	}
	mirror, err := newEvsMirrorStore(self.args.Store, repoId)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	// a racing caller's, if it got here first
	if held := self.repoIdMirrors[repoId]; held != nil {
		return held, nil
	}
	self.repoIdMirrors[repoId] = mirror
	return mirror, nil
}

// The repo's client. Nothing is read or checked until a call needs it.
func (self *EvsClient) Repo(repoId Id) *EvsRepo {
	return &EvsRepo{client: self, repoId: repoId}
}

// Raises an event, never blocking (SidecarEventFunction's rule).
func (self *EvsClient) emit(event SidecarEvent) {
	if self.args.Emit != nil {
		self.args.Emit(event)
	}
}

// Raises evs_alarm (plan-EVS1-evs-events), naming no path in the log.
func (self *EvsClient) alarm(repoId Id, refId Id, reason SidecarEvsAlarm, path string, signerId *Id) {
	self.log.Warningf("[evs]alarm %s on repo %s ref %s", reason, repoId, refId)
	self.emit(SidecarEvent{
		Kind:      SidecarEventEvsAlarm,
		RepoId:    &repoId,
		RefId:     &refId,
		Path:      path,
		SidecarId: signerId,
		EvsAlarm:  reason,
	})
}

// Signs as Sidecar.SignProvenance does: the agent's subkey over purpose and message, with its certificate
// (EvsClientArgs.SignProvenance; evs_provenance.go).
type EvsSignProvenanceFunction func(agentId Id, purpose string, message []byte) (*AgentProvenanceSignature, error)

// What CreateRepo makes.
type EvsCreateRepoArgs struct {
	// Fixed at creation and bound into the repo's GroupForm (§11.12).
	Kind protocol.RepoKind
	// An owner-bound kind's owner member (vault, mailbox, secret, and the agent_repos feature's agents and agent,
	// DESIGN-COMPUTE §20.4), or the member whose Team scope a mailcfg is the own of, which only that member's consented
	// device creates: one that writes no config heads (QD-1093), or a config writer once the network's mailcfg stands
	// (QD-1108); nil for the network's mailcfg and any other kind.
	// RepoCreate carries no owner: the access log's fold binds the creator's member, so this names the caller's own
	// member, and its group's.
	OwnerMemberId *Id
	// A create already filed and cut short: its repo id, to resume at the route without filing a second
	// RepoCreate. Nil draws a new random id and files.
	ResumeRepoId *Id
	// A random ID already reserved by the caller's durable operation, before it filed RepoCreate.
	proposedRepoId *Id
	// The repo's display name, which a team network's directory announces a general or record repo under (prose).
	DisplayName string
	// --private on every repo-creating command (§16.11's private row): the directory gets a private marker in place of
	// the announcement, so no device announces the repo on its own. Asked of EvsClientArgs.PrivateCreate before the
	// RepoCreate is filed, which refuses while the network's directory does not stand (QD-748).
	Private bool
	// The person said that the team isn't shown it, and a note in their vault keeps that until a directory's private marker
	// does (git_repository_unshown.go): nothing announces it at its creation.
	unshown bool
	// The role filed in RepoCreate: group or admin, a mail inbox, which a group's directory item announces with requests
	// closed and no roles offered; or team, the Team inbox (DESIGN-COMPUTE §20.4), a config writer's under the
	// agent_repos feature.
	Inbox protocol.RepoInbox
	// GroupInbox selects the group role for callers predating the signed marker.
	GroupInbox bool
	// An agent repo's keyed label, which its RepoCreate files (QD-1434): AgentRepoLabelKey.Mac of the agent's name,
	// exactly AgentRepoLabelMacByteCount bytes on the agent kind and nil on every other.
	LabelMac []byte
	// A person confirmed the creating command on /dev/tty or in an app's UI (§5.8).
	Confirmed bool
	// Files this create's statements in place of EvsClientArgs.FileStatement, nil for the client's own: a daemon's
	// client files nothing by itself, and a command a person confirmed brings Sidecar.ConfirmedStatements.
	FileStatement EvsFileStatementFunction
	// How many times a creator that forms no group itself waits for a device to form this one, in place of
	// EvsSettings.GroupFormWaitCount; nil for that. Zero asks once.
	FormWaitCount *int
	// How long each of those waits is, in place of EvsSettings.GroupFormWait; zero for that.
	FormWait time.Duration
}

// What files the create's statements: its own, or the client's, and for an agents or an agent repo what the client files
// unasked; nil for none.
func (self *EvsCreateRepoArgs) statements(client *EvsClient) EvsFileStatementFunction {
	if self.FileStatement != nil {
		return self.FileStatement
	}
	if client.args.FileStatement == nil && self.inboxRole() == protocol.RepoInbox_REPO_INBOX_NONE &&
		(self.Kind == protocol.RepoKind_REPO_KIND_AGENTS || self.Kind == protocol.RepoKind_REPO_KIND_AGENT) {
		return client.args.fileAgentRepo
	}
	return client.args.FileStatement
}

// Uses the explicit inbox role when set, falling back to the legacy group-inbox flag.
func (self *EvsCreateRepoArgs) inboxRole() protocol.RepoInbox {
	if self.Inbox == protocol.RepoInbox_REPO_INBOX_NONE && self.GroupInbox {
		return protocol.RepoInbox_REPO_INBOX_GROUP
	}
	return self.Inbox
}

// A new random repo id: 16 random bytes, so the id says nothing of when or where it was made (§11.12's naming row).
func NewEvsRepoId() Id {
	repoId := Id{}
	// never fails: since Go 1.24 a broken system generator crashes the program instead
	cryptorand.Read(repoId[:])
	return repoId
}

// §11.12's creation: a create marked private asks EvsClientArgs.PrivateCreate first, which refuses while the network's
// directory does not stand (QD-748); files RepoCreate, becoming the repo's admin; PUT /evs/v1/repos/<id> places it and
// writes repo/, keying, both going again under another id when evs answers 409 REPO_PLACED (placeRepo); KF1's
// GkmClient.CreateGroup makes its group and generation 1; activation moves repo/ to active, after which the first
// write may go; then EvsClientArgs.RepoCreated, which a team network's directory announces it by. Each step resumes:
// evs answers a retried create and activation as the first, and gkm resumes KF1 after a crash. A failure of
// RepoCreated answers the repo with its error.
func (self *EvsClient) CreateRepo(ctx context.Context, args *EvsCreateRepoArgs) (*EvsRepo, error) {
	if args == nil || args.Kind == protocol.RepoKind_REPO_KIND_UNSPECIFIED {
		return nil, fmt.Errorf("%w: a repo of no kind", errInvalidSettings)
	}
	if !aclRepoInboxFits(args.Kind, args.inboxRole()) {
		return nil, fmt.Errorf("%w: invalid inbox role for repo kind", errInvalidSettings)
	}
	if !AclRepoKindOwnerFits(args.Kind, args.OwnerMemberId != nil) {
		return nil, fmt.Errorf("%w: an owner member for an owner-bound kind and a Team scope's mailcfg alone", errInvalidSettings)
	}
	if !aclRepoLabelMacFits(args.Kind, args.LabelMac) {
		return nil, fmt.Errorf("%w: a keyed label on an agent repo alone, of %d bytes", errInvalidSettings, AgentRepoLabelMacByteCount)
	}
	if args.statements(self) == nil {
		return nil, ErrEvsNoStatementPoster
	}
	if args.Kind == protocol.RepoKind_REPO_KIND_LISTENERS {
		if err := self.checkRepoAuthFeatureOn(AuthFeatureListeners); err != nil {
			return nil, err
		}
	}
	if args.ResumeRepoId == nil && aclRepoCreateUsesAgentRepos(&protocol.RepoCreate{Kind: args.Kind, Inbox: args.inboxRole(), LabelMac: args.LabelMac}) {
		// §16.6's before row: a device files no entry that uses a feature its network has not turned on
		if err := self.checkRepoAuthFeatureOn(AuthFeatureAgentRepos); err != nil {
			return nil, err
		}
	}
	if args.ResumeRepoId == nil && args.Private {
		// the choice lives only in the private marker, which the directory holds: asked before anything is filed
		if self.args.PrivateCreate == nil {
			return nil, ErrEvsPrivateUnchecked
		}
		if err := self.args.PrivateCreate(ctx, self, args); err != nil {
			return nil, fmt.Errorf("evs: --private: %w", err)
		}
	}
	repoId, err := self.placeRepo(ctx, args)
	if err != nil {
		return nil, err
	}
	repo := self.Repo(repoId)
	formedByDevice := self.formsNoGroup()
	if !formedByDevice {
		groupArgs := &GkmCreateGroupArgs{
			NetworkId: self.args.NetworkId, RepoId: repoId, Kind: args.Kind, Inbox: args.inboxRole(), OwnerMemberId: args.OwnerMemberId,
			FormedByAny: EvsRepoKindTeams(args.Kind),
		}
		_, err := self.args.Gkm.CreateGroup(ctx, groupArgs)
		// a member device that gkm's pending hint reached first formed the group of a tagged sidecar's repo
		formedByDevice = errors.Is(err, ErrGkmGroupFormed) && self.devicesFormItsGroups()
		if err != nil && !formedByDevice {
			return nil, fmt.Errorf("evs: the repo's group: %w", err)
		}
	}
	if formedByDevice {
		// QD-638: a member device forms the group of a repo this sidecar creates, and wraps generation 1 to it;
		// activation waits for that wrap, as KF1's waits for its deliveries
		wait, waitCount := self.settings.GroupFormWait, self.settings.GroupFormWaitCount
		if 0 < args.FormWait {
			wait = args.FormWait
		}
		if args.FormWaitCount != nil {
			waitCount = *args.FormWaitCount
		}
		if err := self.awaitFirstGeneration(ctx, repoId, wait, waitCount); err != nil {
			return repo, err
		}
	}
	if err := repo.callLifecycle(ctx, self.creatorCall(evsActivateCall(repoId))); err != nil {
		return nil, err
	}
	if self.args.RepoCreated != nil {
		created := &EvsRepoCreated{
			RepoId:        repoId,
			Kind:          args.Kind,
			OwnerMemberId: args.OwnerMemberId,
			DisplayName:   args.DisplayName,
			Private:       args.Private,
			GroupInbox:    args.inboxRole() == protocol.RepoInbox_REPO_INBOX_GROUP || args.inboxRole() == protocol.RepoInbox_REPO_INBOX_ADMIN,
			Confirmed:     args.Confirmed,
			unshown:       args.unshown,
		}
		if err := self.args.RepoCreated(ctx, created); err != nil {
			return repo, fmt.Errorf("evs: the repo's directory item: %w", err)
		}
	}
	return repo, nil
}

// Refuses to file a feature repo creation before the verified state has activated the feature (§16.6).
func (self *EvsClient) checkRepoAuthFeatureOn(feature AuthFeature) error {
	if self.args.Config == nil {
		return ErrEvsNoConfig
	}
	view := self.args.Config()
	if view == nil {
		return ErrEvsNoConfig
	}
	state, ok := view.(interface{ AuthFeatureOn(AuthFeature) bool })
	if !ok || !state.AuthFeatureOn(feature) {
		return fmt.Errorf("evs: %w: %s is not on for this network", ErrAuthFeatureOff, feature)
	}
	return nil
}

// CreateRepo's filing and placement, answering the id placed: RepoCreate for a new random id, then PUT
// /evs/v1/repos/<id>. On 409 REPO_PLACED, the id another creator placed first (§11.8's place row; QD-927), both go
// again under another id, at most RepoPlacedRetryCount times, the id given up keeping only its RepoCreate; a lifecycle
// 409 such as STATEMENT_MISSING keeps the id, as callLifecycle waits it out. A create resuming ResumeRepoId filed its
// RepoCreate before and places that id alone, so its REPO_PLACED is the caller's error, as is the last past the
// retries.
func (self *EvsClient) placeRepo(ctx context.Context, args *EvsCreateRepoArgs) (Id, error) {
	if args.ResumeRepoId != nil {
		repoId := *args.ResumeRepoId
		return repoId, self.placeFiledRepo(ctx, repoId)
	}
	for retryCount := 0; ; retryCount += 1 {
		repoId := NewEvsRepoId()
		if args.proposedRepoId != nil {
			repoId = *args.proposedRepoId
		}
		create := &protocol.RepoCreate{RepoId: repoId.Bytes(), Kind: args.Kind, Inbox: args.inboxRole(), LabelMac: bytes.Clone(args.LabelMac)}
		if err := args.statements(self)(ctx, bridge.SignedType_SIGNED_REPO_CREATE, create); err != nil {
			return Id{}, fmt.Errorf("evs: RepoCreate: %w", err)
		}
		err := self.placeFiledRepo(ctx, repoId)
		if args.proposedRepoId != nil || !IsEvsRepoPlaced(err) || self.settings.RepoPlacedRetryCount <= retryCount {
			return repoId, err
		}
		self.log.Warningf("[evs]repo %s is placed by another creator: creating under another id", repoId)
	}
}

// Places a repo whose RepoCreate is filed. The place call is the first to need the admin scope that entry gives its
// filer, which api's gate may not hold yet, as STATEMENT_MISSING says evs's does not.
func (self *EvsClient) placeFiledRepo(ctx context.Context, repoId Id) error {
	return self.Repo(repoId).callFreshAdmin(ctx, self.creatorCall(evsPlaceCall(repoId)), func(err error) bool {
		return errors.Is(err, errEvsNoServiceToken) && sidecarServiceTokenRefusalOf(err).scopeRefused
	})
}

// A lifecycle call, one of the first to need the admin scope that an entry just filed gives this device: what lagging
// says of a gate that does not hold the entry yet, such as the exchange's invalid_scope, goes again ReadRetryWait
// apart until ExchangeScopeWaitTimeout has passed since the first, the last try at its end (QD-1226).
func (self *EvsRepo) callFreshAdmin(ctx context.Context, call *evsCall, lagging func(err error) bool) error {
	clock, settings := self.client.clock, self.client.settings
	// the end of the scope's wait, zero while nothing refused it
	var scopeWaitEnd time.Time
	for {
		err := self.callLifecycle(ctx, call)
		if err == nil || !lagging(err) {
			return err
		}
		now := clock.Now()
		if scopeWaitEnd.IsZero() {
			scopeWaitEnd = now.Add(settings.ExchangeScopeWaitTimeout)
		}
		if !now.Before(scopeWaitEnd) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ClockAfterAt(clock, earlierTime(scopeWaitEnd, now.Add(settings.ReadRetryWait))):
		}
	}
}

// PUT /evs/v1/repos/<id>: places repoId and writes its repo/ (§11.8's place row).
func evsPlaceCall(repoId Id) *evsCall {
	return &evsCall{
		route:  "PUT /evs/v1/repos/{repo_id}",
		method: http.MethodPut,
		path:   "/evs/v1/repos/" + evsUrlId(repoId),
		repoId: repoId,
		role:   evsScopeAdmin,
	}
}

// POST /evs/v1/repos/<id>/activate: keying to active once the repo's group has its first generation (§11.12's
// activate row).
func evsActivateCall(repoId Id) *evsCall {
	return &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/activate",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(repoId) + "/activate",
		repoId: repoId,
		role:   evsScopeAdmin,
	}
}

// The placing or the activation as this sidecar asks it: an agents' enclave administers no repo, so it places and
// activates the agent repo it created with its write right, which evs takes from that creator alone (DESIGN-COMPUTE
// §16.6). Every other creator is its repo's admin.
func (self *EvsClient) creatorCall(call *evsCall) *evsCall {
	if configRowEnclave(self.selfRow()) {
		call.role = evsScopeWrite
	}
	return call
}

// This sidecar's id now. Work that was begun before the device left its network may ask after it has no identity any more:
// ErrSidecarNoIdentity then, which ends that work alone.
func (self *EvsClient) ownSidecarId() (Id, error) {
	identity := self.args.Identity()
	if identity == nil {
		return Id{}, ErrSidecarNoIdentity
	}
	return identity.SidecarId, nil
}

// This sidecar's row at its verified state, nil without one.
func (self *EvsClient) selfRow() *bridge.SidecarRow {
	if self.args.Config == nil || self.args.Identity == nil {
		return nil
	}
	state := self.args.Config()
	identity := self.args.Identity()
	if state == nil || identity == nil {
		return nil
	}
	return state.SidecarRow(identity.SidecarId)
}

// Whether this sidecar signs no GroupForm, as an agents' enclave, so a member device forms the groups of the repos it
// creates (QD-638). False with no state, whose CreateGroup refuses for such a sidecar.
func (self *EvsClient) formsNoGroup() bool {
	return configRowEnclave(self.selfRow())
}

// Whether gkm has the network's member devices form the groups of the repos this sidecar creates, at a pending hint each
// (QD-638; owner decision 365): a tagged or ephemeral one, which forms them itself where it comes first.
func (self *EvsClient) devicesFormItsGroups() bool {
	row := self.selfRow()
	return row != nil && (0 < len(row.GetTagIds()) || row.GetEphemeral())
}

// Waits for this sidecar's generation 1 of repoId, the wrap the member device that forms the group stages to it:
// looked for as the key client takes a generation of the repo, which gkm's hint brings, and asked again after each
// wait, at most waitCount times, then ErrEvsRepoKeying with what gkm answered, the repo left keying for a CreateRepo with
// ResumeRepoId.
func (self *EvsClient) awaitFirstGeneration(ctx context.Context, repoId Id, wait time.Duration, waitCount int) error {
	keys, tells := self.args.Gkm.(gkmRepoKeyHolder)
	var waited <-chan time.Time
	for waits := 0; ; {
		var taken <-chan struct{}
		if tells {
			// armed before the look, so a generation taken between them wakes the wait
			_, taken = keys.RepoKeyHeld(repoId)
		}
		// each look answers at once, since the next comes after wait whatever this device's log lacks (gkm_pin_wait.go)
		key, err := self.args.Gkm.CurrentRepoKey(withoutGkmPinWait(ctx), repoId)
		if err == nil && key != nil {
			return nil
		}
		if waitCount <= waits {
			return fmt.Errorf("%w: repo %s: %w", ErrEvsRepoKeying, repoId, err)
		}
		if waited == nil {
			waited = self.clock.After(wait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-taken:
		case <-waited:
			waited = nil
			waits += 1
		}
	}
}

// A hint on evs:<repo_id> (§11.10): PushHint.version, the repo's push sequence, and its delta, an EvsHeadChanged. It
// carries no authority: it sends the next read of the ref past evs's head cache, which the read then verifies as any
// other, and queues the subscriptions' reads it calls for (evs_hint.go). It never blocks, as a hint's subscriber must
// not (PROTO-M1-06).
func (self *EvsClient) ReceiveHint(repoId Id, sequence uint64, delta []byte) {
	if refId, ok := self.takeHint(repoId, delta); ok {
		self.followHint(repoId, sequence, refId)
	}
}

// What a hint whose version was taken (takeHint) calls for: the subscriptions' reads (evs_hint.go), and a round of
// search's.
func (self *EvsClient) followHint(repoId Id, sequence uint64, refId Id) {
	self.subscriber.noteHint(repoId, sequence, refId)
	searchHint := func() func(repoId Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.searchHint
	}()
	if searchHint != nil {
		searchHint(repoId)
	}
}

// Asks search for a round of a repo whose pin a DROP moved, as a hint would. A DROP sent without its index rewrites
// changes nothing the lease of a followed index matches (§11.10), so evs hints no device of it, and a search would count
// it as a change not yet searchable until the hourly resync, though it added no text.
func (self *EvsClient) noteDropped(head *EvsVerifiedHead) {
	if !slices.ContainsFunc(head.Statements, func(statement *EvsVerifiedStatement) bool {
		return statement.Statement != nil && statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) != 0
	}) {
		return
	}
	searchHint := func() func(repoId Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.searchHint
	}()
	if searchHint != nil {
		searchHint(head.RepoId)
	}
}

// Sets what search does with a repo a hint names (§16.10's sync row), nil for nothing. It must not block.
func (self *EvsClient) setSearchHint(hint func(repoId Id)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.searchHint = hint
}

// Sets what search does with the slot keys an ERASE of a repo destroyed (§5.9's delete row), nil for nothing. It must not
// block.
func (self *EvsClient) setSearchErased(erased func(repoId Id, keys []*EvsErasedKey)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.searchErased = erased
}

// The versions hints named of a repo's refs, summed: another number once one moved.
func (self *EvsClient) hintedThrough(repoId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	through := uint64(0)
	for key, version := range self.hintedVersions {
		if key.repoId == repoId {
			through += version
		}
	}
	return through
}

// The newest version a hint named for a ref, 0 when none did.
func (self *EvsClient) hintedVersion(repoId Id, refId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.hintedVersions[evsRefKey{repoId: repoId, refId: refId}]
}
