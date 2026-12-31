//go:build !ios_extension

// A hosted network's config follower (QD-796; TEAM-M2-10, ACL-M2-15, CORE-M2-01): the composition that makes a daemon's
// Sidecar the device's one judge of its network's §7.9 log. Sidecar.FollowConfig adds it as the Sidecar's "config"
// component, and at the first client generation, when the keychain is open and the identity known, it starts:
//
//	anchor   the genesis anchor enrollment recorded (SidecarAnchor), an invite's or a pre-approved key's; a device
//	         whose enrollment brought none trusts the first genesis api serves where its host allows first use, as a
//	         ur device does (§5.6's genesis row), once that genesis verifies and names this network (TrustFirstUse),
//	         and follows nothing where its host does not
//	follow   TEAM-M2-10's ConfigClient on the anchored A_0: GET /network/config/projection through the Sidecar's own
//	         api, the config repo's head reader the host gives, §5.9's authlog/ as its store, the network's key client
//	         and head_alarm through the Sidecar's events; a genesis other than the anchored one, at the read that
//	         serves it, refuses the follower with head_alarm fork
//	stand    once the log holds an entry and is at or past the anchor's head, on its chain where the log still keeps
//	         that position (I-16): the client's authority installed (Sidecar.InstallAuthority), ACL-M2-15's
//	         AclFollower run over the client on an AclEngine of the follower's own, the key client's AuthAdvanced let
//	         through, and only then does Client answer, so nothing on this device judges by a log below what the
//	         credential vouched for
//
// A device that holds no generation of the config repo, every member device but the network's first, cannot open the
// heads its follower must check before it stands, and its key client takes that key only on a state past its own
// admission (QD-817). Where the key client is a GkmConfigJoiner, the client joins (ConfigClient's two passes): it
// applies the log rows-only and hands each state so reached to the key client directly, unconfirmed, for its
// own wrap and the config repo's keys alone, while every verified state still waits for the follower to
// stand; once the keychain takes the key, the full pass re-reads every base from the anchor, each head judged through
// the head reader, and only a log that pass confirms at or past the anchor's head stands here. A head that fails
// withholds, as it does for any device. The network's first device and a restart with the key keep the full check from
// base 1.
//
// Each client generation hands its team hints to the client and asks it for a follow, since a hint may have gone
// unheard between generations. One follower a Sidecar, and so a network (Sidecar.ConfigFollower): the bridge, the acl
// engine and every other reader of §7.9's log on this device read it here, and the bridge's start gate (QD-669) waits
// on its store. A follower that cannot stand leaves its own network unjudged, nothing admitted there, and the daemon's
// other networks follow on (CORE-M6-01). A refusal lasts the follower's life: a restart anchors again.
//
// What this does not build is the host's to give: the config repo's head reader over evs and the network's key client,
// which ur daemon composes per network (QD-804; cli/daemon_clients.go) over an EvsClient that judges statements at
// VerifiedState, the client's newest state whether or not the follower stands, since a base's head is checked on the
// state the base lands on. With no head reader every base is withheld, so nothing past the genesis installs and nothing
// is admitted: the closed direction.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The follower's component name, which names its keychain namespace and its directory, both unused: the log is kept in
// authlog/.
const sidecarConfigFollowerComponentName = "config"

// The authlog/ directory of a store another device holds, one a Genesis, whichever device holds it.
func sidecarJoinedAuthlogDirectoryFor(genesisChain [sha256.Size]byte) string {
	return fmt.Sprintf("%s-joined-%x", sidecarAuthlogDirectoryName, genesisChain)
}

// §5.9's authlog/: its directory under net/<network_id>/ and its file class.
const (
	sidecarAuthlogDirectoryName = "authlog"
	sidecarAuthlogClass         = "authlog"
)

// The authlog/ directory of a store: hosted keeps today's authlog/, and a store a device holds keeps its own per
// genesis, so a log of another store (a new island, a store rebuilt on another genesis) never lands on the kept one.
func sidecarAuthlogDirectoryFor(mode StorageMode, genesisChain [sha256.Size]byte) string {
	if mode == StorageModeHosted || mode == "" {
		return sidecarAuthlogDirectoryName
	}
	return fmt.Sprintf("%s-%s-%x", sidecarAuthlogDirectoryName, mode, genesisChain[:8])
}

var (
	// A config follower runs on this Sidecar already: a network has one judge of its log.
	ErrSidecarConfigFollowing = errors.New("a config follower runs for this network already")
	// The follower refused what it was shown and judges nothing: no anchor where first use is not allowed, a genesis
	// other than the anchored one, or a log below or off the anchored head.
	ErrSidecarConfigRefused = errors.New("the network's config follower refused the log")
)

// Where a follower stands, as Status names it.
type SidecarConfigFollowerState string

const (
	// No client generation has attached it yet: no identity, a locked keychain, or no token.
	SidecarConfigFollowerWaiting SidecarConfigFollowerState = "waiting"
	// It reads its anchor, or the first genesis api serves.
	SidecarConfigFollowerAnchoring SidecarConfigFollowerState = "anchoring"
	// Its client follows, and has not reached an entry or the anchored head yet.
	SidecarConfigFollowerCatchingUp SidecarConfigFollowerState = "catching_up"
	// Its client's authority is installed and its acl follower runs.
	SidecarConfigFollowerStanding SidecarConfigFollowerState = "standing"
	// It refused the log, for its life.
	SidecarConfigFollowerRefused SidecarConfigFollowerState = "refused"
	SidecarConfigFollowerClosed  SidecarConfigFollowerState = "closed"
)

// A follower's state and why it is there, ids and positions only (I-13).
type SidecarConfigFollowerStatus struct {
	State  SidecarConfigFollowerState
	Reason string
	// The client's verified pin, nil before its first state.
	Pin *bridge.AuthPin
	// How far a start's check of the network's log is, nil outside one: until it is through, this device believes nothing
	// that api told it.
	Checking *ConfigStartProgress
	// Since when K_sock has been due to rotate, on a member device whose socket_key_overdue stands (§9.4); zero while
	// none does. It stands until a head rotates the key, where the event is raised once.
	SocketKeyOverdueSince time.Time
	// Since when each try to read the log has failed, until one ends well: zero while none has, and once the follower
	// stands, refused or closed.
	FailingSince time.Time
}

// What a person reads while this device's disk has no room for the log it keeps.
const sidecarConfigDiskFullReason = "this device's disk is full, so it cannot read the network's log. Make room on it, and it goes on by itself"

// What a person reads while K_sock's rotation is overdue: the devices that were taken away still hold the key, and
// only an Owner's or Admin's device can change it.
func SocketKeyOverdueNotice(since time.Time) string {
	return fmt.Sprintf("the network's connection key should have changed on %s and has not, so a device removed before then still holds it; an Owner or Admin should open sidecar on their device",
		since.UTC().Format(time.RFC3339))
}

// Tunables of a network's config follower, each with its default in DefaultSidecarConfigFollowerSettings.
type SidecarConfigFollowerSettings struct {
	// The first wait before the follower reads its anchor, or api's genesis for first use, again: 10 s, doubling up to
	// AnchorRetryMaxInterval, 10 min, so a keychain that stays locked or an api that serves no genesis yet is asked a
	// few times an hour. Both must be positive.
	AnchorRetryInterval    time.Duration
	AnchorRetryMaxInterval time.Duration
	// Where that doubling stops while this device's own disk is full: 1 min, since the person who makes room waits for
	// what comes back, and the try asks nothing of a server. Must be at least AnchorRetryInterval.
	DiskRetryMaxInterval time.Duration
	// How long one read of api's genesis for first use may take: 60 s, a follow's (ConfigClientSettings.FollowTimeout).
	// Must be positive.
	AnchorReadTimeout time.Duration
	// How long the key client may take to give one of the config repo's generation keys, or to read the listing of its
	// generations for a base's plan (sidecar_config_bridge_fold.go): 10 s. A key it does not give in time reads as one
	// not held, and a listing as one not read. Must be positive.
	RepoKeyTimeout time.Duration
	// Whether a sidecar whose enrollment recorded no anchor trusts the first genesis api serves (§5.6's genesis row): a
	// ur device's, from ur login or ur connect, which shows its SafetyNumber for its admitter to compare. False follows
	// nothing until an anchor is recorded.
	TrustFirstUse bool
	// The client's tunables; nil is DefaultConfigClientSettings. Its log is the Sidecar's where it names none.
	ConfigClient *ConfigClientSettings
	// The acl follower's and its engine's; nil is their defaults, on the Sidecar's clock and log.
	Acl       *AclSettings
	AclEngine *AclEngineSettings
	// K_sock's rotation (§9.4; socket_key_rotate.go); nil is its defaults.
	SocketKeyRing *SocketKeyRingSettings
	// How long at most an Owner's device waits before it gives a network without a time zone its own, so that of several
	// one does: 1 min; and how long before it tries again, 10 min (config_time_zone.go). 0 is the default.
	TimeZoneDelayMax  time.Duration
	TimeZoneRetryWait time.Duration
}

// The values in the settings' comments, first use off.
func DefaultSidecarConfigFollowerSettings() *SidecarConfigFollowerSettings {
	return &SidecarConfigFollowerSettings{
		AnchorRetryInterval:    10 * time.Second,
		AnchorRetryMaxInterval: 10 * time.Minute,
		DiskRetryMaxInterval:   1 * time.Minute,
		AnchorReadTimeout:      60 * time.Second,
		RepoKeyTimeout:         10 * time.Second,
		SocketKeyRing:          DefaultSocketKeyRingSettings(),
		TimeZoneDelayMax:       1 * time.Minute,
		TimeZoneRetryWait:      10 * time.Minute,
	}
}

// What a follower runs on beyond its Sidecar.
type SidecarConfigFollowerArgs struct {
	// This host's device may propose Genesis on an empty log (§7.9's Bootstrap), an app's sidecar too. At api only the
	// network owner's may, which api checks.
	BootstrapFirstOwner bool
	// With BootstrapFirstOwner in a daemon that is an app's own: a device that the app paired starts its log only as its
	// person asked on the app's set-up page, where they can restore an export in its place.
	PairedWaits bool
	// This host is a page Worker admitted as a full member device, whose browser may hold its own island (§18.8's
	// Islands; D-SDK-36). It reads no log before the network's storage mode is known, and starts one only as its person
	// asked on the set-up page (StartNetwork), which says first what clearing the site's data takes (owner decision 1637).
	BootstrapOwnIsland bool
	// The config repo's head reader through evs: each base's head is checked by it, and the acl follower's local
	// policy and the bridge's compile read heads through it. Nil holds every base withheld.
	Heads ConfigHeadReader
	// The network's key client: AuthAdvanced after each applied entry once the follower stands, and RepoKey for the
	// config repo's generation keys. One that is a GkmConfigJoiner is also handed the rows-only pass's states of a
	// device joining its network, before the follower stands (QD-817). Nil for none.
	Gkm GkmClient
	// Receives GKM notices on each generation when the host owns the member replica.
	Hints *GkmHints
	// HeadStopState.ReportFork: a fork of the log stops sealing in shared groups (§6.4). Nil for none.
	ReportFork func(fork HeadFork)
	// Nil is DefaultSidecarConfigFollowerSettings.
	Settings *SidecarConfigFollowerSettings
	// The host’s file client, used to bind record reads, receipts, writes and erasures before publishing the verified config.
	RecordEvs func() (*EvsClient, error)
	// Prepares the host to rebuild its EVS and GKM clients for a different store Genesis.
	// Preparation retires the old clients and returns a start function for the selected store.
	PrepareStoreJoin func() (start func() error, err error)
	// The host's already-built key and file clients for HeadCheck. It reads from memory and does no I/O.
	HeadCheckClients func() (*GkmGroupClient, *EvsClient)
	// Hosts the network's approval gate for as long as the follower stands (approval_host.go), on a host with nothing else
	// that does: a phone's, a Mac's or a full page's own core.
	HostApprovals bool
}

// One network's config follower on its Sidecar (the file's comment).
type SidecarConfigFollower struct {
	sidecar  *Sidecar
	args     *SidecarConfigFollowerArgs
	settings *SidecarConfigFollowerSettings
	clock    Clock
	log      Logger

	ctx    context.Context
	cancel context.CancelFunc
	// the anchoring start, once, at the first generation
	startOnce sync.Once
	closeOnce sync.Once
	// the key client, whose AuthAdvanced is let through once the follower stands; nil with none
	gkm *sidecarConfigFollowerGkm
	// what WaitStanding watches; it moves under stateLock, and never out of refused or closed
	state *MonitorValue[SidecarConfigFollowerState]
	// ends the wait for the anchor's next turn (askAnchor)
	anchorAsked chan struct{}
	// one while somebody asked for the log since the start's last try (FollowNow), which ends the wait before the next
	asked chan struct{}
	// lowers the team position that the newest generation's push client holds to the end of the log followed at a device's
	// store (ConfigClientArgs.holderCovered); nil before a generation and on a leg with no holder's hints
	lowerTeam atomic.Pointer[func(version uint64) bool]

	// when K_sock fell due, unix milliseconds, while socket_key_overdue stands; else 0 (socket_key_watch.go)
	socketKeyOverdueMs atomic.Int64

	stateLock sync.Mutex
	reason    string
	// since when the start's tries have failed, zero once one ended well
	failingSince time.Time
	// why it refused, wrapping ErrSidecarConfigRefused; nil before
	refusal error
	// the network, from the first generation's identity
	networkId *Id
	// from its start; Client answers it only once the follower stands, the hints reach it before
	client         *ConfigClient
	storeSelection uint64
	// The exact published state verified for storeSelection.
	storeState      *ConfigState
	runDone         chan struct{}
	projection      *sidecarConfigFollowerProjection
	aclEngine       *AclEngine
	aclFollower     *AclFollower
	removeAuthority func()
	// takes down the member's record and the indexes over it, nil as removeAuthority is; it waits for the record's loop,
	// which can be what read a refused log, or be waiting for the read that did
	removeRecord func()
	// the record removals that a refusal began, which Close waits for
	recordRemovals sync.WaitGroup
	// takes the component off the Sidecar
	remove func()
	// one head_alarm for a refused genesis
	genesisRefused bool
}

// Starts the network's config follower on args as the Sidecar's "config" component, which ends with the Sidecar or at
// the answer's Close. One follower a Sidecar: a second is refused while one runs (ErrSidecarConfigFollowing).
func (self *Sidecar) FollowConfig(args *SidecarConfigFollowerArgs) (*SidecarConfigFollower, error) {
	if args == nil {
		args = &SidecarConfigFollowerArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSidecarConfigFollowerSettings()
	}
	if settings.AnchorRetryInterval <= 0 || settings.AnchorRetryMaxInterval < settings.AnchorRetryInterval ||
		settings.DiskRetryMaxInterval < settings.AnchorRetryInterval ||
		settings.AnchorReadTimeout <= 0 || settings.RepoKeyTimeout <= 0 {
		return nil, fmt.Errorf("%w: the follower's anchor intervals and timeouts", errInvalidSettings)
	}
	if self.ctx == nil {
		return nil, ErrSidecarClosed
	}
	self.foregroundOf()
	ctx, cancel := context.WithCancel(self.ctx)
	follower := &SidecarConfigFollower{
		sidecar:     self,
		args:        args,
		settings:    settings,
		clock:       self.clock,
		log:         self.log,
		ctx:         ctx,
		cancel:      cancel,
		state:       NewMonitorValue(SidecarConfigFollowerWaiting),
		asked:       make(chan struct{}, 1),
		anchorAsked: make(chan struct{}, 1),
	}
	if args.Gkm != nil {
		follower.gkm = &sidecarConfigFollowerGkm{GkmClient: args.Gkm}
	}
	previous := self.configFollower.Load()
	if running, _ := previous.(*SidecarConfigFollower); running != nil && !running.isClosed() {
		cancel()
		return nil, ErrSidecarConfigFollowing
	}
	if !self.configFollower.CompareAndSwap(previous, follower) {
		cancel()
		return nil, ErrSidecarConfigFollowing
	}
	remove, err := self.attachConfigFollower(follower)
	if err != nil {
		follower.Close()
		return nil, err
	}
	follower.setRemove(remove)
	return follower, nil
}

// The network's config follower, nil before FollowConfig and once it has closed.
func (self *Sidecar) ConfigFollower() *SidecarConfigFollower {
	follower, _ := self.configFollower.Load().(*SidecarConfigFollower)
	if follower == nil || follower.isClosed() {
		return nil
	}
	return follower
}

// "config".
func (self *SidecarConfigFollower) Name() string {
	return sidecarConfigFollowerComponentName
}

// Starts the follower at this enrolled identity. A later generation can wake the same
// network's client. A generation from a different network cannot reuse its log.
func (self *SidecarConfigFollower) followIdentity(identity *SidecarIdentity) error {
	if identity == nil {
		return fmt.Errorf("%w: a generation with no identity", ErrSidecarNoIdentity)
	}
	networkId, ours := func() (Id, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.networkId == nil {
			id := identity.NetworkId
			self.networkId = &id
		}
		return *self.networkId, *self.networkId == identity.NetworkId
	}()
	if !ours {
		return fmt.Errorf("the config follower of network %s takes no generation of network %s", networkId, identity.NetworkId)
	}
	if self.followingClient() != nil {
		self.followAgain()
	} else {
		self.askAnchor()
	}
	sidecarId := identity.SidecarId
	self.startOnce.Do(func() {
		self.stateLock.Lock()
		if self.state.Value() == SidecarConfigFollowerClosed {
			self.stateLock.Unlock()
			return
		}
		done := make(chan struct{})
		self.runDone = done
		self.stateLock.Unlock()
		go func() {
			defer close(done)
			self.run(networkId, sidecarId)
		}()
	})
	return nil
}

// Ends the follower for good: the acl follower, the authority it installed and the client stop, and the component
// leaves the Sidecar. The authlog/ store stays for the next start. Safe to call again, from the Sidecar's close too.
func (self *SidecarConfigFollower) Close() {
	self.closeOnce.Do(func() {
		self.cancel()
		var aclFollower *AclFollower
		var removeAuthority, removeRecord func()
		var client *ConfigClient
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			aclFollower, removeAuthority, removeRecord, client = self.aclFollower, self.removeAuthority, self.removeRecord, self.client
			self.aclFollower, self.removeAuthority, self.removeRecord = nil, nil, nil
			self.state.Set(SidecarConfigFollowerClosed)
		}()
		if aclFollower != nil {
			aclFollower.Close()
		}
		if removeAuthority != nil {
			removeAuthority()
		}
		if removeRecord != nil {
			removeRecord()
		}
		if client != nil {
			client.Close()
		}
		self.recordRemovals.Wait()
	})
	remove := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		remove := self.remove
		self.remove = nil
		return remove
	}()
	if remove != nil {
		// the leg calls Close again, which is done
		remove()
	}
}

// Retires the authority and waits for a concurrent standing transition to finish taking down what it installed.
func (self *SidecarConfigFollower) retireForStoreJoin(ctx context.Context) error {
	self.Close()
	self.stateLock.Lock()
	done := self.runDone
	self.stateLock.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Keeps the function that takes the component off the Sidecar, or calls it at once when the follower closed meanwhile.
func (self *SidecarConfigFollower) setRemove(remove func()) {
	if remove == nil {
		return
	}
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.state.Value() == SidecarConfigFollowerClosed {
			return true
		}
		self.remove = remove
		return false
	}()
	if closed {
		remove()
	}
}

// Whether the follower has closed.
func (self *SidecarConfigFollower) isClosed() bool {
	return self.state.Value() == SidecarConfigFollowerClosed
}

// The state, why, and the client's pin. A joining device's reason names how far its rows-only pass came (QD-817).
func (self *SidecarConfigFollower) Status() SidecarConfigFollowerStatus {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	status := SidecarConfigFollowerStatus{State: self.state.Value(), Reason: self.reason}
	if overdueMs := self.socketKeyOverdueMs.Load(); overdueMs != 0 && status.State == SidecarConfigFollowerStanding {
		status.SocketKeyOverdueSince = time.UnixMilli(overdueMs)
	}
	if self.client != nil {
		status.Pin, status.Checking = self.client.Pin(), self.client.StartProgress()
		if unconfirmed := self.client.UnconfirmedPin(); unconfirmed != nil && status.State == SidecarConfigFollowerCatchingUp {
			status.Reason = fmt.Sprintf("%s; joining: the log applied rows-only to %d waits for the config repo's key and a full re-read",
				status.Reason, unconfirmed.GetVersion())
		}
		if since, err := self.client.followFailing(); err != nil && status.State == SidecarConfigFollowerCatchingUp {
			status.FailingSince = since
			if storeDiskFull(err) {
				status.Reason = sidecarConfigDiskFullReason
			} else {
				status.Reason = fmt.Sprintf("%s; the last read did not end: %v", status.Reason, err)
			}
		}
	}
	switch status.State {
	case SidecarConfigFollowerAnchoring, SidecarConfigFollowerCatchingUp:
		if !self.failingSince.IsZero() {
			status.FailingSince = self.failingSince
		}
	}
	return status
}

// Why this device has not read the network's log, in words for the person who waits for it: empty once it stands or is
// closed.
func (self *SidecarConfigFollower) UnreadReason() string {
	switch self.state.Value() {
	case SidecarConfigFollowerStanding, SidecarConfigFollowerClosed:
		return ""
	}
	if cause := self.unreadCause(); cause != "" {
		return cause
	}
	return "it is reading it now, so ask again in a moment"
}

// What keeps this device from the network's log, in words for its person: empty while a read is under way that none
// before it failed. What only a person can end comes before what the last read met, since every read meets that until
// they do.
func (self *SidecarConfigFollower) unreadCause() string {
	status := self.Status()
	switch {
	case status.State == SidecarConfigFollowerStanding || status.State == SidecarConfigFollowerClosed:
		return ""
	case status.State == SidecarConfigFollowerRefused:
		return "the network's log is refused here: " + status.Reason
	case status.Reason == sidecarConfigDiskFullReason:
		return status.Reason
	}
	if cause := sidecarUnattachedCause(self.sidecar.Status()); cause != "" {
		return cause
	}
	switch {
	case self.AwaitsAdmission():
		return "it waits for approval by another of your devices, or by your Team's admin"
	case self.awaitsConfigKey():
		return "it is approved, and waits for a device of the network that is on to hand it the network's key"
	case !status.FailingSince.IsZero():
		return status.Reason
	}
	return ""
}

// What a person does for a device that has no way to api, so that nothing reads its log: empty for one that is only
// starting.
func sidecarUnattachedCause(status SidecarStatus) string {
	switch {
	case status.State == SidecarStateLocked:
		return "its keychain is locked: run ur unlock in your own terminal"
	case status.State == SidecarStateRevoked:
		return "it was revoked from the network: run ur login in your own terminal to enroll it anew"
	case status.State == SidecarStateUnenrolled && status.Reason == SidecarReasonKeystoreLost:
		return "this computer lost what opens its keychain: run ur unlock with your pass, or ur login to start over, in your own terminal"
	case status.State == SidecarStateUnenrolled && status.Reason != "":
		return "it is signed out of the network: run ur login in your own terminal"
	}
	return ""
}

// Whether this device waits for its admission: a joining device's rows-only pass (QD-817) read the network's log, and
// the log admits no such sidecar. It is what `ur login` tells the person beside SafetyNumber, so it answers false while
// nothing is read yet, once the log admits the device and only the config repo's key is still to come, and once the
// follower stands, refused or closed.
func (self *SidecarConfigFollower) AwaitsAdmission() bool {
	client, row := self.joiningClient()
	return client != nil && row == nil
}

// Whether this device is admitted and lacks the config repo's key alone, which a device that holds it hands over.
func (self *SidecarConfigFollower) awaitsConfigKey() bool {
	client, row := self.joiningClient()
	return client != nil && row != nil && row.GetRevokedAt() == 0 && client.lacksConfigKey()
}

// The client of a joining device whose rows-only pass (QD-817) read the network's log, with that log's row for this
// device, nil where it has none. No client while nothing is read yet, and once the follower stands, refused or closed.
func (self *SidecarConfigFollower) joiningClient() (*ConfigClient, *bridge.SidecarRow) {
	identity := self.sidecar.Identity()
	if identity == nil {
		return nil, nil
	}
	self.stateLock.Lock()
	client, state := self.client, self.state.Value()
	self.stateLock.Unlock()
	if client == nil || state != SidecarConfigFollowerCatchingUp {
		return nil, nil
	}
	log := client.unconfirmed.Load()
	if log == nil {
		return nil, nil
	}
	read := log.State()
	if read == nil {
		return nil, nil
	}
	return client, read.SidecarRow(identity.SidecarId)
}

// The client, once the follower stands; nil before, after a refusal and once closed.
func (self *SidecarConfigFollower) Client() *ConfigClient {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.state.Value() != SidecarConfigFollowerStanding {
		return nil
	}
	return self.client
}

// The Genesis of the log that the follower reads, nil until it knows it, and whether it refused its start.
func (self *SidecarConfigFollower) followedGenesis() (genesisSha256 []byte, refused bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.projection != nil {
		genesisSha256 = self.projection.genesisChain[:]
	}
	return genesisSha256, self.state.Value() == SidecarConfigFollowerRefused
}

// The exact store selection the follower opened.
func (self *SidecarConfigFollower) storeJoinSelection() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.storeSelection
}

// The atomic pair approvals can use after checking the active store. A
// replacement under verification cannot lend its epoch to a published log.
func (self *SidecarConfigFollower) verifiedStoreSelection() (uint64, *ConfigState) {
	self.stateLock.Lock()
	client, selection, state := self.client, self.storeSelection, self.storeState
	standing := self.state != nil && self.state.Value() == SidecarConfigFollowerStanding
	self.stateLock.Unlock()
	if !standing || client == nil || selection == 0 || state == nil || client.State() != state || client.Fork() != nil {
		return 0, nil
	}
	return selection, state
}

// Called with the selected store locked after verifying state for selection.
func (self *SidecarConfigFollower) setVerifiedStoreSelection(client *ConfigClient, state *ConfigState, selection uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.state == nil {
		return false
	}
	switch self.state.Value() {
	case SidecarConfigFollowerClosed, SidecarConfigFollowerRefused:
		return false
	}
	if client == nil || client != self.client || state == nil || selection == 0 || client.State() != state {
		return false
	}
	rebound := self.storeSelection != selection
	self.storeSelection, self.storeState = selection, state
	return rebound
}

// Records a verified state only while its store selection is active and its Genesis still matches.
func (self *SidecarConfigFollower) noteOrdinaryStoreState(client *ConfigClient, state *ConfigState, selection uint64) {
	if state == nil || selection == 0 || client.Fork() != nil {
		return
	}
	tracker := self.sidecar.storeTracker()
	tracker.notifyLock.Lock()
	defer tracker.notifyLock.Unlock()
	if ref, active := tracker.activeSelection(selection, false); active && bytes.Equal(ref.GenesisSha256, state.genesisChain[:]) {
		self.setVerifiedStoreSelection(client, state, selection)
	}
}

// Waits until the follower stands and answers its client, or why it will not: its refusal, wrapping ErrSidecarConfigRefused,
// ErrSidecarClosed once closed, or ctx's error.
func (self *SidecarConfigFollower) WaitStanding(ctx context.Context) (*ConfigClient, error) {
	for {
		state, changed := self.state.Get()
		switch state {
		case SidecarConfigFollowerStanding:
			if client := self.Client(); client != nil {
				return client, nil
			}
		case SidecarConfigFollowerRefused:
			self.stateLock.Lock()
			refusal := self.refusal
			self.stateLock.Unlock()
			return nil, refusal
		case SidecarConfigFollowerClosed:
			return nil, ErrSidecarClosed
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// The config repo's head reader the host gave, nil for none.
func (self *SidecarConfigFollower) Heads() ConfigHeadReader {
	return self.args.Heads
}

// The client's newest verified state whether or not the follower stands, a start's own included
// (ConfigClient.VerifiedState): what evs's verifier judges the config repo's pushes at while the follower catches up to
// its anchor (QD-804). A joining device's follower (QD-817) answers a full pass's own state while that pass runs, the
// one the base whose head it reads lands on, and nil between passes, never the rows-only log's. Nil before its client
// starts, after a refusal and once closed, so nothing is judged by it then.
func (self *SidecarConfigFollower) VerifiedState() *ConfigState {
	client := func() *ConfigClient {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch self.state.Value() {
		case SidecarConfigFollowerRefused, SidecarConfigFollowerClosed:
			return nil
		}
		return self.client
	}()
	if client == nil {
		return nil
	}
	return client.VerifiedState()
}

// A base's rows as the client keeps them, the current and previous bases', for the log runs a device role verifies,
// and a base's head checked as the client checks one.
func (self *SidecarConfigFollower) Rows() ConfigRowsSource {
	return &sidecarConfigFollowerRows{follower: self}
}

// The generation that a statement's sealed body goes under in the config repo: one that everybody removed so far is
// without, or the error that says what it waits for. Never CurrentRepoKey, whose key a device removed since holds too.
func gkmStatementKey(ctx context.Context, gkm GkmClient, configRepoId Id) (*EvsRepoKey, error) {
	if sealer, ok := gkm.(GkmStatementSealer); ok {
		return sealer.EnsureSealable(ctx, configRepoId)
	}
	return gkm.EnsureWritable(ctx, configRepoId)
}

// gkmStatementKey for a repo's folder rules, which its own readers open.
func gkmRulesKey(ctx context.Context, gkm GkmClient, repoId Id) (*EvsRepoKey, error) {
	if sealer, ok := gkm.(GkmStatementSealer); ok {
		return sealer.EnsureRulesSealable(ctx, repoId)
	}
	return gkm.EnsureWritable(ctx, repoId)
}

// The config generation for a new sealed statement on this network's standing log, on any device that may file one.
func (self *SidecarConfigFollower) CurrentConfigKey(ctx context.Context) (*EvsRepoKey, error) {
	client := self.Client()
	if client == nil || client.Fork() != nil || self.args == nil || self.args.Gkm == nil {
		return nil, ErrGkmUnavailable
	}
	state := client.State()
	if state == nil {
		return nil, ErrGkmUnavailable
	}
	repoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return nil, err
	}
	return gkmStatementKey(ctx, self.args.Gkm, repoId)
}

// A channel closed once this device's keychain next takes a generation of the network's config repo, armed before the
// caller looks at the one it holds. It never closes where the key client gives no such signal, or before the network's
// state stands.
func (self *SidecarConfigFollower) ConfigKeyTaken() <-chan struct{} {
	joiner, ok := self.args.Gkm.(GkmConfigJoiner)
	if !ok {
		return nil
	}
	configRepoId, ok := aclFollowerConfigRepoId(self.VerifiedState())
	if !ok {
		return nil
	}
	_, taken := joiner.RepoKeyHeld(configRepoId)
	return taken
}

// The config repo's key of generation, from the key client: nil before the follower stands, with no key client, and for
// a generation the client does not give within RepoKeyTimeout, every refusal alike.
func (self *SidecarConfigFollower) RepoKeyAt(generation uint64) *EvsRepoKey {
	client := self.Client()
	if client == nil || self.args.Gkm == nil {
		return nil
	}
	state := client.State()
	if state == nil {
		return nil
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return nil
	}
	// what an entry's callbacks look up runs inside the follow that a later key would wait for
	ctx, cancel := context.WithTimeout(withoutGkmPinWait(self.ctx), self.settings.RepoKeyTimeout)
	defer cancel()
	key, err := self.args.Gkm.RepoKey(ctx, configRepoId, generation)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[config]%s the config repo's generation %d is not held: %v", configRepoId, generation, err)
		}
		return nil
	}
	return key
}

// The acl follower's local policy as its engine has it installed, nil before the follower stands or before one
// compiled.
func (self *SidecarConfigFollower) AclLocal() *AclLocalPolicy {
	aclFollower := self.AclFollower()
	if aclFollower == nil {
		return nil
	}
	local, _ := aclFollower.Local()
	return local
}

// Closed once AclLocal answers another policy, nil before the follower stands.
func (self *SidecarConfigFollower) AclLocalChanged() <-chan struct{} {
	aclFollower := self.AclFollower()
	if aclFollower == nil {
		return nil
	}
	_, changed := aclFollower.Local()
	return changed
}

// The acl follower over the client, nil before the follower stands.
func (self *SidecarConfigFollower) AclFollower() *AclFollower {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.aclFollower
}

// The acl engine the acl follower installs in, nil before the follower stands.
func (self *SidecarConfigFollower) AclEngine() *AclEngine {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.aclEngine
}

// The verified authorization engine and config client from the same standing follower. Closing or refusing the
// follower withdraws both together, even while callers still hold its address.
func (self *SidecarConfigFollower) StandingPolicy() (*AclEngine, *ConfigClient) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.state.Value() != SidecarConfigFollowerStanding {
		return nil, nil
	}
	return self.aclEngine, self.client
}

// Moves to state for reason, unless the follower refused or closed, which it never leaves. Whether it moved.
func (self *SidecarConfigFollower) moveTo(state SidecarConfigFollowerState, reason string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch self.state.Value() {
	case SidecarConfigFollowerRefused, SidecarConfigFollowerClosed:
		return false
	}
	self.reason = reason
	self.state.Set(state)
	return true
}

// As moveTo, for a try of the start that failed, which FailingSince counts from the first of.
func (self *SidecarConfigFollower) moveToFailing(state SidecarConfigFollowerState, reason string) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.failingSince.IsZero() {
			self.failingSince = clockOrReal(self.clock).Now()
		}
	}()
	self.moveTo(state, reason)
}

// Whether the start's last try failed.
func (self *SidecarConfigFollower) startFailing() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.failingSince.IsZero()
}

// Refuses the log for the follower's life: the client stops, so nothing is applied past what refused, and whatever
// stood comes down, the authority, the acl follower and the member's record. Never blocks: a read of the client's calls it
// under the client's follow, and the record's own loop makes such reads, so the record comes down beside it.
func (self *SidecarConfigFollower) refuse(err error) {
	if !errors.Is(err, ErrSidecarConfigRefused) {
		err = fmt.Errorf("%w: %w", ErrSidecarConfigRefused, err)
	}
	var aclFollower *AclFollower
	var removeAuthority, removeRecord func()
	refused := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch self.state.Value() {
		case SidecarConfigFollowerRefused, SidecarConfigFollowerClosed:
			return false
		}
		self.reason, self.refusal = err.Error(), err
		self.state.Set(SidecarConfigFollowerRefused)
		aclFollower, removeAuthority, removeRecord = self.aclFollower, self.removeAuthority, self.removeRecord
		self.aclFollower, self.removeAuthority, self.removeRecord = nil, nil, nil
		if removeRecord != nil {
			// counted here, so a Close that finds nothing left to take down waits for it
			self.recordRemovals.Add(1)
		}
		return true
	}()
	if !refused {
		return
	}
	self.log.Errorf("[config]the network's log is refused, and nothing on it is judged: %v", err)
	if aclFollower != nil {
		aclFollower.Close()
	}
	if removeAuthority != nil {
		removeAuthority()
	}
	if removeRecord != nil {
		go func() {
			defer self.recordRemovals.Done()
			removeRecord()
		}()
	}
	if client := self.followingClient(); client != nil {
		client.Close()
	}
}

// The client from its start, whatever the follower's state but closed, for the hints.
func (self *SidecarConfigFollower) followingClient() *ConfigClient {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.state.Value() == SidecarConfigFollowerClosed {
		return nil
	}
	return self.client
}

// Has the client follow now where the log has an entry n that it hasn't applied. A client that hasn't started reads the
// whole log as it does.
func (self *SidecarConfigFollower) followTo(n uint64) {
	if client := self.followingClient(); client != nil && client.appliedPosition() < n {
		client.requestFollow()
	}
}

// A team hint from the running generation, to the client.
func (self *SidecarConfigFollower) receiveNotice(notice PushNotice) {
	if client := self.followingClient(); client != nil {
		client.ReceiveNotice(notice)
	}
}

// Asks the client for a follow now: what its last ones failed on may be over.
func (self *SidecarConfigFollower) followAgain() {
	if client := self.followingClient(); client != nil {
		client.requestFollow()
	}
}

// Reads the log now rather than at the next interval, for a person who waits for it: whatever stopped the last read, as
// a disk with no room or a network that was down, may be over. Does not wait for the read.
func (self *SidecarConfigFollower) FollowNow() {
	select {
	case self.asked <- struct{}{}:
	default:
	}
	self.followAgain()
}

// The start: the anchor, the client on it, the anchored head, then standing. A refusal stops here for the follower's
// life; anything else is asked again until the follower closes.
func (self *SidecarConfigFollower) run(networkId Id, sidecarId Id) {
	client, anchor, err := self.startClientWithRetry(networkId)
	if err != nil {
		if errors.Is(err, ErrSidecarConfigRefused) {
			self.refuse(err)
		}
		return
	}
	if err := self.awaitAnchoredHead(client, anchor); err != nil {
		if errors.Is(err, ErrSidecarConfigRefused) {
			self.refuse(err)
		}
		return
	}
	if anchor.Source == SidecarAnchorStoreJoin && checkJoinedStoreFollower != nil {
		if _, err := checkJoinedStoreFollower(self.sidecar, anchor, client.State(), self.storeJoinSelection()); err != nil {
			self.refuse(err)
			return
		}
	}
	var removeRecord func()
	if self.args.RecordEvs != nil {
		var bound bool
		if removeRecord, bound = self.bindRecordWithRetry(client); !bound {
			return
		}
	}
	release, err := self.sidecar.awaitWorkItem(self.ctx)
	if err != nil {
		if removeRecord != nil {
			removeRecord()
		}
		return
	}
	defer release()
	self.stand(networkId, sidecarId, client, anchor, removeRecord)
}

// The anchor and the client started on it. A store that does not answer yet is no refusal of its log: a device that
// starts again with its anchor kept is here before its own store has opened, so both are asked again at a doubling
// interval, and at once when the store in use changes or opens or a person asks. Neither is a disk with no room, for
// the kept log's reading or for anything else the client opens with, which a person may make at any time: it is asked
// again within DiskRetryMaxInterval. The follower's error once it has ended.
func (self *SidecarConfigFollower) startClientWithRetry(networkId Id) (*ConfigClient, *SidecarAnchor, error) {
	storeChanged := make(chan struct{}, 1)
	defer self.sidecar.AddStoreListener(func(*StorageStoreHandle) {
		select {
		case storeChanged <- struct{}{}:
		default:
		}
	})()
	wait, said := self.settings.AnchorRetryInterval, ""
	for {
		anchor, err := self.anchorWithRetry(networkId)
		if err != nil {
			return nil, nil, err
		}
		release, err := self.sidecar.awaitWorkItem(self.ctx)
		if err != nil {
			return nil, nil, err
		}
		client, err := self.startClient(networkId, anchor)
		release()
		if err == nil {
			return client, anchor, nil
		}
		if ctxErr := self.ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		}
		maxWait := self.settings.AnchorRetryMaxInterval
		switch {
		case errors.Is(err, ErrStorageStoreUnreachable):
			self.moveToFailing(SidecarConfigFollowerCatchingUp, fmt.Sprintf("waiting for the store of the log: %v", err))
		case storeDiskFull(err):
			self.moveToFailing(SidecarConfigFollowerCatchingUp, sidecarConfigDiskFullReason)
			maxWait = self.settings.DiskRetryMaxInterval
		case errors.Is(err, errConfigClientScratch):
			self.moveToFailing(SidecarConfigFollowerCatchingUp, fmt.Sprintf("waiting for this device's disk to read the log it keeps: %v", err))
		default:
			return nil, nil, fmt.Errorf("%w: the client did not start: %w", ErrSidecarConfigRefused, err)
		}
		wait = min(wait, maxWait)
		// each new reason once, as anchorWithRetry says its own
		if reason := err.Error(); reason != said || self.log.V(1).Enabled() {
			said = reason
			self.log.Warningf("[config]%s the log is not read yet, trying again in %s: %v", networkId, wait, err)
		}
		next := min(2*wait, maxWait)
		select {
		case <-self.ctx.Done():
			return nil, nil, self.ctx.Err()
		case <-self.clock.After(wait):
		case <-storeChanged:
			next = self.settings.AnchorRetryInterval
		case <-self.asked:
			next = self.settings.AnchorRetryInterval
		}
		wait = next
	}
}

// The member record's binding, asked again each AnchorRetryInterval until it binds: its remove, and false once the
// follower has ended, the retry's wait taken as it ended included, so no record is bound, and no authority installed,
// past the end.
func (self *SidecarConfigFollower) bindRecordWithRetry(client *ConfigClient) (func(), bool) {
	// select takes either of its ready cases at random: the retry's wait taken as the follower ended reads as the end
	for self.ctx.Err() == nil {
		release, err := self.sidecar.awaitWorkItem(self.ctx)
		if err != nil {
			return nil, false
		}
		removeRecord, err := self.bindRecord(client)
		release()
		if err == nil {
			return removeRecord, true
		}
		reason := fmt.Sprintf("waiting for the member record binding: %v", err)
		if storeDiskFull(err) {
			reason = sidecarConfigDiskFullReason
		}
		self.moveToFailing(SidecarConfigFollowerCatchingUp, reason)
		select {
		case <-self.ctx.Done():
		case <-self.clock.After(self.settings.AnchorRetryInterval):
		case <-self.asked:
		}
	}
	return nil, false
}

// The anchor, asked again at a doubling interval while the keychain is locked or api serves no genesis to trust, and at
// once when the store in use changes or opens, since an island's own Genesis waits for its store alone. The follower's
// error once it has ended, a retry's wait taken as it ended included, so no anchor is asked for, recorded on first use
// or followed past the end.
func (self *SidecarConfigFollower) anchorWithRetry(networkId Id) (*SidecarAnchor, error) {
	storeChanged := make(chan struct{}, 1)
	defer self.sidecar.AddStoreListener(func(*StorageStoreHandle) {
		select {
		case storeChanged <- struct{}{}:
		default:
		}
	})()
	wait, said := self.settings.AnchorRetryInterval, ""
	for {
		release, err := self.sidecar.awaitWorkItem(self.ctx)
		if err != nil {
			return nil, err
		}
		// what the last try waited for stays said while this one runs
		if !self.startFailing() {
			self.moveTo(SidecarConfigFollowerAnchoring, "")
		}
		anchor, err := self.anchor(networkId)
		release()
		if err == nil || errors.Is(err, ErrSidecarConfigRefused) {
			return anchor, err
		}
		waits, maxWait := err.Error(), self.settings.AnchorRetryMaxInterval
		if storeDiskFull(err) {
			waits, maxWait = sidecarConfigDiskFullReason, self.settings.DiskRetryMaxInterval
		}
		wait = min(wait, maxWait)
		self.moveToFailing(SidecarConfigFollowerAnchoring, waits)
		// each new reason once: a device that stays unanchored is otherwise silent about what it waits for
		if reason := err.Error(); reason != said || self.log.V(1).Enabled() {
			said = reason
			self.log.Infof("[config]%s no anchor yet, asking again in %s: %v", networkId, wait, err)
		}
		next := min(2*wait, maxWait)
		select {
		case <-self.ctx.Done():
		case <-self.anchorAsked:
			next = self.settings.AnchorRetryInterval
		case <-self.clock.After(wait):
		case <-storeChanged:
			next = self.settings.AnchorRetryInterval
		case <-self.asked:
			next = self.settings.AnchorRetryInterval
		}
		// select takes any of its ready cases at random: the wait taken as the follower ended answers the end
		if err := self.ctx.Err(); err != nil {
			return nil, err
		}
		wait = next
	}
}

// Asks for the anchor now, if the follower waits for its next turn, or once more after the read that runs.
func (self *SidecarConfigFollower) askAnchor() {
	select {
	case self.anchorAsked <- struct{}{}:
	default:
	}
}

// The anchor of the selected store that this device joined or gave its own over to, or the enrollment anchor. First use can record an enrollment anchor
// where the host allows it. ErrSidecarConfigRefused ends the follower's start, while other errors are retried.
func (self *SidecarConfigFollower) anchor(networkId Id) (*SidecarAnchor, error) {
	joinedRemote := false
	if readJoinedStoreAnchor != nil {
		ref, err := self.sidecar.refreshCurrentStore()
		if err != nil {
			return nil, err
		}
		identity := self.sidecar.currentIdentity()
		joinedRemote = identity != nil && ref.Mode == StorageModeNetwork && ref.HolderId != nil && *ref.HolderId != identity.SidecarId
		if anchor, err := readJoinedStoreAnchor(self, ref); anchor != nil || err != nil {
			return anchor, err
		}
		if anchor, err := self.sidecar.mergedStorageAnchor(ref); anchor != nil || err != nil {
			return anchor, err
		}
	}
	anchor, err := self.sidecar.Anchor()
	switch {
	case err == nil:
	case errors.Is(err, ErrSidecarStoreAbsent) && self.settings.TrustFirstUse && !joinedRemote:
		if err := self.trustFirstUse(networkId); err != nil {
			return nil, err
		}
		if anchor, err = self.sidecar.Anchor(); err != nil {
			return nil, err
		}
	case errors.Is(err, ErrSidecarStoreAbsent):
		return nil, fmt.Errorf("%w: enrollment recorded no genesis anchor, and this host trusts no first use", ErrSidecarConfigRefused)
	default:
		return nil, err
	}
	if len(anchor.GenesisSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: %w", ErrSidecarConfigRefused, ErrSidecarAnchorMalformed)
	}
	return anchor, nil
}

// §5.6's first use: the genesis api serves, once it verifies under the key it names and names this network, recorded
// as the anchor. A genesis that does not, or none yet, is asked for again: nothing is trusted from it.
func (self *SidecarConfigFollower) trustFirstUse(networkId Id) error {
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.AnchorReadTimeout)
	defer cancel()
	if self.args.BootstrapFirstOwner || self.args.BootstrapOwnIsland {
		if err := self.sidecar.learnStorageMode(ctx); err != nil {
			return err
		}
	}
	source, err := self.sidecar.firstUseStore(networkId)
	if err != nil {
		return err
	}
	logClient, err := source.handle.LogClient()
	if err != nil {
		return err
	}
	projection, err := logClient.ReadConfigProjection(ctx, 0)
	bootstrap := self.bootstraps(source.handle.Ref().Mode)
	if err != nil && !bootstrap {
		return err
	}
	if projection == nil {
		projection = &ConfigProjection{}
	}
	if bootstrap {
		readErr := err
		err := self.trustFirstOwnerGenesis(ctx, source, projection, readErr)
		var refusal *SidecarApiError
		read := 0 < len(projection.SignedGenesis)
		// an earlier try's base 1 landed after the read said that there is none: the next one names its push (takeNamed)
		late := !read && errors.Is(err, errConfigOwnGenesisStands)
		// after a read that failed, an earlier try's base 1 may stand: the next one tells
		if readErr == nil && !late && errors.Is(err, ErrConfigRefused) && errors.As(err, &refusal) && refusal.Route == sidecarApiConfigBaseRoute {
			self.sidecar.refuseNetworkStart(read)
		}
		return err
	}
	return self.trustFirstUseGenesis(source, projection.SignedGenesis, nil)
}

// Whether this device starts the log of a store in mode that answers none. An app's device does only as its person
// asked (StartNetwork); `ur`'s does on its own client, and on a paired one where it holds its own Community store, whose
// log takes its Genesis from any client (D-TEAM-34), unless it is the app's own daemon that runs it (PairedWaits) or it
// waits for its person's export (NetworkStartHeld). A full member page is an app's device here: its browser's own island
// waits for the person too (owner decision 1637).
func (self *SidecarConfigFollower) bootstraps(mode StorageMode) bool {
	pairedStarts := mode == StorageModeIsland && !self.args.PairedWaits
	if self.args.BootstrapFirstOwner && (pairedStarts || !self.sidecar.Paired()) && !self.sidecar.NetworkStartHeld() {
		return true
	}
	return self.sidecar.startsNetwork(mode)
}

// Verifies the signed first-use Genesis and binds the enrollment anchor to the store that served it.
func (self *SidecarConfigFollower) trustFirstUseGenesis(source *storageFirstUse, signedGenesis []byte, clearDraft func() error) error {
	networkId := source.identity.NetworkId
	if len(signedGenesis) == 0 {
		self.sidecar.networkLogAbsent.Store(&networkId)
		self.sidecar.tellNetworkStart()
		return errors.New("api serves no genesis yet")
	}
	served, err := NewConfigLog(self.logSettings(), signedGenesis)
	if err != nil {
		self.log.Warningf("[config]%s api serves a genesis that does not verify: %v", networkId, err)
		return err
	}
	if served.State().NetworkId() != networkId {
		self.log.Warningf("[config]%s api serves another network's genesis", networkId)
		return errors.New("api serves another network's genesis")
	}
	genesisChain := bridge.GenesisChain(signedGenesis)
	beforeTrust := func() error {
		if err := source.secrets.Put(sidecarNetworkStarterName, served.State().Genesis().GetOwnerSidecarId()); err != nil {
			return err
		}
		if clearDraft != nil {
			return clearDraft()
		}
		return nil
	}
	if err := self.sidecar.trustFirstUseAtStore(source, genesisChain[:], beforeTrust); err != nil {
		if errors.Is(err, ErrSidecarAnchorMismatch) {
			return fmt.Errorf("%w: %w", ErrSidecarConfigRefused, err)
		}
		return err
	}
	self.log.Infof("[config]%s anchored on the first genesis api served; the admitter compares the safety number", networkId)
	if clearDraft != nil && bytes.Equal(served.State().Genesis().GetOwnerSidecarId(), source.identity.SidecarId.Bytes()) {
		// the genesis of this device's own draft, which this process posted, or one before it that stopped there
		self.sidecar.noteStartedHere(networkId)
	}
	self.sidecar.networkStarted()
	return nil
}

// The settings of the client on anchor, nil for the settings of any, a copy: the default ones where none are given, and
// the Sidecar's log where they name none. A joined store's log is kept with its full tail on a phone too: once that
// store is merged into another, this device judges by what it kept here whose form may take its keys along
// (gkm_source_log.go). So is that of a device which has the network's storage: should the place that it gives it to be lost,
// its own log goes on with what it read since (storage_take_left.go).
func (self *SidecarConfigFollower) clientSettings(anchor *SidecarAnchor) *ConfigClientSettings {
	settings := DefaultConfigClientSettings()
	if self.settings.ConfigClient != nil {
		copied := *self.settings.ConfigClient
		settings = &copied
	}
	if settings.Log == nil {
		settings.Log = self.log
	}
	if anchor != nil && anchor.Source == SidecarAnchorStoreJoin || self.sidecar != nil && self.sidecar.keepsNetworkStore() {
		settings.RetainFullTail = true
	}
	return settings
}

// Whether this device has the network's storage, or what it gave of it.
func (self *Sidecar) keepsNetworkStore() bool {
	identity := self.currentIdentity()
	record, err := self.storageStateRecord()
	if err != nil || identity == nil {
		return false
	}
	inUse := record.StoreInUse
	return record.StoreLeft || inUse != nil && inUse.Mode == StorageModeNetwork && inUse.HolderId != nil && *inUse.HolderId == identity.SidecarId
}

// The client on the anchored genesis, its store authlog/, its reads checked for the anchored genesis.
func (self *SidecarConfigFollower) startClient(networkId Id, anchor *SidecarAnchor) (*ConfigClient, error) {
	genesisChain := [sha256.Size]byte(anchor.GenesisSha256)
	// the log of the store this device's clients use, and that store's own authlog/ (sidecar_store_handle.go)
	handle := self.sidecar.CurrentStore()
	ref := handle.Ref()
	if len(ref.GenesisSha256) != 0 && !bytes.Equal(ref.GenesisSha256, genesisChain[:]) {
		return nil, fmt.Errorf("%w: the selected store needs its verified anchor", ErrSidecarAnchorMismatch)
	}
	if ref.Mode == StorageModeNetwork && len(ref.GenesisSha256) == 0 {
		return nil, fmt.Errorf("%w: the selected network store has no verified Genesis", ErrSidecarAnchorMismatch)
	}
	directory := sidecarAuthlogDirectoryFor(ref.Mode, genesisChain)
	if anchor.Source == SidecarAnchorStoreJoin {
		identity := self.sidecar.currentIdentity()
		if ref.HolderId == nil || handle.selection == 0 || identity == nil || ref.Mode != StorageModeNetwork && *ref.HolderId != identity.SidecarId {
			return nil, ErrStorageStoreUnreachable
		}
		directory = sidecarJoinedAuthlogDirectoryFor(genesisChain)
	}
	store, err := self.sidecar.LocalStore().Directory(directory, sidecarAuthlogClass)
	if err != nil {
		return nil, err
	}
	if !storageRefHosted(ref) && len(ref.GenesisSha256) == 0 {
		ref, err = self.sidecar.setCurrentStoreGenesis(genesisChain[:], handle, false)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(ref.GenesisSha256, genesisChain[:]) {
			return nil, ErrStorageStoreUnreachable
		}
		handle = self.sidecar.CurrentStore()
		if !handle.Ref().Equal(ref) {
			return nil, ErrStorageStoreUnreachable
		}
	}
	settings := self.clientSettings(anchor)
	// the client's first read waits until the follower holds it, so VerifiedState answers for every base it checks
	kept := make(chan struct{})
	defer close(kept)
	if _, err := handle.LogClient(); err != nil {
		return nil, err
	}
	projection := &sidecarConfigFollowerProjection{
		follower: self, source: ref, genesisChain: genesisChain, kept: kept, scratch: store, directory: directory,
		authlogs: map[string]SidecarStore{directory: store},
	}
	clientArgs := &ConfigClientArgs{
		SupportLog:    self.sidecar.settings.SupportLog,
		NetworkId:     networkId,
		GenesisChain:  genesisChain,
		Projection:    projection,
		Heads:         self.args.Heads,
		Store:         store,
		Emit:          self.sidecar.emitEvent,
		ReportFork:    self.args.ReportFork,
		RecoveryAlarm: self.sidecar.raiseRecoveryAlarm,
		RefusalEnded: func(proposalIds [][]byte) {
			self.sidecar.closeRecoveryAlarms(proposalIds)
			self.sidecar.endHeadRefusal()
		},
		OwnVetoes:  &sidecarVetoRecord{sidecar: self.sidecar, genesisChain: genesisChain},
		Clock:      self.clock,
		Settings:   settings,
		beforeWork: self.sidecar.awaitWorkItem,
		joinRead:   self.sidecar.tellWaiting,
		holderCovered: func(version uint64) bool {
			lower := self.lowerTeam.Load()
			return lower != nil && (*lower)(version)
		},
	}
	if identity := self.sidecar.currentIdentity(); identity != nil && identity.NetworkId == networkId {
		clientArgs.sidecarId = identity.SidecarId
	}
	if anchor.Source == SidecarAnchorStoreJoin && keepJoinedStoreFloor != nil {
		clientArgs.keepJoinFloor = keepJoinedStoreFloor(self, anchor)
		if noteJoinedStoreState != nil {
			clientArgs.noteStoreState = func(client *ConfigClient, state *ConfigState, selection uint64) {
				noteJoinedStoreState(self, client, state, selection)
			}
		}
	} else {
		clientArgs.noteStoreState = self.noteOrdinaryStoreState
	}
	if clientArgs.ReportFork == nil && self.args.HeadCheckClients != nil {
		clientArgs.ReportFork = func(fork HeadFork) {
			if headCheckStoreMatches(projection.sourceRef(), self.sidecar.headCheckStoreRef()) {
				self.sidecar.reportHeadFork(fork)
			}
		}
	}
	if self.gkm != nil {
		clientArgs.Gkm = self.gkm
	}
	if joiner, ok := self.args.Gkm.(GkmConfigJoiner); ok {
		// the rows-only pass's states reach the key client unconfirmed, past the standing gate, for the config group's
		// join alone (QD-817)
		clientArgs.Joiner = joiner
	}
	clientArgs.HeldRepoKey = self.sidecar.GkmReadKey
	left, leftStores, err := projection.leftLogStores(store)
	if err != nil {
		return nil, err
	}
	clientArgs.leftStores = leftStores
	if left != nil {
		clientArgs.Store = left
	}
	client, err := NewConfigClient(self.ctx, clientArgs)
	if err != nil {
		return nil, err
	}
	if left != nil {
		client.keepIn(store)
	}
	headRef, generalWriter := self.args.Heads.(ConfigHeadRef)
	if !generalWriter {
		if source, ok := self.args.Heads.(ConfirmedAclConfigRefProvider); ok {
			headRef = source.ConfirmedAclConfigRef()
		}
	}
	if headRef != nil {
		identity := self.sidecar.Identity()
		if identity == nil || identity.NetworkId != networkId {
			client.Close()
			return nil, ErrSidecarNoIdentity
		}
		settings := DefaultConfigWriterSettings()
		settings.Clock, settings.Log = self.clock, self.log
		if !generalWriter {
			// each look asks the store for the head, and a head with no base waits this long anyway
			settings.CheckInterval = settings.PendingHeadTimeout
		}
		if self.settings.SocketKeyRing != nil {
			settings.SocketKeyRing = self.settings.SocketKeyRing
		}
		args := &ConfigWriterArgs{
			SidecarId: identity.SidecarId, Client: client, Heads: headRef, Publisher: projection,
			Settings: settings,
			Sign: func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
				return self.sidecar.Sign(purpose, signedType, body, nil)
			},
			// §17.4 and QD-1205: a head that holds no bridge block gets one from this writer's next head, and a
			// block whose signer no longer stands is signed again there
			BridgeBlock: self.sidecar.withBridgeBlock,
			BeforeBase:  self.sidecar.movedAgainBeforeBase,
			// the writer folds the bridge ledger where this device checks it in the heads of others; else the rules stay
			// above the fold (ConfigWriter.bridgeFold)
			BridgeFoldFor: self.bridgeFoldFor(client),
		}
		if generalWriter {
			writer, err := NewConfigWriter(client.ctx, args)
			if err != nil {
				client.Close()
				return nil, err
			}
			context.AfterFunc(client.ctx, writer.Close)
		} else {
			// Only a person's confirmed save selects this writer (ConfigClient.ConfirmedWriter): an ACL save, `ur bridge
			// block`, and a revocation's own flow re-signing the bridge block (QD-1205) and rotating K_sock, which this
			// device does later where it was off (socket_key_watch.go), and the first time zone of a network that has none
			// (config_time_zone.go). It never registers a general
			// config writer. What it does unasked is §7.9's fold and state rows alone, since no other writer runs in a
			// network of apps and daemons: it folds the log, and publishes the base of a head that has none. Both take
			// in only what is signed already
			writer := newConfigWriter(client.ctx, args)
			client.confirmedAclWriter = writer
			writer.start()
			context.AfterFunc(client.ctx, writer.Close)
		}
	}
	held := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch self.state.Value() {
		case SidecarConfigFollowerRefused, SidecarConfigFollowerClosed:
			return false
		}
		self.client = client
		self.storeSelection = handle.selection
		self.projection = projection
		self.reason = ""
		self.failingSince = time.Time{}
		self.state.Set(SidecarConfigFollowerCatchingUp)
		return true
	}()
	if !held {
		client.Close()
		return nil, ErrSidecarClosed
	}
	// its first read can have ended before it was the follower's
	self.sidecar.tellWaiting()
	go self.tellUpgradeHold(client)
	go self.sidecar.runShareRenewals(client, self.ConfigKeyTaken)
	return client, nil
}

// Reads the selected store without refreshing it or calling listeners from a HeadCheck source.
func (self *Sidecar) headCheckStoreRef() StorageStoreRef {
	tracker := self.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	return tracker.inUse.clone()
}

// Compares the holder and verified genesis. A holder's name and the promotion of its own island leave its log intact.
func headCheckStoreMatches(bound StorageStoreRef, current StorageStoreRef) bool {
	return storageSameStore(bound, current) && bytes.Equal(bound.GenesisSha256, current.GenesisSha256) &&
		(storageRefHosted(bound) || len(bound.GenesisSha256) == sha256.Size)
}

// Waits until the log holds an entry, since no state before one admits anyone, and is at or past the anchor's head,
// then checks it there (I-16): the anchor's own check, and the log's chain at the head's position where it still keeps
// it. ErrSidecarConfigRefused for a fork below the head or another chain at it, with head_alarm fork.
func (self *SidecarConfigFollower) awaitAnchoredHead(client *ConfigClient, anchor *SidecarAnchor) error {
	through := max(anchor.Head.GetVersion(), 1)
	self.moveTo(SidecarConfigFollowerCatchingUp, fmt.Sprintf("following the log to position %d", through))
	state, err := client.WaitFor(self.ctx, through)
	refused := func() (*ConfigForkError, bool) {
		fork := &ConfigForkError{}
		return fork, errors.As(err, &fork) && fork.Refused != nil
	}
	for fork, ok := refused(); ok; fork, ok = refused() {
		// the base it starts at holds a recovery it holds a veto of: it stands once the log reversed that
		self.moveTo(SidecarConfigFollowerCatchingUp, fmt.Sprintf("a recovery vetoed here took effect by position %d; waiting until the recovered device is revoked as compromised", fork.N))
		if err = client.awaitRefusalEnd(self.ctx); err == nil {
			state, err = client.WaitFor(self.ctx, through)
		}
	}
	if err != nil {
		fork := &ConfigForkError{}
		if errors.As(err, &fork) {
			return fmt.Errorf("%w: the log forked before position %d: %w", ErrSidecarConfigRefused, through, err)
		}
		return err
	}
	head := anchor.Head
	if head == nil || head.GetVersion() == 0 {
		return nil
	}
	if err := anchor.Check(anchor.GenesisSha256, state.Pin()); err != nil {
		self.alarmAnchoredHead(head, state.Pin())
		return fmt.Errorf("%w: %w", ErrSidecarConfigRefused, err)
	}
	if chain, kept := client.ChainAt(head.GetVersion()); kept && !bytes.Equal(chain, head.GetChain()) {
		self.alarmAnchoredHead(head, &bridge.AuthPin{Version: head.GetVersion(), Chain: chain})
		return fmt.Errorf("%w: %w: another chain at the anchored head %d", ErrSidecarConfigRefused, ErrSidecarAnchorMismatch, head.GetVersion())
	}
	return nil
}

// head_alarm fork: the anchored head beside what the log holds there.
func (self *SidecarConfigFollower) alarmAnchoredHead(head *bridge.AuthPin, held *bridge.AuthPin) {
	self.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmFork,
		Evidence: [2][]byte{configPinBytes(head), configPinBytes(held)}})
}

// A read served a genesis other than the anchored one: head_alarm fork once, with A_0 as anchored and as served, and
// the follower refuses. Called under the client's follow.
func (self *SidecarConfigFollower) refuseGenesis(anchored [sha256.Size]byte, served [sha256.Size]byte) {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.genesisRefused {
			return false
		}
		self.genesisRefused = true
		return true
	}()
	if !first {
		return
	}
	self.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmFork,
		Evidence: [2][]byte{configPinBytes(&bridge.AuthPin{Chain: anchored[:]}), configPinBytes(&bridge.AuthPin{Chain: served[:]})}})
	self.refuse(fmt.Errorf("%w: %w: api serves another genesis than the anchored one", ErrSidecarConfigRefused, ErrSidecarAnchorMismatch))
}

// Standing: the authority installed, the acl follower started on an engine of its own, the key client let through, and
// only then the state that makes Client answer. A follower that refused or closed meanwhile takes all of it back.
func (self *SidecarConfigFollower) stand(networkId Id, sidecarId Id, client *ConfigClient, anchor *SidecarAnchor, removeRecord func()) {
	aclSettings := DefaultAclSettings()
	if self.settings.Acl != nil {
		copied := *self.settings.Acl
		aclSettings = &copied
	}
	if aclSettings.Clock == nil {
		aclSettings.Clock = self.clock
	}
	if aclSettings.Log == nil {
		aclSettings.Log = self.log
	}
	engine := NewAclEngine(sidecarId, &sidecarConfigFollowerAclStates{client: client}, self.aclAlarm, self.settings.AclEngine)
	testHookBarrier("sidecar_config_follower.stand.before", networkId.String())
	var removeSigningAuthority func()
	if anchor.Source == SidecarAnchorStoreJoin {
		var err error
		removeSigningAuthority, err = self.installJoinedAuthority(anchor, client)
		if err != nil {
			if removeRecord != nil {
				removeRecord()
			}
			self.refuse(err)
			return
		}
	} else {
		removeSigningAuthority = self.sidecar.InstallAuthority(client.Authority())
	}
	removeAuthority := removeSigningAuthority
	aclArgs := &AclFollowerArgs{
		Source: client,
		Engine: engine,
		Acks:   self.sidecar.sidecarApi,
		Heads:  self.args.Heads,
		// the keychain's held generations alone: an install runs on the client's callback, which fetches nothing
		HeldRepoKey: self.sidecar.GkmHeldKey,
		Emit:        self.sidecar.emitEvent,
		Settings:    aclSettings,
		beforeWork:  self.sidecar.awaitWorkItem,
	}
	if joiner, ok := self.args.Gkm.(GkmConfigJoiner); ok {
		// the keychain's signal of a config key generation taken, which reads again the grants that waited on one
		aclArgs.RepoKeyHeld = joiner.RepoKeyHeld
	}
	aclFollower, err := NewAclFollower(self.ctx, aclArgs)
	if err != nil {
		removeAuthority()
		if removeRecord != nil {
			removeRecord()
		}
		self.refuse(fmt.Errorf("%w: the acl follower did not start: %w", ErrSidecarConfigRefused, err))
		return
	}
	// A native host installs the VPN forwarding setup for the lifetime of this signing authority.
	if host, ok := any(self).(interface {
		installForwardingSources(*ConfigClient, func()) func()
	}); ok {
		removeAuthority = host.installForwardingSources(client, removeAuthority)
	}
	serveApprovals := func() {}
	if host, ok := any(self).(interface {
		hostApprovals(*AclEngine, *ConfigClient, func()) (func(), func())
	}); ok && self.args.HostApprovals {
		removeAuthority, serveApprovals = host.hostApprovals(engine, client, removeAuthority)
	}
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch self.state.Value() {
		case SidecarConfigFollowerRefused, SidecarConfigFollowerClosed:
			return false
		}
		self.aclEngine, self.aclFollower, self.removeAuthority, self.removeRecord = engine, aclFollower, removeAuthority, removeRecord
		return true
	}()
	if !kept {
		aclFollower.Close()
		removeAuthority()
		if removeRecord != nil {
			removeRecord()
		}
		return
	}
	if self.gkm != nil {
		self.gkm.standing.Store(true)
		if state := client.State(); state != nil {
			self.gkm.GkmClient.AuthAdvanced(state)
		}
	}
	if self.moveTo(SidecarConfigFollowerStanding, "") {
		go serveApprovals()
		self.sidecar.memberReplicaChanged()
		if storageJoinFollowerStanding != nil {
			storageJoinFollowerStanding(self.sidecar)
		}
		if removeRecord != nil {
			// Its component can run before the authority is published.
			if record, err := self.sidecar.Record(); err == nil {
				record.writer.signal()
			}
		}
	}
	testHookBarrier("sidecar_config_follower.stand.after", networkId.String())
	if self.log.V(1).Enabled() {
		self.log.Infof("[config]%s follows its log at %d", networkId, client.Pin().GetVersion())
	}
	go self.watchSocketKey(sidecarId, client, aclFollower)
	if host, ok := any(self).(interface{ watchTimeZone(Id, *ConfigClient) }); ok {
		go host.watchTimeZone(sidecarId, client)
	}
}

// Serializes the signing authority publication with T43's selection changes. The alarm and
// storage callbacks run outside the selection lock, so they can read the newly published store.
func (self *SidecarConfigFollower) installJoinedAuthority(anchor *SidecarAnchor, client *ConfigClient) (func(), error) {
	if checkJoinedStoreFollower == nil {
		return nil, ErrSidecarAnchorMismatch
	}
	tracker := self.sidecar.storeTracker()
	tracker.notifyLock.Lock()
	authority := client.Authority()
	state, selection := client.State(), self.storeJoinSelection()
	ref, err := checkJoinedStoreFollower(self.sidecar, anchor, state, selection)
	if err != nil {
		tracker.notifyLock.Unlock()
		return nil, err
	}
	testHookBarrier("storage_join.authority.before_publish", state.NetworkId().String())
	if self.isClosed() {
		tracker.notifyLock.Unlock()
		return nil, ErrSidecarClosed
	}
	remove := self.sidecar.setAuthority(authority)
	self.seedJoinedStoreSelection(client, state, anchor, ref, selection)
	tracker.notifyLock.Unlock()
	self.sidecar.authorityInstalled(authority)
	return remove, nil
}

// Records the selection when the restored pin and holder match the saved join anchor.
func (self *SidecarConfigFollower) seedJoinedStoreSelection(client *ConfigClient, state *ConfigState, anchor *SidecarAnchor, ref StorageStoreRef, selection uint64) {
	pin := state.Pin()
	if ref.HolderId != nil && anchor.joinedHolderId == *ref.HolderId &&
		pin.GetVersion() == anchor.Head.GetVersion() && bytes.Equal(pin.GetChain(), anchor.Head.GetChain()) {
		self.setVerifiedStoreSelection(client, state, selection)
	}
}

// The storage join supplies these on legs that can follow a store held by another device.
var (
	readJoinedStoreAnchor       func(*SidecarConfigFollower, StorageStoreRef) (*SidecarAnchor, error)
	joinedStoreAnchorOf         func(*Sidecar, StorageStoreRef) (*SidecarAnchor, error)
	checkJoinedStoreFollower    func(*Sidecar, *SidecarAnchor, *ConfigState, uint64) (StorageStoreRef, error)
	keepJoinedStoreFloor        func(*SidecarConfigFollower, *SidecarAnchor) func(*ConfigState, *ConfigState, uint64) error
	noteJoinedStoreState        func(*SidecarConfigFollower, *ConfigClient, *ConfigState, uint64)
	storageJoinFollowerStanding func(*Sidecar)
)

// The engine's alarms the acl follower does not raise itself: a push or delivery whose pin is off this log's chain, a
// fork about whoever presented it (ACL-M2-09). A lower pin or a second A_n at Install the acl follower raises.
func (self *SidecarConfigFollower) aclAlarm(alarm AclEngineAlarm) {
	if alarm.Kind != AclEngineAlarmPinOffChain {
		return
	}
	self.sidecar.emitEvent(SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmFork,
		Evidence: [2][]byte{configPinBytes(alarm.Installed), configPinBytes(alarm.Offered)}})
}

// The log's own tunables, for checking a genesis offered for first use.
func (self *SidecarConfigFollower) logSettings() *ConfigLogSettings {
	if self.settings.ConfigClient != nil && self.settings.ConfigClient.LogSettings != nil {
		return self.settings.ConfigClient.LogSettings
	}
	settings := DefaultConfigLogSettings()
	settings.Log = self.log
	return settings
}

// The client's projection reader: the Sidecar's api, each page that carries a genesis checked against the anchored one
// first, so api serving another refuses the follower with head_alarm fork, not only fails each follow.
type sidecarConfigFollowerProjection struct {
	follower     *SidecarConfigFollower
	genesisChain [sha256.Size]byte
	scratch      SidecarStore
	// closes once the follower holds the client, or never will: no read comes before it
	kept <-chan struct{}

	stateLock sync.Mutex
	source    StorageStoreRef
	// the authlog/ directory the client keeps the log in
	directory string
	// each authlog/ directory's store as the client was given it, by name, so it knows one it left when the log comes back
	// there
	authlogs map[string]SidecarStore
}

// The authlog/ store of the name, the same one at every call.
func (self *sidecarConfigFollowerProjection) authlogStore(directory string) (SidecarStore, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if store := self.authlogs[directory]; store != nil {
		return store, nil
	}
	store, err := self.follower.sidecar.LocalStore().Directory(directory, sidecarAuthlogClass)
	if err != nil {
		return nil, err
	}
	if self.authlogs == nil {
		self.authlogs = map[string]SidecarStore{}
	}
	self.authlogs[directory] = store
	return store, nil
}

// The selected holder whose Genesis the projection reader has accepted.
func (self *sidecarConfigFollowerProjection) sourceRef() StorageStoreRef {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.source.clone()
}

// Opens the selected store where the original anchor still applies. The ConfigClient verifies continuity with its
// pinned log before applying any state from the replacement transport.
func (self *sidecarConfigFollowerProjection) storeLogClient(ctx context.Context) (ConfigLogClient, *StorageStoreHandle, error) {
	handle := self.follower.sidecar.CurrentStore()
	ref := handle.Ref()
	self.stateLock.Lock()
	sameStore := storageSameStore(self.source, ref)
	self.stateLock.Unlock()
	probeHosted := false
	if len(ref.GenesisSha256) == 0 {
		if !sameStore {
			probeHosted = storageRefHosted(ref) && self.follower.sidecar.allowsHostedAnchorProbe(handle)
			if !probeHosted {
				return nil, nil, fmt.Errorf("%w: the selected store has no verified continuation", ErrSidecarAnchorMismatch)
			}
		}
	} else if !bytes.Equal(ref.GenesisSha256, self.genesisChain[:]) {
		return nil, nil, fmt.Errorf("%w: the selected store needs its verified anchor", ErrSidecarAnchorMismatch)
	}
	client, err := handle.LogClient()
	if err != nil {
		return nil, nil, err
	}
	if !sameStore {
		// The destination must serve the anchored Signed Genesis before the follower can use it.
		digest, served, err := readStorageConfigGenesisDigest(ctx, client, self.scratch)
		if err != nil {
			return nil, nil, err
		}
		if !served || digest != self.genesisChain {
			return nil, nil, fmt.Errorf("%w: the destination did not serve the anchored Genesis", ErrSidecarAnchorMismatch)
		}
		if probeHosted {
			ref, err = self.follower.sidecar.setCurrentStoreGenesis(self.genesisChain[:], handle, true)
			if err != nil {
				return nil, nil, err
			}
			handle = self.follower.sidecar.CurrentStore()
			if !handle.Ref().Equal(ref) {
				return nil, nil, ErrStorageStoreUnreachable
			}
		}
	}
	if _, active := self.follower.sidecar.storeTracker().activeSelection(handle.selection, false); !active {
		return nil, nil, ErrStorageStoreUnreachable
	}
	self.stateLock.Lock()
	self.source = ref
	self.stateLock.Unlock()
	if !sameStore {
		self.keepLogOf(ref)
	}
	return client, handle, nil
}

// The authlog/ this network's log was kept in at the store it left, where store, that of the store in use, keeps nothing
// of it: the device stopped after its clients took the new store and before the log was kept there (keepLogOf). The
// client starts from that copy, so it is never held to an older position than its own. Nil where nothing was left. And
// every other authlog/ that holds a copy of this log or a file of its vetoes still, one that does not open now among them:
// the device stopped before the new store held the same (ConfigClient.dropLeftStores), and a peer's veto may be nowhere
// else.
func (self *sidecarConfigFollowerProjection) leftLogStores(store SidecarStore) (SidecarStore, []SidecarStore, error) {
	var leftLog SidecarStore
	others := []SidecarStore{}
	kept := configClientKeepsLogOf(store, self.genesisChain)
	for _, name := range []string{
		sidecarAuthlogDirectoryFor(StorageModeHosted, self.genesisChain), sidecarAuthlogDirectoryFor(StorageModeNetwork, self.genesisChain),
		sidecarAuthlogDirectoryFor(StorageModeIsland, self.genesisChain), sidecarJoinedAuthlogDirectoryFor(self.genesisChain),
	} {
		if name == self.directory {
			continue
		}
		left, err := self.authlogStore(name)
		if err != nil {
			return nil, nil, err
		}
		holdsLog := configClientKeepsLogOf(left, self.genesisChain)
		switch {
		case configStoreOfOtherLog(left, self.genesisChain, self.follower.clientSettings(nil).VetoDocumentMaxByteCount):
			// an island's own log and the network store's are two
		case holdsLog && !kept && leftLog == nil:
			leftLog = left
		case holdsLog || configStoreMayHoldVetoes(left):
			others = append(others, left)
		}
	}
	return leftLog, others, nil
}

// Has the client keep the log where a restart on ref's store reads it, since the same log went on there: with the old
// store's copy alone the device would start again with no pin of its own to hold what it is served to.
func (self *sidecarConfigFollowerProjection) keepLogOf(ref StorageStoreRef) {
	directory := sidecarAuthlogDirectoryFor(ref.Mode, self.genesisChain)
	if joinedStoreAnchorOf != nil {
		anchor, err := joinedStoreAnchorOf(self.follower.sidecar, ref)
		if err != nil {
			self.follower.log.Warningf("[config]the log is not kept beside the store it moved to: %v", err)
			return
		}
		if anchor != nil {
			directory = sidecarJoinedAuthlogDirectoryFor(self.genesisChain)
		}
	}
	moves := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.directory != directory
	}()
	if !moves {
		return
	}
	store, err := self.authlogStore(directory)
	if err != nil {
		self.follower.log.Warningf("[config]the log is not kept beside the store it moved to: %v", err)
		return
	}
	client := func() *ConfigClient {
		self.follower.stateLock.Lock()
		defer self.follower.stateLock.Unlock()
		return self.follower.client
	}()
	if client == nil {
		return
	}
	client.keepIn(store)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.directory = directory
}

// Reads the Genesis digest directly when supported, falling back to the first projection page.
func readStorageConfigGenesisDigest(ctx context.Context, client ConfigProjectionReader, store SidecarStore) ([sha256.Size]byte, bool, error) {
	if streaming, ok := client.(interface {
		readConfigGenesisDigest(context.Context, SidecarStore) ([sha256.Size]byte, bool, error)
	}); ok {
		return streaming.readConfigGenesisDigest(ctx, store)
	}
	proof, err := client.ReadConfigProjection(ctx, 0)
	if err != nil || proof == nil || len(proof.SignedGenesis) == 0 {
		return [sha256.Size]byte{}, false, err
	}
	return bridge.GenesisChain(proof.SignedGenesis), true, nil
}

// Gives the config authority the sidecar's clock for judging statement deadlines.
func (self *sidecarConfigFollowerProjection) statementTime() time.Time {
	return self.follower.sidecar.statementTime()
}

// The Sidecar api's read, once the follower holds the client, its genesis checked first.
func (self *sidecarConfigFollowerProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	return self.readPage(ctx, after, false)
}

// Only ConfigClient owns the lifetime of a private sealed page.
func (self *sidecarConfigFollowerProjection) readFollowerProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	return self.readPage(ctx, after, true)
}

// Both read forms check the selected holder and any Genesis it served.
// Hosted and custom readers, and legs without a scratch decoder, return slices.
func (self *sidecarConfigFollowerProjection) readPage(ctx context.Context, after uint64, indexed bool) (*ConfigProjection, error) {
	select {
	case <-self.kept:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	reader, handle, err := self.storeLogClient(ctx)
	if err != nil {
		return nil, err
	}
	var projection *ConfigProjection
	var served *[sha256.Size]byte
	_, local := reader.(*StorageLogClient)
	stream, available := reader.(interface {
		readIndexedFollowerPage(context.Context, uint64, SidecarStore) (*ConfigProjection, *[sha256.Size]byte, error)
	})
	if indexed && local && available && self.scratch != nil {
		projection, served, err = stream.readIndexedFollowerPage(ctx, after, self.scratch)
	} else {
		projection, err = reader.ReadConfigProjection(ctx, after)
		if err == nil && projection != nil && len(projection.SignedGenesis) != 0 {
			digest := bridge.GenesisChain(projection.SignedGenesis)
			served = &digest
		}
	}
	if err != nil || projection == nil {
		return projection, err
	}
	if _, active := self.follower.sidecar.storeTracker().activeSelection(handle.selection, false); !active {
		return nil, projection.finish(ErrStorageStoreUnreachable)
	}
	projection.sourceSelection, projection.byHolder = handle.selection, local
	if served != nil && *served != self.genesisChain {
		self.follower.refuseGenesis(self.genesisChain, *served)
	}
	return projection, err
}

// Publishes a signed base through the same bound store as the projection reader. A base goes after its network's log as a
// statement does (Sidecar.postConfigDelta): where the store that was asked says that the log is elsewhere, and this device
// knows where, the same bytes go there at once.
func (self *sidecarConfigFollowerProjection) PublishConfigBase(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	client, handle, err := self.storeLogClient(ctx)
	if err != nil {
		return nil, err
	}
	from := handle.logStore()
	pin, err := client.PublishConfigBase(ctx, base)
	if _, moved := StorageMoveClaimOf(err); !moved && !sidecarLogIsElsewhere(err) || ctx.Err() != nil {
		return pin, err
	}
	client, handle, nextErr := self.storeLogClient(ctx)
	if nextErr != nil || storageSameStore(from, handle.logStore()) {
		return nil, err
	}
	pin, nextErr = client.PublishConfigBase(ctx, base)
	if sidecarLogIsElsewhere(nextErr) {
		return nil, err
	}
	return pin, nextErr
}

// api's GET /sidecar/signing-key/<hex hash> where the store's log client answers it, as a hosted store's SidecarApi does
// (SigningKeyFetcher): the client asks it for a key its rows name by hash that neither the keys it kept nor the config
// head's keys/ files hold, as a restart from a base its admissions came before does (§7.9's keys row; D-TEAM-44). A
// local store's holder answers it from its own log. The store that asks refuses bytes whose hash differs.
func (self *sidecarConfigFollowerProjection) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	client, _, err := self.storeLogClient(ctx)
	if err != nil {
		return nil, err
	}
	if fetcher, ok := client.(SigningKeyFetcher); ok {
		return fetcher.GetSigningKey(ctx, keyHash)
	}
	return nil, ErrSigningKeyUnknown
}

// The key client as the follower hands it to its client: AuthAdvanced reaches it only once the follower stands, so no
// state below the anchored head moves a key flow. Every other call goes through. A joining device's unconfirmed states
// do not pass here: the client hands them to the key client's GkmConfigJoiner, which acts on none but to join the
// config group (QD-817).
type sidecarConfigFollowerGkm struct {
	GkmClient
	standing atomic.Bool
}

// The key client's, once the follower stands; nothing before.
func (self *sidecarConfigFollowerGkm) AuthAdvanced(state GkmAuthView) {
	if self.standing.Load() {
		self.GkmClient.AuthAdvanced(state)
	}
}

var _ GkmStatementSealer = (*sidecarConfigFollowerGkm)(nil)

// The key client's (GkmStatementSealer).
func (self *sidecarConfigFollowerGkm) EnsureSealable(ctx context.Context, configRepoId Id) (*EvsRepoKey, error) {
	return gkmStatementKey(ctx, self.GkmClient, configRepoId)
}

// The key client's (GkmStatementSealer).
func (self *sidecarConfigFollowerGkm) EnsureRulesSealable(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	return gkmRulesKey(ctx, self.GkmClient, repoId)
}

// The engine's view of the client: the acl part of the state at a pin a push or delivery carries, judged on the newest
// verified state (ConfigState.StateAt), a pin above it waiting.
type sidecarConfigFollowerAclStates struct {
	client *ConfigClient
}

// The acl part of the state at pin; ErrConfigPinAhead before the client holds a state.
func (self *sidecarConfigFollowerAclStates) AclStateAt(pin *bridge.AuthPin) (*AclState, error) {
	state := self.client.State()
	if state == nil {
		return nil, fmt.Errorf("%w: no state yet", ErrConfigPinAhead)
	}
	at, err := state.StateAt(pin)
	if err != nil {
		return nil, err
	}
	return at.Acl()
}

// The follower's ConfigRowsSource (Rows).
type sidecarConfigFollowerRows struct {
	follower *SidecarConfigFollower
}

// A base's rows as the client keeps them: the current and previous bases'. ErrConfigHeadUnavailable for any other,
// another network's, or before the follower stands.
func (self *sidecarConfigFollowerRows) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	client := self.follower.Client()
	if client == nil || client.NetworkId() != networkId || len(rowsSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: no rows kept for %x", ErrConfigHeadUnavailable, rowsSha256)
	}
	rows, kept := client.keptBaseRows([sha256.Size]byte(rowsSha256))
	if !kept {
		return nil, fmt.Errorf("%w: no rows kept for %x", ErrConfigHeadUnavailable, rowsSha256)
	}
	return rows, nil
}

// A base's head read through the host's head reader, an anchor's under the base's own rows (readConfigHeadForCheck),
// and checked as the client checks one (CheckConfigBase). ErrConfigHeadUnavailable with no head reader.
func (self *sidecarConfigFollowerRows) CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	heads := self.follower.args.Heads
	if heads == nil {
		return nil, fmt.Errorf("%w: no config head reader", ErrConfigHeadUnavailable)
	}
	ctx, cancel := context.WithTimeout(self.follower.ctx, self.follower.settings.AnchorReadTimeout)
	defer cancel()
	head, err := readConfigHeadForCheck(ctx, heads, check)
	if err != nil {
		return nil, err
	}
	if check.Previous != nil && check.PreviousHead == nil {
		check.PreviousHead = func() (*ConfigHead, error) {
			base := check.Previous.Base()
			return heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
		}
	}
	facts, err := CheckConfigBase(head, check, check.CompileRows)
	if errors.Is(err, ErrConfigCompileUnavailable) {
		return nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
	}
	return facts, err
}

// The rows of a base the log keeps, the current and previous bases', read beside the follower as BridgeEntries reads
// entries: it waits for no follow.
func (self *ConfigClient) keptBaseRows(rowsSha256 [sha256.Size]byte) ([]byte, bool) {
	log := self.configLog.Load()
	if log == nil {
		return nil, false
	}
	rows, kept := log.keptRows(rowsSha256)
	if !kept {
		return nil, false
	}
	return bytes.Clone(rows), true
}
