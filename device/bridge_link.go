// Links (§17.5's links row, Q-BRIDGE-2, D-BRIDGE-5, D-BRIDGE-17, I-3): one per target, each a multi client a BridgeHost
// builds with one Required window client (bridge_link_settings.go), whose every contract carries the subject's
// WindowDelegation and answers to the target's identity binding (bridge_link_generator.go). BridgeLinkManager keeps them:
//
//	build    lazily, at a target's first packet, outside Route: Route hands a packet to the link's client once it has
//	         one, and until then refuses it, so the packet stays its caller's and a sender waits behind a bounded
//	         refusal rather than a block; one build per link however many packets ask
//	pin      before the build, the target's identity binding, fetched by the host and verified here against the key
//	         the rules pin, so every contract the link takes must carry the client key it names (FS-38's sender row)
//	idle     a link that carried nothing for 600 s closes, and builds again at its next packet
//	rebuild  a link 6 days old is replaced by a new link to its target, the old one draining under the pins until its
//	         window clients' strict_exp, then closing (§7.4)
//	room     past LinkCountMax open links, a build closes the least recently used link idle for LinkRoomIdleTimeout;
//	         a busy link is never closed for room, and no build is refused for count (R-BRIDGE-11)
//	memory   only a process that the system ends past a fixed size bounds its links (LinkMemoryMax): with that many
//	         open a build closes the one quiet longest, and with all of them in use, a packet in the last
//	         LinkMemoryIdleTimeout, it waits that long, its packets answered with rejects (owner decision 1625)
//	health   a refused contract, a failed destination check, an identity failure, no sealed session 3 s after the
//	         first packet, or a failed build marks the link down (plan-BRIDGE-small-readings #15); the bridge takes it
//	         out of new pairs while another advertiser is up, and a failed build is tried again only after
//	         LinkDownTimeout, while Route answers its packets with rejects
//	target   what marks a built link down also tells of the link's target, whose binding the sidecar role reads again
//	         (bridge_refused_client.go), since the target may have paired again as another client; so does each
//	         LinkDownTimeout in which a link still without a session was sent a packet, or one whose latest contract was
//	         refused or whose latest session failed, and a window client's failed establishment, which alone marks
//	         nothing down. With no ClockCheckInterval to bring a pass, as on a phone, that packet wakes run itself
//	close    on the manager's own goroutine, outside every lock, never inside a client's callback (CODESTYLE's
//	         CloseAndWait rule): a client's callbacks only set flags and wake it
//	share    a share link (§17.9, C18) reaches a host of another network: its target's binding must name that network
//	         and the identity key the alias pinned (QD-077), the host builds it FriendsAndFamily with the link's aliases
//	         as C18's source half, each window client's delegation names the share, which the sidecar role signs with
//	         the share's signer, and a new signer re-signs its live window clients (resignShares)
//
// A link can be built only with a host, the sidecar role's signer and the binding fetch, an identity to sign as, and a
// LinkCountMax other than 0; with any missing, Route answers every link with a reject, which fails closed.
//
// Safe for concurrent use. Route is lock- and allocation-free.

package device

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Signs one window client's WindowDelegation as this device's sidecar role (§17.9's sign, §18.6's signer row).
// delegation is the body to sign: this network, this sidecar as subject, the window client and its ClientKey, the
// target, and not_after_ms, the window client's strict_exp. Returns the marshalled Signed, type 0x1908 and purpose
// window-delegation. The signer refuses what it would not sign: another subject, or a target its newest state does not
// name. Called off the packet path, once per window client, and may wait on §18.6's channel until ctx ends.
type BridgeSignFunction func(ctx context.Context, delegation *bridge.WindowDelegation) ([]byte, error)

// Fetches the identity binding of a link's target client (§5.5): the marshalled SignedSidecarIdentityBinding api
// answers for it, from GET /sidecar/identity?client_id=<id> or the binding of GET /sidecar/identity/<sidecar_id> that
// names the client. The link verifies it under the identity key it carries whole, which must hash to the one the rules
// pin, before it trusts the client key it names, so neither the host nor api is trusted. Called off the packet path,
// once per link build.
type BridgeTargetKeyFunction func(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error)

// What a link reaches, one link per target (Q-BRIDGE-2): the target's client and sidecar, the hash of the identity key
// the rules pin for it (BridgeRuleLink.target_identity_key_sha256; D-TEAM-44), and on a share link its share, the
// sharing network the target is a sidecar of and the digest of the aliases the link carries (§17.9; BRIDGE-M6-05), zero
// on a link of this network. For an app host the rules also pin the client's own key
// (BridgeRuleLink.target_client_public_key): the device client its live forwarding Delegation names, which its identity
// key signed (§17.9's target row; owner decision 197). Such a link holds every contract to that key and fetches no
// binding, since GET /sidecar/identity names the sidecar's own client, never the device's. A change of the pinned key,
// or of a share link's aliases, which C18's source half fixes when the link is built, is another target, so the link is
// built anew.
type BridgeLinkTarget struct {
	ClientId          connect.Id
	SidecarId         connect.Id
	IdentityKeySha256 [bridge.SigningKeyHashSize]byte
	ShareId           connect.Id
	// A share link's sharing network, which the target's binding must name; zero on a link of this network.
	TargetNetworkId connect.Id
	// SHA-256 of a share link's aliases, in order (bridgeShareAliasesDigest); zero on a link of this network.
	ShareAliasesDigest [sha256.Size]byte
	// An app host's device client key as the rules pin it; zero where the target's binding names the key.
	HostClientPublicKey [ed25519.PublicKeySize]byte
	// The rules let the link go peer to peer, which shows each end's address to the other (bridge_link_direct.go).
	Direct bool
}

// Whether the rules pin the target client's key themselves, an app host's.
func (self BridgeLinkTarget) hostClientPinned() bool {
	return self.HostClientPublicKey != [ed25519.PublicKeySize]byte{}
}

// Whether the link is a share link, FriendsAndFamily to a host of another network (§17.9).
func (self BridgeLinkTarget) shareLink() bool {
	return self.ShareId != (connect.Id{})
}

// The digest a share link's aliases are keyed by: SHA-256 over each prefix's four address bytes and its length.
func bridgeShareAliasesDigest(aliases []netip.Prefix) [sha256.Size]byte {
	hash := sha256.New()
	for _, alias := range aliases {
		octets := alias.Addr().As4()
		hash.Write(octets[:])
		hash.Write([]byte{byte(alias.Bits())})
	}
	var digest [sha256.Size]byte
	hash.Sum(digest[:0])
	return digest
}

// One link of a target as an entry takes it: the target's current link, or one a rebuild replaced, draining from
// DrainingSince until DrainUntil, its window clients' strict_exp.
type BridgeLinkUse struct {
	Link          BridgeLinkId
	DrainingSince time.Time
	DrainUntil    time.Time
}

// What Route makes of a link.
type bridgeLinkRoute int

const (
	// It has a client, which takes the packet.
	bridgeLinkRouteClient bridgeLinkRoute = iota
	// It is building: the packet is refused, and stays its caller's.
	bridgeLinkRouteWait
	// It cannot carry the packet: no link can be built here, it left its target, or its last build failed and waits
	// to try again.
	bridgeLinkRouteReject
)

// A link that cannot be built or used.
var ErrBridgeLinkRefused = errors.New("bridge link refused")

// A target's binding that does not verify against what the rules pin.
var ErrBridgeLinkTargetUnverified = errors.New("bridge link target unverified")

// The context key a link's build hands its host, carrying the build, for NewBridgeLinkGenerator.
type bridgeLinkContextKey struct{}

// §5.5's binding purposes (plan-CORE-binding-wire #1), which the root's identity_binding.go names too.
const (
	bridgeBindingClientPurpose   = "binding-client"
	bridgeBindingIdentityPurpose = "binding-identity"
)

// One link, by id, for as long as it serves an entry. Its client comes and goes: built at a packet, closed at idle.
type bridgeLink struct {
	id      BridgeLinkId
	target  BridgeLinkTarget
	manager *BridgeLinkManager
	// a share link's aliases, C18's source half, fixed for the link's life; nil on a link of this network
	shareAliases []netip.Prefix

	// the build in force, nil while the link has no client
	built atomic.Pointer[bridgeLinkBuilt]
	// a packet asked for a build that has not started
	buildWanted atomic.Bool
	building    atomic.Bool
	// seconds since the manager's epoch, plus one, of the last packet Route handed the link; 0 for none
	lastRouteSecond atomic.Uint32
	// unix ns before which a failed build is not tried again; Route rejects until then
	retryUntilNano atomic.Int64

	// left its target, or drained: it builds nothing, Route rejects for it, and run closes it; set under the
	// manager's stateLock
	retired atomic.Bool
	// Set before retirement when a verified revocation ends the target's authority.
	resetTcpOnRetire atomic.Bool

	// under the manager's stateLock: when a rebuild replaced it, zero while it is its target's current link, and
	// when its drain ends
	replacedAt time.Time
	drainUntil time.Time
}

// One build of a link: the host's client and what its window clients answer to.
type bridgeLinkBuilt struct {
	link    *bridgeLink
	manager *BridgeLinkManager
	// ends with the build: the host's client is built on it, and sign stops with it
	ctx     context.Context
	cancel  context.CancelFunc
	builtAt time.Time
	// who the window clients sign as
	networkId []byte
	sidecarId []byte
	// the client key the target's verified binding names, which every contract must carry
	targetClientKey ed25519.PublicKey

	// set before the build is published, never after
	client connect.UserNatClient

	// unix ns of the first packet routed to the build, 0 until one
	firstRouteNano atomic.Int64
	// a window client's session with the target sealed
	sealed atomic.Bool
	// a refusal seen and not yet reported
	refused atomic.Bool
	// a window client's session was not established, which run has not seen yet
	establishFailed atomic.Bool
	// a refusal or a failed session came after the latest session or granted contract: the window client's next try, which
	// alone would tell of the target again, may be FixedDestinationRetryMax away
	failing atomic.Bool
	// run's own: until when the link's target is not told of again, and the route second it was last told of
	targetToldUntil  time.Time
	targetToldSecond uint32
	// unix ns from which a packet wakes run, once, to tell of the target again, where no ClockCheckInterval brings a pass
	// that sees the packet; 0 for none
	askAtNano atomic.Int64
	// the connect timeout was reported
	connectTimedOut atomic.Bool
	// the latest strict_exp a window client was signed for, unix ms, 0 for none
	notAfterMs atomic.Int64

	// the generators the host wrapped for this build (NewBridgeLinkGenerator), whose live window clients a share's
	// new signer re-signs (resign)
	generatorsLock sync.Mutex
	generators     []*bridgeLinkGenerator
}

// The links of one bridge. See the file's comment.
type BridgeLinkManager struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *BridgeSettings
	clock    Clock
	host     BridgeHost
	// what route seconds count from
	epoch time.Time

	// the links by id, replaced whole when one is added or removed, so Route finds one with one load and no lock
	links atomic.Pointer[map[BridgeLinkId]*bridgeLink]

	// wakes run: a build asked for, a first packet, a refusal, a timer
	wake chan struct{}
	// closed when run returns
	done chan struct{}
	// the builds in flight, which Close joins
	builds sync.WaitGroup

	changeCallbacks *connect.CallbackList[func()]
	downCallbacks   *connect.CallbackList[func(BridgeLinkId)]
	// told of each target whose link was refused or has no session
	targetRefusedCallbacks *connect.CallbackList[func(BridgeLinkTarget)]
	// called after each pass of run and each build's end; nil outside tests
	passedForTest atomic.Pointer[func()]

	// whether networkId and sidecarId name an identity, for Route
	hasIdentity atomic.Bool

	stateLock sync.Mutex
	// who links sign as: this network and this device's sidecar_id, nil before a posture names them
	networkId []byte
	sidecarId []byte
	// each target's current link
	targetLinks map[BridgeLinkTarget]*bridgeLink
	lastLinkId  BridgeLinkId
	closed      bool
}

// A manager whose links host builds; nil host builds none. Nil settings are DefaultBridgeSettings. Starts run.
func NewBridgeLinkManager(ctx context.Context, host BridgeHost, settings *BridgeSettings) *BridgeLinkManager {
	if settings == nil {
		settings = DefaultBridgeSettings()
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	clock := settings.clock()
	self := &BridgeLinkManager{
		ctx:             cancelCtx,
		cancel:          cancel,
		settings:        settings,
		clock:           clock,
		host:            host,
		epoch:           clock.Now(),
		wake:            make(chan struct{}, 1),
		done:            make(chan struct{}),
		changeCallbacks: connect.NewCallbackList[func()](),
		downCallbacks:   connect.NewCallbackList[func(BridgeLinkId)](),
		targetLinks:     map[BridgeLinkTarget]*bridgeLink{},

		targetRefusedCallbacks: connect.NewCallbackList[func(BridgeLinkTarget)](),
	}
	links := map[BridgeLinkId]*bridgeLink{}
	self.links.Store(&links)
	go self.run()
	return self
}

// Stops run, joins every build, and closes every link's client, outside every lock.
func (self *BridgeLinkManager) Close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
	}()
	self.cancel()
	<-self.done
	self.builds.Wait()
	builds := []*bridgeLinkBuilt{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, link := range *self.links.Load() {
			if built := link.built.Swap(nil); built != nil {
				builds = append(builds, built)
			}
		}
	}()
	for _, built := range builds {
		built.close()
	}
}

// Who links sign as: the network and this device's sidecar_id, from the posture (§17.9's sign); nil for none, which
// builds nothing. A change closes every built link, since its window clients were signed for as another subject; each
// builds again at its next packet.
func (self *BridgeLinkManager) SetIdentity(networkId []byte, sidecarId []byte) {
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if bytes.Equal(self.networkId, networkId) && bytes.Equal(self.sidecarId, sidecarId) {
			return false
		}
		self.networkId = bytes.Clone(networkId)
		self.sidecarId = bytes.Clone(sidecarId)
		self.hasIdentity.Store(len(networkId) == bridgeRuleIdByteCount && len(sidecarId) == bridgeRuleIdByteCount)
		for _, link := range *self.links.Load() {
			link.retryUntilNano.Store(0)
		}
		return true
	}()
	if changed {
		self.wakeRun()
	}
}

// Calls callback, on a goroutine of the manager's and under none of its locks, after a link of a target is added,
// replaced or retired, so the bridge gives its entries the links Retain names; the returned function removes it.
func (self *BridgeLinkManager) AddChangeCallback(callback func()) func() {
	callbackId := self.changeCallbacks.Add(callback)
	return func() {
		self.changeCallbacks.Remove(callbackId)
	}
}

// Calls callback with a link that refused, as the change callbacks are called, so the bridge marks it down in every
// entry it serves (§17.5's health row); the returned function removes it.
func (self *BridgeLinkManager) AddDownCallback(callback func(link BridgeLinkId)) func() {
	callbackId := self.downCallbacks.Add(callback)
	return func() {
		self.downCallbacks.Remove(callbackId)
	}
}

// Calls callback with a link's target once the link was refused or got no session (the file's target row), as the down
// callbacks are called and before them, at most once each LinkDownTimeout for one build of the link; the returned
// function removes it. A target whose client key the rules pin themselves is not told of.
func (self *BridgeLinkManager) AddTargetRefusedCallback(callback func(target BridgeLinkTarget)) func() {
	callbackId := self.targetRefusedCallbacks.Add(callback)
	return func() {
		self.targetRefusedCallbacks.Remove(callbackId)
	}
}

// The links targets take, each target's current one and those a rebuild replaced and that still drain, by target;
// a target with none gets a link, unbuilt. Every link of a target not among targets leaves it, and run closes it.
func (self *BridgeLinkManager) Retain(targets []BridgeLinkTarget) map[BridgeLinkTarget][]BridgeLinkUse {
	return self.RetainShares(targets, nil)
}

// Retain, with each share link target's aliases, which its link carries as C18's source half: a share link target
// whose aliases shareAliases does not hold gets none, so its link builds nothing (bridge_route.go names them all).
func (self *BridgeLinkManager) RetainShares(targets []BridgeLinkTarget, shareAliases map[BridgeLinkTarget][]netip.Prefix) map[BridgeLinkTarget][]BridgeLinkUse {
	return self.retainShares(targets, shareAliases, nil)
}

// Discards absent links. A verified device revocation also ends the local TCP
// connections owned by the discarded link, including connections idle in the app.
func (self *BridgeLinkManager) retainShares(targets []BridgeLinkTarget, shareAliases map[BridgeLinkTarget][]netip.Prefix, revokedSidecarIds map[string]bool) map[BridgeLinkTarget][]BridgeLinkUse {
	uses := map[BridgeLinkTarget][]BridgeLinkUse{}
	retired := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		kept := map[BridgeLinkTarget]bool{}
		for _, target := range targets {
			kept[target] = true
			if self.targetLinks[target] == nil && !self.closed {
				var aliases []netip.Prefix
				if target.shareLink() {
					// never nil on a share link, so the host takes it as one even with no alias to carry
					aliases = append([]netip.Prefix{}, shareAliases[target]...)
				}
				self.newLinkWithLock(target, aliases)
			}
		}
		for target := range self.targetLinks {
			if !kept[target] {
				delete(self.targetLinks, target)
			}
		}
		for _, link := range self.sortedLinksWithLock() {
			if link.retired.Load() {
				continue
			}
			if !kept[link.target] {
				link.resetTcpOnRetire.Store(!link.target.shareLink() && revokedSidecarIds[string(link.target.SidecarId[:])])
				link.retired.Store(true)
				retired = true
				continue
			}
			use := BridgeLinkUse{Link: link.id}
			if !link.replacedAt.IsZero() {
				use.DrainingSince = link.replacedAt
				use.DrainUntil = link.drainUntil
			}
			uses[link.target] = append(uses[link.target], use)
		}
	}()
	if retired {
		self.wakeRun()
	}
	return uses
}

// Adds a current link of target, unbuilt, carrying shareAliases, nil on a link of this network.
func (self *BridgeLinkManager) newLinkWithLock(target BridgeLinkTarget, shareAliases []netip.Prefix) *bridgeLink {
	self.lastLinkId += 1
	if self.lastLinkId == 0 {
		self.lastLinkId = 1
	}
	link := &bridgeLink{id: self.lastLinkId, target: target, manager: self, shareAliases: shareAliases}
	self.targetLinks[target] = link
	links := maps.Clone(*self.links.Load())
	links[link.id] = link
	self.links.Store(&links)
	return link
}

// Every link, by id, for a pass in one order.
func (self *BridgeLinkManager) sortedLinksWithLock() []*bridgeLink {
	links := slices.Collect(maps.Values(*self.links.Load()))
	slices.SortFunc(links, func(a *bridgeLink, b *bridgeLink) int {
		return cmp.Compare(a.id, b.id)
	})
	return links
}

// Whether a link can be built now: open, with a host, the signer and the fetch, an identity, and links allowed at all.
func (self *BridgeLinkManager) canBuildWithLock() bool {
	return !self.closed && self.canBuild()
}

// The second of now, counted from the epoch, plus one, so 0 means none.
func (self *BridgeLinkManager) routeSecond(now time.Time) uint32 {
	elapsed := now.Sub(self.epoch)
	if elapsed < 0 {
		return 1
	}
	return uint32(elapsed/time.Second) + 1
}

// The time a route second stands for.
func (self *BridgeLinkManager) routeSecondTime(second uint32) time.Time {
	return self.epoch.Add(time.Duration(second-1) * time.Second)
}

// What carries a packet to link at now: its client, a wait while it builds, or a reject. Asks for a build when it has
// no client. Lock- and allocation-free: one map load, a few atomics, and a wake that never blocks.
func (self *BridgeLinkManager) route(linkId BridgeLinkId, now time.Time) (connect.UserNatClient, bridgeLinkRoute) {
	link := (*self.links.Load())[linkId]
	if link == nil || link.retired.Load() {
		return nil, bridgeLinkRouteReject
	}
	second := self.routeSecond(now)
	if link.lastRouteSecond.Load() != second {
		link.lastRouteSecond.Store(second)
	}
	if built := link.built.Load(); built != nil {
		if built.firstRouteNano.Load() == 0 && built.firstRouteNano.CompareAndSwap(0, now.UnixNano()) {
			self.wakeRun()
		}
		if askAtNano := built.askAtNano.Load(); askAtNano != 0 && askAtNano <= now.UnixNano() && built.askAtNano.CompareAndSwap(askAtNano, 0) {
			self.wakeRun()
		}
		return built.client, bridgeLinkRouteClient
	}
	if now.UnixNano() < link.retryUntilNano.Load() {
		return nil, bridgeLinkRouteReject
	}
	if !self.canBuild() {
		return nil, bridgeLinkRouteReject
	}
	if !link.buildWanted.Load() && link.buildWanted.CompareAndSwap(false, true) {
		self.wakeRun()
	}
	return nil, bridgeLinkRouteWait
}

// Whether a link of this manager can ever be built, as Route reads it, with no lock: the settings never change, and
// the identity is one atomic load.
func (self *BridgeLinkManager) canBuild() bool {
	return self.host != nil && self.settings.LinkSign != nil && self.settings.LinkTargetKey != nil &&
		self.settings.LinkCountMax != 0 && self.hasIdentity.Load()
}

// Wakes run, never blocking.
func (self *BridgeLinkManager) wakeRun() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Has run take a pass at the clock's now and arm its timer again from it: Bridge.CheckClock's, when the device wakes or
// its clock changes, since a timer armed before a sleep runs late by the time slept (§17.8's after sleep). Never blocks.
func (self *BridgeLinkManager) checkClock() {
	self.wakeRun()
}

// Keeps the links: one maintain pass at each wake, and a timer for the next time a link's state changes, capped by
// ClockCheckInterval, so a wall-clock time such as a replaced link's drain end is read again at least that often (the
// pass is the same either way: it acts on what is due at its now). The timer is set for its time itself
// (clockAfterFuncAt), so a move of the clock between the pass and the timer cannot leave it late (QD-1425). No pass
// starts once the manager has closed, a wake its timer or a check gave as it closed included, so no link is closed
// or built past the end, and a closed manager asks the clock for nothing.
func (self *BridgeLinkManager) run() {
	defer close(self.done)
	// select takes either of its ready cases at random: a wake taken as the manager closed reads as the end
	for self.ctx.Err() == nil {
		next := self.maintain()
		if self.ctx.Err() != nil {
			// a manager that closed as the pass ran asks the clock for nothing
			return
		}
		stop := func() bool { return false }
		if !next.IsZero() {
			wakeAt := next
			if interval := self.settings.ClockCheckInterval; 0 < interval {
				if checkAt := self.clock.Now().Add(interval); checkAt.Before(next) {
					wakeAt = checkAt
				}
			}
			// wakeRun never blocks and takes no lock, so a time already reached may call it here
			stop = clockAfterFuncAt(self.clock, wakeAt, self.wakeRun)
		}
		select {
		case <-self.ctx.Done():
		case <-self.wake:
		}
		stop()
	}
}

// One pass over the links at the clock's now, by the file's rows: refusals and connect timeouts reported, idle and
// drained links closed, old links replaced, wanted builds started, and room made past LinkCountMax. Closes, builds and
// callbacks run after the pass, outside the lock. Returns the next time a link's state changes, zero for none.
func (self *BridgeLinkManager) maintain() time.Time {
	now := self.clock.Now()
	var next time.Time
	soonest := func(at time.Time) {
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	closes := []*bridgeLinkBuilt{}
	starts := []*bridgeLink{}
	downs := []BridgeLinkId{}
	refusedTargets := []BridgeLinkTarget{}
	changed := false
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return
		}
		unbuild := func(link *bridgeLink) {
			if built := link.built.Swap(nil); built != nil {
				closes = append(closes, built)
			}
		}
		removed := false
		links := maps.Clone(*self.links.Load())
		for _, link := range self.sortedLinksWithLock() {
			if link.retired.Load() {
				unbuild(link)
				if !link.building.Load() {
					delete(links, link.id)
					removed = true
				}
				continue
			}
			if built := link.built.Load(); built != nil &&
				(!bytes.Equal(built.networkId, self.networkId) || !bytes.Equal(built.sidecarId, self.sidecarId)) {
				// signed for as another subject: closed, to build again as this one at its next packet
				unbuild(link)
			}
			if built := link.built.Load(); built != nil {
				refused := built.refused.Swap(false)
				unestablished := built.establishFailed.Swap(false)
				// the link stands without a session, so a packet has its target told of again
				asks := false
				if first := built.firstRouteNano.Load(); first != 0 && !built.sealed.Load() {
					deadline := time.Unix(0, first).Add(self.settings.LinkConnectTimeout)
					if now.Before(deadline) {
						soonest(deadline)
						// the link still has its time for a session
						unestablished = false
					} else {
						if !built.connectTimedOut.Swap(true) {
							refused = true
						}
						// a target that was away may come back as another client, so a packet since asks again; the
						// passes ClockCheckInterval brings see it, or the packet brings one (askAtNano)
						asks = true
						if built.targetToldSecond < link.lastRouteSecond.Load() {
							unestablished = true
						}
					}
				} else if built.failing.Load() {
					// the target may have paired again since it was last told of, as a device that was removed first
					asks = true
					if built.targetToldSecond < link.lastRouteSecond.Load() {
						unestablished = true
					}
				}
				if refused {
					downs = append(downs, link.id)
				}
				if (refused || unestablished) && !link.target.hostClientPinned() && !now.Before(built.targetToldUntil) {
					built.targetToldUntil = now.Add(self.settings.LinkDownTimeout)
					built.targetToldSecond = self.routeSecond(now)
					refusedTargets = append(refusedTargets, link.target)
				}
				askAtNano := int64(0)
				if asks && self.settings.ClockCheckInterval <= 0 && !link.target.hostClientPinned() {
					// what is left of the wait as the check above reads it, so a packet never brings a pass before its end
					askAtNano = now.UnixNano() + max(0, int64(built.targetToldUntil.Sub(now)))
				}
				built.askAtNano.Store(askAtNano)
			}
			if built := link.built.Load(); built != nil {
				active := built.builtAt
				if second := link.lastRouteSecond.Load(); second != 0 && self.routeSecondTime(second).After(active) {
					active = self.routeSecondTime(second)
				}
				idleAt := active.Add(self.settings.LinkIdleTimeout)
				if now.Before(idleAt) {
					soonest(idleAt)
				} else {
					unbuild(link)
					if !link.replacedAt.IsZero() {
						// a replaced link idle: its pairs are gone
						link.retired.Store(true)
						changed = true
					}
				}
			}
			if built := link.built.Load(); built != nil && link.replacedAt.IsZero() {
				rebuildAt := built.builtAt.Add(self.settings.LinkRebuildInterval)
				if now.Before(rebuildAt) {
					soonest(rebuildAt)
				} else {
					successor := self.newLinkWithLock(link.target, link.shareAliases)
					links[successor.id] = successor
					successor.buildWanted.Store(true)
					link.replacedAt = now
					link.drainUntil = now
					if notAfterMs := built.notAfterMs.Load(); 0 < notAfterMs {
						link.drainUntil = time.UnixMilli(notAfterMs)
					}
					changed = true
				}
			}
			if !link.replacedAt.IsZero() && !link.retired.Load() {
				if now.Before(link.drainUntil) {
					soonest(link.drainUntil)
				} else {
					link.retired.Store(true)
					changed = true
					unbuild(link)
				}
			}
		}
		// builds wanted, each once, after its retry wait
		openCount := 0
		for _, link := range links {
			if link.built.Load() != nil || link.building.Load() {
				openCount += 1
			}
		}
		// closes the least recently used link that carried nothing for idleTimeout, never a busy one: false with none
		closeIdle := func(idleTimeout time.Duration) bool {
			var victim *bridgeLink
			var victimSecond uint32
			for _, link := range self.sortedLinksWithLock() {
				if link.built.Load() == nil {
					continue
				}
				second := link.lastRouteSecond.Load()
				lastRoute := link.built.Load().builtAt
				if second != 0 && self.routeSecondTime(second).After(lastRoute) {
					lastRoute = self.routeSecondTime(second)
				}
				if now.Sub(lastRoute) < idleTimeout {
					continue
				}
				if victim == nil || second < victimSecond {
					victim = link
					victimSecond = second
				}
			}
			if victim == nil {
				return false
			}
			unbuild(victim)
			if !victim.replacedAt.IsZero() {
				victim.retired.Store(true)
				changed = true
			}
			openCount -= 1
			return true
		}
		// whether the process has the memory for one more link; a replaced link and its successor count as one, so a
		// rebuild never waits
		memoryForOne := func() bool {
			for 0 < self.settings.LinkMemoryMax {
				heldCount := 0
				for _, link := range links {
					if (link.built.Load() != nil || link.building.Load()) && link.replacedAt.IsZero() {
						heldCount += 1
					}
				}
				if heldCount < self.settings.LinkMemoryMax {
					break
				}
				if !closeIdle(self.settings.LinkMemoryIdleTimeout) {
					return false
				}
			}
			return true
		}
		for _, link := range self.sortedLinksWithLock() {
			if link.retired.Load() || link.built.Load() != nil || link.building.Load() || !link.buildWanted.Load() {
				continue
			}
			if retryUntil := time.Unix(0, link.retryUntilNano.Load()); now.Before(retryUntil) {
				soonest(retryUntil)
				continue
			}
			link.buildWanted.Store(false)
			if !self.canBuildWithLock() {
				continue
			}
			if !memoryForOne() {
				retryUntil := now.Add(self.settings.LinkMemoryIdleTimeout)
				link.retryUntilNano.Store(retryUntil.UnixNano())
				continue
			}
			link.building.Store(true)
			starts = append(starts, link)
			openCount += 1
		}
		// room: the least recently used links idle for LinkRoomIdleTimeout close, and never a busy one
		if 0 < self.settings.LinkCountMax {
			for self.settings.LinkCountMax < openCount && closeIdle(self.settings.LinkRoomIdleTimeout) {
			}
		}
		if removed || changed {
			self.links.Store(&links)
		}
	}()
	if 0 < len(closes) {
		testHookBarrier("bridge_link.close.before", "")
		for _, built := range closes {
			built.close()
		}
		testHookBarrier("bridge_link.close.after", "")
	}
	for _, link := range starts {
		self.builds.Add(1)
		go self.build(link)
	}
	for _, target := range refusedTargets {
		for _, callback := range self.targetRefusedCallbacks.Get() {
			connect.HandleError(func() {
				callback(target)
			})
		}
	}
	for _, linkId := range downs {
		for _, callback := range self.downCallbacks.Get() {
			connect.HandleError(func() {
				callback(linkId)
			})
		}
	}
	if changed {
		for _, callback := range self.changeCallbacks.Get() {
			connect.HandleError(callback)
		}
	}
	if passed := self.passedForTest.Load(); passed != nil {
		(*passed)()
	}
	return next
}

// Builds link on its own goroutine: the target's binding fetched and verified, then the host's link, published unless
// the link left its target or the manager closed meanwhile. A failure waits LinkDownTimeout before the next try, and
// reports the link down.
func (self *BridgeLinkManager) build(link *bridgeLink) {
	defer self.builds.Done()
	err := self.buildLink(link)
	if err != nil {
		// A packet may have queued another build. Publish the retry deadline before clearing building.
		link.retryUntilNano.Store(self.clock.Now().Add(self.settings.LinkDownTimeout).UnixNano())
	}
	link.building.Store(false)
	if err != nil {
		for _, callback := range self.downCallbacks.Get() {
			connect.HandleError(func() {
				callback(link.id)
			})
		}
	}
	self.wakeRun()
	if passed := self.passedForTest.Load(); passed != nil {
		(*passed)()
	}
}

// The build itself. See build.
func (self *BridgeLinkManager) buildLink(link *bridgeLink) error {
	networkId, sidecarId := func() ([]byte, []byte) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.networkId, self.sidecarId
	}()
	subject, err := connect.IdFromBytes(sidecarId)
	if err != nil || len(networkId) != bridgeRuleIdByteCount {
		return fmt.Errorf("%w: no identity to sign as", ErrBridgeLinkRefused)
	}
	// the network the target's binding names: this one, or on a share link the sharing network, whose host the
	// alias pinned by its identity key (§17.9's target row; QD-077)
	targetNetworkId := networkId
	if link.target.shareLink() {
		if link.target.TargetNetworkId == (connect.Id{}) || link.target.TargetNetworkId == connect.Id(networkId) || link.target.hostClientPinned() {
			return fmt.Errorf("%w: a share link to no host of another network", ErrBridgeLinkRefused)
		}
		targetNetworkId = link.target.TargetNetworkId.Bytes()
	}
	clientKey, err := func() (ed25519.PublicKey, error) {
		if link.target.hostClientPinned() {
			// an app host: the key its forwarding Delegation names, which the compiled rules carry; nothing is fetched
			return ed25519.PublicKey(bytes.Clone(link.target.HostClientPublicKey[:])), nil
		}
		fetchCtx, fetchCancel := context.WithCancel(self.ctx)
		defer fetchCancel()
		stop := self.clock.AfterFunc(self.settings.LinkBuildTimeout, fetchCancel)
		defer stop()
		signedBinding, err := self.settings.LinkTargetKey(fetchCtx, link.target.SidecarId, link.target.ClientId)
		if err != nil {
			return nil, fmt.Errorf("%w: the target's binding was not fetched", ErrBridgeLinkRefused)
		}
		return verifyBridgeTargetBinding(signedBinding, link.target, targetNetworkId, self.settings.LinkBindingMaxByteCount)
	}()
	if err != nil {
		return err
	}
	linkCtx, linkCancel := context.WithCancel(self.ctx)
	built := &bridgeLinkBuilt{
		link:    link,
		manager: self,
		ctx:     linkCtx,
		cancel:  linkCancel,
		// on the wall clock alone, as the window clients' strict_exp the rebuild comes before is: a monotonic reading
		// stops while the device sleeps, so a link's age would count only its awake time, and neither a check of the
		// clock nor the cap could bring its rebuild forward (§17.8's after sleep)
		builtAt:         self.clock.Now().Round(0),
		networkId:       networkId,
		sidecarId:       sidecarId,
		targetClientKey: clientKey,
	}
	// nil on a link of this network, ProvideMode_Network; a share link's aliases make it FriendsAndFamily, C18's source
	// half carrying them alone (BridgeHost)
	client, err := self.host.NewBridgeLink(
		context.WithValue(linkCtx, bridgeLinkContextKey{}, built),
		link.target.ClientId,
		subject,
		link.shareAliases,
		built.sign,
	)
	if err == nil && client == nil {
		err = fmt.Errorf("%w: the host built no client", ErrBridgeLinkRefused)
	}
	if err != nil {
		linkCancel()
		return err
	}
	// a multi client routes what its policy drops to its local NAT with the bypass on, which would dial a bridged
	// destination on the physical network (plan-BRIDGE-small-readings #3)
	client.SetLocalSecurityBypass(false)
	built.client = client
	testHookBarrier("bridge_link.publish.before", "")
	published := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || link.retired.Load() {
			return false
		}
		link.built.Store(built)
		return true
	}()
	testHookBarrier("bridge_link.publish.after", "")
	if !published {
		built.close()
	}
	return nil
}

// A link client that resets the open TCP connections it carries before it closes, so a revocation ends both ends at once
// (D-BRIDGE-7).
type BridgeTcpResetCloser interface {
	CloseWithTcpReset()
}

// Every host's link is this client, bare or embedded: without the method a revocation would leave the sender's
// connections open and say nothing.
var _ BridgeTcpResetCloser = (*connect.RemoteUserNatMultiClient)(nil)

// Closes the host's client and ends the build's context, which stops its window clients' signing. On the manager's
// goroutine or a build's, outside every lock.
func (self *bridgeLinkBuilt) close() {
	defer self.cancel()
	if self.link.resetTcpOnRetire.Load() {
		if client, ok := self.client.(BridgeTcpResetCloser); ok {
			client.CloseWithTcpReset()
			return
		}
	}
	self.client.Close()
}

// Notes a generator the host wrapped for this build, whose live window clients resign signs again.
func (self *bridgeLinkBuilt) addGenerator(generator *bridgeLinkGenerator) {
	self.generatorsLock.Lock()
	defer self.generatorsLock.Unlock()
	self.generators = append(self.generators, generator)
}

// Signs each live window client of the build again, for its later contracts: a share's new signer (§17.9's sign row).
// Answers how many were signed, and the failures joined; a window client whose signature fails keeps the delegation it
// carries, which the host refuses once its signer's generation is passed or its cert lapses.
func (self *bridgeLinkBuilt) resign() (int, error) {
	generators := func() []*bridgeLinkGenerator {
		self.generatorsLock.Lock()
		defer self.generatorsLock.Unlock()
		return slices.Clone(self.generators)
	}()
	count := 0
	var failed error
	for _, generator := range generators {
		signed, err := generator.resign()
		count += signed
		failed = errors.Join(failed, err)
	}
	return count, failed
}

// Signs the live window clients of every built link of the shares again (Bridge.ResignShares), off the packet path:
// links of other shares and of this network are untouched. Answers how many window clients were signed.
func (self *BridgeLinkManager) resignShares(shareIds []connect.Id) (int, error) {
	builds := []*bridgeLinkBuilt{}
	for _, link := range *self.links.Load() {
		if !link.target.shareLink() || link.retired.Load() || !slices.Contains(shareIds, link.target.ShareId) {
			continue
		}
		if built := link.built.Load(); built != nil {
			builds = append(builds, built)
		}
	}
	count := 0
	var failed error
	for _, built := range builds {
		signed, err := built.resign()
		count += signed
		failed = errors.Join(failed, err)
	}
	return count, failed
}

// The link's sign for its host (§10's BridgeHost.NewBridgeLink): one window client's delegation, from this network and
// this sidecar to the target, until notAfter, the window client's strict_exp, signed by the sidecar role. On a share
// link the delegation names the share, so the sidecar role signs it with the share's signer and its cert (§17.9's sign
// row). A window client with no strict_exp, or a key that is no Ed25519 key, gets none, so it opens no contract.
func (self *bridgeLinkBuilt) sign(windowClientId connect.Id, windowClientPublicKey []byte, notAfter time.Time) ([]byte, error) {
	if self.ctx.Err() != nil {
		return nil, fmt.Errorf("%w: the link closed", ErrBridgeLinkRefused)
	}
	if len(windowClientPublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: a window client key of %d bytes", ErrBridgeLinkRefused, len(windowClientPublicKey))
	}
	if notAfter.IsZero() {
		return nil, fmt.Errorf("%w: a window client with no strict_exp", ErrBridgeLinkRefused)
	}
	delegation := &bridge.WindowDelegation{
		NetworkId:             bytes.Clone(self.networkId),
		SubjectSidecarId:      bytes.Clone(self.sidecarId),
		WindowClientId:        windowClientId.Bytes(),
		WindowClientPublicKey: bytes.Clone(windowClientPublicKey),
		TargetSidecarId:       self.link.target.SidecarId.Bytes(),
		NotAfterMs:            notAfter.UnixMilli(),
	}
	if self.link.target.shareLink() {
		delegation.ShareId = self.link.target.ShareId.Bytes()
	}
	signed, err := self.manager.settings.LinkSign(self.ctx, delegation)
	if err != nil {
		return nil, errors.Join(ErrBridgeLinkRefused, err)
	}
	if len(signed) == 0 {
		return nil, fmt.Errorf("%w: the signer returned no delegation", ErrBridgeLinkRefused)
	}
	for {
		held := self.notAfterMs.Load()
		if notAfter.UnixMilli() <= held || self.notAfterMs.CompareAndSwap(held, notAfter.UnixMilli()) {
			break
		}
	}
	return signed, nil
}

// connect.ContractDestinationCheckFunction for every window client of the build: the contract's destination must be
// the target's client, and its stored key the one the target's verified binding names. A refusal marks the link
// down. Inline on connect's contract paths: compares, one atomic store and a wake that never blocks.
func (self *bridgeLinkBuilt) destinationAllowed(destinationId connect.Id, destinationClientPublicKey []byte) bool {
	if destinationId == self.link.target.ClientId && bytes.Equal(destinationClientPublicKey, self.targetClientKey) {
		return true
	}
	self.refuse()
	return false
}

// A contract status of a window client: any refusal of a contract marks the link down (#15).
func (self *bridgeLinkBuilt) contractStatus(status *connect.ContractStatus) {
	switch {
	case status == nil:
	case status.Error != nil:
		self.refuse()
	default:
		self.failing.Store(false)
	}
}

// An encryption event of a window client: a sealed session with the target, or a verified failure of its identity,
// which marks the link down. A failed establishment alone leaves that to the connect timeout and only has the target
// told of, which a link that once sealed needs: its later window clients have no timeout of their own here.
func (self *bridgeLinkBuilt) encryptionEvent(event *connect.EncryptionEvent) {
	if event == nil || event.PeerId != self.link.target.ClientId {
		return
	}
	switch event.Type {
	case connect.EncryptionEventSealed:
		self.sealed.Store(true)
		self.failing.Store(false)
	case connect.EncryptionEventIdentityFailed, connect.EncryptionEventKeyIdentityRejected:
		self.refuse()
	case connect.EncryptionEventEstablishFailed:
		self.failing.Store(true)
		self.establishFailed.Store(true)
		self.manager.wakeRun()
	}
}

// Notes a refusal for run to report, never blocking: callers include a client's own callbacks.
func (self *bridgeLinkBuilt) refuse() {
	self.failing.Store(true)
	self.refused.Store(true)
	self.manager.wakeRun()
}

// The links open and building now, for a status.
func (self *BridgeLinkManager) counts() (openCount int, buildingCount int) {
	for _, link := range *self.links.Load() {
		if link.built.Load() != nil {
			openCount += 1
		}
		if link.building.Load() || link.buildWanted.Load() {
			buildingCount += 1
		}
	}
	return openCount, buildingCount
}

// Checks signedBinding, the target's SignedSidecarIdentityBinding as its host fetched it, against what the rules pin,
// and answers the client key it binds: both messages canonical with nothing unknown, the body naming this network,
// the target's sidecar and client and the pinned identity key, a distinct 32-byte client key, a generation and a time,
// and both signatures over the body as received, the ClientKey's under binding-client and the identity key's under
// binding-identity. These are the root's VerifySidecarIdentityBinding checks with the pin applied; this package may
// not import the root (§4.4).
func verifyBridgeTargetBinding(signedBinding []byte, target BridgeLinkTarget, networkId []byte, maxByteCount int) (ed25519.PublicKey, error) {
	fault := func(what string) error {
		return fmt.Errorf("%w: %s", ErrBridgeLinkTargetUnverified, what)
	}
	if len(signedBinding) == 0 || maxByteCount < len(signedBinding) {
		return nil, fault("its size")
	}
	canonical := func(message proto.Message, encoded []byte) bool {
		if len(message.ProtoReflect().GetUnknown()) != 0 {
			return false
		}
		remarshalled, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		return err == nil && bytes.Equal(remarshalled, encoded)
	}
	signed := &bridge.SignedSidecarIdentityBinding{}
	if proto.Unmarshal(signedBinding, signed) != nil || !canonical(signed, signedBinding) {
		return nil, fault("it does not decode canonically")
	}
	body := &bridge.SidecarIdentityBinding{}
	if proto.Unmarshal(signed.GetBody(), body) != nil || !canonical(body, signed.GetBody()) {
		return nil, fault("its body does not decode canonically")
	}
	if !bytes.Equal(body.GetNetworkId(), networkId) {
		return nil, fault("another network")
	}
	if !bytes.Equal(body.GetSidecarId(), target.SidecarId.Bytes()) || !bytes.Equal(body.GetClientId(), target.ClientId.Bytes()) {
		return nil, fault("another sidecar or client")
	}
	// the binding carries the whole double key, which must be the one whose hash the rules pin (D-TEAM-44)
	identityKey := body.GetIdentityPublicKey()
	if len(identityKey) != bridge.SigningPublicKeySize || bridge.SigningKeyHash(identityKey) != target.IdentityKeySha256 {
		return nil, fault("an identity key other than the pinned one")
	}
	// the ClientKey is never the identity key's Ed25519 half (§5.5)
	if len(body.GetClientPublicKey()) != ed25519.PublicKeySize || bytes.Equal(body.GetClientPublicKey(), identityKey[:ed25519.PublicKeySize]) {
		return nil, fault("its client key")
	}
	if body.GetGeneration() < 1 || body.GetIssuedAtMs() <= 0 {
		return nil, fault("its generation or time")
	}
	clientSignedBytes := bridge.SignedBytes(bridgeBindingClientPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.GetBody())
	if !ed25519.Verify(body.GetClientPublicKey(), clientSignedBytes, signed.GetClientSignature()) {
		return nil, fault("the ClientKey's signature")
	}
	identitySignedBytes := bridge.SignedBytes(bridgeBindingIdentityPurpose, bridge.SignedType_SIGNED_SIDECAR_BINDING, signed.GetBody())
	if !bridge.VerifySigningMessage(identityKey, identitySignedBytes, signed.GetIdentitySignature()) {
		return nil, fault("the identity key's signature")
	}
	return ed25519.PublicKey(bytes.Clone(body.GetClientPublicKey())), nil
}
