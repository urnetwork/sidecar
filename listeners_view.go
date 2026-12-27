//go:build !ios_extension && !sidecar_http

// The viewer (DESIGN-COMPUTE §26.8's merge, ages and own view, §26.7's badge, §26.6's writers and admins rows; R-LSTN-1,
// R-LSTN-5, R-LSTN-6, D-LSTN-6, IC-21; LSTN-M13-11): every device's list merged with the config, each entry with its
// badge, for `ur listeners` (LSTN-M13-13), the sdk's Listeners() (LSTN-M13-14) and the apps' Account › Bridge
// (DESIGN-UI's BR1 to BR4).
//
//	open      while a view is open, the network's listeners repo's s/ prefix is leased (DESIGN §11.10), as the
//	          directory leases its cards, and each change calls every open view's callback, which lists again; the
//	          lease ends with the last view, and one the repo was not there for is taken at the next List. Opening a
//	          view also asks the person's other devices live, in the background (RefreshOwn, listeners_ask.go)
//	read      List reads every file under s/: each path's newest version and its push's signer; and for a device whose
//	          file the viewer took before and no longer finds, the removal that ended it and its signer
//	take      a file is taken only where its push's signer is the sidecar its path names, that sidecar stands in the
//	          config (admitted, not revoked or parked) and is not suspended, and the file parses for that path
//	          (ParseListenersFile): otherwise it is ignored and listeners_alarm raised, once a path, version and
//	          reason (§26.6's writers row). A removal another signed while the path's sidecar stands is an admin's
//	          delete of a live sidecar's file, ignored and alarmed alike, the view keeping the last file it took
//	          (§26.6's admins row); the path's own sidecar's removal, or an admin's of a removed sidecar's file,
//	          ends its list
//	join      each standing sidecar of the config is a device: its client name and private name, its member or tags and
//	          its overlay address, the config's, never a file's (§26.4); a device with no file taken lists nothing yet
//	group     this device first, then its person's other devices, then each member's, by member, then the tagged
//	          sidecars, each by client name; each list with its age, the file's updated against the viewer's clock
//	own       this device's entries come from its own discovery: its component's newest build, its own view and hides
//	          beside what its file lists or would list (Own), never its file; another device's own-view and hidden
//	          entries come only by the live ask (TakeLive, LSTN-M13-12), whose answer also stands for a list's
//	          freshness: a list older than OfflineAge with no live answer as young reads offline
//	seen      a list is written when it changes, so its age says nothing of whether its device is there: the device's
//	          own answer does. While a view is open, List asks each device whose list and last answer are past half of
//	          OfflineAge live, in the background (listeners_ask.go's seen row); ListSeen does it for a caller with no
//	          view, and waits SeenAskWait at most
//	badges    each entry's (listeners_badge.go), over the host's rules as this viewer compiles them for the host with its
//	          own subject's rows alone (BridgeCompileLocal.Sources), never a whole state a host, and the implicit
//	          listeners rule held to the network's acknowledgment as the host's own compile holds it
//	          (Sidecar.ListenersNetworkAck)
//	island    on a Community island (D-LSTN-14; §26.8's Community island row) the repo holds only this island's files,
//	          and List answers lists own: a device of another island, which the config does not hold, shows only while
//	          the viewer holds its live answer, never stored, and a device paired with this one shows by its answer
//	          too, since neither's rules are this island's to compile. Each such answer's asker_view gives the
//	          device's address, private name and badges, the host's word; the viewer adds its own conditions: offline
//	          for an answer older than OfflineAge or a host whose last ask went unanswered, not from here, and no
//	          address where the asker_view's address is no derivation of the host's id in the network's derived
//	          block, at the i it names (CheckCommunityBridgeClaim, CommunityBridgeAddress, the ledger's check of
//	          every cross-island claim), or where a sidecar of this island or a paired device holds it (§17.4's
//	          route row). Another island's device gets no name of this island's: its private name is the asker_view's,
//	          shown, never an entry's name. AskedRoutes answers the /32 each held answer gives another island's device
//	          for a D-ACL-28 dial, which ends with the answer: at the next ask, or when the last view closes, which
//	          drops every asker_view answer; the bridge compile's routing of it, and the device role's admission of
//	          the dial, are the bridge lane's (held)
//
// Descriptions are cleaned again on read (R-LSTN-8). Showing changes nothing (R-LSTN-6): no rule, hook or file is
// written here. Nothing a file holds reaches a log (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Raised where a viewer ignores a listeners file or its removal (the file's take row): SidecarId names the sidecar
// whose path it is, RepoId the network's listeners repo, Path the file and Outcome why (ListenersAlarmReason), so the
// daemon's events reply and the sdk's binding carry it as they carry every kind's outcome.
const SidecarEventListenersAlarm SidecarEventKind = "listeners_alarm"

// Why a viewer ignored a listeners file or its removal: listeners_alarm's Outcome.
type ListenersAlarmReason string

const (
	// a version whose push another sidecar signed than the one its path names
	ListenersAlarmSigner ListenersAlarmReason = "signer"
	// a version whose writer does not stand: not admitted, or revoked, parked or suspended
	ListenersAlarmWriter ListenersAlarmReason = "writer"
	// a removal of a standing sidecar's file by another: admins delete only a removed sidecar's
	ListenersAlarmDelete ListenersAlarmReason = "delete"
	// a file its readers refuse (ParseListenersFile), or one that did not read whole
	ListenersAlarmFile ListenersAlarmReason = "file"
)

// The directory of the device files, s/ without its slash, as a listing and a lease name it.
const listenersFileDirectory = "s"

// One path under s/ as the network's listeners repo holds it at a read.
type ListenersFileRead struct {
	// the sidecar its path names
	SidecarId Id
	// the newest version's content; nil for a removal
	Data []byte
	// the newest version's push's signer, a removal's included
	Signer Id
	// the newest version is a removal
	Removed bool
	// the path's version, which an alarm is raised once for
	Version uint64
	// a file past FileMaxByteCount, which no reader takes: Data nil, and the signer unknown
	Refused bool
	// a file that did not read now, for a reason that refuses nothing (a timeout, a refusal evs may lift): the device's
	// list stands as it was last taken
	Kept bool
}

// The network's listeners repo as a viewer reads it (the file's read row).
type ListenersViewFiles interface {
	// The repo's id and every path under s/, with, for each of known no longer listed, its removal where its newest
	// life ended in one. ErrListenersRepoNoState where the network holds no listeners repo yet, which reads as no file.
	Read(ctx context.Context, known []Id) (Id, []*ListenersFileRead, error)
	// Leases s/ (the file's open row), calling changed after each change, never on the subscriber's goroutine; the
	// function ends the lease. ErrListenersRepoNoState where there is no repo to lease yet.
	Lease(changed func()) (func(), error)
}

// One device of the network as the viewer's config reads it (the file's join row).
type ListenersViewDevice struct {
	SidecarId  Id
	ClientName string
	// <client>.<net>.<root>, empty where the network's name zone or the client's name is not known here
	PrivateName string
	// an untagged admission's member; zero for a tagged sidecar
	MemberId Id
	TagIds   []Id
	// a tagged sidecar's sponsor, whose devices the live ask gives its own view (listeners_ask.go): an agents'
	// enclave's, the member its incarnation's admission names; zero for an untagged one, or once its sponsor is removed
	SponsorId Id
	// an agents' enclave's incarnation (capability bit 3, §11.4), which its sponsor's devices ask with their own
	// (RefreshOwn) for its container's sockets (LSTN-M14-01)
	Enclave   bool
	Ephemeral bool
	Suspended bool
	// the device's overlay address as the config gives it; invalid where it holds none
	Address netip.Addr
	// the device's rules as this viewer compiled them for it, this viewer's subject alone; nil where none compiled
	State *bridge.BridgeState
	// a device this island admits paired, capability bit 5 (DESIGN §8's D-ACL-29): its rules are its own island's, so
	// it shows by its live answer's asker_view (the file's island row), never by State
	Paired bool
	// The paired admission's identity across an unpair and re-pair of the same sidecar.
	pairAdmission string
	// Unpairing has taken effect locally, ahead of its config update.
	pairRefused bool
}

// What one merge reads of the config, once.
type ListenersViewConfig struct {
	// this viewer's member, zero for a tagged sidecar
	ViewerMemberId Id
	// the network's name zone, <net>.<root>; empty where it is not known here
	Zone string
	// every standing sidecar, this viewer included
	Devices []*ListenersViewDevice
	// nil judges nothing beyond the rows
	Policy ListenersBadgePolicy
	// the network's id, which an asker_view's address is checked against (the file's island row); zero where not known
	NetworkId Id
	// on Community, this device's store holds only its own island's files (the file's island row); false on Pro and
	// Team and with a network store
	Island bool
}

// The network's config as a viewer reads it.
type ListenersViewNetwork interface {
	// The config as it stands for viewerId; an error lists nothing.
	Config(ctx context.Context, viewerId Id) (*ListenersViewConfig, error)
}

// This device's own list, from its own discovery (the file's own row).
type ListenersOwnList struct {
	// the list as the device would publish it before the gate: the entries its person confirms and hides among
	File *protocol.ListenersFile
	// its own view, hidden entries among them, own_view set on each
	Own []*protocol.ListenersEntry
	// the gate's reason to withhold its file, unspecified where it publishes
	Withheld protocol.ListenersWithheld
}

// Which group a device shows in (the file's group row).
type ListenersDeviceGroup string

const (
	ListenersGroupThisDevice ListenersDeviceGroup = "this_device"
	ListenersGroupOwn        ListenersDeviceGroup = "own"
	ListenersGroupMember     ListenersDeviceGroup = "member"
	ListenersGroupTagged     ListenersDeviceGroup = "tagged"
)

// One entry as a view shows it: `ip:port (description)`, the private name beside it, and the badge.
type ListenersEntryView struct {
	// the entry as its list holds it, its description cleaned again; own_view set on an own-view entry
	Entry *protocol.ListenersEntry
	// where a client reaches it: <overlay>:<port>, a sock entry's sock:<net>:<name>, a tls entry's name and port at
	// the edge, an own-view entry's own bind and port; empty where its host's address is not known
	Endpoint string
	// the private name's form, <client>.<net>.<root>:<port>; empty where none
	Named string
	Badge ListenersBadge
}

// One device as a view shows it.
type ListenersDeviceView struct {
	SidecarId   Id
	ClientName  string
	PrivateName string
	MemberId    Id
	TagIds      []Id
	Group       ListenersDeviceGroup
	// admitted but suspended: its files are ignored, so it lists nothing and waits for nothing
	Suspended bool
	// the config's overlay address; invalid where the device holds none
	Address netip.Addr
	// its list's time and age at the view's time: the file's updated, a live answer's, or this device's now; zero
	// where it has written no list yet
	Updated time.Time
	Age     time.Duration
	// This list is a live answer from another island, aged from the answer.
	AskedLive bool
	// a list was taken for the device, or it is this device listing its own
	Listed    bool
	Withheld  protocol.ListenersWithheld
	Truncated bool
	// the device's own badge, where its list carries none of its entries' own: offline, or waiting naming the act it
	// waits for (unspecified for a device that has written no list yet); empty otherwise
	Badge   ListenersBadge
	Entries []*ListenersEntryView
}

// The network's lists (the file's comment).
type ListenersView struct {
	At time.Time
	// the network holds a listeners repo; false before its filer files one and until this device holds its first key,
	// when no other device's list is read
	RepoStands bool
	// the repo holds only this island's files, and other islands' devices show by their live answers (the file's
	// island row): List's lists own
	Island  bool
	Devices []*ListenersDeviceView
}

// A D-ACL-28 dial's route the viewer holds (§17.4's route row; the file's island row): another island's device's /32
// from its held answer's asker_view, checked as a derivation of its sidecar_id at the i it names, which no sidecar of
// this island or paired device holds.
type ListenersAskedRoute struct {
	SidecarId  Id
	Address    netip.Addr
	Derivation int
	// when the answer was taken, by the viewer's clock
	At time.Time
}

// What NewListenersViewer takes.
type ListenersViewerArgs struct {
	// this device's sidecar id, false before it has one
	ViewerId func() (Id, bool)
	// nil is DefaultListenersSettings
	Settings *ListenersSettings
	// nil reads real time
	Clock Clock
	// nil is the default logger
	Log Logger
	// required
	Network ListenersViewNetwork
	// required
	Files ListenersViewFiles
	// The hook's own evaluation, read at each List: the bound host's (ListenersHost.Reach). Nil, or nil answered,
	// evaluates nothing, so no entry reads reachable.
	Reach func() ListenersReachFunction
	// Whether this device can send into the overlay now, read at each List: the bound host's. Nil reads it cannot.
	Overlay func() bool
	// This device's own list (the file's own row). Nil, or an error, shows this device's file as any other's.
	Own func(ctx context.Context) (*ListenersOwnList, error)
	// Raises listeners_alarm; nil drops it.
	Emit SidecarEventFunction
	// Asks a host live (listeners_ask.go): the Sidecar's LISTENERS on the control class. Nil asks no one, so Refresh
	// answers ErrListenersAskUnavailable and a view opens without asking.
	Ask ListenersAsker
	// Dumps this device's own tables at once, for a Refresh of this device: its component's DumpNow. Nil dumps nothing.
	DumpOwn func(ctx context.Context) error
}

// A file the viewer took, and the version it was taken at.
type listenersTaken struct {
	file    *protocol.ListenersFile
	version uint64
}

// A live ask's answer (TakeLive): the host's list as it would publish it, and its own view, at the viewer's time.
type listenersLive struct {
	file *protocol.ListenersFile
	own  []*protocol.ListenersEntry
	at   time.Time
	// the version of the host's stored file this viewer had taken as the ask began, zero for none
	storedVersion uint64
	// the host's word to a viewer outside its store (the file's island row), cleaned; nil from a host of this store
	askerView *protocol.ListenersAskerView
	// A paired answer only belongs to this admission. An unpaired answer never serves a paired device.
	paired        bool
	pairAdmission string
	networkId     Id
	fromPeers     bool
	// the host's last ask went unanswered: it shows offline, with no entry and no route, until it answers
	unanswered bool
}

// Whether the answer's list is newer than taken's. A file's time is written to the minute, so of two of one minute the
// answer is the newer only where taken was already in the store as the ask began: one that came later may hold what the
// host has hidden or changed since.
func (self *listenersLive) newerThan(taken *listenersTaken) bool {
	liveAt, takenAt := self.file.GetUpdated(), taken.file.GetUpdated()
	return takenAt < liveAt || takenAt == liveAt && taken.version <= self.storedVersion
}

// Whose alarm and why: the viewer keeps the version it last alarmed for each, so it holds one a sidecar and reason
// however many versions a writer makes.
type listenersAlarmKey struct {
	sidecarId Id
	reason    ListenersAlarmReason
}

// The viewer (the file's comment).
type ListenersViewer struct {
	args     *ListenersViewerArgs
	settings *ListenersSettings
	clock    Clock
	log      Logger
	// one List at a time, held across its reads, so a slower read never takes over what a newer one took; nothing a
	// List calls calls back into the viewer. It holds one value while a List or a live ask's read runs, so an ask can
	// stop waiting for it
	listing chan struct{}

	stateLock sync.Mutex
	// the open views' callbacks, and the lease while one is open
	views   map[uint64]func()
	viewSeq uint64
	release func()
	// Advances when the last view closes, invalidating leases and outstanding cross-island asks.
	leaseGen uint64
	// closed with its component: no view opens and no lease is taken after
	closed bool
	// the last file taken a device, which an ignored version or delete leaves standing
	taken map[Id]*listenersTaken
	live  map[Id]*listenersLive
	// The latest request still entitled to replace each answer. An older completion has no effect.
	pending map[Id]*listenersAskTarget
	// the version each alarm was last raised for
	alarmed map[listenersAlarmKey]uint64
	// Whether a background refresh runs for the generation it started in.
	askingOwn    bool
	askingOwnGen uint64
	// when each device was last asked whether it is there (takeUnseen)
	seenAskedAt map[Id]time.Time
	// on a Community island, the peers RefreshOwn also asks (SetIslandPeers); nil asks none
	islandPeers func(ctx context.Context) ([]Id, error)

	// the background asks' context, which the close ends, and the asks it waits for
	asksCtx    context.Context
	cancelAsks context.CancelFunc
	asks       sync.WaitGroup
}

// A viewer over args, with no view open.
func NewListenersViewer(args *ListenersViewerArgs) (*ListenersViewer, error) {
	if args == nil || args.ViewerId == nil || args.Network == nil || args.Files == nil {
		return nil, fmt.Errorf("%w: a listeners viewer needs its id, the network and the repo", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultListenersSettings()
	}
	if err := settings.validate(); err != nil {
		return nil, err
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	asksCtx, cancelAsks := context.WithCancel(context.Background())
	return &ListenersViewer{
		args:        args,
		settings:    settings,
		clock:       clock,
		log:         loggerOrDefault(args.Log),
		views:       map[uint64]func(){},
		listing:     make(chan struct{}, 1),
		taken:       map[Id]*listenersTaken{},
		live:        map[Id]*listenersLive{},
		pending:     map[Id]*listenersAskTarget{},
		alarmed:     map[listenersAlarmKey]uint64{},
		seenAskedAt: map[Id]time.Time{},
		asksCtx:     asksCtx,
		cancelAsks:  cancelAsks,
	}, nil
}

// Opens a view (the file's open row): changed is called after each change of a device's file, and after each live
// answer taken, off every lock, so the caller lists again. Opening asks the person's other devices live in the
// background (RefreshOwn), where an asker is wired. The returned function closes the view; the lease ends with the
// last. A lease the repo was not there for, or that failed, is taken again at the next List while a view is open.
func (self *ListenersViewer) Open(changed func()) (func(), error) {
	if changed == nil {
		return nil, fmt.Errorf("%w: a view without a callback", errInvalidSettings)
	}
	viewId, err := func() (uint64, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return 0, fmt.Errorf("%w: %s: %w", ErrComputeComponentUnavailable, listenersComponentName, ErrSidecarClosed)
		}
		self.viewSeq += 1
		self.views[self.viewSeq] = changed
		return self.viewSeq, nil
	}()
	if err != nil {
		return nil, err
	}
	if err := self.lease(); err != nil && !errors.Is(err, ErrListenersRepoNoState) {
		self.log.Warningf("[listeners] the view's lease was not taken; it is tried again at the next list")
	}
	self.refreshOwnInBackground()
	var closeOnce sync.Once
	return func() {
		closeOnce.Do(func() {
			release := func() func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				delete(self.views, viewId)
				if 0 < len(self.views) {
					return nil
				}
				// the section closed: every answer from outside this store ends, and the routes it gave with it
				for hostId, live := range self.live {
					if live.askerView != nil || live.unanswered {
						delete(self.live, hostId)
					}
				}
				clear(self.pending)
				release := self.release
				self.release = nil
				self.leaseGen += 1
				return release
			}()
			if release != nil {
				release()
			}
		})
	}, nil
}

// Ends every open view's lease and its background asks, and refuses later views: its component's close. No background
// ask starts once closed is set, so the wait sees every one that did.
func (self *ListenersViewer) close() {
	release := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		self.views = map[uint64]func(){}
		clear(self.live)
		clear(self.pending)
		release := self.release
		self.release = nil
		self.leaseGen += 1
		return release
	}()
	if release != nil {
		release()
	}
	self.cancelAsks()
	self.asks.Wait()
}

// Takes the lease where a view is open and none is held.
func (self *ListenersViewer) lease() error {
	gen, wanted := func() (uint64, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.leaseGen, !self.closed && 0 < len(self.views) && self.release == nil
	}()
	if !wanted {
		return nil
	}
	release, err := self.args.Files.Lease(self.changed)
	if err != nil {
		return err
	}
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.leaseGen != gen || len(self.views) == 0 || self.release != nil {
			return false
		}
		self.release = release
		return true
	}()
	if !kept {
		// the views closed, or another lease was taken, meanwhile
		release()
	}
	return nil
}

// Calls every open view's callback, off every lock.
func (self *ListenersViewer) changed() {
	callbacks := func() []func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		callbacks := []func(){}
		for _, callback := range self.views {
			callbacks = append(callbacks, callback)
		}
		return callbacks
	}()
	for _, callback := range callbacks {
		callback()
	}
}

// Takes a live ask's answer from host (LSTN-M13-12, §26.8's live ask): its list as it would publish it, which stands as
// the host's newest at the viewer's time, and its own view, which only the host's person's devices and a tagged host's
// sponsor are given; and from a host outside this viewer's store its asker_view, cleaned (the file's island row). The
// answer came on the pair's control-class contract, or the restricted session, from the host itself, so it needs no
// signer's check; a file that does not parse for the host is refused.
func (self *ListenersViewer) TakeLive(hostId Id, result *protocol.ListenersResult) error {
	generation := self.viewGeneration()
	target := &listenersAskTarget{hostId: hostId, outside: result.GetAskerView() != nil}
	// A caller supplying an answer alone cannot establish that the viewer requested a paired own view.
	target.ownView = !target.outside
	live, err := self.readAnswer(target, result)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.closed && generation == self.leaseGen && self.pending[hostId] == nil {
		live.storedVersion = self.storedVersionWithLock(hostId)
		self.live[hostId] = live
	}
	return nil
}

// Captures the lifetime in which a view starts an ask.
func (self *ListenersViewer) viewGeneration() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.leaseGen
}

// Parses an answer in its requested scope. A missing or unexpected outside view cannot change that scope.
func (self *ListenersViewer) readAnswer(target *listenersAskTarget, result *protocol.ListenersResult) (*listenersLive, error) {
	if (result.GetAskerView() != nil) != target.outside {
		return nil, errListenersAskPeer
	}
	file, err := ParseListenersFile(result.GetFile(), target.hostId, self.settings)
	if err != nil {
		return nil, err
	}
	own := []*protocol.ListenersEntry{}
	for _, entry := range result.GetOwnViewEntries() {
		if !target.ownView || entry.GetOwnView() == protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED {
			continue
		}
		cleaned := proto.Clone(entry).(*protocol.ListenersEntry)
		if cleaned.Desc = ListenersCleanDescription(cleaned.GetDesc(), self.settings.DescriptionMaxCharCount); cleaned.Desc == "" {
			cleaned.DescBy = protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_UNSPECIFIED
		}
		if !listenersOwnEntryValid(cleaned, self.settings) {
			// nothing but a file's checks reads an entry, and an own view is in none
			continue
		}
		own = append(own, cleaned)
	}
	var askerView *protocol.ListenersAskerView
	if view := result.GetAskerView(); view != nil {
		askerView = listenersCleanAskerView(view, len(file.GetEntries()), self.settings)
	}
	return &listenersLive{
		file: file, own: own, at: self.clock.Now(), askerView: askerView,
		paired: target.paired, pairAdmission: target.pairAdmission, networkId: target.networkId, fromPeers: target.fromPeers,
	}, nil
}

// An asker_view as the viewer keeps it (the file's island row): its private name only where it reads as a name, within
// FieldMaxByteCount, lowercase; its address and derivation as given, checked at each use; and a badge each of the
// file's entryCount entries at most, the rest dropped. Never shown as anything but the host's word.
func listenersCleanAskerView(view *protocol.ListenersAskerView, entryCount int, settings *ListenersSettings) *protocol.ListenersAskerView {
	cleaned := &protocol.ListenersAskerView{
		OverlayAddress: view.GetOverlayAddress(),
		DerivationI:    view.GetDerivationI(),
		Badges:         []*protocol.ListenersAskerBadge{},
	}
	if name := strings.ToLower(view.GetPrivateName()); listenersPrivateNameValid(name, settings.FieldMaxByteCount) {
		cleaned.PrivateName = name
	}
	for i, badge := range view.GetBadges() {
		if entryCount <= i {
			break
		}
		cleaned.Badges = append(cleaned.Badges, proto.Clone(badge).(*protocol.ListenersAskerBadge))
	}
	return cleaned
}

// Whether name reads as a private name, <client>.<net>.<root>: dot-separated labels of [a-z0-9-], none empty or past 63
// bytes, at most maxByteCount bytes in all.
func listenersPrivateNameValid(name string, maxByteCount int) bool {
	if name == "" || maxByteCount < len(name) {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || 63 < len(label) || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, c := range []byte(label) {
			if !(('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// Only display a held answer in the scope that requested it. In particular, withdrawing a pairing
// cannot turn the old paired answer into an unpaired route or expose its own view to a later admission.
func (self *listenersLive) matches(config *ListenersViewConfig, device *ListenersViewDevice) bool {
	if self.networkId != (Id{}) && self.networkId != config.NetworkId {
		return false
	}
	if self.askerView == nil && !self.unanswered {
		return device != nil && !device.Paired
	}
	if !config.Island {
		return false
	}
	if !self.paired {
		return device == nil
	}
	return device != nil && device.Paired && !device.Suspended && !device.pairRefused && device.pairAdmission == self.pairAdmission
}

// On a Community island, the peers RefreshOwn and opening a view also ask (the file's island row; listeners_ask.go's
// viewer row): api's online clients of the network by sidecar id, which only the apps' network credential lists. Nil
// asks none. Each the config holds, this device among them, is asked as before or not at all.
func (self *ListenersViewer) SetIslandPeers(peers func(ctx context.Context) ([]Id, error)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.islandPeers = peers
}

// The island peers' source, nil for none.
func (self *ListenersViewer) islandPeersSource() func(ctx context.Context) ([]Id, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.islandPeers
}

// The hosts whose held asker_view names name as their private name, case aside, in id order.
func (self *ListenersViewer) askedNamed(name string, config *ListenersViewConfig) []Id {
	devices := map[Id]*ListenersViewDevice{}
	for _, device := range config.Devices {
		devices[device.SidecarId] = device
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	found := []Id{}
	for hostId, live := range self.live {
		if live.matches(config, devices[hostId]) && live.askerView.GetPrivateName() != "" &&
			strings.EqualFold(live.askerView.GetPrivateName(), name) {
			found = append(found, hostId)
		}
	}
	slices.SortFunc(found, func(a Id, b Id) int { return a.Cmp(b) })
	return found
}

// Raises listeners_alarm once for a path, version and reason: again only for another version than the last alarmed.
func (self *ListenersViewer) alarm(repoId Id, sidecarId Id, version uint64, reason ListenersAlarmReason) {
	key := listenersAlarmKey{sidecarId: sidecarId, reason: reason}
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if alarmed, ok := self.alarmed[key]; ok && alarmed == version {
			return false
		}
		self.alarmed[key] = version
		return true
	}()
	if !first {
		return
	}
	self.log.Warningf("[listeners] a device's list was ignored: %s", reason)
	if self.args.Emit != nil {
		alarmRepoId, alarmSidecarId := repoId, sidecarId
		self.args.Emit(SidecarEvent{Kind: SidecarEventListenersAlarm, SidecarId: &alarmSidecarId, RepoId: &alarmRepoId,
			Path: ListenersFilePath(sidecarId), Outcome: string(reason)})
	}
}

// Reads the network's files and takes what the read found; false with no listeners repo, or before this device's first
// key of it. The caller holds the viewer's listing.
func (self *ListenersViewer) readFilesWhileListing(ctx context.Context, devices map[Id]*ListenersViewDevice) (bool, error) {
	known := func() []Id {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		known := []Id{}
		for sidecarId := range self.taken {
			known = append(known, sidecarId)
		}
		slices.SortFunc(known, func(a Id, b Id) int { return bytes.Compare(a[:], b[:]) })
		return known
	}()
	repoId, reads, err := self.args.Files.Read(ctx, known)
	repoStands := true
	switch {
	case errors.Is(err, ErrListenersRepoNoState):
		repoStands, reads = false, nil
	case errors.Is(err, ErrListenersRepoNoKey) && len(known) == 0:
		// the log names the repo before its filer has formed its key and given this device it: no file yet either
		self.log.Infof("[listeners] this device holds no key of the listeners repo yet")
		repoStands, reads = false, nil
	case err != nil:
		return false, err
	}
	self.take(repoId, reads, devices)
	return repoStands, nil
}

// Takes the lists the network's store holds before a live ask of a host in it, for at most AskStoredReadTimeout. With
// the store out of reach those taken before stand, and the ask goes on.
func (self *ListenersViewer) readBeforeAsk(ctx context.Context, config *ListenersViewConfig, asked ...*listenersAskTarget) {
	if !slices.ContainsFunc(asked, func(target *listenersAskTarget) bool { return !target.outside }) {
		return
	}
	devices := map[Id]*ListenersViewDevice{}
	for _, device := range config.Devices {
		devices[device.SidecarId] = device
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.AskStoredReadTimeout)
	defer cancel()
	select {
	case self.listing <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() { <-self.listing }()
	self.readFilesWhileListing(ctx, devices)
}

// The version of hostId's file this viewer last took, zero for none. The caller holds stateLock.
func (self *ListenersViewer) storedVersionWithLock(hostId Id) uint64 {
	if taken := self.taken[hostId]; taken != nil {
		return taken.version
	}
	return 0
}

// The network's lists now (the file's comment): the config, every file, the takes, the join, the groups and the badges.
// One at a time.
func (self *ListenersViewer) List(ctx context.Context) (*ListenersView, error) {
	view, config, err := self.list(ctx)
	if err != nil {
		return nil, err
	}
	self.askUnseenInBackground(view, config)
	return view, nil
}

// List's work, with the config it was read under.
func (self *ListenersViewer) list(ctx context.Context) (*ListenersView, *ListenersViewConfig, error) {
	viewerId, ok := self.args.ViewerId()
	if !ok {
		return nil, nil, ErrSidecarNoIdentity
	}
	// behind the listings before it, no longer than the caller waits
	select {
	case self.listing <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	defer func() { <-self.listing }()
	if err := self.lease(); err != nil && !errors.Is(err, ErrListenersRepoNoState) {
		self.log.Warningf("[listeners] the view's lease was not taken; it is tried again at the next list")
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.ViewReadTimeout)
	defer cancel()
	config, err := self.args.Network.Config(ctx, viewerId)
	if err != nil {
		return nil, nil, err
	}
	devices := map[Id]*ListenersViewDevice{}
	for _, device := range config.Devices {
		devices[device.SidecarId] = device
	}
	repoStands, err := self.readFilesWhileListing(ctx, devices)
	if err != nil {
		return nil, nil, err
	}

	var own *ListenersOwnList
	if self.args.Own != nil {
		if held, err := self.args.Own(ctx); err == nil {
			own = held
		}
	}
	var reach ListenersReachFunction
	if self.args.Reach != nil {
		reach = self.args.Reach()
	}
	overlay := self.args.Overlay != nil && self.args.Overlay()
	now := self.clock.Now()
	taken, live := func() (map[Id]*listenersTaken, map[Id]*listenersLive) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		taken := map[Id]*listenersTaken{}
		for sidecarId, held := range self.taken {
			taken[sidecarId] = held
		}
		live := map[Id]*listenersLive{}
		for sidecarId, held := range self.live {
			if held.matches(config, devices[sidecarId]) {
				live[sidecarId] = held
			}
		}
		return taken, live
	}()
	view := &ListenersView{At: now, RepoStands: repoStands, Island: config.Island, Devices: []*ListenersDeviceView{}}
	asked := listenersAskedAddresses(config, live, viewerId)
	for _, device := range config.Devices {
		if device.pairRefused {
			continue
		}
		deviceView := &ListenersDeviceView{
			SidecarId:   device.SidecarId,
			ClientName:  device.ClientName,
			PrivateName: device.PrivateName,
			MemberId:    device.MemberId,
			TagIds:      slices.Clone(device.TagIds),
			Group:       listenersGroupOf(device, viewerId, config.ViewerMemberId),
			Suspended:   device.Suspended,
			Address:     device.Address,
			Entries:     []*ListenersEntryView{},
		}
		held := live[device.SidecarId]
		switch {
		case device.SidecarId == viewerId && own != nil:
			self.ownDeviceView(deviceView, own, config.Zone, now)
		case device.Paired:
			// a paired device's rules and file are its own island's: it shows by its answer alone, each badge the
			// asker_view's, its address the asker_view's as checked, and its name this island's where the config
			// gives one, else the asker_view's, which names no entry
			deviceView.Address = asked[device.SidecarId].address
			named := deviceView.PrivateName != ""
			if !named && held != nil {
				deviceView.PrivateName = held.askerView.GetPrivateName()
			}
			if device.Suspended {
				break
			}
			if held == nil {
				deviceView.Badge = ListenersBadge{Kind: ListenersBadgeWaiting}
				break
			}
			self.askedDeviceView(deviceView, held, overlay, config.Zone, named, now)
		default:
			self.deviceView(deviceView, device, taken[device.SidecarId], held, viewerId, config, reach, overlay, now)
		}
		view.Devices = append(view.Devices, deviceView)
	}
	if config.Island {
		// another island's devices, each while the viewer holds its answer
		inConfig := map[Id]bool{viewerId: true}
		for _, device := range config.Devices {
			inConfig[device.SidecarId] = true
		}
		for hostId, held := range live {
			if inConfig[hostId] || (held.askerView == nil && !held.unanswered) {
				continue
			}
			deviceView := &ListenersDeviceView{
				SidecarId:   hostId,
				PrivateName: held.askerView.GetPrivateName(),
				Group:       ListenersGroupMember,
				Address:     asked[hostId].address,
				Entries:     []*ListenersEntryView{},
			}
			self.askedDeviceView(deviceView, held, overlay, config.Zone, false, now)
			view.Devices = append(view.Devices, deviceView)
		}
	}
	listenersSortDevices(view.Devices)
	return view, config, nil
}

// The routes the viewer's held answers give D-ACL-28 dials (the file's island row): each other island's device whose
// held and answered asker_view's address checks as its derivation and is held by no sidecar of this island, paired
// device or other island's device, in id order. None off an island; a paired device is routed by its pairing's reach
// answer (bridge_community_paired.go), never here. The bridge compile's routing of them is the bridge lane's (held).
func (self *ListenersViewer) AskedRoutes(ctx context.Context) ([]*ListenersAskedRoute, error) {
	viewerId, ok := self.args.ViewerId()
	if !ok {
		return nil, ErrSidecarNoIdentity
	}
	config, err := self.args.Network.Config(ctx, viewerId)
	if err != nil {
		return nil, err
	}
	routes := []*ListenersAskedRoute{}
	if !config.Island {
		return routes, nil
	}
	live := func() map[Id]*listenersLive {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		live := map[Id]*listenersLive{}
		for sidecarId, held := range self.live {
			live[sidecarId] = held
		}
		return live
	}()
	inConfig := map[Id]bool{}
	for _, device := range config.Devices {
		inConfig[device.SidecarId] = true
	}
	for hostId, address := range listenersAskedAddresses(config, live, viewerId) {
		if inConfig[hostId] || !address.address.IsValid() {
			continue
		}
		routes = append(routes, &ListenersAskedRoute{SidecarId: hostId, Address: address.address, Derivation: address.derivation, At: live[hostId].at})
	}
	slices.SortFunc(routes, func(a *ListenersAskedRoute, b *ListenersAskedRoute) int { return a.SidecarId.Cmp(b.SidecarId) })
	return routes, nil
}

// A held answer's checked address and the derivation it is.
type listenersAskedAddress struct {
	address    netip.Addr
	derivation int
}

// The address each held asker_view answer gives its host (the file's island row): on an island, for a paired device
// of the config or another island's device, the answer's address where it is the host's derivation at the i it names
// in the network's derived block (bridgePairedAddress, the ledger's check of a cross-island claim) and no other
// sidecar of this island, paired device or other island's device holds it; none for an unanswered host. A host the
// map leaves out, or holds invalid, shows no address.
func listenersAskedAddresses(config *ListenersViewConfig, live map[Id]*listenersLive, viewerId Id) map[Id]listenersAskedAddress {
	devices := map[Id]*ListenersViewDevice{}
	for _, device := range config.Devices {
		devices[device.SidecarId] = device
	}
	checked := map[Id]listenersAskedAddress{}
	if config.NetworkId == (Id{}) {
		return checked
	}
	for hostId, held := range live {
		if held.askerView == nil || held.unanswered || hostId == viewerId || !held.matches(config, devices[hostId]) {
			continue
		}
		device := devices[hostId]
		if (device != nil && !device.Paired) || (device == nil && !config.Island) {
			continue
		}
		view := held.askerView
		if CommunityBridgeDerivationCount <= view.GetDerivationI() {
			continue
		}
		peer := &BridgePairedPeer{SidecarId: hostId, Address: view.GetOverlayAddress(), Derivation: int(view.GetDerivationI())}
		ipv4, err := bridgePairedAddress(config.NetworkId, peer)
		if err != nil {
			continue
		}
		address := bridgePairedAddr(ipv4)
		if device != nil && device.Paired && device.Address.IsValid() && address != device.Address {
			// The pairing now routes a different derivation than this older listeners answer.
			continue
		}
		checked[hostId] = listenersAskedAddress{address: address, derivation: peer.Derivation}
	}
	// who holds each address: this island's sidecars by the config, and each answer's host by its checked address
	holders := map[netip.Addr]int{}
	for _, device := range config.Devices {
		// A paired address also present in its own listeners answer is one holder.
		if device.Address.IsValid() && checked[device.SidecarId].address != device.Address {
			holders[device.Address] += 1
		}
	}
	for _, address := range checked {
		holders[address.address] += 1
	}
	for hostId, address := range checked {
		if holders[address.address] != 1 {
			checked[hostId] = listenersAskedAddress{}
		}
	}
	return checked
}

// A device's view from its held answer's asker_view (the file's island row): its list as the answer gave it, aged from
// the answer, each entry's badge the host's word under this viewer's own conditions, and the own view where the host
// gave one; offline with no entry for a host whose last ask went unanswered. named keeps each entry's private name's
// form, which only a device this island names answers.
func (self *ListenersViewer) askedDeviceView(deviceView *ListenersDeviceView, held *listenersLive, overlay bool, zone string, named bool, now time.Time) {
	if held.unanswered {
		deviceView.Badge = ListenersBadge{Kind: ListenersBadgeOffline}
		return
	}
	file := held.file
	deviceView.Listed = true
	deviceView.AskedLive = true
	deviceView.Updated = held.at
	deviceView.Age = max(now.Sub(held.at), 0)
	deviceView.Withheld = file.GetWithheld()
	deviceView.Truncated = file.GetTruncated()
	offline := self.settings.OfflineAge < deviceView.Age
	switch deviceView.Withheld {
	case protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE, protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE,
		protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK:
		deviceView.Badge = ListenersBadge{Kind: ListenersBadgeWaiting, Waiting: deviceView.Withheld}
	}
	if offline {
		deviceView.Badge = ListenersBadge{Kind: ListenersBadgeOffline}
	}
	badges := held.askerView.GetBadges()
	for i, entry := range file.GetEntries() {
		entryView := self.entryView(entry, deviceView, zone)
		if !named {
			entryView.Named = ""
		}
		var badge *protocol.ListenersAskerBadge
		if i < len(badges) {
			badge = badges[i]
		}
		entryView.Badge = listenersAskerBadgeOf(entryView.Entry, badge, deviceView.Address, offline, overlay)
		deviceView.Entries = append(deviceView.Entries, entryView)
	}
	for _, entry := range held.own {
		entryView := self.entryView(entry, deviceView, zone)
		entryView.Badge = ListenersOwnBadgeOf(entryView.Entry)
		deviceView.Entries = append(deviceView.Entries, entryView)
	}
}

// An entry's badge from its host's word (the file's island row; §26.7's badge): this viewer's own conditions first,
// the answer offline, no address for an overlay entry where the viewer routes none, and not from here; then the host's
// badge, which the viewer cannot evaluate, the host's store's policy being one it does not hold. A badge the host did
// not give, or that does not read, is blocked unevaluated.
func listenersAskerBadgeOf(entry *protocol.ListenersEntry, badge *protocol.ListenersAskerBadge, address netip.Addr, offline bool, overlay bool) ListenersBadge {
	kind := entry.GetKind()
	overlayKind := kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET || kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP ||
		kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD || kind == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SSH
	switch {
	case offline:
		return ListenersBadge{Kind: ListenersBadgeOffline}
	case overlayKind && !address.IsValid():
		return ListenersBadge{Kind: ListenersBadgeNoAddress}
	case overlayKind && !overlay:
		return ListenersBadge{Kind: ListenersBadgeNotFromHere}
	}
	unevaluated := ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixUnevaluated}
	switch badge.GetKind() {
	case protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_REACHABLE:
		admits, ok := listenersAskerAdmitsOf[badge.GetAdmits()]
		if !ok {
			return unevaluated
		}
		reachable := ListenersBadge{Kind: ListenersBadgeReachable, Admits: admits}
		if grantId := badge.GetGrantId(); admits == ListenersAdmitsRule && slices.Contains(listenersAskerGrantIdByteCounts, len(grantId)) {
			reachable.GrantId = bytes.Clone(grantId)
		}
		return reachable
	case protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_BLOCKED:
		fix, ok := listenersAskerFixOf[badge.GetFix()]
		if !ok {
			return unevaluated
		}
		return ListenersBadge{Kind: ListenersBadgeBlocked, Fix: fix}
	case protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_SHARED_PORT:
		return ListenersBadge{Kind: ListenersBadgeSharedPort}
	case protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_NO_ADDRESS:
		return ListenersBadge{Kind: ListenersBadgeNoAddress}
	}
	return unevaluated
}

// The lengths a reachable badge's grant id takes, any other dropped: a policy rule's 16 B or a requested grant's 32, as
// the bridge's rows hold them (bridge.proto's route_rule_ids row). Format values.
var listenersAskerGrantIdByteCounts = []int{aclAtomByteCount, 32}

// What admits a reachable entry, by the host's word.
var listenersAskerAdmitsOf = map[protocol.ListenersAskerAdmits]ListenersAdmits{
	protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_NO_POLICY:      ListenersAdmitsNoPolicy,
	protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_LISTENERS_RULE: ListenersAdmitsListenersRule,
	protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_RULE:           ListenersAdmitsRule,
	protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_AUDIENCE:       ListenersAdmitsAudience,
	protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_SOCKET_RULE:    ListenersAdmitsSocketRule,
}

// A blocked entry's fix, by the host's word.
var listenersAskerFixOf = map[protocol.ListenersAskerFix]ListenersBlockedFix{
	protocol.ListenersAskerFix_LISTENERS_ASKER_FIX_NO_LISTENERS_RULE: ListenersFixNoListenersRule,
	protocol.ListenersAskerFix_LISTENERS_ASKER_FIX_NARROWED:          ListenersFixNarrowed,
	protocol.ListenersAskerFix_LISTENERS_ASKER_FIX_NETWORK_ACK:       ListenersFixNetworkAck,
	protocol.ListenersAskerFix_LISTENERS_ASKER_FIX_UNEVALUATED:       ListenersFixUnevaluated,
}

// Takes what a read found (the file's take row), under no lock but its own.
func (self *ListenersViewer) take(repoId Id, reads []*ListenersFileRead, devices map[Id]*ListenersViewDevice) {
	seen := map[Id]bool{}
	for _, read := range reads {
		seen[read.SidecarId] = true
		device := devices[read.SidecarId]
		standing := device != nil && !device.Suspended
		if read.Kept {
			continue
		}
		if read.Refused {
			self.alarm(repoId, read.SidecarId, read.Version, ListenersAlarmFile)
			continue
		}
		if read.Removed {
			if read.Signer != read.SidecarId && standing {
				self.alarm(repoId, read.SidecarId, read.Version, ListenersAlarmDelete)
				continue
			}
			self.forget(read.SidecarId)
			continue
		}
		switch {
		case read.Signer != read.SidecarId:
			self.alarm(repoId, read.SidecarId, read.Version, ListenersAlarmSigner)
			continue
		case !standing:
			// a writer that no longer stands lists nothing, whatever it wrote before
			self.alarm(repoId, read.SidecarId, read.Version, ListenersAlarmWriter)
			self.forget(read.SidecarId)
			continue
		}
		file, err := ParseListenersFile(read.Data, read.SidecarId, self.settings)
		if err != nil {
			self.alarm(repoId, read.SidecarId, read.Version, ListenersAlarmFile)
			continue
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.taken[read.SidecarId] = &listenersTaken{file: file, version: read.Version}
		}()
	}
	// a file gone with no removal read, its repo's or its life's, leaves no list
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for sidecarId := range self.taken {
			if !seen[sidecarId] {
				delete(self.taken, sidecarId)
			}
		}
	}()
}

// Forgets a device's list.
func (self *ListenersViewer) forget(sidecarId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.taken, sidecarId)
}

// This device's view, from its own list (the file's own row): every entry its list holds, listed or hidden or in its
// own view, with this device's own badges, at the view's time.
func (self *ListenersViewer) ownDeviceView(deviceView *ListenersDeviceView, own *ListenersOwnList, zone string, now time.Time) {
	deviceView.Listed, deviceView.Updated = true, now
	deviceView.Withheld = own.Withheld
	deviceView.Truncated = own.File.GetTruncated()
	for _, entry := range own.File.GetEntries() {
		entryView := self.entryView(entry, deviceView, zone)
		entryView.Badge = ListenersOwnBadgeOf(entryView.Entry)
		deviceView.Entries = append(deviceView.Entries, entryView)
	}
	for _, entry := range own.Own {
		entryView := self.entryView(entry, deviceView, zone)
		entryView.Badge = ListenersOwnBadgeOf(entryView.Entry)
		deviceView.Entries = append(deviceView.Entries, entryView)
	}
}

// Another device's view, from the list taken for it or its live answer, with its age and each entry's badge.
func (self *ListenersViewer) deviceView(deviceView *ListenersDeviceView, device *ListenersViewDevice, taken *listenersTaken, live *listenersLive,
	viewerId Id, config *ListenersViewConfig, reach ListenersReachFunction, overlay bool, now time.Time) {
	var file *protocol.ListenersFile
	var own []*protocol.ListenersEntry
	var liveAt time.Time
	if taken != nil {
		file = taken.file
	}
	if live != nil {
		liveAt = live.at
		if taken == nil || live.newerThan(taken) {
			file = live.file
		}
		own = live.own
	}
	if device.Suspended {
		// a suspended writer's files are ignored (take), and a live answer from it stands for nothing either
		return
	}
	if file == nil {
		deviceView.Badge = ListenersBadge{Kind: ListenersBadgeWaiting}
		return
	}
	deviceView.Listed = true
	deviceView.Updated = time.UnixMilli(file.GetUpdated())
	deviceView.Age = max(now.Sub(deviceView.Updated), 0)
	deviceView.Withheld = file.GetWithheld()
	deviceView.Truncated = file.GetTruncated()
	offline := self.settings.OfflineAge < deviceView.Age && (liveAt.IsZero() || self.settings.OfflineAge < now.Sub(liveAt))
	switch deviceView.Withheld {
	case protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE, protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE,
		protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK_ACK:
		deviceView.Badge = ListenersBadge{Kind: ListenersBadgeWaiting, Waiting: deviceView.Withheld}
	}
	if offline {
		deviceView.Badge = ListenersBadge{Kind: ListenersBadgeOffline}
	}
	listed := ListenersListedSetOf(file, nil)
	for _, entry := range file.GetEntries() {
		entryView := self.entryView(entry, deviceView, config.Zone)
		entryView.Badge = ListenersBadgeOf(&ListenersBadgeQuestion{
			Entry:   entryView.Entry,
			HostId:  device.SidecarId,
			Address: device.Address,
			Offline: offline,
			Overlay: overlay,
			State:   device.State,
			Listed:  listed,
			Viewer:  viewerId,
			Now:     now,
			Reach:   reach,
			Policy:  config.Policy,
		})
		deviceView.Entries = append(deviceView.Entries, entryView)
	}
	for _, entry := range own {
		entryView := self.entryView(entry, deviceView, config.Zone)
		entryView.Badge = ListenersOwnBadgeOf(entryView.Entry)
		deviceView.Entries = append(deviceView.Entries, entryView)
	}
}

// An entry's view: its description cleaned again, its endpoint and private name's form (the badge is the caller's).
func (self *ListenersViewer) entryView(entry *protocol.ListenersEntry, deviceView *ListenersDeviceView, zone string) *ListenersEntryView {
	cleaned := proto.Clone(entry).(*protocol.ListenersEntry)
	cleaned.Desc = ListenersCleanDescription(cleaned.GetDesc(), self.settings.DescriptionMaxCharCount)
	entryView := &ListenersEntryView{Entry: cleaned}
	port := strconv.FormatUint(uint64(cleaned.GetPort()), 10)
	switch {
	case cleaned.GetOwnView() != protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED:
		if bind, err := netip.ParseAddr(cleaned.GetBind()); err == nil && 0 < cleaned.GetPort() && cleaned.GetPort() <= 0xffff {
			entryView.Endpoint = netip.AddrPortFrom(bind, uint16(cleaned.GetPort())).String()
		}
	case cleaned.GetKind() == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCK:
		if label, _, found := strings.Cut(zone, "."); found && label != "" {
			entryView.Endpoint = "sock:" + label + ":" + cleaned.GetName()
		} else {
			entryView.Endpoint = "sock:" + cleaned.GetName()
		}
	case cleaned.GetKind() == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS:
		switch name := cleaned.GetName(); {
		case zone == "":
		case name == "@":
			entryView.Endpoint = zone + ":" + port
		default:
			entryView.Endpoint = name + "." + zone + ":" + port
		}
	case cleaned.GetKind() == protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD && cleaned.GetBind() == "":
		// a forward that binds narrower than every interface is reached on its host alone (§26.4's forward row)
	default:
		if deviceView.Address.IsValid() && 0 < cleaned.GetPort() && cleaned.GetPort() <= 0xffff {
			entryView.Endpoint = netip.AddrPortFrom(deviceView.Address, uint16(cleaned.GetPort())).String()
		}
		if deviceView.PrivateName != "" {
			entryView.Named = deviceView.PrivateName + ":" + port
		}
	}
	return entryView
}

// The group a device shows in (the file's group row).
func listenersGroupOf(device *ListenersViewDevice, viewerId Id, viewerMemberId Id) ListenersDeviceGroup {
	switch {
	case device.SidecarId == viewerId:
		return ListenersGroupThisDevice
	case 0 < len(device.TagIds) || device.MemberId == (Id{}):
		return ListenersGroupTagged
	case viewerMemberId != (Id{}) && device.MemberId == viewerMemberId:
		return ListenersGroupOwn
	}
	return ListenersGroupMember
}

// The groups' order (the file's group row).
var listenersGroupOrder = map[ListenersDeviceGroup]int{
	ListenersGroupThisDevice: 0,
	ListenersGroupOwn:        1,
	ListenersGroupMember:     2,
	ListenersGroupTagged:     3,
}

// Sorts devices into the file's group order: by group, a member's by member, then by client name and id.
func listenersSortDevices(devices []*ListenersDeviceView) {
	slices.SortStableFunc(devices, func(a *ListenersDeviceView, b *ListenersDeviceView) int {
		if order := listenersGroupOrder[a.Group] - listenersGroupOrder[b.Group]; order != 0 {
			return order
		}
		if a.Group == ListenersGroupMember {
			if order := bytes.Compare(a.MemberId[:], b.MemberId[:]); order != 0 {
				return order
			}
		}
		return cmp.Or(strings.Compare(a.ClientName, b.ClientName), bytes.Compare(a.SidecarId[:], b.SidecarId[:]))
	})
}

// ListenersViewNetwork over a Sidecar's standing config: its follower's state and head, the head's client names and
// each standing sidecar's state as this viewer compiles it, its own subject's rows alone (BridgeCompileLocal.Sources).
type listenersSidecarViewNetwork struct {
	sidecar *Sidecar
}

// See ListenersViewNetwork.
func (self *listenersSidecarViewNetwork) Config(ctx context.Context, viewerId Id) (*ListenersViewConfig, error) {
	follower := self.sidecar.ConfigFollower()
	if follower == nil {
		return nil, ErrListenersNoState
	}
	client := follower.Client()
	if client == nil {
		return nil, ErrListenersNoState
	}
	state := client.State()
	if state == nil || state.Base() == nil {
		return nil, ErrListenersNoState
	}
	source := &ListenersViewSource{
		State:     state,
		AclLocal:  follower.AclLocal(),
		RepoKeyAt: follower.RepoKeyAt,
		// the implicit listeners rule admits under the network's acknowledgment alone, which each host's compile holds it
		// to as the host's own does
		NetworkAck: self.sidecar.ListenersNetworkAck(ctx),
		Zone:       listenersSidecarZone(self.sidecar),
		Island:     self.sidecar.listenersIsland(),
	}
	if heads := follower.Heads(); heads != nil {
		base := state.Base()
		head, err := heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
		if err != nil {
			return nil, err
		}
		source.Head = head
	}
	config, err := ListenersViewConfigOf(source, viewerId)
	if err != nil {
		return nil, err
	}
	for _, device := range config.Devices {
		if device.Paired && self.sidecar.IslandPairingPeerRefused(device.SidecarId) {
			// A local refusal precedes the config tombstone. Neither the name nor the old live answer stands.
			device.pairRefused = true
		}
	}
	if config.Island {
		if component := self.sidecar.bridgeComponent(); component != nil {
			listenersPairAddresses(config, component.PairedReachAnswers())
		}
	}
	return config, nil
}

// A verified reach answer reserves its address even if the paired device did not answer LISTENERS.
// Its file, name and badges still come only from a live LISTENERS answer.
func listenersPairAddresses(config *ListenersViewConfig, peers []*BridgePairedPeer) {
	paired := map[Id]*ListenersViewDevice{}
	for _, device := range config.Devices {
		if device.Paired && !device.Suspended && !device.pairRefused {
			paired[device.SidecarId] = device
		}
	}
	for _, peer := range peers {
		if peer == nil {
			continue
		}
		if device := paired[peer.SidecarId]; device != nil {
			if ipv4, err := bridgePairedAddress(config.NetworkId, peer); err == nil {
				device.Address = bridgePairedAddr(ipv4)
			}
		}
	}
}

// What a viewer's config is read from (ListenersViewConfigOf): a Sidecar's standing follower, as
// listenersSidecarViewNetwork reads it, or a test world's network.
type ListenersViewSource struct {
	// the newest verified state, its base standing
	State *ConfigState
	// the head the state's base names; nil compiles no host and names no client
	Head *ConfigHead
	// the document's local policy as this device compiled it, nil with none or before it compiles (AclFollower)
	AclLocal *AclLocalPolicy
	// the config's generation keys, nil for one not held
	RepoKeyAt func(generation uint64) *EvsRepoKey
	// the network's acknowledgment of listeners:publish (Sidecar.ListenersNetworkAck), nil where none stands
	NetworkAck *BridgeListenersNetworkAck
	// the network's name zone, <net>.<root>; empty where it is not known here
	Zone string
	// on Community, this device's store holds only its own island's files (ListenersViewConfig.Island)
	Island bool
}

// The config as it stands for viewerId at source: each standing sidecar of the state with its names, its member or
// tags and the state it enforces as this viewer compiles it, its own subject's rows alone (BridgeCompileLocal.Sources)
// and the implicit listeners rule held to source's acknowledgment as the host's own compile holds it; and the policy the
// badges read beside the rows. ErrListenersNoState with no state, or one whose policy does not read.
func ListenersViewConfigOf(source *ListenersViewSource, viewerId Id) (*ListenersViewConfig, error) {
	state := source.State
	if state == nil || state.Base() == nil {
		return nil, ErrListenersNoState
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrListenersNoState, err)
	}
	networkAck := source.NetworkAck
	config := &ListenersViewConfig{
		Zone:      source.Zone,
		Devices:   []*ListenersViewDevice{},
		Policy:    &listenersAclBadgePolicy{acl: acl, state: state, viewer: viewerId, networkAck: networkAck},
		NetworkId: state.NetworkId(),
		Island:    source.Island,
	}
	if row := state.SidecarRow(viewerId); row != nil && len(row.GetTagIds()) == 0 {
		config.ViewerMemberId, _ = IdFromBytes(row.GetMemberId())
	}
	var view BridgeConfigView
	var labels map[Id]string
	if head := source.Head; head != nil {
		if view, err = NewBridgeConfigView(state, head, source.AclLocal, source.RepoKeyAt, nil); err != nil {
			return nil, err
		}
		labels = listenersHeadLabels(state, head)
	}
	for _, sidecarId := range state.SidecarIds() {
		row, standing := state.standingSidecar(sidecarId, state.TimeMs())
		if !standing {
			continue
		}
		if sidecarId != viewerId && acl.IsGoAppSidecar(sidecarId) {
			// a running Go app is a line under the device it runs on, and no device of the person's
			continue
		}
		device := &ListenersViewDevice{
			SidecarId:  sidecarId,
			ClientName: labels[sidecarId],
			Ephemeral:  row.GetEphemeral(),
			Suspended:  state.Suspended(sidecarId),
			// Community's bit 5 (D-ACL-29) on an island, which no Pro or Team admission carries; with a network
			// store the device's file and rules are read as any device's
			Paired: source.Island && acl.Paired(sidecarId),
		}
		if device.Paired {
			device.pairAdmission = string(row.GetAdmissionSha256())
		}
		if device.ClientName != "" && config.Zone != "" {
			device.PrivateName = device.ClientName + "." + config.Zone
		}
		for _, tagIdBytes := range row.GetTagIds() {
			if tagId, err := IdFromBytes(tagIdBytes); err == nil {
				device.TagIds = append(device.TagIds, tagId)
			}
		}
		if len(device.TagIds) == 0 {
			device.MemberId, _ = IdFromBytes(row.GetMemberId())
		} else {
			device.SponsorId, _ = state.Sponsor(sidecarId)
		}
		if sponsorId, ok := listenersRowEnclaveSponsor(row); ok && len(device.TagIds) != 0 {
			device.Enclave = true
			// the member stands, as the host's own judgment asks (listenersEnclaveSponsor)
			if device.SponsorId == (Id{}) && state.Member(sponsorId) != nil {
				device.SponsorId = sponsorId
			}
		}
		if view != nil && !device.Paired {
			device.State, device.Address = listenersCompileHost(view, sidecarId, viewerId, networkAck)
		}
		config.Devices = append(config.Devices, device)
	}
	return config, nil
}

// Each sidecar's client name as head's names table gives it, none where the table does not read.
func listenersHeadLabels(state *ConfigState, head *ConfigHead) map[Id]string {
	table, err := head.Names()
	if err != nil {
		return map[Id]string{}
	}
	rows := []*bridge.SidecarRow{}
	for _, sidecarId := range state.SidecarIds() {
		rows = append(rows, state.SidecarRow(sidecarId))
	}
	labels, _ := ConfigNames(table, rows, nil)
	if labels == nil {
		return map[Id]string{}
	}
	return labels
}

// The state the host hostId enforces as this viewer compiles it at the view's pin, its subject's rows alone, the
// implicit listeners rule held to the network's acknowledgment as the host's compile holds it, and the host's overlay
// address in the current block; nil and invalid where the compile refuses.
func listenersCompileHost(view BridgeConfigView, hostId Id, viewerId Id, networkAck *BridgeListenersNetworkAck) (*bridge.BridgeState, netip.Addr) {
	local := &BridgeCompileLocal{SidecarId: hostId, Sources: []Id{viewerId}, ListenersNetworkAck: networkAck}
	compiled, err := CompileBridgeState(view, local, nil)
	if err != nil || compiled == nil || compiled.State == nil {
		return nil, netip.Addr{}
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(compiled.State.GetRules(), rules); err != nil {
		return nil, netip.Addr{}
	}
	address := netip.Addr{}
	if addresses := rules.GetAddresses(); 0 < len(addresses) {
		address = bridgePairedAddr(addresses[0])
	}
	return compiled.State, address
}

// The network's name zone, <net>.<root>, as this Sidecar's bridge component answers names under it: empty where it
// runs none, or answers none.
func listenersSidecarZone(sidecar *Sidecar) string {
	component := sidecar.bridgeComponent()
	if component == nil {
		return ""
	}
	zones := component.heldNameZones().Zones
	if len(zones) == 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(zones[0], "."))
}

// ListenersViewFiles over a Sidecar's evs client and standing config: the network's listeners repo as the state names
// it, its s/ directory listed and each file read at its head, each removal from its newest life's history.
type listenersSidecarViewFiles struct {
	sidecar  *Sidecar
	settings *ListenersSettings
}

// The network's listeners repo, ErrListenersRepoNoState where it holds none, or only a deleted one.
func (self *listenersSidecarViewFiles) repo() (*EvsRepo, Id, error) {
	client := self.sidecar.EvsClient()
	state, _, ok := listenersSidecarState(self.sidecar)
	if client == nil || !ok {
		return nil, Id{}, ErrListenersRepoNoState
	}
	row := state.ListenersRepo()
	if row == nil {
		return nil, Id{}, ErrListenersRepoNoState
	}
	if deletion := row.GetDeletion(); deletion != nil && deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() == 0 {
		return nil, Id{}, fmt.Errorf("%w: the network's listeners repo is deleted", ErrListenersRepoNoState)
	}
	repoId, err := IdFromBytes(row.GetRepoId())
	if err != nil {
		return nil, Id{}, fmt.Errorf("%w: %w", ErrListenersRepoNoState, err)
	}
	return client.Repo(repoId), repoId, nil
}

// See ListenersViewFiles. A path that is no sidecar's id, or no file, is no device's list; a file past
// FileMaxByteCount reads Refused, and one that does not read now Kept.
func (self *listenersSidecarViewFiles) Read(ctx context.Context, known []Id) (Id, []*ListenersFileRead, error) {
	repo, repoId, err := self.repo()
	if err != nil {
		return Id{}, nil, err
	}
	reads, err := readListenersSlots(ctx, repo, self.settings, known)
	if err != nil {
		return Id{}, nil, listenersRepoKeyError(repo.client.args.Gkm, repoId, err)
	}
	return repoId, reads, nil
}

// A read's error, ErrListenersRepoNoKey beside it where it lacked a key and the key client holds none of the repo. A device
// that holds one and lacks a newer one has lists it cannot read, which is not the same as none.
func listenersRepoKeyError(gkm GkmClient, repoId Id, err error) error {
	keys, ok := gkm.(gkmRepoKeyHolder)
	if !ok || !errors.Is(err, ErrGkmKeyMissing) {
		return err
	}
	if held, _ := keys.RepoKeyHeld(repoId); held {
		return err
	}
	return fmt.Errorf("%w: %w", ErrListenersRepoNoKey, err)
}

// Every device's file in repo, and the removal of each of known's that has none. The listing only names the files: a
// file's content and signer are its named slot's, verified.
func readListenersSlots(ctx context.Context, repo *EvsRepo, settings *ListenersSettings, known []Id) ([]*ListenersFileRead, error) {
	listing, err := repo.listenersSlotList(ctx, &EvsReadArgs{Path: listenersFileDirectory})
	switch {
	case errors.Is(err, ErrEvsPathAbsent):
		listing = &EvsListing{}
	case err != nil:
		return nil, err
	}
	reads := []*ListenersFileRead{}
	listed := map[Id]bool{}
	for _, entry := range listing.Entries {
		if entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE {
			continue
		}
		sidecarId, err := ParseId(string(entry.Name))
		if err != nil || sidecarId.String() != string(entry.Name) {
			continue
		}
		listed[sidecarId] = true
		content := &listenersCappedBuffer{max: settings.FileMaxByteCount}
		info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: ListenersFilePath(sidecarId), MaxByteCount: int64(settings.FileMaxByteCount)}, content)
		switch {
		case errors.Is(err, ErrEvsPathAbsent):
			continue
		case content.refused, errors.Is(err, ErrEvsReadTooLarge):
			reads = append(reads, &ListenersFileRead{SidecarId: sidecarId, Refused: true})
			continue
		case err != nil:
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			// a file that does not read now stands as it stood: its last list taken, if any, is kept
			reads = append(reads, &ListenersFileRead{SidecarId: sidecarId, Kept: true})
			continue
		}
		reads = append(reads, &ListenersFileRead{SidecarId: sidecarId, Data: content.Bytes(), Signer: info.SignerSidecarId, Version: info.Version})
	}
	for _, sidecarId := range known {
		if _, ok := listed[sidecarId]; ok {
			continue
		}
		history, err := repo.listenersSlotHistory(ctx, &EvsReadArgs{Path: ListenersFilePath(sidecarId), NewestLife: true})
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			reads = append(reads, &ListenersFileRead{SidecarId: sidecarId, Kept: true})
			continue
		}
		if len(history.Versions) == 0 || !history.Versions[0].Removed {
			continue
		}
		newest := history.Versions[0]
		reads = append(reads, &ListenersFileRead{SidecarId: sidecarId, Signer: newest.SignerSidecarId, Removed: true, Version: newest.Version})
	}
	return reads, nil
}

// See ListenersViewFiles.
func (self *listenersSidecarViewFiles) Lease(changed func()) (func(), error) {
	repo, _, err := self.repo()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), self.settings.ViewLeaseWait)
	defer cancel()
	subscription, err := repo.Subscribe(ctx, &EvsSubscribeArgs{
		Paths: []string{listenersFileDirectory},
		Changes: func(change *EvsRepoChange) {
			// on the subscriber's goroutine, which must not block
			go changed()
		},
	})
	if err != nil {
		return nil, err
	}
	var releaseOnce sync.Once
	return func() { releaseOnce.Do(subscription.Close) }, nil
}

// A writer that keeps at most max bytes and refuses one past them, so a file past FileMaxByteCount is never held whole.
type listenersCappedBuffer struct {
	bytes.Buffer
	max int
	// a write past max was refused
	refused bool
}

// See io.Writer.
func (self *listenersCappedBuffer) Write(data []byte) (int, error) {
	if self.max < self.Len()+len(data) {
		self.refused = true
		return 0, fmt.Errorf("%w: past %d bytes", ErrListenersFileInvalid, self.max)
	}
	return self.Buffer.Write(data)
}
