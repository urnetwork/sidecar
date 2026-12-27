//go:build !sidecar_http && !ios_extension

// The page's side of the storage that another program has (storage_program.go): the keeper for each of its Sidecars, and
// what a store asks of them. A store whose program ended is closed for the Sidecar, which opens it again.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The program that has the stores, as this one reaches it. One is enough for every Sidecar here. Safe for concurrent use.
type StorageProgramPage struct {
	side  *storageProgramSide
	clock Clock
	log   Logger

	hosts   storageProgramHeld[*storageProgramHeldStore]
	follows storageProgramHeld[*ConfigLogFollowArgs]
	folders storageProgramHeld[*storageProgramFolder]
	mounts  storageProgramHeld[http.Handler]
}

// dial opens a stream to the other program, starting that where it doesn't run. A nil clock is the real one, and a nil
// log connect's default, which the other program's lines go to.
func NewStorageProgramPage(dial StorageProgramDial, clock Clock, log Logger) *StorageProgramPage {
	self := &StorageProgramPage{side: newStorageProgramSide(dial), clock: clockOrReal(clock), log: loggerOrDefault(log)}
	self.side.serveOther = http.HandlerFunc(self.serveOther)
	addStorageProgramFolderCalls(self.side, &self.folders)
	self.addHostCalls()
	return self
}

// Serves a stream that the other program opened.
func (self *StorageProgramPage) ServeConn(conn net.Conn) {
	self.side.serveConn(conn)
}

// What keeps the stores of the person whose disk the other program knows as place.
func (self *StorageProgramPage) Keeper(place string) StorageKeeper {
	return &storageProgramKeeper{page: self, place: place}
}

// The folders' files, and the requests to the Sidecar's own routes on a store.
func (self *StorageProgramPage) serveOther(w http.ResponseWriter, request *http.Request) {
	if request.URL.Path == storageProgramFolderPath {
		serveStorageProgramFolder(&self.folders, w, request)
		return
	}
	mounted, ok := strings.CutPrefix(request.URL.Path, storageProgramMountPath)
	idStr, _, _ := strings.Cut(mounted, "/")
	id, err := ParseId(idStr)
	if !ok || err != nil {
		http.NotFound(w, request)
		return
	}
	handler, err := self.mounts.get(id)
	peer := &StoragePeer{}
	if err != nil || json.Unmarshal([]byte(request.Header.Get(storageProgramPeerHeader)), peer) != nil {
		http.Error(w, "storage closed", http.StatusServiceUnavailable)
		return
	}
	request = request.WithContext(WithStoragePeer(request.Context(), peer))
	request.Header.Del(storageProgramPeerHeader)
	http.StripPrefix(storageProgramMountPath+idStr, handler).ServeHTTP(w, request)
}

// What a store asks of its Sidecar.
type storageProgramAsk struct {
	StoreId   Id           `json:"store_id"`
	SidecarId Id           `json:"sidecar_id,omitzero"`
	Version   uint64       `json:"version,omitempty"`
	Peer      *StoragePeer `json:"peer,omitempty"`
	// the peer's joinAt, which its JSON leaves out
	JoinAt        *bridge.AuthPin    `json:"join_at,omitempty"`
	Items         []*SidecarHintItem `json:"items,omitempty"`
	GenesisSha256 []byte             `json:"genesis_sha256,omitempty"`
	ConfigRepoId  Id                 `json:"config_repo_id,omitzero"`
	RepoIds       []Id               `json:"repo_ids,omitempty"`
}

// A line of the other program's log.
type storageProgramLogLine struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// Adds the calls that the storage's program makes to its host.
func (self *StorageProgramPage) addHostCalls() {
	ask := func(answer func(ctx context.Context, store *storageProgramHeldStore, args *storageProgramAsk) (any, error)) storageProgramCall {
		return storageProgramCallOf(func(ctx context.Context, args *storageProgramAsk, tell *storageProgramTell) (any, error) {
			store, err := self.hosts.get(args.StoreId)
			if err != nil {
				return nil, err
			}
			return answer(ctx, store, args)
		})
	}
	self.side.calls["verify_paired_join"] = ask(func(ctx context.Context, store *storageProgramHeldStore, args *storageProgramAsk) (any, error) {
		if args.Peer == nil {
			return false, nil
		}
		args.Peer.joinAt = args.JoinAt
		return store.host.VerifyPairedJoin(ctx, args.Peer), nil
	})
	self.side.calls["hosted_log"] = ask(func(ctx context.Context, store *storageProgramHeldStore, args *storageProgramAsk) (any, error) {
		return store.host.HostedLog(ctx, args.GenesisSha256)
	})
	self.side.calls["hosted_repos"] = ask(func(ctx context.Context, store *storageProgramHeldStore, args *storageProgramAsk) (any, error) {
		hosted, err := store.host.HostedRepos(ctx, args.ConfigRepoId, args.RepoIds)
		return slices.DeleteFunc(slices.Clone(args.RepoIds), func(repoId Id) bool { return !hosted[repoId] }), err
	})
	self.side.calls["clients_gone"] = ask(func(ctx context.Context, store *storageProgramHeldStore, args *storageProgramAsk) (any, error) {
		return store.host.ClientsGone(ctx, args.SidecarId)
	})
	self.side.calls["send_wakes"] = ask(func(ctx context.Context, store *storageProgramHeldStore, args *storageProgramAsk) (any, error) {
		return store.host.SendWakes(ctx, args.Items)
	})
	self.side.calls["alone_ended"] = ask(func(ctx context.Context, store *storageProgramHeldStore, args *storageProgramAsk) (any, error) {
		store.host.AloneEnded()
		return nil, nil
	})
	self.side.calls["hint_needed"] = ask(func(ctx context.Context, store *storageProgramHeldStore, args *storageProgramAsk) (any, error) {
		return store.hintNeeded(args.SidecarId, args.Version), nil
	})
	self.side.calls["hosted_wake"] = ask(func(ctx context.Context, store *storageProgramHeldStore, args *storageProgramAsk) (any, error) {
		store.WakeHosted()
		return nil, nil
	})
	self.side.calls["read_projection"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramFollow, tell *storageProgramTell) (any, error) {
		follow, err := self.follows.get(args.Id)
		if err != nil {
			return nil, err
		}
		return follow.Source.ReadConfigProjection(ctx, args.After)
	})
	self.side.calls["read_config_pushes"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramFollow, tell *storageProgramTell) (any, error) {
		follow, err := self.follows.get(args.Id)
		if err != nil {
			return nil, err
		}
		base := &bridge.ProjectionHeader{}
		if err := proto.Unmarshal(args.Base, base); err != nil {
			return nil, err
		}
		return follow.ConfigPushes(ctx, args.After, base)
	})
	self.side.calls["log"] = storageProgramCallOf(func(ctx context.Context, args *[]*storageProgramLogLine, tell *storageProgramTell) (any, error) {
		for _, line := range *args {
			switch line.Level {
			case "warning":
				self.log.Warningf("%s", line.Text)
			case "error":
				self.log.Errorf("%s", line.Text)
			default:
				self.log.Infof("%s", line.Text)
			}
		}
		return nil, nil
	})
}

// Whose stores the other program works on.
type storageProgramKeeper struct {
	page  *StorageProgramPage
	place string
}

// What the store's side opens a store with.
type storageProgramStoreArgs struct {
	Id        Id     `json:"id"`
	Place     string `json:"place"`
	NetworkId Id     `json:"network_id"`
	PlaceId   Id     `json:"place_id"`
	// See StorageHeldArgs.GenesisSha256.
	GenesisSha256 []byte                  `json:"genesis_sha256,omitempty"`
	Settings      *SidecarStorageSettings `json:"settings"`
	AppHost       bool                    `json:"app_host"`
	Network       bool                    `json:"network"`
	ReadOnly      bool                    `json:"read_only"`
	Host          *storageProgramHostNow  `json:"host"`
}

// What a store reads of its Sidecar with no wait, sent again whenever it may have changed.
type storageProgramHostNow struct {
	StoreId     Id           `json:"store_id"`
	HolderId    Id           `json:"holder_id"`
	Limits      *QuotaLimits `json:"limits"`
	LimitsKnown bool         `json:"limits_known"`
}

// What the program is told of its host as it stands now.
func newStorageProgramHostNow(storeId Id, host StorageHeldHost) *storageProgramHostNow {
	now := &storageProgramHostNow{StoreId: storeId, HolderId: host.HolderId()}
	now.Limits, now.LimitsKnown = host.StorageLimits()
	return now
}

// See StorageKeeper. The support log is this program's: of the store's events it hears that it did not open.
func (self *storageProgramKeeper) OpenHeld(ctx context.Context, args *StorageHeldArgs) (StorageHeld, error) {
	settings := *args.Settings
	store := &storageProgramHeldStore{
		page: self.page, id: NewId(), networkId: args.NetworkId, settings: &settings, host: args.Host, hostedWoken: make(chan struct{}, 1),
		format2: StorageFormat2{On: settings.Format2, Purge: settings.Format2Purge, Drop: settings.Format2Drop}.normalized(),
	}
	// the store asks its host as it opens
	self.page.hosts.set(store.id, store)
	hold, err := self.page.side.hold(ctx, "open", &storageProgramStoreArgs{
		Id: store.id, Place: self.place, NetworkId: args.NetworkId, PlaceId: args.PlaceId, GenesisSha256: args.GenesisSha256, Settings: args.Settings,
		AppHost: args.AppHost, Network: args.Network, ReadOnly: args.ReadOnly, Host: newStorageProgramHostNow(store.id, args.Host),
	}, &store.directory, nil)
	if err != nil {
		self.page.hosts.remove(store.id)
		SupportLogOrNone(args.SupportLog).Event(SupportLogCodeStorageOpenFailed)
		return nil, err
	}
	store.hold = hold
	context.AfterFunc(hold.ctx, store.ended)
	return store, nil
}

// What the store's side needs to name a disk or an export's use on it.
type storageProgramDiskArgs struct {
	// the disk's or the store's
	Id        Id                   `json:"id"`
	Place     string               `json:"place,omitempty"`
	Directory string               `json:"directory,omitempty"`
	NetworkId Id                   `json:"network_id,omitzero"`
	OfferId   Id                   `json:"offer_id,omitzero"`
	Alone     *StorageRecoverAlone `json:"alone,omitempty"`
	Origin    SidecarActOrigin     `json:"origin,omitempty"`
	ByteCount int64                `json:"byte_count,omitempty"`
}

// See StorageKeeper.
func (self *storageProgramKeeper) OpenAloneDisk(ctx context.Context, directory string) (StorageAloneDisk, error) {
	disk := &storageProgramDisk{page: self.page, id: NewId()}
	hold, err := self.page.side.hold(ctx, "open_disk", &storageProgramDiskArgs{Id: disk.id, Place: self.place, Directory: directory}, &json.RawMessage{}, nil)
	if err != nil {
		return nil, err
	}
	disk.hold = hold
	return disk, nil
}

// What the store's side checks an export with.
type storageProgramCheckArgs struct {
	Id                  Id                       `json:"id"`
	Folder              *storageProgramFolderRef `json:"folder"`
	NetworkId           Id                       `json:"network_id"`
	Genesis             []byte                   `json:"genesis,omitempty"`
	AnchorGenesisSha256 []byte                   `json:"anchor_genesis_sha256,omitempty"`
}

// See StorageKeeper. The folder is the offer's until that closes.
func (self *storageProgramKeeper) CheckExport(ctx context.Context, folder StorageFolder, check *StorageExportCheck) (StorageAloneOffer, error) {
	offer := &storageProgramOffer{page: self.page, id: NewId(), folder: self.page.holdFolder(folder, nil)}
	args := &storageProgramCheckArgs{
		Id: offer.id, Folder: offer.folder, NetworkId: check.NetworkId, AnchorGenesisSha256: check.AnchorGenesisSha256,
	}
	var err error
	if check.Genesis != nil {
		if args.Genesis, err = proto.Marshal(check.Genesis); err != nil {
			self.page.folders.remove(offer.folder.Id)
			return nil, err
		}
	}
	offer.hold, err = self.page.side.hold(ctx, "check", args, &offer.export, storageProgramProgress(check.Progress))
	if err != nil {
		self.page.folders.remove(offer.folder.Id)
		return nil, err
	}
	return offer, nil
}

// See StorageKeeper.
func (self *storageProgramKeeper) AloneRoom(ctx context.Context, directory string, offer StorageAloneOffer, writtenByteCount int64) (*StorageRestoreAloneRoom, error) {
	checked, err := storageProgramOfferOf(offer)
	if err != nil {
		return nil, err
	}
	room := &StorageRestoreAloneRoom{}
	return room, self.page.side.call(ctx, "room", &storageProgramDiskArgs{
		Place: self.place, Directory: directory, OfferId: checked.id, ByteCount: writtenByteCount,
	}, room, nil)
}

// folder under a name for the store's side, until folders.remove.
func (self *StorageProgramPage) holdFolder(folder StorageFolder, sign func(body []byte) ([]byte, error)) *storageProgramFolderRef {
	ref := &storageProgramFolderRef{Id: NewId()}
	_, ref.Removes = folder.(StorageFolderRemover)
	self.folders.set(ref.Id, &storageProgramFolder{folder: folder, sign: sign})
	return ref
}

// Tells progress each line that is one, nil for nobody.
func storageProgramProgress[P any](progress func(value P)) func(data json.RawMessage) {
	if progress == nil {
		return nil
	}
	return func(data json.RawMessage) {
		var value P
		if json.Unmarshal(data, &value) == nil {
			progress(value)
		}
	}
}

// An export that the other program checked.
type storageProgramOffer struct {
	page   *StorageProgramPage
	id     Id
	hold   *storageProgramHold
	folder *storageProgramFolderRef
	export *StorageAloneExport

	stateLock sync.Mutex
	progress  func(progress StorageImportProgress)
}

var _ StorageAloneOffer = (*storageProgramOffer)(nil)

// The offer as the storage's program made it, an error for any other.
func storageProgramOfferOf(offer StorageAloneOffer) (*storageProgramOffer, error) {
	checked, ok := offer.(*storageProgramOffer)
	if !ok || checked == nil {
		return nil, ErrStorageExportInvalid
	}
	return checked, nil
}

// See StorageAloneOffer.
func (self *storageProgramOffer) Export() *StorageAloneExport {
	return self.export
}

// See StorageAloneOffer.
func (self *storageProgramOffer) CheckAlone(alone *StorageRecoverAlone) error {
	return self.page.side.call(self.hold.ctx, "check_alone", &storageProgramDiskArgs{OfferId: self.id, Alone: alone}, nil, nil)
}

// See StorageAloneOffer.
func (self *storageProgramOffer) SetProgress(progress func(progress StorageImportProgress)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.progress = progress
}

// See StorageAloneOffer.
func (self *storageProgramOffer) Close() {
	self.hold.release()
	self.page.folders.remove(self.folder.Id)
}

// A closed store's disk in the other program.
type storageProgramDisk struct {
	page *StorageProgramPage
	id   Id
	hold *storageProgramHold
}

var _ StorageAloneDisk = (*storageProgramDisk)(nil)

// See StorageAloneDisk.
func (self *storageProgramDisk) Restore(ctx context.Context, offer StorageAloneOffer, alone *StorageRecoverAlone, origin SidecarActOrigin) error {
	checked, err := storageProgramOfferOf(offer)
	if err != nil {
		return err
	}
	checked.stateLock.Lock()
	progress := checked.progress
	checked.stateLock.Unlock()
	return self.page.side.call(ctx, "restore", &storageProgramDiskArgs{Id: self.id, OfferId: checked.id, Alone: alone, Origin: origin},
		nil, storageProgramProgress(progress))
}

// See StorageAloneDisk.
func (self *storageProgramDisk) TakeOver(ctx context.Context, networkId Id, alone *StorageRecoverAlone) error {
	return self.page.side.call(ctx, "take_over", &storageProgramDiskArgs{Id: self.id, NetworkId: networkId, Alone: alone}, nil, nil)
}

// See StorageAloneDisk.
func (self *storageProgramDisk) Unfinished(ctx context.Context, networkId Id) (*StorageRestoreAloneUnfinished, error) {
	unfinished := &StorageRestoreAloneUnfinished{}
	if err := self.page.side.call(ctx, "unfinished", &storageProgramDiskArgs{Id: self.id, NetworkId: networkId}, unfinished, nil); err != nil {
		return nil, err
	}
	return unfinished, nil
}

// See StorageAloneDisk.
func (self *storageProgramDisk) GiveUp(ctx context.Context, networkId Id) error {
	return self.page.side.call(ctx, "give_up", &storageProgramDiskArgs{Id: self.id, NetworkId: networkId}, nil, nil)
}

// See StorageAloneDisk. The disk is free once it returns.
func (self *storageProgramDisk) Close() error {
	defer self.hold.release()
	return self.page.side.close(self.hold, self.id)
}

// Closes what hold holds under id, waiting until it is closed. Nil for what ended with its program.
func (self *storageProgramSide) close(hold *storageProgramHold, id Id) error {
	err := self.call(context.Background(), "close", &storageProgramDiskArgs{Id: id}, nil, nil)
	var answered *storageProgramFailure
	if hold.ctx.Err() != nil && !errors.As(err, &answered) {
		return nil
	}
	return err
}

// A store that is open in the other program.
type storageProgramHeldStore struct {
	page      *StorageProgramPage
	id        Id
	hold      *storageProgramHold
	networkId Id
	directory string
	settings  *SidecarStorageSettings
	host      StorageHeldHost
	// holds one waiting wake
	hostedWoken chan struct{}

	// one report of the host at a time, so the last one sent is the newest
	hostLock sync.Mutex

	stateLock sync.Mutex
	mountIds  []Id
	needed    func(sidecarId Id, version uint64) bool
	// the log's state as last read, which is asked for again only where it moved
	state *ConfigState
	// what the store takes of format 2, as this program last gave it
	format2 StorageFormat2
}

var _ StorageHeld = (*storageProgramHeldStore)(nil)

// The store closed, or its program ended.
func (self *storageProgramHeldStore) ended() {
	self.page.hosts.remove(self.id)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, id := range self.mountIds {
		self.page.mounts.remove(id)
	}
	self.mountIds = nil
}

// What the store's side does on an open store. Each call uses what it needs.
type storageProgramStoreCall struct {
	Id        Id                 `json:"id"`
	Peer      *StoragePeer       `json:"peer,omitempty"`
	Pattern   string             `json:"pattern,omitempty"`
	Access    StorageRouteAccess `json:"access,omitempty"`
	MountId   Id                 `json:"mount_id,omitzero"`
	ByteCount int64              `json:"byte_count,omitempty"`
	On        bool               `json:"on,omitempty"`
	Format2   StorageFormat2     `json:"format2,omitzero"`
	// whether the store's log stopped for good, and the move and the tip it stops for
	LogStopped  bool                     `json:"log_stopped,omitempty"`
	MigrationId Id                       `json:"migration_id,omitzero"`
	Tip         *bridge.AuthPin          `json:"tip,omitempty"`
	SidecarId   Id                       `json:"sidecar_id,omitzero"`
	PeerId      Id                       `json:"peer_id,omitzero"`
	Signed      []byte                   `json:"signed,omitempty"`
	Folder      *storageProgramFolderRef `json:"folder,omitempty"`
	Ids         []Id                     `json:"ids,omitempty"`
	Topic       string                   `json:"topic,omitempty"`
	Version     uint64                   `json:"version,omitempty"`
	Chain       []byte                   `json:"chain,omitempty"`
}

// Makes one call about this store.
func (self *storageProgramHeldStore) call(ctx context.Context, name string, args *storageProgramStoreCall, result any) error {
	args.Id = self.id
	return self.page.side.call(ctx, name, args, result, nil)
}

// See StorageHeld.
func (self *storageProgramHeldStore) NetworkId() Id {
	return self.networkId
}

// See StorageHeld.
func (self *storageProgramHeldStore) Directory() string {
	return self.directory
}

// See StorageHeld. It ends with the other program too.
func (self *storageProgramHeldStore) Context() context.Context {
	return self.hold.ctx
}

// See StorageHeld.
func (self *storageProgramHeldStore) StorageSettings() *SidecarStorageSettings {
	return self.settings
}

// See StorageHeld.
func (self *storageProgramHeldStore) StorageClock() Clock {
	return self.page.clock
}

// See StorageHeld.
func (self *storageProgramHeldStore) Standing() bool {
	return self.hold.ctx.Err() == nil
}

// See StorageHeld. The limits or this device's identity may have changed.
func (self *storageProgramHeldStore) HostChanged() {
	go func() {
		self.hostLock.Lock()
		defer self.hostLock.Unlock()
		err := self.page.side.call(self.hold.ctx, "host", newStorageProgramHostNow(self.id, self.host), nil, nil)
		if err != nil && self.hold.ctx.Err() == nil {
			self.page.log.Warningf("[storage]the store did not take the new limits: %s", err)
		}
	}()
}

// See StorageListenService. The stream crosses as it is, its StoreOpen header first.
func (self *storageProgramHeldStore) ServeStream(ctx context.Context, conn net.Conn, peer *StoragePeer) error {
	defer conn.Close()
	other, err := self.stream(ctx, peer)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(self.hold.ctx, func() { other.Close() })
	defer stop()
	stopCtx := context.AfterFunc(ctx, func() { other.Close() })
	defer stopCtx()
	written := make(chan struct{})
	go func() {
		defer close(written)
		_, _ = io.Copy(other, conn)
		other.Close()
	}()
	_, _ = io.Copy(conn, other)
	conn.Close()
	<-written
	return nil
}

// A stream to the store as peer, its StoreOpen header unwritten.
func (self *storageProgramHeldStore) stream(ctx context.Context, peer *StoragePeer) (net.Conn, error) {
	if peer == nil {
		return nil, ErrStoragePeerRefused
	}
	if self.hold.ctx.Err() != nil {
		return nil, ErrStorageServiceClosed
	}
	return self.page.side.open(ctx, &storageProgramOpen{StoreId: &self.id, Peer: peer})
}

// See StorageListenService.
func (self *storageProgramHeldStore) ClassifyCaller(peer *StoragePeer) (*StoragePeer, error) {
	classified := &StoragePeer{}
	if err := self.call(self.hold.ctx, "classify", &storageProgramStoreCall{Peer: peer}, classified); err != nil {
		if errors.Is(err, context.Canceled) {
			// a closed store's word is no refusal
			err = ErrStoragePeerUnknown
		}
		return nil, err
	}
	return classified, nil
}

// See StorageListenService. Its requests come back to handler with the peer that the store judged.
func (self *storageProgramHeldStore) Mount(pattern string, access StorageRouteAccess, handler http.Handler) error {
	id := NewId()
	self.page.mounts.set(id, handler)
	if err := self.call(self.hold.ctx, "mount", &storageProgramStoreCall{Pattern: pattern, Access: access, MountId: id}, nil); err != nil {
		self.page.mounts.remove(id)
		return err
	}
	self.stateLock.Lock()
	self.mountIds = append(self.mountIds, id)
	self.stateLock.Unlock()
	if self.hold.ctx.Err() != nil {
		self.ended()
	}
	return nil
}

// See StorageHeld.
func (self *storageProgramHeldStore) DialStream(ctx context.Context, peer *StoragePeer, kind protocol.StoreOpenKind) (net.Conn, error) {
	header := StoreOpenHeader(kind)
	if _, err := ParseStoreOpen(header); err != nil {
		return nil, err
	}
	conn, err := self.stream(ctx, peer)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	_, err = conn.Write(header[:])
	if !stop() {
		return nil, ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// See StorageHeld.
func (self *storageProgramHeldStore) Transport(peer *StoragePeer) http.RoundTripper {
	return storageStreamTransport(self.DialStream, peer, self.settings)
}

// See StorageHeld.
func (self *storageProgramHeldStore) Status() (*StorageServiceStatus, error) {
	status := &StorageServiceStatus{}
	if err := self.call(self.hold.ctx, "status", &storageProgramStoreCall{}, status); err != nil {
		return nil, err
	}
	return status, nil
}

// See StorageHeld.
func (self *storageProgramHeldStore) SetCap(capByteCount int64) error {
	return self.call(self.hold.ctx, "set_cap", &storageProgramStoreCall{ByteCount: capByteCount}, nil)
}

// See StorageHeld. It is what this program last gave the store, which nobody else gives one.
func (self *storageProgramHeldStore) Format2() StorageFormat2 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.format2
}

// See StorageHeld.
func (self *storageProgramHeldStore) SetFormat2(ctx context.Context, format2 StorageFormat2) error {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// the store takes it also where the purge's first pass is not queued, which is the call's error then
		self.format2 = format2.normalized()
	}()
	return self.call(ctx, "set_format2", &storageProgramStoreCall{Format2: format2}, nil)
}

// See StorageHeld.
func (self *storageProgramHeldStore) SetAppOpen(open bool) {
	if err := self.call(self.hold.ctx, "set_app_open", &storageProgramStoreCall{On: open}, nil); err != nil && self.hold.ctx.Err() == nil {
		self.page.log.Warningf("[storage]the store did not hear whether the app is open: %s", err)
	}
}

// A log's entries as they cross: what ConfigRetained holds, or that the state is still the one that was named.
type storageProgramLog struct {
	None          bool                    `json:"none,omitempty"`
	Same          bool                    `json:"same,omitempty"`
	HasBase       bool                    `json:"has_base,omitempty"`
	SignedGenesis []byte                  `json:"signed_genesis,omitempty"`
	Entries       [][]byte                `json:"entries,omitempty"`
	Rows          []*storageProgramLogRow `json:"rows,omitempty"`
	// The signing keys that the state's rows name by hash: a log that starts at a base applied none of the entries that
	// brought them. Each is found by its own hash alone, so none is taken on the store's word.
	Keys [][]byte `json:"keys,omitempty"`
}

// One row of a log, with its hash.
type storageProgramLogRow struct {
	Sha256 []byte `json:"sha256"`
	Body   []byte `json:"body"`
}

// See StorageHeld. The entries are verified again here.
func (self *storageProgramHeldStore) LogState(ctx context.Context) (*ConfigState, error) {
	self.stateLock.Lock()
	state := self.state
	self.stateLock.Unlock()
	args := &storageProgramStoreCall{}
	if state != nil {
		pin := state.Pin()
		args.Version, args.Chain = pin.GetVersion(), pin.GetChain()
	}
	log := &storageProgramLog{}
	if err := self.call(ctx, "log_state", args, log); err != nil {
		return nil, err
	}
	switch {
	case log.None:
		return nil, nil
	case log.Same && state != nil:
		return state, nil
	}
	state, err := log.state(self.networkId)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.state = state
	return state, nil
}

// The network's config that the log leads to, checked anew.
func (self *storageProgramLog) state(networkId Id) (*ConfigState, error) {
	settings := DefaultConfigLogSettings()
	settings.SigningKeys = newConfigSigningKeyStoreOn(nil, nil, nil)
	for _, publicKey := range self.Keys {
		// what is no key is in no row
		_, _ = settings.SigningKeys.Keep(publicKey)
	}
	retained := &ConfigRetained{SignedGenesis: self.SignedGenesis, Entries: self.Entries, Rows: map[[32]byte][]byte{}}
	for _, row := range self.Rows {
		if len(row.Sha256) == 32 {
			retained.Rows[[32]byte(row.Sha256)] = row.Body
		}
	}
	if self.HasBase {
		log, err := restoreConfigLogRowsOnly(settings, retained, ConfigNoRowsSource{}, nil, &networkId)
		if err != nil {
			return nil, err
		}
		return log.State(), nil
	}
	log, err := NewConfigLogRowsOnly(settings, retained.SignedGenesis)
	if err != nil {
		return nil, err
	}
	if log.State().NetworkId() != networkId {
		return nil, &ConfigRunError{Reason: "genesis names another network"}
	}
	if _, err := log.ApplyRun(retained.Entries, ConfigNoRowsSource{}); err != nil {
		return nil, err
	}
	return log.State(), nil
}

// One read on where a store's log went: what the store's side is asked with, and what it asks the page's.
type storageProgramFollow struct {
	Id            Id              `json:"id"`
	StoreId       Id              `json:"store_id,omitzero"`
	GenesisSha256 []byte          `json:"genesis_sha256,omitempty"`
	Floor         *bridge.AuthPin `json:"floor,omitempty"`
	After         uint64          `json:"after,omitempty"`
	Base          []byte          `json:"base,omitempty"`
}

// See StorageHeld. False for a store that doesn't answer, which is asked again.
func (self *storageProgramHeldStore) LogAtHosted() bool {
	away := false
	return self.call(self.hold.ctx, "log_at_hosted", &storageProgramStoreCall{}, &away) == nil && away
}

// See StorageHeld.
func (self *storageProgramHeldStore) AskHostedLog(ctx context.Context) error {
	return self.call(ctx, "ask_hosted_log", &storageProgramStoreCall{}, nil)
}

// See StorageHeld. The hosted log is read here, where this device's sign-in is.
func (self *storageProgramHeldStore) FollowHostedLog(ctx context.Context, args *ConfigLogFollowArgs) error {
	follow := &storageProgramFollow{Id: NewId(), StoreId: self.id, GenesisSha256: args.GenesisSha256, Floor: args.Floor}
	self.page.follows.set(follow.Id, args)
	defer self.page.follows.remove(follow.Id)
	return self.page.side.call(ctx, "follow_hosted_log", follow, nil, nil)
}

// See StorageHeld.
func (self *storageProgramHeldStore) HostedLogHeard() {
	if err := self.call(self.hold.ctx, "hosted_log_heard", &storageProgramStoreCall{}, nil); err != nil && self.hold.ctx.Err() == nil {
		self.page.log.Warningf("[storage]the store did not hear that its log is the newest: %s", err)
	}
}

// See StorageHeld. A store that can't be told is let go of, since a write that it took all the same would be lost.
func (self *storageProgramHeldStore) JudgeWrites(held bool, logStopped bool) {
	err := self.call(self.hold.ctx, "judge_writes", &storageProgramStoreCall{On: held, LogStopped: logStopped}, nil)
	if err != nil && self.hold.ctx.Err() == nil {
		self.page.log.Warningf("[storage]the store did not hear whether it takes writes, and closes: %s", err)
		self.hold.release()
	}
}

// Where a store's log stopped, as it crosses.
type storageProgramLogMove struct {
	MigrationId Id   `json:"migration_id"`
	Stopped     bool `json:"stopped"`
}

// See StorageHeld.
func (self *storageProgramHeldStore) HostedLogMove(ctx context.Context) (Id, bool, error) {
	move := &storageProgramLogMove{}
	if err := self.call(ctx, "hosted_log_move", &storageProgramStoreCall{}, move); err != nil {
		return Id{}, false, err
	}
	return move.MigrationId, move.Stopped, nil
}

// See StorageHeld.
func (self *storageProgramHeldStore) StopLogForMerge(ctx context.Context, migrationId Id, tip *bridge.AuthPin) error {
	return self.call(ctx, "stop_log_for_merge", &storageProgramStoreCall{MigrationId: migrationId, Tip: tip}, nil)
}

// See StorageHeld.
func (self *storageProgramHeldStore) TakeBackLog(ctx context.Context, migrationId Id) error {
	return self.call(ctx, "take_back_log", &storageProgramStoreCall{MigrationId: migrationId}, nil)
}

// See StorageHeld.
func (self *storageProgramHeldStore) CloseToNewRepos(ctx context.Context) error {
	return self.call(ctx, "close_to_new_repos", &storageProgramStoreCall{}, nil)
}

// See StorageHeld.
func (self *storageProgramHeldStore) HostedWoken() <-chan struct{} {
	return self.hostedWoken
}

// See StorageHeld.
func (self *storageProgramHeldStore) WakeHosted() {
	select {
	case self.hostedWoken <- struct{}{}:
	default:
	}
}

// See StorageHeld.
func (self *storageProgramHeldStore) FilePairingRevoke(ctx context.Context, holderId Id, peerId Id, signed []byte) error {
	return self.call(ctx, "file_pairing_revoke", &storageProgramStoreCall{SidecarId: holderId, PeerId: peerId, Signed: signed}, nil)
}

// See StorageHeld.
func (self *storageProgramHeldStore) AloneWaitsFor(ctx context.Context) (*StorageRecoverAlone, error) {
	var alone *StorageRecoverAlone
	err := self.call(ctx, "alone_waits_for", &storageProgramStoreCall{}, &alone)
	return alone, err
}

// See StorageHeld.
func (self *storageProgramHeldStore) AloneStatus(ctx context.Context) (*StorageAloneStatus, error) {
	status := &StorageAloneStatus{}
	if err := self.call(ctx, "alone_status", &storageProgramStoreCall{}, status); err != nil {
		return nil, err
	}
	return status, nil
}

// An export's end as it crosses.
type storageProgramExported struct {
	Result   *StorageExportResult `json:"result"`
	Manifest []byte               `json:"manifest"`
}

// See StorageHeld. The manifest's signature is made here.
func (self *storageProgramHeldStore) Export(ctx context.Context, args *StorageHeldExportArgs) (*StorageExportResult, error) {
	ref := self.page.holdFolder(args.Folder, func(body []byte) ([]byte, error) {
		signed, err := args.Sign(body)
		if err != nil {
			return nil, err
		}
		return proto.Marshal(signed)
	})
	defer self.page.folders.remove(ref.Id)
	exported := &storageProgramExported{}
	err := self.page.side.call(ctx, "export", &storageProgramStoreCall{Id: self.id, SidecarId: args.ExporterId, Folder: ref}, exported, storageProgramProgress(args.Progress))
	if err != nil {
		return nil, err
	}
	exported.Result.Manifest = &protocol.EvsStoreManifest{}
	return exported.Result, proto.Unmarshal(exported.Manifest, exported.Result.Manifest)
}

// See StorageHeld. The store asks the newest needed that it was given, which every wake of one receiver shares.
func (self *storageProgramHeldStore) HintPaired(ctx context.Context, sidecarIds []Id, topic string, version uint64, needed func(sidecarId Id, version uint64) bool) error {
	self.stateLock.Lock()
	self.needed = needed
	self.stateLock.Unlock()
	return self.call(ctx, "hint_paired", &storageProgramStoreCall{Ids: slices.Clone(sidecarIds), Topic: topic, Version: version}, nil)
}

// Whether the device still has to be told of the version, as the store's host sees it.
func (self *storageProgramHeldStore) hintNeeded(sidecarId Id, version uint64) bool {
	self.stateLock.Lock()
	needed := self.needed
	self.stateLock.Unlock()
	return needed != nil && needed(sidecarId, version)
}

// See StorageHeld. The store is closed once it returns.
func (self *storageProgramHeldStore) Close() error {
	defer self.hold.release()
	return self.page.side.close(self.hold, self.id)
}
