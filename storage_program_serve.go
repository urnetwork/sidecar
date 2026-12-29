//go:build !sidecar_http && !ios_extension

// The store's side of the storage that ur.io's page has in a program of its own (storage_program.go): the stores that this
// program keeps, for the page's Sidecars. Only that program calls it, so no other links it.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// the peer that a store judged, on a request to one of the Sidecar's own routes
	storageProgramPeerHeader = "X-Storage-Peer"
	// the log lines that wait for the page, past which the newest are dropped
	storageProgramLogMaxCount = 256
)

// What StorageProgramStore takes.
type StorageProgramStoreArgs struct {
	// Opens a stream to the page's program. Required.
	Dial StorageProgramDial
	// The engines for a store with settings (storageengines.New). Required.
	Engines func(settings *SidecarStorageSettings) SidecarStorageEngines
	// The disk of the person whom the page calls place. Required.
	Disk func(place string) StorageFs
	// Nil is the real one.
	Clock Clock
}

// The stores that this program keeps for the page's. Safe for concurrent use.
type StorageProgramStore struct {
	args *StorageProgramStoreArgs
	side *storageProgramSide
	log  *storageProgramLogger

	stores storageProgramHeld[*storageProgramServed]
	disks  storageProgramHeld[StorageAloneDisk]
	offers storageProgramHeld[StorageAloneOffer]

	stateLock sync.Mutex
	fileSys   map[string]StorageFs
}

// The storage's program, which serves nothing until it is run.
func NewStorageProgramStore(args *StorageProgramStoreArgs) *StorageProgramStore {
	self := &StorageProgramStore{args: args, side: newStorageProgramSide(args.Dial), fileSys: map[string]StorageFs{}}
	self.log = newStorageProgramLogger(self.side)
	self.side.serveOther = http.NotFoundHandler()
	self.side.serveStream = self.serveStream
	self.addKeeperCalls()
	self.addStoreCalls()
	return self
}

// Serves a stream that the page's program opened.
func (self *StorageProgramStore) ServeConn(conn net.Conn) {
	self.side.serveConn(conn)
}

// place's disk, the same one each time, so that its locks are.
func (self *StorageProgramStore) keeper(place string, settings *SidecarStorageSettings) StorageKeeper {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	storageFs := self.fileSys[place]
	if storageFs == nil {
		storageFs = self.args.Disk(place)
		self.fileSys[place] = storageFs
	}
	return &storageLocalKeeper{
		ctx: context.Background(), engines: self.args.Engines(settings), fs: storageFs, clock: clockOrReal(self.args.Clock), log: self.log,
	}
}

// A peer's stream, which the page passes on.
func (self *StorageProgramStore) serveStream(conn net.Conn, open *storageProgramOpen) {
	served, err := self.stores.get(*open.StoreId)
	if err != nil {
		conn.Close()
		return
	}
	_ = served.service.ServeStream(served.service.Context(), conn, open.Peer)
}

// Adds the calls that open, close and list stores.
func (self *StorageProgramStore) addKeeperCalls() {
	calls := self.side.calls
	calls["open"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramStoreArgs, tell *storageProgramTell) (any, error) {
		host := &storageProgramHost{side: self.side, storeId: args.Id, now: args.Host}
		held, err := self.keeper(args.Place, args.Settings).OpenHeld(ctx, &StorageHeldArgs{
			NetworkId: args.NetworkId, PlaceId: args.PlaceId, GenesisSha256: args.GenesisSha256, Settings: args.Settings, AppHost: args.AppHost,
			Network: args.Network, ReadOnly: args.ReadOnly, Host: host,
		})
		if err != nil {
			return nil, err
		}
		served := &storageProgramServed{service: held.(*StorageService), host: host, closed: make(chan struct{})}
		self.stores.set(args.Id, served)
		tell.held(held.Directory())
		for open := true; open; {
			select {
			case <-ctx.Done():
				// the page let go of it, or ended
				err, open = served.close(), false
			case <-served.closed:
				open = false
			case <-held.HostedWoken():
				_ = self.side.call(ctx, "hosted_wake", &storageProgramAsk{StoreId: args.Id}, nil, nil)
			}
		}
		self.stores.remove(args.Id)
		return nil, err
	})
	calls["open_disk"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error) {
		disk, err := self.keeper(args.Place, nil).OpenAloneDisk(ctx, args.Directory)
		if err != nil {
			return nil, err
		}
		served := &storageProgramServedDisk{StorageAloneDisk: disk, closed: make(chan struct{})}
		self.disks.set(args.Id, served)
		tell.held(true)
		select {
		case <-ctx.Done():
			err = served.Close()
		case <-served.closed:
		}
		self.disks.remove(args.Id)
		return nil, err
	})
	calls["check"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramCheckArgs, tell *storageProgramTell) (any, error) {
		check := &StorageExportCheck{
			NetworkId: args.NetworkId, AnchorGenesisSha256: args.AnchorGenesisSha256,
			Progress: func(progress StorageImportProgress) { tell.progress(progress) },
		}
		if args.Genesis != nil {
			check.Genesis = &bridge.Genesis{}
			if err := proto.Unmarshal(args.Genesis, check.Genesis); err != nil {
				return nil, err
			}
		}
		offer, err := (&storageLocalKeeper{}).CheckExport(ctx, self.side.folder(ctx, args.Folder), check)
		if err != nil {
			return nil, err
		}
		defer offer.Close()
		self.offers.set(args.Id, offer)
		defer self.offers.remove(args.Id)
		tell.held(offer.Export())
		<-ctx.Done()
		return nil, nil
	})
	calls["check_alone"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error) {
		offer, err := self.offers.get(args.OfferId)
		if err != nil {
			return nil, err
		}
		return nil, offer.CheckAlone(args.Alone)
	})
	calls["room"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error) {
		offer, err := self.offers.get(args.OfferId)
		if err != nil {
			return nil, err
		}
		return self.keeper(args.Place, nil).AloneRoom(ctx, args.Directory, offer, args.ByteCount)
	})
	onDisk := func(call func(ctx context.Context, disk StorageAloneDisk, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error)) storageProgramCall {
		return storageProgramCallOf(func(ctx context.Context, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error) {
			disk, err := self.disks.get(args.Id)
			if err != nil {
				return nil, err
			}
			return call(ctx, disk, args, tell)
		})
	}
	calls["restore"] = onDisk(func(ctx context.Context, disk StorageAloneDisk, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error) {
		offer, err := self.offers.get(args.OfferId)
		if err != nil {
			return nil, err
		}
		offer.SetProgress(func(progress StorageImportProgress) { tell.progress(progress) })
		defer offer.SetProgress(nil)
		return nil, disk.Restore(ctx, offer, args.Alone, args.Origin)
	})
	calls["take_over"] = onDisk(func(ctx context.Context, disk StorageAloneDisk, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error) {
		return nil, disk.TakeOver(ctx, args.NetworkId, args.Alone)
	})
	calls["unfinished"] = onDisk(func(ctx context.Context, disk StorageAloneDisk, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error) {
		return disk.Unfinished(ctx, args.NetworkId)
	})
	calls["give_up"] = onDisk(func(ctx context.Context, disk StorageAloneDisk, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error) {
		return nil, disk.GiveUp(ctx, args.NetworkId)
	})
	// a store or a disk, closed once this answers
	calls["close"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramDiskArgs, tell *storageProgramTell) (any, error) {
		if disk, err := self.disks.get(args.Id); err == nil {
			return nil, disk.Close()
		}
		served, err := self.stores.get(args.Id)
		if err != nil {
			// it is closed
			return nil, nil
		}
		return nil, served.close()
	})
}

// Adds the calls about one open store.
func (self *StorageProgramStore) addStoreCalls() {
	calls := self.side.calls
	onStore := func(call func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error)) storageProgramCall {
		return storageProgramCallOf(func(ctx context.Context, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
			served, err := self.stores.get(args.Id)
			if err != nil {
				return nil, err
			}
			return call(ctx, served.service, args, tell)
		})
	}
	calls["host"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramHostNow, tell *storageProgramTell) (any, error) {
		served, err := self.stores.get(args.StoreId)
		if err == nil {
			served.host.set(args)
		}
		return nil, err
	})
	calls["classify"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return service.ClassifyCaller(args.Peer)
	})
	calls["mount"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return nil, service.Mount(args.Pattern, args.Access, &storageProgramMounted{side: self.side, id: args.MountId})
	})
	calls["status"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return service.Status()
	})
	calls["set_cap"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return nil, service.SetCap(args.ByteCount)
	})
	calls["set_app_open"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		service.SetAppOpen(args.On)
		return nil, nil
	})
	calls["log_state"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return service.programLog(ctx, args.Version, args.Chain)
	})
	calls["log_at_hosted"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return service.LogAtHosted(), nil
	})
	calls["ask_hosted_log"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return nil, service.AskHostedLog(ctx)
	})
	calls["hosted_log_heard"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		service.HostedLogHeard()
		return nil, nil
	})
	calls["judge_writes"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		service.JudgeWrites(args.On, args.LogStopped)
		return nil, nil
	})
	calls["hosted_log_move"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		migrationId, stopped, err := service.HostedLogMove(ctx)
		return &storageProgramLogMove{MigrationId: migrationId, Stopped: stopped}, err
	})
	calls["stop_log_for_merge"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return nil, service.StopLogForMerge(ctx, args.MigrationId, args.Tip)
	})
	calls["take_back_log"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return nil, service.TakeBackLog(ctx, args.MigrationId)
	})
	calls["close_to_new_repos"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return nil, service.CloseToNewRepos(ctx)
	})
	calls["follow_hosted_log"] = storageProgramCallOf(func(ctx context.Context, args *storageProgramFollow, tell *storageProgramTell) (any, error) {
		served, err := self.stores.get(args.StoreId)
		if err != nil {
			return nil, err
		}
		return nil, served.service.FollowHostedLog(ctx, &ConfigLogFollowArgs{
			Source: &storageProgramHostedLog{side: self.side, id: args.Id}, GenesisSha256: args.GenesisSha256, Floor: args.Floor,
			ConfigPushes: func(ctx context.Context, after uint64, base *bridge.ProjectionHeader) ([][]byte, error) {
				body, err := proto.Marshal(base)
				if err != nil {
					return nil, err
				}
				var pushes [][]byte
				err = self.side.call(ctx, "read_config_pushes", &storageProgramFollow{Id: args.Id, After: after, Base: body}, &pushes, nil)
				return pushes, err
			},
		})
	})
	calls["file_pairing_revoke"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return nil, service.FilePairingRevoke(ctx, args.SidecarId, args.PeerId, args.Signed)
	})
	calls["repo_has_refs"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return service.RepoHasRefs(ctx, args.RepoId)
	})
	calls["alone_waits_for"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return service.AloneWaitsFor(ctx)
	})
	calls["alone_status"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return service.AloneStatus(ctx)
	})
	calls["export"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		result, err := service.Export(ctx, &StorageHeldExportArgs{
			Folder:     self.side.folder(ctx, args.Folder),
			ExporterId: args.SidecarId,
			Sign: func(body []byte) (*bridge.Signed, error) {
				var data []byte
				if err := self.side.call(ctx, "sign", &storageProgramSign{FolderId: args.Folder.Id, Body: body}, &data, nil); err != nil {
					return nil, err
				}
				signed := &bridge.Signed{}
				return signed, proto.Unmarshal(data, signed)
			},
			Progress: func(progress StorageExportProgress) { tell.progress(progress) },
		})
		if err != nil {
			return nil, err
		}
		exported := &storageProgramExported{Result: result}
		if exported.Manifest, err = proto.Marshal(result.Manifest); err != nil {
			return nil, err
		}
		result.Manifest = nil
		return exported, nil
	})
	calls["hint_paired"] = onStore(func(ctx context.Context, service *StorageService, args *storageProgramStoreCall, tell *storageProgramTell) (any, error) {
		return nil, service.HintPaired(ctx, args.Ids, args.Topic, args.Version, func(sidecarId Id, version uint64) bool {
			needed := false
			err := self.side.call(service.Context(), "hint_needed", &storageProgramAsk{StoreId: args.Id, SidecarId: sidecarId, Version: version}, &needed, nil)
			return err == nil && needed
		})
	})
}

// The hosted store's log, read by the page's side.
type storageProgramHostedLog struct {
	side *storageProgramSide
	id   Id
}

// See ConfigProjectionReader.
func (self *storageProgramHostedLog) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	projection := &ConfigProjection{}
	if err := self.side.call(ctx, "read_projection", &storageProgramFollow{Id: self.id, After: after}, projection, nil); err != nil {
		return nil, err
	}
	return projection, nil
}

// The log as LogState reads it on the page's side, which has it at n with chain already where that is above 0.
func (self *StorageService) programLog(ctx context.Context, n uint64, chain []byte) (*storageProgramLog, error) {
	crossing := &storageProgramLog{None: true}
	err := self.sequencer.WithNetwork(ctx, self.networkId, func(log *ConfigLog) error {
		if log == nil {
			return nil
		}
		crossing.None = false
		if pin := log.State().Pin(); 0 < n && pin.GetVersion() == n && bytes.Equal(pin.GetChain(), chain) {
			crossing.Same = true
			return nil
		}
		return crossing.take(log)
	})
	if err != nil {
		return nil, err
	}
	return crossing, nil
}

// Holds what log retains, and the keys its state names.
func (self *storageProgramLog) take(log *ConfigLog) error {
	retained := log.Retained()
	if retained == nil {
		return errConfigLogRetainsNothing
	}
	state := log.State()
	self.HasBase = state.Base() != nil
	self.SignedGenesis, self.Entries = retained.SignedGenesis, retained.Entries
	for rowsSha256, rows := range retained.Rows {
		self.Rows = append(self.Rows, &storageProgramLogRow{Sha256: rowsSha256[:], Body: rows})
	}
	for sidecarId := range state.sidecars {
		if publicKey := state.IdentityKey(sidecarId); publicKey != nil {
			self.Keys = append(self.Keys, publicKey)
		}
	}
	for delegationId := range state.delegations {
		if publicKey := state.DelegationKey([]byte(delegationId)); publicKey != nil {
			self.Keys = append(self.Keys, publicKey)
		}
	}
	return nil
}

// A store that this program holds for the page's.
type storageProgramServed struct {
	service *StorageService
	host    *storageProgramHost

	closeOnce sync.Once
	closed    chan struct{}
	closeErr  error
}

// Closes the store, once: a second caller waits for the first.
func (self *storageProgramServed) close() error {
	self.closeOnce.Do(func() {
		self.closeErr = self.service.Close()
		close(self.closed)
	})
	return self.closeErr
}

// A closed store's disk that this program holds for the page's.
type storageProgramServedDisk struct {
	StorageAloneDisk

	closeOnce sync.Once
	closed    chan struct{}
	closeErr  error
}

// See StorageAloneDisk. A second caller waits for the first.
func (self *storageProgramServedDisk) Close() error {
	self.closeOnce.Do(func() {
		self.closeErr = self.StorageAloneDisk.Close()
		close(self.closed)
	})
	return self.closeErr
}

// A store's Sidecar, in the page's program.
type storageProgramHost struct {
	side    *storageProgramSide
	storeId Id

	stateLock sync.Mutex
	now       *storageProgramHostNow
}

var _ StorageHeldHost = (*storageProgramHost)(nil)

// Keeps what the page said last of the host.
func (self *storageProgramHost) set(now *storageProgramHostNow) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = now
}

// What the page said last of the host.
func (self *storageProgramHost) last() *storageProgramHostNow {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// See StorageLimitsSource: what the page said last.
func (self *storageProgramHost) StorageLimits() (*QuotaLimits, bool) {
	now := self.last()
	return now.Limits, now.LimitsKnown
}

// See StorageHeldHost: what the page said last.
func (self *storageProgramHost) HolderId() Id {
	return self.last().HolderId
}

// See StorageHeldHost. A page that doesn't answer verified nobody.
func (self *storageProgramHost) VerifyPairedJoin(ctx context.Context, peer *StoragePeer) bool {
	verified := false
	err := self.side.call(ctx, "verify_paired_join", &storageProgramAsk{StoreId: self.storeId, Peer: peer, JoinAt: peer.joinAt}, &verified, nil)
	return err == nil && verified
}

// See StorageHeldHost.
func (self *storageProgramHost) ClientsGone(ctx context.Context, sidecarId Id) (bool, error) {
	gone := false
	err := self.side.call(ctx, "clients_gone", &storageProgramAsk{StoreId: self.storeId, SidecarId: sidecarId}, &gone, nil)
	return gone && err == nil, err
}

// See StorageHeldHost.
func (self *storageProgramHost) HostedLog(ctx context.Context, genesisSha256 []byte) (ConfigHostedLog, error) {
	hosted := ConfigHostedLog{}
	err := self.side.call(ctx, "hosted_log", &storageProgramAsk{StoreId: self.storeId, GenesisSha256: genesisSha256}, &hosted, nil)
	return hosted, err
}

// See StorageHeldHost.
func (self *storageProgramHost) HostedRepos(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error) {
	hostedIds := []Id{}
	if err := self.side.call(ctx, "hosted_repos", &storageProgramAsk{StoreId: self.storeId, ConfigRepoId: configRepoId, RepoIds: repoIds}, &hostedIds, nil); err != nil {
		return nil, err
	}
	hosted := map[Id]bool{}
	for _, repoId := range hostedIds {
		hosted[repoId] = true
	}
	return hosted, nil
}

// See StorageHeldHost.
func (self *storageProgramHost) SendWakes(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error) {
	var results []*SidecarHintItemResult
	err := self.side.call(ctx, "send_wakes", &storageProgramAsk{StoreId: self.storeId, Items: items}, &results, nil)
	return results, err
}

// See StorageHeldHost. A page that is gone reads the store when it opens again.
func (self *storageProgramHost) AloneEnded() {
	go self.side.call(context.Background(), "alone_ended", &storageProgramAsk{StoreId: self.storeId}, nil, nil)
}

// See StorageHeldHost. A page that is gone looks at the log when it opens the store again.
func (self *storageProgramHost) LogReleased() {
	go self.side.call(context.Background(), "log_released", &storageProgramAsk{StoreId: self.storeId}, nil, nil)
}

// One of the Sidecar's own routes on a store: each request goes to the page's program with the peer that the store judged.
type storageProgramMounted struct {
	side *storageProgramSide
	id   Id
}

// See http.Handler.
func (self *storageProgramMounted) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	peer, ok := StoragePeerOf(request.Context())
	peerJson, err := json.Marshal(peer)
	if !ok || err != nil {
		http.Error(w, "storage peer refused", http.StatusForbidden)
		return
	}
	target := storageProgramUrl + storageProgramMountPath + self.id.String() + request.URL.RequestURI()
	crossing, err := http.NewRequestWithContext(request.Context(), request.Method, target, request.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	crossing.ContentLength = request.ContentLength
	crossing.Header = request.Header.Clone()
	crossing.Header.Del("Connection")
	crossing.Header.Set(storageProgramPeerHeader, string(peerJson))
	response, err := self.side.transport.RoundTrip(crossing)
	if err != nil {
		http.Error(w, "storage closed", http.StatusServiceUnavailable)
		return
	}
	defer response.Body.Close()
	for name, values := range response.Header {
		w.Header()[name] = values
	}
	w.WriteHeader(response.StatusCode)
	// an answer may tell how far it is, so each piece goes on at once
	if _, err := io.Copy(storageProgramFlusher{w: w}, response.Body); err != nil {
		// a short answer must not look whole
		panic(http.ErrAbortHandler)
	}
}

// Sends each piece at once.
type storageProgramFlusher struct {
	w http.ResponseWriter
}

// Writes and sends it on at once.
func (self storageProgramFlusher) Write(data []byte) (int, error) {
	n, err := self.w.Write(data)
	if err != nil {
		return n, err
	}
	return n, http.NewResponseController(self.w).Flush()
}

// Sends this program's log lines to the page's log, in the order they came.
type storageProgramLogger struct {
	lines chan *storageProgramLogLine
}

var _ Logger = (*storageProgramLogger)(nil)

// Sends each line to the page, on a goroutine of its own.
func newStorageProgramLogger(side *storageProgramSide) *storageProgramLogger {
	self := &storageProgramLogger{lines: make(chan *storageProgramLogLine, storageProgramLogMaxCount)}
	go func() {
		for line := range self.lines {
			lines := []*storageProgramLogLine{line}
			for 0 < len(self.lines) {
				lines = append(lines, <-self.lines)
			}
			// a page that takes none is ending
			_ = side.call(context.Background(), "log", lines, nil, nil)
		}
	}()
	return self
}

// Takes a line, or drops it where too many wait.
func (self *storageProgramLogger) add(level string, text string) {
	select {
	case self.lines <- &storageProgramLogLine{Level: level, Text: text}:
	default:
	}
}

// See Logger.
func (self *storageProgramLogger) Info(args ...any) { self.add("info", fmt.Sprint(args...)) }

// See Logger.
func (self *storageProgramLogger) Infof(format string, args ...any) {
	self.add("info", fmt.Sprintf(format, args...))
}

// See Logger.
func (self *storageProgramLogger) Warningf(format string, args ...any) {
	self.add("warning", fmt.Sprintf(format, args...))
}

// See Logger.
func (self *storageProgramLogger) Errorf(format string, args ...any) {
	self.add("error", fmt.Sprintf(format, args...))
}

// See Logger. Nothing more is logged.
func (self *storageProgramLogger) V(level int32) Verbose { return noopVerbose{} }
