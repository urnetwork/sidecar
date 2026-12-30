//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// A store that another program of ur.io's page keeps (storage_program.go), the two programs joined by pipes in place of
// the browser's channels. Synthetic values only.

import (
	"bytes"
	"context"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Both programs. The store's starts with the first stream to it, and again after it ended.
type storageProgramTest struct {
	page *StorageProgramPage
	disk StorageFs
	// the engines of a store
	engines SidecarStorageEngines
	clock   Clock

	stateLock  sync.Mutex
	store      *StorageProgramStore
	startCount int
	conns      []net.Conn
}

func newStorageProgramTest(t *testing.T, clock Clock) *storageProgramTest {
	t.Helper()
	disk, err := NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	self := &storageProgramTest{disk: disk, clock: clock, engines: func(*ServiceHost) (HttpEngine, HttpEngine, error) {
		return hostHttpEngine{}, hostHttpEngine{}, nil
	}}
	self.page = NewStorageProgramPage(func(context.Context) (net.Conn, error) { return self.join(self.started().ServeConn), nil }, clock, nil)
	t.Cleanup(self.end)
	return self
}

// The store's program, which runs from now on.
func (self *storageProgramTest) started() *StorageProgramStore {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.store == nil {
		self.startCount += 1
		self.store = NewStorageProgramStore(&StorageProgramStoreArgs{
			Dial:    func(context.Context) (net.Conn, error) { return self.join(self.page.ServeConn), nil },
			Engines: func(*SidecarStorageSettings) SidecarStorageEngines { return self.engines },
			Disk:    func(string) StorageFs { return self.disk },
			Clock:   self.clock,
		})
	}
	return self.store
}

func (self *storageProgramTest) join(serve func(conn net.Conn)) net.Conn {
	conn, other := net.Pipe()
	self.stateLock.Lock()
	self.conns = append(self.conns, conn, other)
	self.stateLock.Unlock()
	go serve(other)
	return conn
}

// The store's program ends with all its streams. A program that is gone holds no store's lock, so this waits for the stores
// that it had open.
func (self *storageProgramTest) end() {
	self.stateLock.Lock()
	conns, store := self.conns, self.store
	self.conns, self.store = nil, nil
	self.stateLock.Unlock()
	served := []*storageProgramServed{}
	if store != nil {
		store.stores.stateLock.Lock()
		for _, open := range store.stores.values {
			served = append(served, open)
		}
		store.stores.stateLock.Unlock()
	}
	for _, conn := range conns {
		conn.Close()
	}
	for _, open := range served {
		<-open.closed
	}
}

// Has the component keep its store in the other program from its next opening on, on the disk that it has.
func (self *storageProgramTest) keep(component *storageComponent) {
	self.disk = component.fs
	component.engines, component.hostKeeper = nil, self.page.Keeper("a person")
}

func awaitStorageProgram(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(sidecarTestTimeout); !done(); runtime.Gosched() {
		if time.Now().After(deadline) {
			t.Fatalf("waited for %s", what)
		}
	}
}

// What the store answers its holder's own device.
func storageProgramTestAsk(t *testing.T, held StorageHeld, method string, path string) (int, string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, StorageServiceUrl+path, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	response, err := held.Transport(&StoragePeer{
		NetworkId: held.NetworkId(), ClientId: NewId(), SidecarId: testConfigId("the holder"), InProcess: true,
	}).RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, string(body)
}

// The component's store is open in the other program: its size, its cap, its peers and the Sidecar's own routes on it. The
// program ends, and the store is said to be unreachable until the next answer opens it in a new one.
func TestStorageProgramKeepsTheComponentsStore(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	programs := newStorageProgramTest(t, sidecar.clock)
	programs.keep(component)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	held, ok := component.held().(*storageProgramHeldStore)
	if !ok || component.Service() != nil {
		t.Fatalf("the store is not the other program's: %v", sidecar.StorageOpenError())
	}
	if err := held.SetCap(1 << 20); err != nil {
		t.Fatal(err)
	}
	if status, err := held.Status(); err != nil || status.CapBytes != 1<<20 || status.DiskBytes <= 0 {
		t.Fatalf("the status %+v, %v", status, err)
	}
	if state, err := held.LogState(t.Context()); err != nil || state != nil {
		t.Fatalf("a store with no log has the state %v, %v", state, err)
	}
	if _, err := held.ClassifyCaller(&StoragePeer{NetworkId: NewId(), ClientId: NewId()}); !errors.Is(err, ErrStoragePeerRefused) {
		t.Fatalf("another network's client: %v", err)
	}
	if err := held.Mount("/test/", StorageRouteDriver, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		peer, _ := StoragePeerOf(request.Context())
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, "%s for %s", request.URL.RequestURI(), peer.SidecarId)
	})); err != nil {
		t.Fatal(err)
	}
	if status, body := storageProgramTestAsk(t, held, http.MethodGet, "/test/route?a=b"); status != http.StatusAccepted ||
		body != "/test/route?a=b for "+testConfigId("the holder").String() {
		t.Fatalf("the Sidecar's own route answers %d %q", status, body)
	}

	programs.end()
	awaitStorageProgram(t, "the store to be lost", func() bool { return errors.Is(sidecar.StorageOpenError(), ErrStorageStoreUnreachable) })
	if component.held() != nil || held.Standing() {
		t.Fatal("a store whose program ended is still held")
	}
	component.reconcile()
	reopened := component.held()
	if reopened == nil || reopened.Directory() != held.Directory() || programs.startCount != 2 {
		t.Fatalf("the store after %d starts: %v", programs.startCount, sidecar.StorageOpenError())
	}
	// an earlier store's end leaves the one that is open now
	component.storeEnded(held, sidecar.clock.Now())
	if component.held() != reopened {
		t.Fatal("the end of an earlier store closed the one that is open")
	}
	for range 2 {
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A store with a log, given over to the hosted store: its state is read and verified on the page's side, and it takes no
// write from then on, also in a program that starts again.
func TestStorageProgramStoreIsGivenOver(t *testing.T) {
	world := newStorageMergeHomeWorld(t)
	home := world.atHome()
	own, err := home.service().LogState(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	home.component.Locked()
	programs := newStorageProgramTest(t, home.sidecar.clock)
	programs.keep(home.component)
	open := func() StorageHeld {
		t.Helper()
		held := home.component.held()
		if _, ok := held.(*storageProgramHeldStore); !ok {
			t.Fatalf("the store is not the other program's: %v", home.sidecar.StorageOpenError())
		}
		return held
	}
	takes := func(when string, held StorageHeld, writes bool) {
		t.Helper()
		repo := "/evs/v1/repos/" + evsUrlId(testConfigId("a repo"))
		if status, _ := storageProgramTestAsk(t, held, http.MethodGet, repo); status == http.StatusServiceUnavailable {
			t.Fatalf("%s: the store is not read", when)
		}
		if status, _ := storageProgramTestAsk(t, held, http.MethodPost, repo+"/push"); (status != http.StatusServiceUnavailable) != writes {
			t.Fatalf("%s: a write answers %d", when, status)
		}
	}
	home.component.Opened(&SidecarStoreEnv{NetworkId: world.home.networkId})
	held := open()
	state, err := held.LogState(t.Context())
	if err != nil || state == nil || !proto.Equal(state.Pin(), own.Pin()) || state.genesisChain != own.genesisChain {
		t.Fatalf("the log's state %v, %v", state, err)
	}
	if again, err := held.LogState(t.Context()); err != nil || again != state {
		t.Fatalf("a log that stands still is read again: %v", err)
	}
	takes("before", held, true)

	world.file(world.laptop, world.laptop)
	home.hostedPlan()
	home.component.merge.judgeLock.Lock()
	given, err := home.component.judgeMergeWithLock(t.Context(), held, false)
	home.component.merge.judgeLock.Unlock()
	if err != nil || given != storageMergeHomeGiven {
		t.Fatalf("the judgement %d, %v", given, err)
	}
	takes("after it was given over", held, false)
	if moveId, stopped, err := held.HostedLogMove(t.Context()); err != nil || !stopped || moveId != world.moveId {
		t.Fatalf("the log stopped is %v for %s, %v", stopped, moveId, err)
	}

	programs.end()
	awaitStorageProgram(t, "the store to be lost", func() bool { return errors.Is(home.sidecar.StorageOpenError(), ErrStorageStoreUnreachable) })
	home.component.reconcile()
	takes("in a new program", open(), false)
}

// What a store's Sidecar answers in a test.
type storageProgramTestHost struct {
	joiners []*StoragePeer
	hosted  ConfigHostedLog
	err     error
	// holds one end of a restored store's lock-down
	aloneEnded chan struct{}
	// holds one stop of the log for its next holder
	logReleased chan struct{}
}

var _ StorageHeldHost = (*storageProgramTestHost)(nil)

func (self *storageProgramTestHost) StorageLimits() (*QuotaLimits, bool) {
	return &QuotaLimits{Tier: storageTierPro}, true
}

func (self *storageProgramTestHost) HolderId() Id {
	return testConfigId("the holder")
}

func (self *storageProgramTestHost) VerifyPairedJoin(ctx context.Context, peer *StoragePeer) bool {
	self.joiners = append(self.joiners, peer)
	return peer.joinAt.GetVersion() == 7
}

func (self *storageProgramTestHost) ClientsGone(ctx context.Context, sidecarId Id) (bool, error) {
	return true, self.err
}

func (self *storageProgramTestHost) HostedRepos(ctx context.Context, configRepoId Id, repoIds []Id) (map[Id]bool, error) {
	return map[Id]bool{repoIds[0]: true}, self.err
}

func (self *storageProgramTestHost) AloneEnded() {
	self.aloneEnded <- struct{}{}
}

func (self *storageProgramTestHost) LogReleased() {
	self.logReleased <- struct{}{}
}

func (self *storageProgramTestHost) HostedLog(ctx context.Context, genesisSha256 []byte) (ConfigHostedLog, error) {
	if string(genesisSha256) != "a genesis" {
		return ConfigHostedLog{}, ErrConfigHostedLog
	}
	return self.hosted, self.err
}

func (self *storageProgramTestHost) SendWakes(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error) {
	results := []*SidecarHintItemResult{}
	for range items {
		results = append(results, &SidecarHintItemResult{Status: http.StatusOK})
	}
	return results, self.err
}

// A store asks its Sidecar across the programs as it would in one. A device that pairs is let in at the log's position that
// the store judged it by, which crosses beside the peer.
func TestStorageProgramAsksItsSidecar(t *testing.T) {
	programs := newStorageProgramTest(t, nil)
	host := &storageProgramTestHost{hosted: ConfigHostedLog{MigrationId: testConfigId("a move")}, aloneEnded: make(chan struct{}, 1), logReleased: make(chan struct{}, 1)}
	storeId := NewId()
	programs.page.hosts.set(storeId, &storageProgramHeldStore{page: programs.page, id: storeId, host: host})
	remote := &storageProgramHost{side: programs.started().side, storeId: storeId, now: newStorageProgramHostNow(storeId, host)}
	if limits, known := remote.StorageLimits(); !known || limits.Tier != storageTierPro || remote.HolderId() != host.HolderId() {
		t.Fatalf("the limits %+v of %s", limits, remote.HolderId())
	}

	joiner := &StoragePeer{NetworkId: testNetworkId, ClientId: NewId(), SidecarId: NewId(), IdentityPublicKey: []byte{1, 2}, Class: StoragePeerJoining}
	if remote.VerifyPairedJoin(t.Context(), joiner) {
		t.Fatal("a device that the store judged at no position is let in")
	}
	joiner.joinAt = &bridge.AuthPin{Version: 7, Chain: []byte{3, 4}}
	if !remote.VerifyPairedJoin(t.Context(), joiner) {
		t.Fatal("a device that pairs is not let in")
	}
	if seen := host.joiners[1]; seen.ClientId != joiner.ClientId || seen.SidecarId != joiner.SidecarId || seen.Class != joiner.Class ||
		!slices.Equal(seen.IdentityPublicKey, joiner.IdentityPublicKey) || !proto.Equal(seen.joinAt, joiner.joinAt) {
		t.Fatalf("the peer arrived as %+v", seen)
	}

	if hosted, err := remote.HostedLog(t.Context(), []byte("a genesis")); err != nil || hosted != host.hosted {
		t.Fatalf("the hosted log %+v, %v", hosted, err)
	}
	if _, err := remote.HostedLog(t.Context(), []byte("another")); !errors.Is(err, ErrConfigHostedLog) {
		t.Fatalf("another log's word: %v", err)
	}
	if results, err := remote.SendWakes(t.Context(), []*SidecarHintItem{{SidecarId: NewId(), Topic: "a topic", Version: "1"}}); err != nil ||
		len(results) != 1 || results[0].Status != http.StatusOK {
		t.Fatalf("the wakes %+v, %v", results, err)
	}
	if gone, err := remote.ClientsGone(t.Context(), NewId()); err != nil || !gone {
		t.Fatalf("the clients gone: %v, %v", gone, err)
	}
	repoId := NewId()
	if hosted, err := remote.HostedRepos(t.Context(), NewId(), []Id{repoId}); err != nil || len(hosted) != 1 || !hosted[repoId] {
		t.Fatalf("the repos that moved: %v, %v", hosted, err)
	}
	host.err = &SidecarApiError{Route: "GET /a/route", Status: http.StatusForbidden, Code: "a_code"}
	gone, err := remote.ClientsGone(t.Context(), NewId())
	var refusal *SidecarApiError
	if gone || !errors.As(err, &refusal) || refusal.Code != "a_code" {
		t.Fatalf("api's refusal: %v, %v", gone, err)
	}

	remote.AloneEnded()
	testAwait(t, host.aloneEnded, "word to the page that the lock-down ended")
	remote.LogReleased()
	testAwait(t, host.logReleased, "word to the page that the log went to its next holder")

	// a store that closed asks nobody
	programs.page.hosts.remove(storeId)
	if remote.VerifyPairedJoin(t.Context(), joiner) {
		t.Fatal("a closed store's device is let in")
	}
}

// A store that can't be told to take no writes is let go of.
func TestStorageProgramLetsGoOfAStoreItCannotTell(t *testing.T) {
	programs := newStorageProgramTest(t, nil)
	ctx, release := context.WithCancel(t.Context())
	defer release()
	held := &storageProgramHeldStore{page: programs.page, id: NewId(), hold: &storageProgramHold{ctx: ctx, release: release}}
	held.JudgeWrites(true, false)
	if held.Standing() {
		t.Fatal("a store that did not hear it is still held")
	}
}

// Every error that a caller compares is itself on the other side, also inside another one, and with its text.
func TestStorageProgramErrorsStayThemselves(t *testing.T) {
	cross := func(err error) error {
		t.Helper()
		data, encodeErr := json.Marshal(newStorageProgramError(err))
		crossed := &storageProgramError{}
		if encodeErr != nil || json.Unmarshal(data, crossed) != nil {
			t.Fatalf("%v does not cross: %v", err, encodeErr)
		}
		return crossed.err()
	}
	for _, known := range storageProgramErrors {
		wrapped := fmt.Errorf("a store's word: %w", known)
		if crossed := cross(wrapped); !errors.Is(crossed, known) || crossed.Error() != wrapped.Error() {
			t.Errorf("%v arrives as %v", known, crossed)
		}
	}
	fork := &ConfigHostedForkError{Own: &bridge.AuthPin{Version: 3, Chain: []byte{1}}, Hosted: &bridge.AuthPin{Version: 3, Chain: []byte{2}}}
	var crossed *ConfigHostedForkError
	if !errors.As(cross(fork), &crossed) || !proto.Equal(crossed.Own, fork.Own) || !proto.Equal(crossed.Hosted, fork.Hosted) {
		t.Errorf("a fork arrives as %+v", crossed)
	}
	told := &SidecarApiError{Status: http.StatusPaymentRequired, ToldAt: time.Date(2027, time.March, 27, 9, 0, 0, 0, time.UTC)}
	var refusal *SidecarApiError
	if !errors.As(cross(told), &refusal) || refusal.Status != told.Status || !refusal.ToldAt.Equal(told.ToldAt) {
		t.Errorf("a refusal of api's arrives as %+v", refusal)
	}
	if err := cross(errors.New("another")); err == nil || errors.Is(err, ErrStorageHeld) {
		t.Errorf("an error that nobody compares arrives as %v", err)
	}
	if err := newStorageProgramError(nil).err(); err != nil {
		t.Errorf("no error arrives as %v", err)
	}
}

// The fields that don't cross with their struct, and why that is right.
var storageProgramKeptFields = []string{
	// beside the peer (storageProgramAsk.JoinAt)
	"StoragePeer.joinAt",
	// a browser's store is no source of a merge
	"StoragePeer.mover",
	// a listener of this program's marks it, for a store that this program opened itself (storageMovedService)
	"StoragePeer.moved",
	// the hosted log is read page by page, never by the private follower
	"ConfigProjection.sourceSelection", "ConfigProjection.byHolder", "ConfigProjection.index", "ConfigProjection.finishedEntries",
	// a test's
	"SidecarStorageSettings.logClock",
	// a test's too, and read where the Sidecar runs, which is the side that sends the settings (storageCopies)
	"SidecarStorageSettings.copies",
	// beside the result (storageProgramExported.Manifest)
	"StorageExportResult.Manifest",
}

// What crosses between the programs crosses whole: no struct among it has a field that its JSON leaves out, or one of a kind
// that JSON can't read back. A field that somebody adds later fails here and not in a browser.
func TestStorageProgramLosesNoField(t *testing.T) {
	jsonType, textType := reflect.TypeFor[json.Marshaler](), reflect.TypeFor[encoding.TextMarshaler]()
	protoType := reflect.TypeFor[proto.Message]()
	seen, kept := map[reflect.Type]bool{}, map[string]bool{}
	var walk func(at string, value reflect.Type)
	walk = func(at string, value reflect.Type) {
		if seen[value] || value.Implements(jsonType) || value.Implements(textType) {
			return
		}
		seen[value] = true
		switch value.Kind() {
		case reflect.Pointer:
			if !value.Implements(protoType) {
				walk(at, value.Elem())
				return
			}
			message := value.Elem()
			for i := range message.NumField() {
				if field := message.Field(i); field.IsExported() {
					walk(message.Name()+"."+field.Name, field.Type)
				}
			}
		case reflect.Slice, reflect.Array:
			walk(at, value.Elem())
		case reflect.Map:
			walk(at, value.Key())
			walk(at, value.Elem())
		case reflect.Struct:
			for i := range value.NumField() {
				field := value.Field(i)
				name := value.Name() + "." + field.Name
				if slices.Contains(storageProgramKeptFields, name) {
					kept[name] = true
				} else if !field.IsExported() || field.Tag.Get("json") == "-" {
					t.Errorf("%s is left out", name)
				} else {
					walk(name, field.Type)
				}
			}
		case reflect.Interface, reflect.Func, reflect.Chan, reflect.UnsafePointer:
			t.Errorf("%s can't be read back: %s", at, value)
		}
	}
	for _, value := range []any{
		storageProgramOpen{}, storageProgramLine{}, storageProgramError{}, storageProgramLogLine{},
		storageProgramStoreArgs{}, storageProgramHostNow{}, storageProgramDiskArgs{}, storageProgramCheckArgs{}, storageProgramStoreCall{},
		storageProgramAsk{}, storageProgramFollow{}, storageProgramLog{}, storageProgramLogMove{}, storageProgramExported{},
		storageProgramFile{}, storageProgramSign{},
		StorageServiceStatus{}, StorageAloneStatus{}, StorageAloneExport{}, StorageRestoreAloneRoom{}, StorageRestoreAloneUnfinished{},
		StorageImportProgress{}, StorageExportProgress{}, ConfigProjection{}, ConfigHostedLog{}, SidecarHintItemResult{},
	} {
		walk(reflect.TypeOf(value).Name(), reflect.TypeOf(value))
	}
	for _, name := range storageProgramKeptFields {
		if !kept[name] {
			t.Errorf("%s is no field any more", name)
		}
	}
}

// The page's folder as the store's program writes and reads it: whole files alone, every name, and the folder's own errors.
func TestStorageProgramFolder(t *testing.T) {
	programs := newStorageProgramTest(t, nil)
	local, err := NewStorageDirFolder(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ref := programs.page.holdFolder(local, nil)
	folder := programs.started().side.folder(t.Context(), ref)
	remover, ok := folder.(StorageFolderRemover)
	if !ok {
		t.Fatal("a folder that removes files arrives as one that doesn't")
	}
	write := func(name string, content string) StorageFolderWriter {
		t.Helper()
		writer, err := folder.CreateFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(writer, content); err != nil {
			t.Fatal(err)
		}
		return writer
	}
	// past what a listing's line holds
	const fileCount = storageProgramListCount + 2
	for i := range fileCount {
		writer := write(fmt.Sprintf("part/%03d", i), strings.Repeat("x", i))
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		writer.Abort()
	}
	names := map[string]int64{}
	if err := folder.ListFiles("part", func(name string, byteCount int64) error {
		names[name] = byteCount
		return nil
	}); err != nil || len(names) != fileCount || names["part/017"] != 17 {
		t.Fatalf("%d names, %v", len(names), err)
	}
	enough := errors.New("enough")
	if err := folder.ListFiles("", func(string, int64) error { return enough }); !errors.Is(err, enough) {
		t.Fatalf("a listing that is ended: %v", err)
	}
	write("half", "half").Abort()
	if _, _, err := local.OpenFile("half"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file that was given up: %v", err)
	}
	file, byteCount, err := folder.OpenFile("part/017")
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(file)
	file.Close()
	if err != nil || byteCount != 17 || string(content) != strings.Repeat("x", 17) {
		t.Fatalf("%d bytes read as %q, %v", byteCount, content, err)
	}
	if err := remover.RemoveFile("part/017"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := folder.OpenFile("part/017"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file that was removed: %v", err)
	}
	if writer, err := folder.CreateFile("../outside"); err == nil && writer.Commit() == nil {
		t.Fatal("a name outside of the folder is written")
	}

	// the export is over
	programs.page.folders.remove(ref.Id)
	if _, _, err := folder.OpenFile("part/018"); !errors.Is(err, ErrStorageServiceClosed) {
		t.Fatalf("a folder that is let go of: %v", err)
	}
}

// The page's program checks a log that starts at a base as the store's did: what each device signed after that base stands,
// not only what the first device did.
func TestStorageProgramLogStandsForEveryDevice(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("ann")
	if verdict := net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	phone := net.device("ann phone", member)
	net.admitDevice(laptop, phone, 0)
	sent := &storageProgramLog{}
	if err := sent.take(net.log); err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(sent)
	if err != nil {
		t.Fatal(err)
	}
	read := &storageProgramLog{}
	if err := json.Unmarshal(line, read); err != nil {
		t.Fatal(err)
	}
	state, err := read.state(net.networkId)
	if err != nil {
		t.Fatal(err)
	}
	if state.SidecarRow(phone.sidecarId) == nil || !bytes.Equal(state.IdentityKey(laptop.sidecarId), laptop.publicKey()) {
		t.Error("the page's program lacks the phone, or the key of the device that let it in")
	}
	testConfigStatesEqual(t, state, net.log.State())
}
