//go:build !ios_extension && !sidecar_http

// The person's Go apps (DESIGN-COMPUTE.md §58; DESIGN-UI T13, T73 to T77): the folders with Go source that were built
// or run, what each file may do, what runs here and what the person's other devices say of theirs.
//
//	key        a Go app is its source folder, <repo id>:<folder>, for good. A file built from it is known by its hash
//	vault      go-apps/apps/<name>: the last file, the one that ran before it, the devices it is kept running on.
//	           go-apps/files/<sha256>: what that file may do (go_app_permission.go). go-apps/devices/<id>/<name>: how it
//	           runs there, written by that device alone. Each device of the person's reads all of them, so a question
//	           on one is answered on another
//	orders     what the person asks of another device, a stop or a refusal, is a line in the app's file that names the
//	           run. That device reads it when it is there
//	digests    what the person answers names all that was shown. Where any of it is otherwise by then, nothing is done
//	callers    a program that acts as itself (SidecarProgramCalls) is refused everywhere here. An agent has GoAppAgentRun

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The name of the component on a Sidecar.
const goAppsComponentName = "go-apps"

// Why the core didn't do what the person asked (sdk's SidecarGoAppError ids).
const (
	// what was shown isn't so any more
	GoAppRefusedChanged = "changed"
	// the question was answered elsewhere, or its Go app ended
	GoAppRefusedGone          = "gone"
	GoAppRefusedDeviceOffline = "device_offline"
	GoAppRefusedNameTaken     = "name_taken"
	GoAppRefusedNotAllowed    = "not_allowed"
	GoAppRefusedNewerApp      = "newer_app"
	// a page in a browser can't publish, and nothing is kept running there
	GoAppRefusedFailed = "failed"

	// a new Go app: no folder can have the name, or one has it
	GoAppRefusedName   = "name"
	GoAppRefusedExists = "exists"
	// its repo can't be made or written now
	GoAppRefusedOffline = "offline"
	GoAppRefusedFull    = "full"
	// a team without a directory keeps no private repo
	GoAppRefusedTeamNotReady = "team_not_ready"
)

// Nothing was done.
type GoAppRefusal struct {
	Id string `json:"id"`
	// the core's own words, with what a program or the source said in them
	Text  string `json:"text"`
	cause error
}

// The refusal's id and words.
func (self *GoAppRefusal) Error() string {
	return self.Id + ": " + self.Text
}

// What it came from, for this side alone.
func (self *GoAppRefusal) Unwrap() error {
	return self.cause
}

// A refusal with an id of the list above.
func goAppRefusal(id string, text string, cause error) *GoAppRefusal {
	return &GoAppRefusal{Id: id, Text: text, cause: cause}
}

var (
	// no Go app has that key
	ErrGoAppUnknown = errors.New("go app: there is no such Go app")
	// this app has nothing that runs or builds Go apps
	ErrGoAppNoEngine = errors.New("go app: this app can't run Go apps")
)

// One file of a Go app's source.
type GoAppSourceFile struct {
	// in the folder, as "notes/store.go"
	Path      string `json:"path"`
	Version   string `json:"version"`
	Sha256    string `json:"sha256"`
	ByteCount int64  `json:"byte_count"`
}

// A file that was built.
type GoAppFile struct {
	Sha256        string `json:"sha256"`
	ByteCount     int64  `json:"byte_count"`
	GoVersion     string `json:"go_version"`
	BuiltAtMillis int64  `json:"built_at_millis"`
	// the areas of the bridge it names, without their "ur."
	Areas []string `json:"areas"`
	// where it is in the Go app's repo, or, where that is a git repository, in the person's vault
	Path    string `json:"path"`
	InVault bool   `json:"in_vault,omitempty"`
	Version string `json:"version"`
	// the source it was built from
	Source []*GoAppSourceFile `json:"source,omitempty"`
	// the agent that built it, empty for the person
	AgentName string `json:"agent_name,omitempty"`
	// filled in as it is shown: this app builds with a newer Go
	OlderGo bool `json:"older_go,omitempty"`
}

// A name that a Go app publishes.
type GoAppName struct {
	Host          string `json:"host"`
	Url           string `json:"url"`
	Audience      string `json:"audience"`
	ExpiresMillis int64  `json:"expires_millis,omitempty"`
	// tls/<port>/<host>
	Name string `json:"name"`
}

// How a Go app runs, or last ran, on one device: that device's file in the vault, and what a page shows.
type GoAppRunView struct {
	DeviceId   Id     `json:"device_id"`
	DeviceName string `json:"device_name"`
	ThisDevice bool   `json:"this_device,omitempty"`
	Online     bool   `json:"online,omitempty"`
	RunId      Id     `json:"run_id"`
	State      string `json:"state"`
	// of one that failed, the last line it said, or the engine's words
	ErrorText       string `json:"error_text,omitempty"`
	FileSha256      string `json:"file_sha256"`
	StartedAtMillis int64  `json:"started_at_millis"`
	EndedAtMillis   int64  `json:"ended_at_millis,omitempty"`
	// when another device said so, 0 for this one
	SeenAtMillis int64            `json:"seen_at_millis,omitempty"`
	Names        []*GoAppName     `json:"names,omitempty"`
	Questions    []*GoAppQuestion `json:"questions,omitempty"`
	Idle         bool             `json:"idle,omitempty"`
	EndsWithApp  bool             `json:"ends_with_app,omitempty"`
	// it asked to publish in a page
	PublishRefused bool `json:"publish_refused,omitempty"`
	// that device interprets Go apps, as an installed ur on a Mac does, and it has made this one slow
	Slow bool `json:"slow,omitempty"`
}

// One Go app as a list shows it.
type GoApp struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	RepoId Id     `json:"repo_id"`
	Folder string `json:"folder"`
	// the folder as the file editor opens it, "ur://" with the network, the repo and the folder; "" where that can't be
	// told now. A file of the source is this, "/" and the file's path.
	Address string `json:"address,omitempty"`
	// nil while nothing was built
	File *GoAppFile `json:"file,omitempty"`
	// this device's first
	Runs      []*GoAppRunView  `json:"runs,omitempty"`
	Questions []*GoAppQuestion `json:"questions,omitempty"`
	Building  bool             `json:"building,omitempty"`
	// the agent that built the file, until the person let it do something
	AgentName string `json:"agent_name,omitempty"`
}

// What one Go app's page shows beside its log.
type GoAppPage struct {
	App               *GoApp             `json:"app"`
	Source            []*GoAppSourceFile `json:"source"`
	Build             *GoAppBuild        `json:"build,omitempty"`
	Permissions       []*GoAppPermission `json:"permissions,omitempty"`
	DayBudgetNanoUsd  int64              `json:"day_budget_nano_usd,omitempty"`
	SpentTodayNanoUsd int64              `json:"spent_today_nano_usd,omitempty"`
	// the newest first, on this device
	Acts     []*GoAppAct `json:"acts,omitempty"`
	MoreActs bool        `json:"more_acts,omitempty"`
	// the network's storage is on this device alone, which is off with this app; it can be moved from here
	DataHere    bool `json:"data_here,omitempty"`
	CanMoveData bool `json:"can_move_data,omitempty"`
	// this is a page in a browser, and the person's devices that can publish now
	InPage         bool     `json:"in_page,omitempty"`
	PublishRefused bool     `json:"publish_refused,omitempty"`
	PublisherNames []string `json:"publisher_names,omitempty"`
}

// A device that is to keep a Go app running, with the file it runs.
type goAppKeep struct {
	DeviceId Id         `json:"device_id"`
	File     *GoAppFile `json:"file"`
	AtMillis int64      `json:"at_millis"`
}

// What the person asks of a run on another device.
type goAppOrder struct {
	Kind     string `json:"kind"`
	RunId    Id     `json:"run_id"`
	Question string `json:"question,omitempty"`
	AtMillis int64  `json:"at_millis"`
}

const (
	goAppOrderStop = "stop"
	goAppOrderDeny = "deny"
	// it is still needed
	goAppOrderNeeded = "needed"
)

// A Go app as the vault keeps it.
type goAppRecord struct {
	Key    string `json:"key"`
	RepoId Id     `json:"repo_id"`
	Folder string `json:"folder"`
	Name   string `json:"name"`
	// built last, and what ran last
	File             *GoAppFile    `json:"file,omitempty"`
	Ran              *GoAppFile    `json:"ran,omitempty"`
	DayBudgetNanoUsd int64         `json:"day_budget_nano_usd,omitempty"`
	Keep             []*goAppKeep  `json:"keep,omitempty"`
	Orders           []*goAppOrder `json:"orders,omitempty"`
}

// The most orders that an app's file holds, the newest.
const goAppOrderMaxCount = 32

// Adds what another device is told to do, and drops the oldest past the bound.
func (self *goAppRecord) order(order *goAppOrder) {
	self.Orders = append(self.Orders, order)
	self.Orders = self.Orders[max(0, len(self.Orders)-goAppOrderMaxCount):]
}

// How the Go app is kept running on a device, nil where it isn't.
func (self *goAppRecord) keepOf(deviceId Id) *goAppKeep {
	for _, keep := range self.Keep {
		if keep.DeviceId == deviceId {
			return keep
		}
	}
	return nil
}

// What the host of a Sidecar gives for Go apps.
type GoAppsHost struct {
	// nil where nothing runs here
	Engine GoAppEngine
	// nil where nothing is built here
	Builder GoAppBuilder
	// this app closes with its screen, as on a phone and in a browser, and its Go apps with it
	EndsWithApp bool
	InPage      bool
	// the person can move the network's storage from here
	CanMoveData bool
}

// What the Go apps stand on: the Sidecar's parts, or a test's.
type goAppsParts struct {
	clock      Clock
	log        Logger
	settings   *GoAppSettings
	store      goAppStore
	localStore func() SidecarStore
	network    func(host *GoAppsHost) goAppNetwork
	// a run of its own in the run store
	newRun     func(ctx context.Context, agentId Id) (*HarnessRun, error)
	thisDevice func() (Id, string, error)
	// the devices' names, which their owners chose; nil where none is known
	deviceNames func() map[Id]string
	// the person's other devices that could run one
	places func(ctx context.Context) ([]*GoAppPlace, error)
	// decides another device's request to publish as this person, where it is exactly the one expected. False where none
	// waits
	approvePublish func(ctx context.Context, expected *goAppExpectedPublish, check SidecarPresenceCheck) (bool, error)
	// has the person confirm a save in a browser, right before each try to write it (go_apps_save.go)
	confirmSave func(saving *harnessSaving) func(ctx context.Context) error
	revokeGrant func(ctx context.Context, grantId []byte) error
	// ends this device's Delegations for files that may use less than theirs says (goAppDelegations.settle)
	settle func(ctx context.Context, access func(appKey string, sha256 string) (map[Id]bool, error)) error
	// the network's storage is on this device
	storageHere func() bool
	// makes the repo of new Go apps
	repos gitRepositoryNetwork
	// calls changed as the vault's Go apps change, with whether only questions and answers about logs did, until the
	// answer runs
	watch func(ctx context.Context, changed func(logOnly bool)) func()
}

// The Go apps of the person whose device this is. Safe for concurrent use.
type GoApps struct {
	parts        *goAppsParts
	ctx          context.Context
	cancel       context.CancelFunc
	changeCounts *goAppChanges

	// one start, stop or change of a run at a time, for each Go app
	startLock sync.Mutex
	// one new Go app at a time
	newLock sync.Mutex

	stateLock      sync.Mutex
	host           *GoAppsHost
	keyRuns        map[string]*goAppLive
	keyBuilds      map[string]*goAppBuilding
	preparing      *goAppPreparing
	isPrepared     bool
	keyLogs        map[string]*goAppLog
	keyStatus      map[string]*goAppStatusWrite
	lastListenerId int
	idListeners    map[int]func(key string, logOnly bool)

	logsElsewhere *goAppLogsElsewhere
}

// Registers the Go apps as a component that a Sidecar makes at its first use.
func init() {
	registerComputeComponent(goAppsComponentName, func(sidecar *Sidecar) (*GoApps, error) {
		return newGoApps(sidecar.ctx, newGoAppsSidecarParts(sidecar, DefaultGoAppSettings())), nil
	}, (*GoApps).close)
}

// The person's Go apps. ErrComputeComponentUnavailable before the Sidecar started and after it closed.
func (self *Sidecar) GoApps() (*GoApps, error) {
	return sidecarComputeComponent[GoApps](self, goAppsComponentName)
}

// Starts the Go apps of one Sidecar, or of a test's parts.
func newGoApps(ctx context.Context, parts *goAppsParts) *GoApps {
	ctx, cancel := context.WithCancel(ctx)
	return &GoApps{
		parts: parts, ctx: ctx, cancel: cancel, changeCounts: newGoAppChanges(), host: &GoAppsHost{}, keyRuns: map[string]*goAppLive{}, keyBuilds: map[string]*goAppBuilding{},
		keyLogs: map[string]*goAppLog{}, keyStatus: map[string]*goAppStatusWrite{}, idListeners: map[int]func(key string, logOnly bool){},
		logsElsewhere: newGoAppLogsElsewhere(),
	}
}

// Gives the engine and the builder, once, as the host starts. From then on this device runs what the person keeps
// running on it, and does what their other devices ask of its runs.
func (self *GoApps) SetHost(host *GoAppsHost) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.host = host
	}()
	if host.Engine != nil {
		go self.follow()
	}
}

// Ends as the Sidecar closes, and with it every run: how long the host's engine and builder are needed.
func (self *GoApps) Context() context.Context {
	return self.ctx
}

// Ends every run here, as the app closes.
func (self *GoApps) close() {
	self.cancel()
	for _, live := range self.lives() {
		live.run.cancel(errGoAppEnded)
		self.awaitEnd(live)
	}
}

// What the host gave last.
func (self *GoApps) theHost() *GoAppsHost {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.host
}

// Calls changed with the key of a Go app that isn't as it was, "" for any, and with whether its log alone grew, until
// the answer runs. changed returns at once.
func (self *GoApps) Follow(changed func(key string, logOnly bool)) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lastListenerId += 1
	id := self.lastListenerId
	self.idListeners[id] = changed
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.idListeners, id)
	}
}

// Counts a change and calls the listeners, outside the lock.
func (self *GoApps) notify(key string, logOnly bool) {
	self.changeCounts.note(key, logOnly)
	listeners := func() []func(string, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		listeners := []func(string, bool){}
		for _, listener := range self.idListeners {
			listeners = append(listeners, listener)
		}
		return listeners
	}()
	for _, listener := range listeners {
		listener(key, logOnly)
	}
}

// The key of the Go app whose source is in folder.
func GoAppKey(repoId Id, folder string) string {
	return repoId.String() + ":" + folder
}

// The repo and the folder in a Go app's key.
func parseGoAppKey(key string) (Id, string, error) {
	repo, folder, ok := strings.Cut(key, ":")
	repoId, err := ParseId(repo)
	if !ok || err != nil || repoId == (Id{}) {
		return Id{}, "", ErrGoAppUnknown
	}
	folder = strings.TrimSuffix(strings.TrimPrefix(folder, "/"), "/")
	if folder == "" || folder == "." {
		return repoId, "", nil
	}
	// a key is one text for one folder, so one that is written otherwise is none
	if inside, err := evsPlacePath(folder); err != nil || inside != folder {
		return Id{}, "", ErrGoAppUnknown
	}
	return repoId, folder, nil
}

// The vault's file of one Go app.
func goAppRecordPath(key string) string {
	return goAppVaultAppDirectory + "/" + goAppFileName(key)
}

// The vault's file with the built program of one Go app.
func goAppBuiltPath(key string) string {
	return goAppVaultBuiltDirectory + "/" + goAppFileName(key)
}

// The vault's file in which one device says how it runs a Go app.
func goAppStatusPath(deviceId Id, key string) string {
	return goAppVaultDeviceDirectory + "/" + deviceId.String() + "/" + goAppFileName(key)
}

// The Go app's file in the vault. One that isn't there yet has its key, folder and name alone.
func (self *GoApps) record(ctx context.Context, key string) (*goAppRecord, error) {
	repoId, folder, err := parseGoAppKey(key)
	if err != nil {
		return nil, err
	}
	record := &goAppRecord{}
	if _, err := loadGoAppFile(ctx, self.parts.store, goAppRecordPath(key), record); err != nil {
		return nil, err
	}
	record.fill(key, repoId, folder)
	return record, nil
}

// Writes what the key says into a record, over anything that stands there.
func (self *goAppRecord) fill(key string, repoId Id, folder string) {
	self.Key, self.RepoId, self.Folder = key, repoId, folder
	self.Name = folder[strings.LastIndex(folder, "/")+1:]
	if self.Name == "" {
		self.Name = "app"
	}
}

// Changes the Go app's file in the vault, again on the newest where another device wrote it meanwhile.
func (self *GoApps) changeRecord(ctx context.Context, key string, edit func(record *goAppRecord) error) (*goAppRecord, error) {
	repoId, folder, err := parseGoAppKey(key)
	if err != nil {
		return nil, err
	}
	return changeGoAppFile(ctx, self.parts.store, goAppRecordPath(key), func(record *goAppRecord) (bool, error) {
		record.fill(key, repoId, folder)
		return true, edit(record)
	})
}

// What a file may do. A file that nobody let do anything has an empty one.
func (self *GoApps) grants(ctx context.Context, key string, sha256 string) (*GoAppGrants, error) {
	grants := &GoAppGrants{}
	if _, err := loadGoAppFile(ctx, self.parts.store, goAppGrantsPath(sha256), grants); err != nil {
		return nil, err
	}
	if grants.AppKey != "" && grants.AppKey != key {
		// the same bytes, built from another folder: what was allowed there doesn't count here
		grants = &GoAppGrants{}
	}
	grants.AppKey, grants.Sha256 = key, sha256
	return grants, nil
}

// Changes what one exact file may do, as changeRecord does.
func (self *GoApps) changeGrants(ctx context.Context, key string, sha256 string, edit func(grants *GoAppGrants) error) (*GoAppGrants, error) {
	return changeGoAppFile(ctx, self.parts.store, goAppGrantsPath(sha256), func(grants *GoAppGrants) (bool, error) {
		if grants.AppKey != "" && grants.AppKey != key {
			*grants = GoAppGrants{}
		}
		grants.AppKey, grants.Sha256 = key, sha256
		return true, edit(grants)
	})
}

// A program can't ask for any of this.
func goAppPersonCalls(ctx context.Context) error {
	if SidecarProgramCalls(ctx) {
		return ErrSidecarActMode
	}
	return nil
}

// Every Go app of the person's, by name.
func (self *GoApps) List(ctx context.Context) ([]*GoApp, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return nil, err
	}
	names, err := self.parts.store.list(ctx, goAppVaultAppDirectory)
	if err != nil {
		return nil, err
	}
	statuses, err := self.statuses(ctx)
	if err != nil {
		return nil, err
	}
	keys := map[string]bool{}
	apps := []*GoApp{}
	for _, name := range names {
		record := &goAppRecord{}
		if version, err := loadGoAppFile(ctx, self.parts.store, goAppVaultAppDirectory+"/"+name, record); err != nil {
			return nil, err
		} else if version == "" || goAppFileName(record.Key) != name {
			continue
		}
		keys[record.Key] = true
		app, err := self.appOf(ctx, record, statuses[name])
		if err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	for _, key := range self.buildingKeys() {
		if !keys[key] {
			record, err := self.record(ctx, key)
			if err != nil {
				return nil, err
			}
			app, err := self.appOf(ctx, record, nil)
			if err != nil {
				return nil, err
			}
			apps = append(apps, app)
		}
	}
	slices.SortFunc(apps, func(a *GoApp, b *GoApp) int {
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return strings.Compare(a.Key, b.Key)
	})
	self.addAddresses(apps...)
	return apps, nil
}

// What the person's other devices last said, by the Go app's name in the vault. nil names every device.
func (self *GoApps) statuses(ctx context.Context) (map[string][]*GoAppRunView, error) {
	thisId, _, err := self.parts.thisDevice()
	if err != nil {
		return nil, err
	}
	devices, err := self.parts.store.list(ctx, goAppVaultDeviceDirectory)
	if err != nil {
		return nil, err
	}
	online := map[Id]bool{}
	if places, err := self.parts.places(ctx); err == nil {
		for _, place := range places {
			online[place.DeviceId] = place.Online
		}
	}
	statuses := map[string][]*GoAppRunView{}
	for _, device := range devices {
		deviceId, err := ParseId(device)
		if err != nil || deviceId == thisId {
			continue
		}
		names, err := self.parts.store.list(ctx, goAppVaultDeviceDirectory+"/"+device)
		if err != nil {
			return nil, err
		}
		for _, name := range names {
			status := &GoAppRunView{}
			if version, err := loadGoAppFile(ctx, self.parts.store, goAppVaultDeviceDirectory+"/"+device+"/"+name, status); err != nil {
				return nil, err
			} else if version == "" || status.DeviceId != deviceId {
				continue
			}
			status.ThisDevice, status.Online = false, online[deviceId]
			statuses[name] = append(statuses[name], status)
		}
	}
	return statuses, nil
}

// One Go app with how it runs here and, as statuses say, elsewhere.
func (self *GoApps) appOf(ctx context.Context, record *goAppRecord, statuses []*GoAppRunView) (*GoApp, error) {
	app := &GoApp{Key: record.Key, Name: record.Name, RepoId: record.RepoId, Folder: record.Folder, File: self.shownFile(record.File), Building: self.isBuilding(record.Key)}
	if own := self.ownRun(ctx, record.Key); own != nil {
		app.Runs = append(app.Runs, own)
	}
	app.Runs = append(app.Runs, statuses...)
	ids := map[Id]bool{}
	for _, run := range app.Runs {
		ids[run.DeviceId] = true
		app.Questions = append(app.Questions, run.Questions...)
	}
	for _, keep := range record.Keep {
		if !ids[keep.DeviceId] {
			// it was told to run it and doesn't yet
			app.Runs = append(app.Runs, &GoAppRunView{DeviceId: keep.DeviceId, DeviceName: self.deviceName(ctx, keep.DeviceId), State: GoAppStateWaiting, FileSha256: keep.File.Sha256})
		}
	}
	if app.File != nil && app.File.AgentName != "" {
		grants, err := self.grants(ctx, record.Key, app.File.Sha256)
		if err != nil {
			return nil, err
		}
		if len(grants.Permissions) == 0 {
			app.AgentName = app.File.AgentName
		}
	}
	return app, nil
}

// The file as a page shows it, with whether a newer Go is here.
func (self *GoApps) shownFile(file *GoAppFile) *GoAppFile {
	if file == nil {
		return nil
	}
	shown := *file
	if builder := self.theHost().Builder; builder != nil {
		goVersion, _ := builder.GoAppToolchain()
		shown.OlderGo = goVersion != "" && goAppGoVersionLess(shown.GoVersion, goVersion)
	}
	return &shown
}

// The name of a device of the person's, "" for one that isn't known.
func (self *GoApps) deviceName(ctx context.Context, deviceId Id) string {
	if thisId, thisName, err := self.parts.thisDevice(); err == nil && thisId == deviceId {
		return thisName
	}
	places, err := self.parts.places(ctx)
	if err != nil {
		return ""
	}
	for _, place := range places {
		if place.DeviceId == deviceId {
			return place.DeviceName
		}
	}
	return ""
}

// The remote of each of the network's general repos that has one now, which its files' addresses begin with.
func (self *GoApps) repoRemotes() map[Id]string {
	network := self.network().design()
	kinds := map[Id]protocol.RepoKind{}
	for _, repoId := range network.RepoIds() {
		if kind := network.RepoKind(repoId); kind == protocol.RepoKind_REPO_KIND_GENERAL {
			kinds[repoId] = kind
		}
	}
	remotes := map[Id]string{}
	for repoId, remote := range network.EvsRepoRemotes(kinds) {
		if remote.Url != "" && kinds[repoId] == protocol.RepoKind_REPO_KIND_GENERAL {
			remotes[repoId] = remote.Url
		}
	}
	return remotes
}

// Gives each Go app its folder's address.
func (self *GoApps) addAddresses(apps ...*GoApp) {
	remotes := self.repoRemotes()
	for _, app := range apps {
		if remote := remotes[app.RepoId]; remote != "" {
			app.Address = strings.TrimSuffix(remote+"/"+app.Folder, "/")
		}
	}
}

// The repo and the path of a file editor's address, or of a Go app's key.
func (self *GoApps) parseAddress(address string) (Id, string, error) {
	if !strings.HasPrefix(address, gitRemoteScheme) {
		return parseGoAppKey(address)
	}
	for repoId, remote := range self.repoRemotes() {
		if rest, ok := strings.CutPrefix(address, remote); ok && (rest == "" || rest[0] == '/') {
			// a path of the editor's own that names another branch has "@" here, and no Go app is built from one
			return parseGoAppKey(repoId.String() + ":" + strings.Trim(rest, "/"))
		}
	}
	return Id{}, "", ErrGoAppUnknown
}

// The key of the Go app that address is or lies in: its folder, or a file or a folder in it, named as a key is or as the
// file editor names it. ErrGoAppUnknown where no folder above it has a go.mod.
func (self *GoApps) Resolve(ctx context.Context, address string) (string, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return "", err
	}
	repoId, folder, err := self.parseAddress(address)
	if err != nil {
		return "", err
	}
	repo := self.network().evsRepo(repoId)
	if repo == nil {
		return "", ErrGoAppUnavailable
	}
	for {
		if _, _, err := readGoAppEvsFile(ctx, repo, strings.TrimPrefix(folder+"/go.mod", "/"), self.parts.settings.StoreByteCount); err == nil {
			return GoAppKey(repoId, folder), nil
		} else if !errors.Is(err, ErrEvsPathAbsent) {
			return "", err
		}
		if folder == "" {
			return "", ErrGoAppUnknown
		}
		folder = folder[:max(0, strings.LastIndex(folder, "/"))]
	}
}

// The network as the host's present runs reach it.
func (self *GoApps) network() goAppNetwork {
	return self.parts.network(self.theHost())
}

// One Go app's page.
func (self *GoApps) Page(ctx context.Context, key string) (*GoAppPage, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return nil, err
	}
	record, err := self.record(ctx, key)
	if err != nil {
		return nil, err
	}
	source, err := self.readSource(ctx, record.RepoId, record.Folder)
	if err != nil && (record.File == nil || !errors.Is(err, ErrGoAppUnknown)) {
		return nil, err
	}
	statuses, err := self.statuses(ctx)
	if err != nil {
		return nil, err
	}
	app, err := self.appOf(ctx, record, statuses[goAppFileName(key)])
	if err != nil {
		return nil, err
	}
	self.addAddresses(app)
	host, network := self.theHost(), self.network()
	page := &GoAppPage{App: app, Source: source.list(), Build: self.buildOf(key), DayBudgetNanoUsd: record.DayBudgetNanoUsd,
		DataHere: host.EndsWithApp && self.parts.storageHere(), CanMoveData: host.CanMoveData, InPage: host.InPage}
	if page.Build != nil && record.File != nil {
		page.Build.SourceMoved = source.moved(record.File)
	}
	if record.File != nil {
		grants, err := self.grants(ctx, key, record.File.Sha256)
		if err != nil {
			return nil, err
		}
		page.Permissions = self.shownPermissions(ctx, grants)
	}
	if log, err := self.logOf(key); err == nil {
		count := 0
		page.Acts, count = log.lastActs()
		page.MoreActs = len(page.Acts) < count
	}
	if host.InPage {
		page.PublisherNames = network.listenDevices()
		page.PublishRefused = 0 < len(app.Runs) && app.Runs[0].ThisDevice && app.Runs[0].PublishRefused
	}
	return page, nil
}

// The permissions that hold now.
func (self *GoAppGrants) standing(now time.Time) []*GoAppPermission {
	return slices.DeleteFunc(slices.Clone(self.Permissions), func(permission *GoAppPermission) bool {
		return permission.ExpiresMillis != 0 && permission.ExpiresMillis <= now.UnixMilli()
	})
}

// The permissions that hold now, each with its device's name.
func (self *GoApps) shownPermissions(ctx context.Context, grants *GoAppGrants) []*GoAppPermission {
	shown := []*GoAppPermission{}
	idNames := map[Id]string{}
	for _, permission := range grants.standing(self.parts.clock.Now()) {
		named := *permission
		if deviceId := permission.DeviceId; deviceId != nil {
			if _, ok := idNames[*deviceId]; !ok {
				idNames[*deviceId] = self.deviceName(ctx, *deviceId)
			}
			named.DeviceName = idNames[*deviceId]
		}
		shown = append(shown, &named)
	}
	return shown
}

// The lines of a Go app's log on one device, nil for this one: at most limit of those that hold search, before the
// line beforeSeq, 0 for the newest, the oldest first, and whether there are more (LogPage).
func (self *GoApps) Log(ctx context.Context, key string, deviceId *Id, search string, beforeSeq uint64, limit int) ([]*GoAppLogLine, bool, error) {
	page, err := self.LogPage(ctx, &GoAppLogArgs{Key: key, DeviceId: deviceId, Search: search, BeforeSeq: beforeSeq, Limit: limit})
	if err != nil {
		return nil, false, err
	}
	return page.Lines, page.More, nil
}

// The log of a Go app's last run here, for an agent. Another run's holds what that one read, so it taints the agent's
// first; the agent's own Go app is under the same taint already.
func (self *GoApps) LogForAgent(ctx context.Context, key string, agent *GoAppAgentRun, search string, beforeSeq uint64, limit int) ([]*GoAppLogLine, bool, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return nil, false, err
	}
	if agent == nil || agent.Run == nil {
		return nil, false, ErrGoAppUnavailable
	}
	self.stateLock.Lock()
	last := self.keyRuns[key]
	self.stateLock.Unlock()
	if last == nil || last.run.agent == nil || last.run.harness.Id() != agent.Run.Id() {
		if err := agent.Run.Taint(ctx, RunTaintUntrustedData); err != nil {
			return nil, false, err
		}
	}
	return self.Log(ctx, key, nil, search, beforeSeq, limit)
}

// The Go app's log on this device, opened once.
func (self *GoApps) logOf(key string) (*goAppLog, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if log := self.keyLogs[key]; log != nil {
		return log, nil
	}
	log, err := newGoAppLog(self.parts.localStore(), self.parts.clock, key, self.parts.settings.LogByteCount, func() {
		self.notify(key, true)
		self.wakeLogAnswers(key)
	})
	if err != nil {
		return nil, err
	}
	self.keyLogs[key] = log
	return log, nil
}

// Sets what a Go app may spend in a day, 0 for nothing. In a browser more than before takes the person's presence key.
func (self *GoApps) SetDayBudget(ctx context.Context, key string, nanoUsd int64) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	if nanoUsd < 0 {
		return goAppRefusal(GoAppRefusedFailed, "a budget is not less than nothing", nil)
	}
	saving := goAppBudgetSaving(key, nanoUsd)
	confirm := self.parts.confirmSave(saving)
	if _, err := self.changeRecord(ctx, key, func(record *goAppRecord) error {
		if record.DayBudgetNanoUsd < nanoUsd {
			saving.facts = goAppBudgetFacts(record.Name, nanoUsd)
			if err := confirm(ctx); err != nil {
				return err
			}
		}
		record.DayBudgetNanoUsd = nanoUsd
		return nil
	}); err != nil {
		return err
	}
	self.notify(key, false)
	return nil
}

// Whether the version a, as "go1.27.1", is older than b.
func goAppGoVersionLess(a string, b string) bool {
	parts := func(version string) [3]int {
		numbers := [3]int{}
		for i, part := range strings.SplitN(strings.TrimPrefix(version, "go"), ".", 3) {
			for _, digit := range part {
				if digit < '0' || '9' < digit {
					break
				}
				numbers[i] = numbers[i]*10 + int(digit-'0')
			}
		}
		return numbers
	}
	older, newer := parts(a), parts(b)
	return slices.Compare(older[:], newer[:]) < 0
}

// The Sidecar's parts.
func newGoAppsSidecarParts(sidecar *Sidecar, settings *GoAppSettings) *goAppsParts {
	store := &goAppVault{sidecar: sidecar, maxByteCount: settings.StoreByteCount}
	delegations := &goAppDelegations{sidecar: sidecar, store: store}
	return &goAppsParts{
		clock: sidecar.clock, log: sidecar.log, settings: settings, store: store,
		localStore: sidecar.LocalStore,
		network: func(host *GoAppsHost) goAppNetwork {
			return &goAppSidecarNetwork{sidecar: sidecar, store: store, settings: settings, delegations: delegations, inPage: host.InPage, withApp: host.EndsWithApp}
		},
		newRun: sidecar.newGoAppHarnessRun,
		thisDevice: func() (Id, string, error) {
			identity := sidecar.Identity()
			if identity == nil {
				return Id{}, "", ErrSidecarNoIdentity
			}
			return identity.SidecarId, sidecar.deviceNames()[identity.SidecarId], nil
		},
		deviceNames:    sidecar.deviceNames,
		places:         sidecar.goAppPlaces,
		approvePublish: sidecar.approveGoAppPublish,
		confirmSave:    sidecar.confirmGoAppSave,
		revokeGrant:    sidecar.EndTlsPublishGrant,
		settle:         delegations.settle,
		storageHere:    func() bool { return sidecar.StorageStatus().HolderThis },
		repos:          &gitRepositorySidecarNetwork{sidecar: sidecar},
		watch:          store.watch,
	}
}

// A run of a Go app's own in the run store, tainted by nothing yet.
func (self *Sidecar) newGoAppHarnessRun(ctx context.Context, agentId Id) (*HarnessRun, error) {
	runs, err := self.Runs()
	if err != nil {
		return nil, err
	}
	runId := NewId()
	// its own name, and not marked as the native harness's: no agent's model is behind it
	if err := runs.Create(ctx, &RunFile{RunId: runId, Harness: GoAppRunHarnessName}); err != nil {
		return nil, err
	}
	approvals, err := newHarnessGateApprovals(self)
	if err != nil {
		approvals = nil
	}
	return NewHarnessRun(ctx, &HarnessRunArgs{RunId: runId, AgentId: agentId, Runs: runs, Gate: self, Approvals: approvals})
}

// What the vault keeps of the Go apps besides the logs on their way.
var goAppVaultWatchedPaths = []string{goAppVaultFileDirectory, goAppVaultAppDirectory, goAppVaultDeviceDirectory, goAppVaultBuiltDirectory,
	goAppVaultWriterDirectory, goAppVaultHomePath}

// Hears of changes to the vault's Go apps: a subscription to what lies in their directory.
func (self *goAppVault) watch(ctx context.Context, changed func(logOnly bool)) func() {
	repo, err := self.repo()
	if err != nil {
		return func() {}
	}
	subscription, err := repo.Subscribe(ctx, &EvsSubscribeArgs{Paths: slices.Concat(goAppVaultWatchedPaths, goAppVaultLogDirectories), Changes: func(change *EvsRepoChange) {
		logOnly := !change.WholeRef && !change.Gap && 0 < len(change.Paths) &&
			!slices.ContainsFunc(change.Paths, func(path string) bool { return !slices.Contains(goAppVaultLogDirectories, path) })
		// on the subscriber's goroutine, which must not block
		go changed(logOnly)
	}})
	if err != nil {
		return func() {}
	}
	return subscription.Close
}

// A kind that a Go app's source can lie in.
func goAppSourceKind(kind protocol.RepoKind) bool {
	return kind == protocol.RepoKind_REPO_KIND_GENERAL
}
