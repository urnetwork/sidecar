// ur daemon (§5.8, D-CORE-9): one per instance, holding <state>/lock, serving the instance's socket or pipe to
// callers of its own uid. It wires SidecarInstance on the OS backend and newOsKeyStore's wrap of U, the Daemon, and a
// Sidecar per network sidecar.json records, all on the one instance, so one U opens every network (CORE-M6-01), plus
// one unenrolled Sidecar a further network's enrollment takes. Each is unlocked by the key store's wrap at start when
// it can be. Each Sidecar it starts follows its network's §7.9 log through its config follower, the network's one
// judge of the log, which the network's bridge is built over when ur tun first asks (daemon_config.go; QD-796). Its
// control methods are the person's commands, a network-scoped one acting on its network argument, else
// .ur's, else the only network (CORE-M3-05), a name resolving through the hosted networks' own label tables under the
// settings' user root (daemon_labels.go); the git mode resolves a session's <net> and hands it to §11's git service,
// and the mcp mode is §16's server (mcp.McpServer), one go-sdk session per relay connection, which only this binary
// links (D-MCP-1, D-MCP-2). Its logs go to stderr, never stdout, and to <state>/log (daemon_log_file.go).
//
// --auto-spawned is the relay's: such a daemon exits when idle. --unit is its unit's (install-daemon), and never
// idles out; neither does a daemon a person runs by hand. Each waits its turn where another still holds the lock
// (daemon_once_free.go). On a Linux release each runs the person's daily update check,
// and once ur update puts another release at ur's stable path it restarts at its idle minute (daemon_update.go).
// A ur older than the one that last ran the instance refuses to, except at that one's path or with --allow-older, and
// even there where it cannot read what that one wrote (daemon_release.go). --app-ur names the app's installed ur that
// this one is a copy of (app_daemon_copy.go).
// --ephemeral keeps everything in memory, for an ephemeral enrollment (§5.6). --port sets the first port of the local
// services and --listen the addresses they bind, every interface otherwise (owner decision 84; plan-CORE-cli-ui-missing
// #6). Service urls come from §18.9's host table, the one copy of those names (QD-119), and every dial goes through
// HTTPS_PROXY when it names a proxy (https_proxy.go); a table or a proxy ur cannot use runs no Sidecar, and status says
// why.
//
// --cloud-boot=gcp|aws is a cloud VM image's unit's (D-CORE-26): while the instance records no network, the daemon
// reads the wizard's invite from the cloud's metadata, enrolls with it and writes its boot record to the serial
// console before it serves, and once enrolled never reads the metadata again (cloud_boot.go). It needs --listen naming
// loopback alone, state on disk and an unprivileged user, and refuses a host with no serial console.

package cli

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/filedoc"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/storageengines"
	"github.com/urnetwork/sidecar/timezone"
	"github.com/urnetwork/sidecar/tlsacme"
	"github.com/urnetwork/sidecar/tuning"
	"github.com/urnetwork/sidecar/urhelp"
)

// The control methods ur's commands call (§5.8). Each name is a reading: §5.8 names the mode, not the methods.
const (
	urMethodStatus         = "status"
	urMethodUnlock         = "unlock"
	urMethodLock           = "lock"
	urMethodEnroll         = "enroll"
	urMethodKeychainPass   = "keychain.pass"
	urMethodKeychainRotate = "keychain.rotate"
)

// unlock's notification: the key store is closed, and its own dialog asks the person now.
const urNotificationKeyStoreDialog = "unlock.dialog"

// The directory in <state> that holds a key store's files: DPAPI blobs, or a headless host's key file.
const urKeyStoreDirectoryName = "keystore"

func init() {
	registerUrCommand(&urCommand{
		name:    "daemon",
		usage:   "  ur daemon [--auto-spawned | --unit] [--app-started] [--allow-older] [--app-ur=<path>] [--ephemeral] [--port=<port>] [--listen=<ip>...] [--mcp-evs-read-extension=<name>] [--cloud-boot=<cloud>]",
		summary: "run the instance's daemon in the foreground",
		run:     runUrDaemon,
	})
}

// §11's git service, which EVS1-M2-38 assigns (EvsClient.ServeGit): nil until then, and the git mode refuses every
// session with git's ERR line.
var urDaemonGitService sidecar.DaemonGitService

// status's params.
type urStatusParams struct {
	AppReached    bool `json:"app_reached,omitempty"`
	AppWasOffline bool `json:"app_was_offline,omitempty"`
	Stats         bool `json:"stats,omitempty"`
	// Include the latest api clock in status, or return only that reading for update and doctor.
	IncludeClock bool `json:"include_clock,omitempty"`
	ClockOnly    bool `json:"clock_only,omitempty"`
}

// A store on this host holding a readable network credential, as status names it: the parts for an app's own sentence
// (sidecar.SidecarHostCredentialStore), and ur's.
type urCredentialStore struct {
	Kind         string `json:"kind"`
	Browser      string `json:"browser,omitempty"`
	Version      string `json:"version,omitempty"`
	CleanVersion string `json:"clean_version,omitempty"`
	Off          bool   `json:"off,omitempty"`
	// In a person's words, with what to do about it.
	Advice string `json:"advice"`
}

// The store as status names it.
func urCredentialStoreOf(store sidecar.SidecarHostCredentialStore) urCredentialStore {
	return urCredentialStore{
		Kind: store.Kind, Browser: store.Browser, Version: store.Version, CleanVersion: store.CleanVersion, Off: store.Off, Advice: store.Advice(),
	}
}

// status's reply: nothing secret, which the daemon's reply walk holds it to.
type urStatusReply struct {
	ApiClock   *urUpdateApiClock `json:"api_clock,omitempty"`
	Version    string            `json:"version,omitempty"`
	Instance   string            `json:"instance"`
	State      string            `json:"state,omitempty"`
	Reason     string            `json:"reason,omitempty"`
	IdleLocked bool              `json:"idle_locked,omitempty"`
	Generation int64             `json:"generation,omitempty"`
	// Why no Sidecar runs, when none does.
	NoSidecar string `json:"no_sidecar,omitempty"`
	// Which store wraps U: keychain, dpapi, secret_service, key_file, pass, or unavailable where that cannot be told.
	KeyStore string `json:"key_store"`
	// What keeps ur from that store: unreached, closed, failed or unknown (osKeyStoreWait).
	KeyStoreWait string `json:"key_store_wait,omitempty"`
	// The key store was tried and didn't open the keychain, and a pass is set, which would.
	PassOpens bool `json:"pass_opens,omitempty"`
	// How long until another pass is taken, after too many wrong ones.
	PassRetryAfterMs int64 `json:"pass_retry_after_ms,omitempty"`
	// The stores on this host holding a readable network credential (D-TRUST-3), with no path and no value.
	CredentialStores []urCredentialStore   `json:"credential_stores,omitempty"`
	Stats            *sidecar.SidecarStats `json:"stats,omitempty"`
	// Each network the daemon hosts, a failed one among them (CORE-M6-01).
	Networks []urNetworkStatus `json:"networks,omitempty"`
	// The local services' listeners, those the LAN reaches marked (§22.5).
	LocalListeners []sidecar.DaemonLocalListenerStatus `json:"local_listeners,omitempty"`
	// The sockets and live shares the daemon holds, each keeping it up (§5.8, §9.9).
	Sockets    int `json:"sockets,omitempty"`
	LiveShares int `json:"live_shares,omitempty"`
	// The device clock, where the daemon's measure has it wrong (DESIGN-MCP.md §51.27; sidecar device_clock.go).
	ClockSkew *sidecar.DeviceClockSkew `json:"clock_skew,omitempty"`
	// Ending this daemon now loses an enclave that was made in the person's own cloud and waits for their yes
	// (sidecar's Daemon.EndingLosesEnclave).
	EndingLosesEnclave bool `json:"ending_loses_enclave,omitempty"`
	// One of Networks needs a newer version than this one.
	UpdateRequired bool `json:"update_required,omitempty"`
	// The URnetwork app runs this daemon in its own process, so the app's update is the daemon's.
	InApp bool `json:"in_app,omitempty"`
}

// The networks that wait for the pass set before their keys were lost.
func (self *urStatusReply) lostPassNetworks() []sidecar.Id {
	var networkIds []sidecar.Id
	for _, network := range self.Networks {
		if network.LostPassOpens {
			networkIds = append(networkIds, network.NetworkId)
		}
	}
	return networkIds
}

// A new device's check of its network's log: how many of its entries it has been through.
type urConfigChecking struct {
	Done  uint64 `json:"done"`
	Total uint64 `json:"total"`
}

// One hosted network in status: ids and its state, nothing secret.
type urNetworkStatus struct {
	NetworkId sidecar.Id `json:"network_id"`
	// The network's label, else its alias, as `.ur` names it. Empty while the daemon read neither.
	Name      string      `json:"name,omitempty"`
	SidecarId *sidecar.Id `json:"sidecar_id,omitempty"`
	State     string      `json:"state"`
	Reason    string      `json:"reason,omitempty"`
	// Locked by the idle time alone: the next use opens it (SidecarStatus.IdleLocked).
	IdleLocked bool  `json:"idle_locked,omitempty"`
	Generation int64 `json:"generation,omitempty"`
	// Its keys are lost here, and the pass set before that opens it (SidecarInstance.PassOpensLostNetworks): unlock takes it.
	LostPassOpens bool `json:"lost_pass_opens,omitempty"`
	// The person started over here, and the new device isn't signed in yet.
	StartedOver bool `json:"started_over,omitempty"`
	// The devices kept here beside the one in place that can come back, the newest first (keychain.start_over.take_back).
	KeptDevices []sidecar.DaemonKeptDevice `json:"kept_devices,omitempty"`
	// Why none of them can come back now: take_back_shared, take_back_machines, take_back_admitted or take_back_unchecked
	// (Sidecar.DaemonTakeBackState).
	TakeBackState string `json:"take_back_state,omitempty"`
	// Which storage this device goes on in after it started over: own, joined, or "" (Sidecar.StorageStart).
	StorageStart string `json:"storage_start,omitempty"`
	// The network's config follower (daemon_config.go): standing, waiting, or refused and why, and the log position it
	// verified. Empty where the daemon runs none.
	Config       string `json:"config,omitempty"`
	ConfigReason string `json:"config_reason,omitempty"`
	ConfigPin    uint64 `json:"config_pin,omitempty"`
	// What other devices say of this one's copy of the network's log (status_witness.go), nil where nothing compares it.
	Witness *urNetworkWitness `json:"witness,omitempty"`
	// Not connected because the network had as many devices connected as its plan allows: when this one tries again, in ms
	// since the epoch; 0 for not so.
	DeviceLimitRetryMs int64 `json:"device_limit_retry_ms,omitempty"`
	// That limit with how many devices are connected of how many, once it is known.
	DeviceLimit *sidecar.QuotaRefusal `json:"device_limit,omitempty"`
	// How far a new device's check of the network's log is, nil outside one.
	ConfigChecking *urConfigChecking `json:"config_checking,omitempty"`
	// Where this device stands with the network's log (cmd_status_standing.go). Nil until it was read to its end.
	Standing *urNetworkStanding `json:"standing,omitempty"`
	// The folders of sessions kept here, which ur status asks for itself (kept.count). Nil where it didn't.
	kept *urKeptCount
	// Where the log is held (§16.6): the position of the base that turned on the features ConfigLacks names, which this
	// release does not implement. Nothing past it applies here before an update. Zero while the log follows on.
	ConfigHeldAt uint64 `json:"config_held_at,omitempty"`
	ConfigLacks  string `json:"config_lacks,omitempty"`
	// Where a recovery took effect that this device refuses, holding a veto (§7.9's precedence row), and the device it
	// admitted, if it admitted one: this device stands before it until the log reverses it. Zero while nothing is refused.
	RecoveryRefusedAt  uint64      `json:"recovery_refused_at,omitempty"`
	RecoveredSidecarId *sidecar.Id `json:"recovered_sidecar_id,omitempty"`
	// Since when the network's K_sock has been due to change with no Owner's or Admin's device having done it (§9.4's
	// socket_key_overdue), unix milliseconds. Absent while it is not overdue.
	SocketKeyOverdueSinceMs int64 `json:"socket_key_overdue_since_ms,omitempty"`
	// The number the person compares on another of their devices before they approve this one there, 60 digits: the device
	// is on the network, and nothing of their own opens to it until then (DESIGN §8.5). Empty for a device that waits for
	// nobody.
	ApproveSafetyNumber string `json:"approve_safety_number,omitempty"`
	// The search index's share of the network's storage as the Sidecar last read it (D-QUOTA-10): counts and a time,
	// nothing secret. Absent before any read.
	IndexShare *sidecar.SidecarIndexShare `json:"index_share,omitempty"`
	// Where in the log the removals stand that this device signed and no other device has shown that it holds
	// (status_removals.go).
	UnwitnessedRemovals []uint64 `json:"unwitnessed_removals,omitempty"`
	// The optional lines of the compute policy that this build ignores, by name (attest_policy_optional.go).
	PolicyIgnored []string `json:"policy_ignored,omitempty"`
	// The network's first record and what an app's set-up page asks beside it (setNetworkStart): "" while its log was not
	// read yet, absent, asked, return or started.
	NetworkStart string `json:"network_start,omitempty"`
	// The sidecar_id of the device that started it, where this one anchored on its first use.
	NetworkStarter string `json:"network_starter,omitempty"`
	// The hash of the person's recovery code that counts now, in hex; none; or "" while that isn't known here.
	RecoveryKeyHash string `json:"recovery_key_hash,omitempty"`
	// The hash, in hex, of their newer code that others still have to sign, which doesn't count yet; "" for none.
	RecoveryKeyWaiting string `json:"recovery_key_waiting,omitempty"`
	// When the one that counts was made, in ms since the epoch; 0 for none and where that isn't known here.
	RecoveryKeyMadeMs int64 `json:"recovery_key_made_ms,omitempty"`
	// Where the first record would go: hosted, own, or "" while the plan isn't known or the store takes no log now.
	NetworkStartStore string `json:"network_start_store,omitempty"`
	// What is lost with this device alone: access, store, or "" for nothing known.
	OnlyDevice string `json:"only_device,omitempty"`
	// The server refused the first record this device last asked for.
	NetworkStartRefused bool `json:"network_start_refused,omitempty"`
	// Where this device stands with the network's log (sidecar.SidecarWaiting): no_first_device, waiting, admitted or
	// revoked, and "" while that isn't known; who can let it in; and whether a recovery code is its way in.
	WaitState    string `json:"wait_state,omitempty"`
	WaitBy       string `json:"wait_by,omitempty"`
	WaitRecovers bool   `json:"wait_recovers,omitempty"`
	// It is set up and can't tell yet where it stands.
	LogUnread bool `json:"log_unread,omitempty"`
	// The network needs a newer version than this one (sidecar.Sidecar.UpdateRequired).
	UpdateRequired bool `json:"update_required,omitempty"`
	// What keeps this device's record entries back: steps, logs, times and why, nothing secret. Absent while they go.
	RecordHolds []sidecar.RecordHold `json:"record_holds,omitempty"`
	// api asks for a newer release than this one, for security (§6.4's raised floor).
	SecureUpdateDue bool `json:"secure_update_due,omitempty"`
	// Why content this device had to seal for others waits, one for each cause. Absent while none does.
	SealStops []urSealStop `json:"seal_stops,omitempty"`
}

// One stop of new content (§6.4's stops row), and since when.
type urSealStop struct {
	Cause   sidecar.HeadStopCause `json:"cause"`
	SinceMs int64                 `json:"since_ms"`
}

// A pass, from the terminal, in a request: a request may carry one, a reply never does.
type urPassParams struct {
	Pass []byte `json:"pass"`
	// unlock's, from a press in an app or from ur unlock beside a screen: the key store may show its own dialog.
	Dialog bool `json:"dialog,omitempty"`
}

// A pass change.
type urPassChangeParams struct {
	OldPass []byte `json:"old_pass"`
	NewPass []byte `json:"new_pass"`
}

// Its reply: why no first pass was set, empty once the pass stands.
type urPassChangeReply struct {
	Refused sidecar.PersonUnlockReason `json:"refused,omitempty"`
}

// An enrollment's request: the auth key it spends, once, and the hosted network it re-enrolls, empty for whichever the
// daemon picks (urDaemonNetwork.enroll).
type urEnrollParams struct {
	AuthKey        string `json:"auth_key"`
	Ephemeral      bool   `json:"ephemeral,omitempty"`
	Replace        bool   `json:"replace,omitempty"`
	DeclaresEgress bool   `json:"declares_egress,omitempty"`
	Network        string `json:"network,omitempty"`
	// What an invite's link vouches for, which the network's log has to chain to.
	Anchor *urEnrollAnchor `json:"anchor,omitempty"`
	// The person has an export to restore here, so nothing starts new storage (SidecarEnrollCredential.HoldsStart).
	HoldsStart bool `json:"holds_start,omitempty"`
}

// sidecar.SidecarEnrollAnchor over the control socket.
type urEnrollAnchor struct {
	GenesisSha256 []byte `json:"genesis_sha256"`
	HeadVersion   uint64 `json:"head_version"`
	HeadChain     []byte `json:"head_chain"`
}

// A network-scoped call's params: the network argument, empty for .ur's or the only one (§5.8).
type urNetworkParams struct {
	Network string `json:"network,omitempty"`
}

// An enrollment's reply: the generation bound, and the network it joined, whose name its owner chose.
type urEnrollReply struct {
	Generation int64       `json:"generation"`
	NetworkId  *sidecar.Id `json:"network_id,omitempty"`
	Network    string      `json:"network,omitempty"`
}

// What the control methods act on: the instance and, once service urls exist, its Sidecars. A test stands a fake in.
type urDaemonTarget interface {
	// The first hosted network's status, or why none runs.
	status() (sidecar.SidecarStatus, string)
	stats() sidecar.SidecarStats
	unlock(pass []byte) error
	lock()
	// Enrolls into network, a hosted one by name, or, empty, the one urDaemonNetwork.enroll picks.
	enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error)
	// Logs the hosted network networkId out, leaving the others running, as the person confirmed it: params names the
	// review they read and what they said yes to of the storage here, and pid is the caller's, as the daemon read it.
	logout(ctx context.Context, networkId sidecar.Id, params *urLogoutParams, pid int) error
	passSet() (bool, error)
	changePass(oldPass []byte, newPass []byte) error
	rotateKeychain(ctx context.Context, pass []byte) error
}

// A target that hosts several networks and local listeners, for status's lists.
type urNetworksTarget interface {
	networkStatuses() []urNetworkStatus
	localListeners() []sidecar.DaemonLocalListenerStatus
}

// A target that knows what keeps it from its key: the store that holds it, empty where only the daemon's start knows,
// what is in the way, and whether a pass opens the keychain now.
type urKeyStoreTarget interface {
	keyStoreStanding() (osKeyStoreKind, osKeyStoreWait, bool)
	// See osKeyStoreOpener.
	openKeyStore(ctx context.Context) bool
	// How long until another pass is taken.
	passRetryAfter() time.Duration
}

// The daemon's instance and its Sidecars, one per network (CORE-M6-01), and the unenrolled one a further network's
// enrollment takes, which joins the daemon's registry once it has a network. Safe for concurrent use.
type urDaemonNetwork struct {
	// the URnetwork app runs this daemon in its own process
	inApp bool
	// daemon.end was called (cmd_install_daemon.go)
	endedForGood atomic.Bool
	// the URnetwork app started this daemon (--app-started), and its erase was asked for (app_daemon_left.go)
	appStarted bool
	erasesLeft atomic.Pointer[[]sidecar.Id]
	// when a signed-in app of this computer last read the status (cmd_login_app.go)
	appLookTime  atomic.Pointer[time.Time]
	supportLog   sidecar.SupportLogWriter
	log          sidecar.Logger
	instance     *sidecar.SidecarInstance
	keyStore     sidecar.SidecarKeyStore
	daemon       *sidecar.Daemon
	noSidecar    string
	tlsSettings  *sidecar.TlsCustomSettings
	searchBudget *sidecar.SidecarRemoteBudget
	mcpServer    *mcp.McpServer
	// the same server's tools for assistants outside URnetwork, nil until it stands (daemon_assistants.go)
	assistants urAssistantTools
	// local model work, shared across the instance's networks
	localInference *urLocalInference
	// how many calls the gateway answers now, nil on a daemon that runs none
	gatewayCalls func() int
	// each network's zone watch (daemon_dns.go)
	dnsWatchSettings *sidecar.DnsWatchComponentSettings
	// the instance's tunings, of which one runs at a time (cmd_tune.go), nil for a target with none
	tuning *tuning.Service
	// a running Sidecar on the instance's store of networkId, nil for one not enrolled yet
	start func(networkId *sidecar.Id) (*sidecar.Sidecar, error)
	// ends a Sidecar the daemon no longer hosts
	stop func(running *sidecar.Sidecar)
	// the networks' bridges and the instance's ur tun (bridge_wire.go), nil for a target with none
	bridges *urBridgeDaemon

	// what callerUnderHarness reads a caller's process names from; nil is the system's
	processes sidecar.ProcessTable

	// one enrollment at a time, since the further network's Sidecar joins the registry when it lands
	enrollLock sync.Mutex

	stateLock sync.Mutex
	further   *sidecar.Sidecar
	// the network of the newest enrollment, for the ur login that made it (cmd_login_admission.go)
	enrolled sidecar.Id
	// the root's bridge methods over bridges (bridge_forward.go), built once and shared by ur bridge and the MCP tools
	daemonBridges *sidecar.DaemonBridges
}

// Hosts a newly enrolled or restarted network. Each search server draws on the same daemon budget.
func (self *urDaemonNetwork) addSidecar(networkId sidecar.Id, running *sidecar.Sidecar) error {
	if err := self.daemon.AddSidecar(networkId, running); err != nil {
		return err
	}
	if self.mcpServer != nil {
		self.mcpServer.Binder().TakeSpooledTaint(running)
	}
	if self.searchBudget != nil {
		if _, err := self.daemon.HostRemoteSearch(networkId, self.searchBudget); err != nil {
			self.daemon.RemoveSidecar(networkId)
			return err
		}
	}
	// A schedule may run only in a daemon with its own standing
	// config follower. Failure leaves the other services available.
	if running.ConfigFollower() != nil {
		if _, err := self.daemon.HostLocalProgramSchedules(networkId); err != nil && self.log != nil {
			self.log.Info("[ur] the network's scheduled programs are unavailable")
		}
	}
	return nil
}

// Waits, at most timeout, for each Sidecar to take up the instance as the start's unlock left it.
func (self *urDaemonNetwork) waitSettled(ctx context.Context, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	starting := []*sidecar.Sidecar{}
	for _, network := range self.hosted() {
		starting = append(starting, network.Sidecar)
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.further != nil {
			starting = append(starting, self.further)
		}
	}()
	for _, running := range starting {
		if err := running.WaitSettled(ctx); err != nil && self.log != nil {
			self.log.Warningf("[ur]a sidecar still starts as the daemon begins to answer: %s", err)
		}
	}
}

// Serves mcpServer beside the hosted networks: each one's record, and each later one's, applies the taints that the
// server's hooks spooled while the network was Locked.
func (self *urDaemonNetwork) serveMcp(mcpServer *mcp.McpServer) {
	self.mcpServer = mcpServer
	for _, network := range self.hosted() {
		mcpServer.Binder().TakeSpooledTaint(network.Sidecar)
	}
}

// The hosted Sidecars, in network order.
func (self *urDaemonNetwork) hosted() []sidecar.DaemonNetwork {
	if self.daemon == nil {
		return nil
	}
	return self.daemon.Sidecars()
}

// The Sidecar a further network's enrollment takes, started when there is none.
func (self *urDaemonNetwork) furtherSidecar() (*sidecar.Sidecar, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.further != nil {
		return self.further, nil
	}
	if self.start == nil {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	further, err := self.start(nil)
	if err != nil {
		return nil, err
	}
	self.further = further
	if self.daemon != nil {
		self.daemon.SetWaitingSidecar(further)
	}
	return further, nil
}

// The further Sidecar is in a network now, and hosted there: the next furtherSidecar starts another.
func (self *urDaemonNetwork) joined() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.further = nil
	self.daemon.SetWaitingSidecar(nil)
}

func (self *urDaemonNetwork) status() (sidecar.SidecarStatus, string) {
	if hosted := self.hosted(); 0 < len(hosted) {
		return hosted[0].Sidecar.Status(), ""
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.further != nil {
		return self.further.Status(), ""
	}
	return sidecar.SidecarStatus{}, self.noSidecar
}

func (self *urDaemonNetwork) networkStatuses() []urNetworkStatus {
	statuses := []urNetworkStatus{}
	var lostPassNetworkIds []sidecar.Id
	if self.instance != nil {
		lostPassNetworkIds = self.instance.PassOpensLostNetworks()
	}
	for _, network := range self.hosted() {
		status := network.Sidecar.Status()
		networkStatus := urNetworkStatus{
			NetworkId:   network.NetworkId,
			Name:        self.networkName(network.NetworkId),
			State:       string(status.State),
			Reason:      string(status.Reason),
			IdleLocked:  status.IdleLocked,
			Generation:  status.Generation,
			IndexShare:  status.IndexShare,
			RecordHolds: status.RecordHolds,
			// empty where nothing here compares the log with another device's
			UnwitnessedRemovals: status.UnwitnessedRevocations,
			// one whose Sidecar has not looked since the keys came back says nothing of them
			LostPassOpens:  status.Reason == sidecar.SidecarReasonKeystoreLost && slices.Contains(lostPassNetworkIds, network.NetworkId),
			StartedOver:    network.Sidecar.DaemonStartedOver(),
			KeptDevices:    network.Sidecar.DaemonKeptDevices(),
			TakeBackState:  network.Sidecar.DaemonTakeBackState(),
			StorageStart:   string(network.Sidecar.StorageStart()),
			UpdateRequired: network.Sidecar.UpdateRequired(),
		}
		if !status.DeviceLimitRetryAt.IsZero() {
			networkStatus.DeviceLimitRetryMs, networkStatus.DeviceLimit = status.DeviceLimitRetryAt.UnixMilli(), status.DeviceLimit
		}
		networkStatus.SecureUpdateDue = status.SecureUpdateDue
		networkStatus.Witness = newUrNetworkWitness(&status)
		networkStatus.setSealStops(network.Sidecar)
		networkStatus.setNetworkStart(network.Sidecar)
		if identity := network.Sidecar.Identity(); identity != nil {
			networkStatus.SidecarId = &identity.SidecarId
		}
		networkStatus.ApproveSafetyNumber = urApproveSafetyNumber(network.Sidecar)
		if follower := network.Sidecar.ConfigFollower(); follower != nil {
			followerStatus := follower.Status()
			networkStatus.Config, networkStatus.ConfigReason = string(followerStatus.State), followerStatus.Reason
			networkStatus.ConfigPin = followerStatus.Pin.GetVersion()
			if checking := followerStatus.Checking; checking != nil {
				networkStatus.ConfigChecking = &urConfigChecking{Done: checking.Done, Total: checking.Total}
			}
			if since := followerStatus.SocketKeyOverdueSince; !since.IsZero() {
				networkStatus.SocketKeyOverdueSinceMs = since.UnixMilli()
			}
			if client := follower.Client(); client != nil {
				networkStatus.setConfigHold(follower.UpgradeHold())
				networkStatus.setRefusal(client.Refusal())
			}
		}
		networkStatus.Standing = newUrNetworkStanding(network.Sidecar)
		if policies, err := network.Sidecar.ComputePolicyStore(); err == nil {
			networkStatus.PolicyIgnored = policies.IgnoredOptionalLines()
		}
		statuses = append(statuses, networkStatus)
	}
	return statuses
}

// Why new content waits on §6.4's comparison with the network's other devices. What it found beside is Witness and
// UnwitnessedRemovals.
func (self *urNetworkStatus) setSealStops(holder interface {
	HeadCheckHolds() ([]*sidecar.HeadStopError, []uint64)
}) {
	stops, _ := holder.HeadCheckHolds()
	for _, stop := range stops {
		self.SealStops = append(self.SealStops, urSealStop{Cause: stop.Cause, SinceMs: stop.Since.UnixMilli()})
	}
}

// Names the hold the log stands at, if stop is one, so a held network never reads as one that follows (START-6).
func (self *urNetworkStatus) setConfigHold(stop *sidecar.ConfigForkError) {
	if stop.Held() && !stop.Rederiving {
		self.ConfigHeldAt, self.ConfigLacks = stop.N, stop.UpgradeRequired.String()
	}
}

// Names the recovery this device refuses, holding a veto, and stands before.
func (self *urNetworkStatus) setRefusal(refusal *sidecar.ConfigRecoveryAlarm) {
	if refusal != nil {
		self.RecoveryRefusedAt, self.RecoveredSidecarId = refusal.Position, refusal.SidecarId
	}
}

// The name a person knows a hosted network by, empty while its label table holds none.
func (self *urDaemonNetwork) networkName(networkId sidecar.Id) string {
	if self.daemon == nil {
		return ""
	}
	return self.daemon.NetworkName(networkId)
}

func (self *urDaemonNetwork) namesNetworks() bool {
	return self.daemon != nil && self.daemon.NamesNetworks()
}

func (self *urDaemonNetwork) localListeners() []sidecar.DaemonLocalListenerStatus {
	if self.daemon == nil {
		return nil
	}
	return self.daemon.LocalListeners()
}

func (self *urDaemonNetwork) stats() sidecar.SidecarStats {
	if hosted := self.hosted(); 0 < len(hosted) {
		return hosted[0].Sidecar.Stats()
	}
	return sidecar.SidecarStats{}
}

// U opens every network's keychain at once (§5.9): the instance's unlock, then each Sidecar looks again, and IMAP
// opens where a network serves it (cmd_mail_credential.go). An open instance needs no pass, so one that comes then is the
// pass a lost key had, for the networks which that key left.
func (self *urDaemonNetwork) unlock(pass []byte) error {
	unlock := self.instance.Unlock
	if state, _ := self.instance.State(); 0 < len(pass) && state == sidecar.SidecarInstanceOpen && 0 < len(self.instance.PassOpensLostNetworks()) {
		unlock = self.instance.UnlockLostNetworks
	}
	if err := unlock(pass); err != nil {
		// a pass that was refused, or typed too often, is no answer of the key store's
		byStore := errors.Is(err, sidecar.ErrSidecarStoreLocked) || errors.Is(err, sidecar.ErrSidecarStoreFailed)
		if line := osKeyStoreWaitLine(self.keyStoreStanding()); line != "" && byStore {
			return fmt.Errorf("%w: %s", err, line)
		}
		if len(pass) == 0 && errors.Is(err, sidecar.ErrSidecarStoreLocked) {
			// nothing keeps ur from a key store: only a pass opens it, or none is set yet
			return errUrPassNeeded
		}
		return err
	}
	for _, network := range self.hosted() {
		network.Sidecar.Unlock(nil)
	}
	self.startMailImapIfServing()
	return nil
}

func (self *urDaemonNetwork) lock() {
	self.instance.Lock()
}

// Whether the key store has a dialog of its own to show the person.
func (self *urDaemonNetwork) keyStoreAsks() bool {
	_, ok := self.keyStore.(osKeyStoreOpener)
	return ok
}

// See urKeyStoreTarget.
func (self *urDaemonNetwork) openKeyStore(ctx context.Context) bool {
	opener, ok := self.keyStore.(osKeyStoreOpener)
	return ok && opener.openByPerson(ctx)
}

// See urKeyStoreTarget.
func (self *urDaemonNetwork) passRetryAfter() time.Duration {
	if self.instance == nil {
		return 0
	}
	return self.instance.PassAttemptWait()
}

// See urKeyStoreTarget.
func (self *urDaemonNetwork) keyStoreStanding() (osKeyStoreKind, osKeyStoreWait, bool) {
	isOpen, passOpens := false, false
	if self.instance != nil {
		state, _ := self.instance.State()
		isOpen, passOpens = state == sidecar.SidecarInstanceOpen, self.instance.PassOpens()
	}
	kind, wait := osKeyStoreKind(""), osKeyStoreWait("")
	if store, ok := self.keyStore.(osKeyStoreStander); ok {
		kind, wait = store.standing()
	} else if self.instance != nil {
		// macOS' and Windows' say nothing of themselves: the instance noted what their last answer was
		switch refusal, _ := self.instance.StoreRefusal(); refusal {
		case sidecar.SidecarKeyStoreLocked:
			wait = osKeyStoreWaitClosed
		case sidecar.SidecarKeyStoreFailed:
			wait = osKeyStoreWaitFailed
		}
	}
	if isOpen {
		// the pass opened it, whatever became of the store
		wait = ""
	}
	return kind, wait, passOpens
}

// api takes no network but the listed ones yet (DESIGN.md §7.4; owner decision 326).
var errUrNotInPreview = errors.New("this network is not in the preview yet")

// An auth key of another member than the enrolled sidecar's. ur logout deletes that person's keys here, so it is named,
// never done for this one.
var errUrOtherMember = errors.New("this computer is set up for another person of the network, or under a tag: " +
	"sign that one out first with ur logout, which deletes its keys here")

// This computer was removed from the network, as its own log or our servers say. It comes in again as a new device, once the
// person has signed the removed one out, which asks about the storage here.
var errUrDeviceRemoved = errors.New("this computer was removed from the network. To use it there again, sign it out first with ur logout, " +
	"then sign in again. If it has storage of yours, ur logout says so, and ur storage export <dir> saves it first")

// Whether err says that this device was removed from its network.
func urDeviceRemoved(err error) bool {
	var refused *sidecar.SidecarApiError
	return errors.Is(err, sidecar.ErrSidecarRevoked) || errors.As(err, &refused) && refused.Code == sidecar.SidecarApiCodeSidecarRevoked
}

// The network was made a Team that nobody has paid for: its first device waits for the plan (sidecar.SidecarTeamUnpaid).
// Buying it needs no device, so ur admin team buy works on this computer.
var errUrTeamUnpaid = errors.New("this team isn't paid for yet, so nothing was set up. Its Owner or a Billing admin buys " +
	"the Team plan with ur admin team buy, or on " + urAdminTeamPageUrl + " (signed in). After that, set up this device")

// A limit of the network refused this device: a device past the number its plan connects, above all. The refusal's own
// words follow it.
var errUrAtLimit = errors.New("this device isn't set up, because your network is at one of its limits")

// The hosted Sidecar that an enrollment takes: the network's named, else the only one where it waits to re-enroll or is an
// app's. An invite's is the one of these that its link leads to, however many there are: inviteGenesisSha256 is the start of
// the log that it names, nil for no invite. Nil for a further network's, as an invite's into any other is.
func (self *urDaemonNetwork) enrollTarget(network string, inviteGenesisSha256 []byte) (*sidecar.Sidecar, error) {
	if network != "" {
		networkId, err := self.daemon.ResolveNetwork(&sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, network)
		if err != nil {
			return nil, err
		}
		target, _ := self.daemon.SidecarForNetwork(networkId)
		return target, nil
	}
	hosted := self.hosted()
	takes := func(running *sidecar.Sidecar) bool {
		// a paired sidecar's ur login unpairs it (§5.8's unpair row)
		return running.Status().State == sidecar.SidecarStateUnenrolled || running.Paired()
	}
	if inviteGenesisSha256 != nil {
		for _, network := range hosted {
			if takes(network.Sidecar) && urInviteLeadsTo(network.Sidecar, inviteGenesisSha256) {
				return network.Sidecar, nil
			}
		}
		// every other network here stays as it is, since the Team's key could not re-enroll it
		return nil, nil
	}
	if len(hosted) == 1 && takes(hosted[0].Sidecar) {
		return hosted[0].Sidecar, nil
	}
	return nil, nil
}

// ur unlock with no pass, on a keychain that only a pass opens again.
var errUrPassNeeded = errors.New("this keychain opens by a pass: type it")

// Opens IMAP, as an unlock does, once a key store that was locked or away as the daemon started has opened the keychain.
func (self *urDaemonNetwork) startMailOnceOpen(ctx context.Context) {
	for {
		state, changed := self.instance.State()
		if state == sidecar.SidecarInstanceOpen {
			for _, network := range self.hosted() {
				network.Sidecar.Unlock(nil)
			}
			self.startMailImapIfServing()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		}
	}
}

// Enrolls credential: into the hosted network named, re-enrolling it; else, with no network named, into the only
// hosted network when it waits to re-enroll, and otherwise as a further network through the unenrolled Sidecar, which
// then joins the registry under the network its enrollment names. A further enrollment whose key is for a network
// the instance holds is refused (Sidecar.Enroll), naming the way to re-enroll that one. An agent's program enrolls an
// empty, ephemeral machine alone, once (daemon_first_sign_in.go).
func (self *urDaemonNetwork) enroll(ctx context.Context, credential *sidecar.SidecarEnrollCredential, network string) (*urEnrollReply, error) {
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	hosted := self.hosted()
	ephemeral, first, enrolled := credential.Ephemeral, credential.FirstEphemeral, false
	if first {
		if !ephemeral || network != "" || len(hosted) != 0 {
			credential.Erase()
			return nil, sidecar.ErrDaemonFirstSignIn
		}
		release, err := self.daemon.ClaimFirstSignIn()
		if err != nil {
			credential.Erase()
			return nil, err
		}
		defer func() {
			if !enrolled {
				release()
			}
		}()
	}
	var inviteGenesisSha256 []byte
	if credential.Anchor != nil {
		inviteGenesisSha256 = credential.Anchor.GenesisSha256
	}
	target, err := self.enrollTarget(network, inviteGenesisSha256)
	if err != nil {
		credential.Erase()
		return nil, err
	}
	further := target == nil
	if further {
		var err error
		target, err = self.furtherSidecar()
		if err != nil {
			credential.Erase()
			return nil, err
		}
	}
	// a Sidecar made just now, and one whose keychain this call opened, is Locked until its run loop has passed
	if err := target.WaitSettled(ctx); err != nil {
		credential.Erase()
		return nil, err
	}
	// a pre-approved key whose admission the log refused still enrolled the device, which waits for a person to admit it:
	// it is hosted as any other, and the refusal is answered
	enrollErr := target.Enroll(ctx, credential)
	if err := enrollErr; err != nil && !errors.Is(err, sidecar.ErrSidecarBundleRefused) {
		if errors.Is(err, sidecar.ErrSidecarOtherMember) {
			return nil, errUrOtherMember
		}
		if urDeviceRemoved(err) {
			return nil, errUrDeviceRemoved
		}
		var refused *sidecar.SidecarEnrollError
		if errors.As(err, &refused) && refused.Reason == sidecar.SidecarEnrollPreview {
			return nil, errUrNotInPreview
		}
		var left *sidecar.SidecarEnrollLeftError
		isLeft := errors.As(err, &left)
		var limited *sidecar.SidecarApiError
		if !isLeft && errors.As(err, &limited) && limited.QuotaRefusal != nil {
			// the refusal's own words after it: which limit, how much of it is used, and what helps
			return nil, fmt.Errorf("%w. %s", errUrAtLimit, limited.Error())
		}
		if first && isLeft {
			// the claim stays and says so to the person: a second try would leave a second device
			enrolled = true
			if err := self.daemon.KeepEphemeralNetwork(&sidecar.DaemonEphemeralNetwork{NetworkId: left.NetworkId, Name: left.NetworkName, LeftClientId: &left.ClientId}); err != nil && self.log != nil {
				self.log.Warningf("[ur]a device that could not be removed is not noted for ur hook: %s", err)
			}
		}
		if sidecar.SidecarTeamUnpaid(err) {
			if !isLeft {
				return nil, errUrTeamUnpaid
			}
			// it still names the device to remove
			unpaid := *left
			unpaid.Cause = errUrTeamUnpaid
			return nil, &unpaid
		}
		return nil, err
	}
	enrolled = true
	reply := &urEnrollReply{NetworkId: target.NetworkId(), Network: target.TokenNetworkName()}
	if ephemeral && reply.NetworkId != nil {
		if err := self.daemon.KeepEphemeralNetwork(&sidecar.DaemonEphemeralNetwork{NetworkId: *reply.NetworkId, Name: reply.Network}); err != nil && self.log != nil {
			self.log.Warningf("[ur]the ephemeral machine's network is not noted for ur hook: %s", err)
		}
	}
	if further {
		networkId := reply.NetworkId
		if networkId == nil {
			return nil, errors.New("the enrollment named no network")
		}
		if err := self.addSidecar(*networkId, target); err != nil {
			return nil, err
		}
		self.joined()
	}
	if networkId := reply.NetworkId; networkId != nil {
		self.stateLock.Lock()
		self.enrolled = *networkId
		self.stateLock.Unlock()
	}
	if enrollErr != nil {
		return nil, enrollErr
	}
	// the keychain's, which the enrollment wrote: Status names it only once the run loop has moved to it
	reply.Generation = target.BoundGeneration()
	return reply, nil
}

// §5.8's pair (CORE-M8-02): the child's token goes to the hosted Sidecar of its network, else the unenrolled one, which
// then joins the registry under that network, as an enrollment's does. The reply names no token.
func (self *urDaemonNetwork) PairChild(ctx context.Context, childJwt string) (*sidecar.DaemonPairReply, error) {
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	if self.daemon == nil {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	networkId, ok := sidecar.DaemonPairNetwork(childJwt)
	if !ok {
		return nil, sidecar.ErrSidecarPairToken
	}
	target, hosted := self.daemon.SidecarForNetwork(networkId)
	if !hosted {
		var err error
		target, err = self.furtherSidecar()
		if err != nil {
			return nil, err
		}
	}
	// as for enroll
	if err := target.WaitSettled(ctx); err != nil {
		return nil, err
	}
	if err := target.Pair(ctx, childJwt); err != nil {
		return nil, err
	}
	if !hosted {
		if err := self.addSidecar(networkId, target); err != nil {
			return nil, err
		}
		self.joined()
	}
	return &sidecar.DaemonPairReply{NetworkId: networkId, Generation: target.BoundGeneration()}, nil
}

// Logs networkId out (CORE-M2-07) and stops hosting it; the other networks run on.
func (self *urDaemonNetwork) logout(ctx context.Context, networkId sidecar.Id, params *urLogoutParams, pid int) error {
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return fmt.Errorf("no sidecar runs for network %s", networkId)
	}
	ctx, cancel := context.WithTimeout(ctx, urEraseAnswerTimeout)
	defer cancel()
	if err := signUrOut(ctx, running, params, self.callerUnderHarness(ctx, pid)); err != nil && !errors.Is(err, sidecar.ErrSidecarErasePending) {
		return err
	}
	return self.finishErase(ctx, running, networkId, "logged out")
}

// Stops hosting networkId, which its Sidecar holds no more, and leaves an unenrolled Sidecar where it was the last:
// the next ur login takes it, and status has a state to show.
func (self *urDaemonNetwork) stopHosting(networkId sidecar.Id) error {
	if removed := self.daemon.RemoveSidecar(networkId); removed != nil && self.stop != nil {
		self.stop(removed)
		if self.bridges != nil {
			// after the Sidecar has closed, so nothing builds another over it
			self.bridges.endStale(networkId)
		}
	}
	if len(self.hosted()) == 0 {
		if _, err := self.furtherSidecar(); err != nil {
			return err
		}
	}
	return nil
}

func (self *urDaemonNetwork) passSet() (bool, error) {
	return self.instance.PassSet()
}

func (self *urDaemonNetwork) changePass(oldPass []byte, newPass []byte) error {
	return self.instance.ChangePass(oldPass, newPass)
}

func (self *urDaemonNetwork) rotateKeychain(ctx context.Context, pass []byte) error {
	return self.instance.RotateKeychain(ctx, pass)
}

// The only hosted network's Sidecar, for a method whose command names none. Several answer FAILED_PRECONDITION's error
// naming them (CORE-M3-05).
func (self *urDaemonNetwork) onlySidecar() (*sidecar.Sidecar, error) {
	return self.namedSidecar("")
}

// The Sidecar of the hosted network a call names, as an app names the one it shows; "" for onlySidecar's. The folder
// its caller stands in chooses none: what a person confirms of one team is not tried on another.
func (self *urDaemonNetwork) namedSidecar(network string) (*sidecar.Sidecar, error) {
	if self.daemon == nil {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	networkId, err := self.daemon.ResolveNetwork(&sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, network)
	if err != nil {
		return nil, err
	}
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	return running, nil
}

// Registers the control methods on daemon, over target. keyStoreKind is what status names, and hostStores the scan
// it reports.
func registerUrDaemonMethods(daemon *sidecar.Daemon, instance string, target urDaemonTarget, keyStoreKind osKeyStoreKind,
	hostStores func() []sidecar.SidecarHostCredentialStore) error {
	for _, method := range urDaemonMethods(instance, target, keyStoreKind, hostStores) {
		if err := daemon.RegisterMethod(method); err != nil {
			return err
		}
	}
	return daemon.RegisterMethod(urDaemonEndOver(daemon, target))
}

// Control methods another command's file adds over the same target, at init, so each command keeps to its own
// cmd_<name>.go (C-21): ur approve's, among them, and pair's below.
var urDaemonMethodExtensions = []func(target urDaemonTarget) []*sidecar.DaemonMethod{urPairMethods}

// pair (§5.8, CORE-M8-02) over a target that hosts Sidecars.
func urPairMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	pairs, ok := target.(sidecar.DaemonPairTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{sidecar.DaemonPairMethod(pairs)}
}

// The control methods ur's daemon serves, over target: what registerUrDaemonMethods registers, and what a test reads
// to hold ur native-host to every Confirm method among them.
func urDaemonMethods(instance string, target urDaemonTarget, keyStoreKind osKeyStoreKind,
	hostStores func() []sidecar.SidecarHostCredentialStore) []*sidecar.DaemonMethod {
	methods := urDaemonCoreMethods(instance, target, keyStoreKind, hostStores)
	for _, extension := range urDaemonMethodExtensions {
		methods = append(methods, extension(target)...)
	}
	return urSayWhyUnread(target, methods)
}

// The control methods of this file's own commands.
func urDaemonCoreMethods(instance string, target urDaemonTarget, keyStoreKind osKeyStoreKind,
	hostStores func() []sidecar.SidecarHostCredentialStore) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodStatus,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urStatusParams{}
				if err := decodeUrParams(call, params); err == nil && params.AppReached {
					if host, ok := target.(*urDaemonNetwork); ok {
						host.appLooked()
						if host.supportLog != nil {
							// The remote app can report a failed contact only after this daemon answers again.
							if params.AppWasOffline {
								host.supportLog.Event(sidecar.SupportLogCodeAppDaemonUnreachable)
							}
							host.supportLog.Event(sidecar.SupportLogCodeAppDaemonReached)
						}
					}
				}
				reply := &urStatusReply{Version: sidecar.Version, Instance: instance}
				if params.IncludeClock || params.ClockOnly {
					if network, ok := target.(*urDaemonNetwork); ok && network.daemon != nil {
						reply.ApiClock = urHostedApiClock(network.daemon)
					}
					if params.ClockOnly {
						return reply, nil
					}
				}
				if network, ok := target.(*urDaemonNetwork); ok {
					reply.InApp = network.inApp
				}
				status, noSidecar := target.status()
				reply.State = string(status.State)
				reply.Reason = string(status.Reason)
				reply.IdleLocked = status.IdleLocked
				reply.Generation = status.Generation
				reply.NoSidecar = noSidecar
				reply.KeyStore = string(keyStoreKind)
				if host, ok := target.(urKeyStoreTarget); ok {
					kind, wait, passOpens := host.keyStoreStanding()
					if kind != "" {
						reply.KeyStore = string(kind)
					}
					reply.KeyStoreWait, reply.PassOpens = string(wait), passOpens
				}
				for _, store := range hostStores() {
					reply.CredentialStores = append(reply.CredentialStores, urCredentialStoreOf(store))
				}
				if networks, ok := target.(urNetworksTarget); ok {
					reply.Networks = networks.networkStatuses()
					reply.UpdateRequired = slices.ContainsFunc(reply.Networks, func(network urNetworkStatus) bool { return network.UpdateRequired })
					reply.LocalListeners = networks.localListeners()
				}
				if host, ok := target.(urKeyStoreTarget); ok && (reply.PassOpens || 0 < len(reply.lostPassNetworks())) {
					reply.PassRetryAfterMs = host.passRetryAfter().Milliseconds()
				}
				if sockets, ok := target.(urSocketsTarget); ok {
					reply.Sockets, reply.LiveShares = sockets.socketCounts()
				}
				if host, ok := target.(urEnclaveTarget); ok {
					reply.EndingLosesEnclave = host.endingLosesEnclave()
				}
				if params.Stats {
					stats := target.stats()
					reply.Stats = &stats
				}
				if skew := sidecar.CurrentDeviceClockSkew(); skew.Known && skew.Wrong {
					reply.ClockSkew = &skew
				}
				return reply, nil
			},
		},
		{
			Name: urMethodUnlock,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urPassParams{}
				err := decodeUrParams(call, params)
				defer clear(params.Pass)
				if err != nil {
					return nil, errors.New("unlock takes a pass, or nothing for the key store")
				}
				if !call.MayOpenKeychain(ctx) {
					return nil, sidecar.ErrDaemonUnlockRefused
				}
				err = target.unlock(params.Pass)
				if err == nil || !params.Dialog || 0 < len(params.Pass) {
					return nil, err
				}
				host, ok := target.(urKeyStoreTarget)
				if !ok {
					return nil, err
				}
				// only a closed keyring has a dialog to show, where the store can have one at all
				if _, wait, _ := host.keyStoreStanding(); wait != osKeyStoreWaitClosed {
					return nil, err
				}
				if network, ok := target.(*urDaemonNetwork); ok && !network.keyStoreAsks() {
					return nil, err
				}
				if call.Notify != nil {
					call.Notify(urNotificationKeyStoreDialog, nil)
				}
				waitCtx, end := call.PersonWait(ctx)
				opened := host.openKeyStore(waitCtx)
				end()
				if !opened {
					return nil, err
				}
				return nil, target.unlock(nil)
			},
		},
		{
			Name: urMethodLock,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				target.lock()
				return nil, nil
			},
		},
		{
			Name:    urMethodEnroll,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urEnrollParams{}
				if err := decodeUrParams(call, params); err != nil || params.AuthKey == "" {
					return nil, errors.New("enroll takes an auth key")
				}
				if mcp.HarnessCloudEnvironmentHoldsKey(urEnviron()) {
					// the daemon's own environment, which its children inherit, holds a key (QD-041)
					params.AuthKey = ""
					return nil, mcp.ErrHarnessCloudKeyEnvironment
				}
				credential := &sidecar.SidecarEnrollCredential{
					AuthKey:        params.AuthKey,
					Ephemeral:      params.Ephemeral,
					Replace:        params.Replace,
					DeclaresEgress: params.DeclaresEgress,
					FirstEphemeral: call.UnderHarness(ctx),
					HoldsStart:     params.HoldsStart,
				}
				if anchor := params.Anchor; anchor != nil {
					credential.Anchor = &sidecar.SidecarEnrollAnchor{GenesisSha256: anchor.GenesisSha256, HeadVersion: anchor.HeadVersion, HeadChain: anchor.HeadChain}
				}
				params.AuthKey = ""
				reply, err := target.enroll(ctx, credential, params.Network)
				if err != nil {
					return nil, err
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodKeychainPass,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urPassChangeParams{}
				if err := decodeUrParams(call, params); err != nil || len(params.NewPass) == 0 {
					return nil, errors.New("a pass change takes the new pass")
				}
				defer clear(params.OldPass)
				defer clear(params.NewPass)
				if len(params.OldPass) == 0 {
					// a first pass, which has no older one to ask the person for. One that is set asks nobody and is refused below
					set, err := target.passSet()
					if err != nil {
						return nil, err
					}
					if !set {
						if err := call.AskFirstPass(ctx); err != nil {
							var refusal *sidecar.PersonUnlockRefusal
							if errors.As(err, &refusal) {
								return &urPassChangeReply{Refused: refusal.Reason}, nil
							}
							return nil, err
						}
					}
				}
				return &urPassChangeReply{}, target.changePass(params.OldPass, params.NewPass)
			},
		},
		{
			Name:    urMethodKeychainRotate,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urPassParams{}
				decodeUrParams(call, params)
				defer clear(params.Pass)
				return nil, target.rotateKeychain(ctx, params.Pass)
			},
		},
	}
}

// Decodes a call's params into params. No params is an empty object.
func decodeUrParams(call *sidecar.DaemonCall, params any) error {
	if len(call.Params) == 0 {
		return nil
	}
	return jsonUnmarshalStrict(call.Params, params)
}

// A host of one Sidecar: the instance's store for its network, and the key store's wrap of U.
type urSidecarHost struct {
	store    sidecar.SidecarStore
	keyStore sidecar.SidecarKeyStore
	// The private dialogs its runs ask through, which ur harness shows (harness_console_human.go). Nil on a device with
	// no person at it, an enclave's, and where ur has no console to show one: calls are then refused.
	humanInputs *sidecar.DaemonHumanInputs
	// the attached harnesses' homes, one for every network of the daemon; nil where it hosts one alone
	harnessHomes *sidecar.HarnessHomes
}

func (self *urSidecarHost) Store() sidecar.SidecarStore {
	return self.store
}

func (self *urSidecarHost) KeyStore() sidecar.SidecarKeyStore {
	return self.keyStore
}

func (self *urSidecarHost) TokenSource() sidecar.SidecarTokenSource {
	return nil
}

// See sidecar.HumanInputProvider.
func (self *urSidecarHost) HumanInputFor(owner *sidecar.Sidecar) *sidecar.HumanInput {
	return self.humanInputs.HumanInputFor(owner)
}

// See sidecar.HarnessHomesHost.
func (self *urSidecarHost) HarnessHomes() *sidecar.HarnessHomes {
	return self.harnessHomes
}

// See sidecar.DaemonHumanInputHost.
func (self *urSidecarHost) DaemonHumanInputs() *sidecar.DaemonHumanInputs {
	return self.humanInputs
}

// Fills settings' service urls from §18.9's embedded host table, the one copy of those names (QD-119), and the compute
// broker's, which no url of SidecarSettings holds (DESIGN-COMPUTE §14.2): empty where the table names no compute host,
// which leaves remote models unavailable and local inference running. A table that does not parse or misses a service
// fills nothing, and validate refuses the empty urls on every leg.
func urServiceUrlsFromHostTable(settings *sidecar.SidecarSettings) error {
	list, err := sidecar.SidecarHostListV1()
	if err != nil {
		return fmt.Errorf("no service urls: %w", err)
	}
	if err := list.ApplyServiceUrls(settings); err != nil {
		return err
	}
	if settings.Infer != nil {
		settings.Infer.ComputeServiceUrl = list.ComputeUrl()
	}
	return nil
}

// Install both §16.5 registrations before enabling an optional agreement.
// This completes before the first session can start.
// watches tells the sessions of the hosted networks' changes from here on, nil for none.
func installUrMcpCatalog(ctx context.Context, server *mcp.McpServer, sink mcp.McpCallSink, name string, watches *urMcpWatches) error {
	catalog := mcp.NewDaemonMcpCatalog(server, sink)
	catalog.Install(server)
	// every other row of the one catalog, listed and answering what it needs (DESIGN-MCP.md §51.4; D-AG-1)
	mcp.InstallMcpCatalogPlaceholders(catalog, server)
	resources := mcp.NewDaemonMcpResources(ctx, server)
	resources.Install()
	if watches != nil {
		watches.serve(resources)
	}
	if name != "" {
		return server.EnableEvsReadExtension(name)
	}
	return nil
}

// Takes the instance's lock and its socket, once it is this daemon's turn (daemon_once_free.go). One that a person starts
// waits too, while the last one closes and answers no more; where one answers, that one stays and this one ends. An app
// attaches to the one that runs, and looks again by itself.
func newUrDaemon(ctx context.Context, cli *urCli, unit bool, autoSpawned bool, settings *sidecar.DaemonSettings) (*sidecar.Daemon, error) {
	start := func() (*sidecar.Daemon, error) { return sidecar.NewDaemon(ctx, settings) }
	if cli.inApp != nil {
		return start()
	}
	if unit || autoSpawned {
		onceFree := &urDaemonOnceFree{
			Unit:        unit,
			AutoSpawned: autoSpawned,
			Start:       start,
			Answers:     cli.daemonAnswers,
			AskHandOver: func(ctx context.Context) bool {
				answered, _, _ := cli.askDaemonEnd(ctx, &sidecar.DaemonEndParams{HandOver: true})
				return answered
			},
			Settings: cli.settings,
			Log:      settings.Log,
		}
		return onceFree.start(ctx)
	}
	for {
		daemon, err := start()
		if !errors.Is(err, sidecar.ErrDaemonRunning) {
			return daemon, err
		}
		if answers, waitErr := cli.awaitDaemonLock(ctx); waitErr != nil {
			return nil, waitErr
		} else if answers {
			return nil, err
		}
	}
}

// Whether the daemon's service manager keeps it running, which its unit says with --unit (unitDaemonArguments). An
// ephemeral device isn't always on under any unit: its network forgets it once it was away for half an hour.
func urDaemonAlwaysOn(options docopt.Opts) bool {
	unit, _ := options.Bool("--unit")
	ephemeral, _ := options.Bool("--ephemeral")
	return unit && !ephemeral
}

// The settings the daemon of instance starts from. A cloud VM opens no inbound port (D-SOCK-20), so the daemon
// --cloud-boot starts there, at every start, opens none of its own to the internet; cloudBoot is empty on any other host.
func newUrDaemonSettings(instance string, log sidecar.Logger, cloudBoot cloudBootProvider) *sidecar.SidecarSettings {
	settings := sidecar.DefaultSidecarSettings()
	settings.Instance = instance
	settings.Log = log
	settings.LocalSettings.EgressOnly = cloudBoot != ""
	settings.Harness.CommandText = urhelp.AgentText
	return settings
}

// Runs the daemon until ctx ends and the gateway's calls in flight with it, Close, or an auto-spawned daemon's idle exit.
func runUrDaemon(ctx context.Context, cli *urCli, options docopt.Opts) (runErr error) {
	// what it starts is the person's, also where an agent's shell started it
	if err := sidecar.DropAgentMarks(); err != nil {
		return err
	}
	// what a signal ends; the context the daemon serves on below has ended by its return, however it ended
	stopping := ctx
	// last, once this daemon has closed all it held: what starts the next where the app is to run in the background
	var signIn *urDaemonSignIn
	var network *urDaemonNetwork
	defer func() {
		if runErr == nil && stopping.Err() == nil && !(network != nil && network.endedForGood.Load()) {
			signIn.ended(stopping)
		}
	}()
	evsReadExtension, err := urEvsReadOption(cli.settings, options)
	if err != nil {
		return err
	}
	stateDirectory, err := sidecar.SidecarStateDirectory(cli.instance)
	if err != nil {
		return err
	}
	// before the sign-in's end, and after all else this daemon opened has closed: the next one opens the same state at once
	var daemon *sidecar.Daemon
	defer func() {
		if daemon == nil {
			return
		}
		cli.inApp.waitForLate()
		if network != nil && network.erasesLeft.Load() != nil {
			runErr = errors.Join(runErr, daemon.EraseInstanceLeft(context.WithoutCancel(ctx), cli.instance, *network.erasesLeft.Load(), sidecar.SidecarActConfirmed))
		}
		if cli.beforeDaemonUnlock != nil {
			cli.beforeDaemonUnlock(stateDirectory)
		}
		daemon.ReleaseLock()
	}()
	autoSpawned, _ := options.Bool("--auto-spawned")
	unit, _ := options.Bool("--unit")
	appStarted, _ := options.Bool("--app-started")
	appUr, _ := options.String("--app-ur")
	if appUr != "" {
		if !filepath.IsAbs(appUr) {
			return errors.New("--app-ur names no program: it is not absolute")
		}
		urAppProgramPath.Store(&appUr)
	}
	ephemeral, _ := options.Bool("--ephemeral")
	// ends after everything this daemon runs has said what it had to, and before the instance's lock goes back: the next
	// daemon writes the same file
	logFile := newUrDaemonLogFile(cli.settings.DaemonLog, time.Now)
	crashFile := newUrDaemonCrashFile(cli.settings.DaemonLog)
	// the daemon's own word once it runs: an auto-spawned one also ends by another ur's
	idledOut := func() bool { return false }
	defer logFile.endDeferred(func() (error, sidecar.SupportLogStopReason) {
		// not as a panic ends it, whose stack the file takes
		crashFile.end()
		return runErr, urSupportStopReason(stopping, runErr, idledOut())
	})
	var log sidecar.Logger
	if cli.inApp != nil {
		// the app's log has it, and the app's process its own logger
		logFile.drop()
		log = cli.inApp.args.Log
	} else {
		log = newUrDaemonLogger(cli.stderr, logFile)
		defer sidecar.SetProcessLogger(log)()
	}
	// a cloud VM's first start, its options checked before anything starts (cloud_boot.go)
	cloudBoot, err := urCloudBootProvider(options, os.Geteuid(), cloudBootSerialWrite)
	if err != nil {
		return err
	}

	if ephemeral {
		logFile.drop()
	} else {
		logFile.at(stateDirectory)
	}
	settings := newUrDaemonSettings(cli.instance, log, cloudBoot)
	settings.FileDocuments = filedoc.NewTools(nil)
	settings.DeviceTimeZone = timezone.Device
	settings.Ingest.Scrub.Environment = urEnviron
	settings.Evs.GitLocalOnly = cli.inApp.programsLeaveVpn()
	// a Community network's held store runs evs and gkm in this process (storageengines)
	settings.Connect.StorageEngines = storageengines.New(settings.Storage)
	// every network's fetches send the host's locale as their Accept-Language (cmd_fetch.go)
	urFetchSetHostLanguage(settings, cli.getenv)
	// a person's rooms on Cathedral, once the signed policy pins one; no_enclave_provider until then (DESIGN-COMPUTE
	// §11.7's "The device's source")
	settings.Enclave.Client.Provision = sidecar.EnclaveBrokerProvision
	// a daemon its service manager keeps running may keep an enclave (DESIGN-COMPUTE §11.7)
	settings.Enclave.AlwaysOn = urDaemonAlwaysOn(options)
	settings.Enclave.UnitInstalled = func() (bool, error) { return daemonUnitInstalled(ctx, cli) }
	urlsErr := cli.serviceUrls(settings)
	if urlsErr == nil {
		// a proxy ur cannot use runs no Sidecar, rather than a direct one
		urlsErr = applyUrHttpsProxy(cli.getenv, settings)
	}

	if !ephemeral {
		settings.Connect.SmtpProver = newSmtpProver()
	}
	// DESIGN-COMPUTE §8.4's gateway: built first, so the sockets the daemon's unit hands over are taken before anything
	// starts a child, and before the daemon, whose busy rule its standing grants are; it holds its port only once the
	// daemon holds the instance's lock (cmd_gateway_daemon.go). An ephemeral daemon runs none.
	var gateway *sidecar.GatewayServer
	closeGateway := func() {}
	if !ephemeral {
		var inherited []net.Listener
		if cli.inApp == nil {
			inherited = urGatewayInheritedListeners(log)
		}
		gateway = newUrDaemonGateway(stateDirectory, settings, inherited, log)
		closeGateway = sync.OnceFunc(gateway.Close)
		defer closeGateway()
	}
	drainGateway := func(ctx context.Context) {
		if gateway != nil {
			drainUrDaemonGateway(ctx, gateway, log)
		}
	}
	// ctx is what the daemon serves on from here: an interrupt or a terminate ends it once the gateway has drained. An
	// app that ends gives all of it one bound, which a call in flight could pass, so there the calls end with the rest
	if cli.inApp == nil {
		var stopServing context.CancelFunc
		ctx, stopServing = urDaemonServingContext(ctx, drainGateway)
		defer stopServing()
	}

	var keyStore sidecar.SidecarKeyStore
	keyStoreKind := osKeyStorePass
	var backend sidecar.SidecarStoreBackend
	var machineId []byte
	if ephemeral {
		keyStore = sidecar.NewSidecarMemoryKeyStore()
		keyStoreKind = "memory"
		backend = sidecar.NewSidecarMemoryBackend()
	} else {
		backend, err = sidecar.NewSidecarOsBackend(stateDirectory)
		if err != nil {
			return err
		}
		machineId = sidecar.SidecarMachineId()
	}

	if port, _ := options.String("--port"); port != "" {
		firstPort, err := strconv.Atoi(port)
		if err != nil || firstPort < 1 || 65535-3 < firstPort {
			return fmt.Errorf("--port takes a port from 1 to %d", 65535-3)
		}
		settings.LocalSettings.FirstPort = firstPort
	}
	listen, _ := options["--listen"].([]string)

	var localInference *urLocalInference
	gatewayBusy := urDaemonGatewayBusy(gateway)
	tunes := newUrTuning(stateDirectory)
	// the networks' cores end with ctx too, and a tuning that stops first can say that ur ended it
	defer context.AfterFunc(ctx, tunes.Cancel)()
	// set once the bridges stand
	bridged := atomic.Pointer[urDaemonNetwork]{}
	hosted := newUrDaemonHosted(ctx)
	defer hosted.stop()
	daemon, err = newUrDaemon(ctx, cli, unit, autoSpawned, &sidecar.DaemonSettings{
		Instance:       cli.instance,
		StateDirectory: stateDirectory,
		Local:          settings.LocalSettings,
		Ingest:         settings.Ingest,
		AutoSpawned:    autoSpawned,
		Version:        sidecar.Version,
		Listen:         listen,
		// §12's labels: with no resolver given, each hosted network's own label table, under the user root the
		// settings name, which each network's label refresh files its label under too (daemon_labels.go)
		LabelRoot: settings.UserRoot,
		Busy: func() bool {
			return localInference.pulling() || tunes.Busy() || (gatewayBusy != nil && gatewayBusy()) || bridged.Load().carriesOverBridge()
		},
		BeforeUnlock: func() {
			localInference.closePulls()
			hosted.end()
		},
		HoldLock: true,
		InApp:    cli.inApp != nil,
		Log:      log,
	})
	if err != nil {
		if errors.Is(err, sidecar.ErrDaemonRunning) {
			// the log is the running one's
			logFile.drop()
			if cli.inApp != nil {
				return err
			}
			return fmt.Errorf("a daemon already runs for instance %s", cli.instance)
		}
		if ctx.Err() != nil {
			// stopped while it waited its turn
			return nil
		}
		return err
	}
	idledOut = daemon.IdledOut
	logFile.start()
	logFile.write("I [ur]the daemon started, version " + sidecar.Version)
	if cli.inApp == nil {
		// an app's process has a crash file of its own (the sdk's crash_output.go)
		startUrDaemonCrashFile(crashFile, stateDirectory, log)
	}
	if !ephemeral {
		// under the instance's lock, and before its networks are opened (daemon_release.go)
		allowOlder, _ := options.Bool("--allow-older")
		if err := takeUrDaemonRelease(stateDirectory, cli.instance, sidecar.Version, cli.inApp != nil, unit, autoSpawned, allowOlder); err != nil {
			daemon.Close()
			return err
		}
	}
	if gateway != nil {
		if err := startUrDaemonGateway(daemon, gateway, settings, log); err != nil {
			daemon.Close()
			return err
		}
	}
	// the clock the hosted networks' api answers give, so a wrong clock here is named as one (device_clock.go)
	sidecar.SetDeviceClockSkewSource(daemon)
	defer sidecar.SetDeviceClockSkewSource(nil)
	// §28.7's support log: this process's ring under <state>/support-log, which every Sidecar the daemon hosts writes
	// through; its stop is recorded last, after every Sidecar has closed (cmd_support.go)
	stopSupportLog, err := startUrSupportLog(daemon, stateDirectory, settings, ephemeral, autoSpawned, log)
	if err != nil {
		daemon.Close()
		return err
	}
	closeSupportLog := sync.OnceFunc(func() {
		stopSupportLog(urSupportStopReason(ctx, errors.Join(runErr, daemon.Err()), daemon.IdledOut()))
	})
	defer closeSupportLog()
	// §16.6's presence prompt: the host's authenticator, nil where it has none (presence.go)
	daemon.SetPresenceProvider(urPlatformPresenceProvider(stateDirectory, settings.Ingest, log))
	// the computer's own unlock, before a saved login's secret leaves the daemon (unlock.go; owner decision 1102)
	daemon.SetPersonUnlock(urPlatformPersonUnlock(log))
	if !ephemeral {
		// under the instance's lock, since which store holds the key is written down
		keyStore, keyStoreKind = daemonKeyStore(backend, log, func() (sidecar.SidecarKeyStore, osKeyStoreKind, error) {
			return newOsKeyStore(&osKeyStoreArgs{
				Directory:        filepath.Join(stateDirectory, urKeyStoreDirectoryName),
				OperationTimeout: cli.settings.KeyStoreOperationTimeout,
				Log:              log,
			})
		})
	}
	instance, err := sidecar.NewSidecarInstance(hosted.ctx, &sidecar.SidecarInstanceArgs{
		Backend:   backend,
		KeyStore:  keyStore,
		MachineId: machineId,
		Settings:  settings,
	})
	if err != nil {
		daemon.Close()
		return err
	}
	defer instance.Close()
	// idle is the time since the last local request, whatever the daemon itself reads meanwhile
	daemon.ServeKeychain(instance, urMethodUnlock)

	// where the local git tier keeps its trees: an ephemeral daemon's go with it, once every Sidecar has closed
	gitStateDirectory := stateDirectory
	if ephemeral {
		directory, remove, err := openUrEphemeralGitDirectory(stateDirectory)
		if err != nil {
			log.Warningf("[ur]no directory for git's trees, so this daemon serves no local git tier: %s", err)
		} else {
			defer func() {
				if err := remove(); err != nil {
					log.Warningf("[ur]git's trees were not removed: %s", err)
				}
			}()
		}
		gitStateDirectory = directory
	}

	// every Sidecar this daemon starts, closed at its end
	var runningLock sync.Mutex
	runningSidecars := map[*sidecar.Sidecar]bool{}
	closeSidecar := func(running *sidecar.Sidecar) {
		runningLock.Lock()
		delete(runningSidecars, running)
		runningLock.Unlock()
		tunes.Release(running)
		closeCtx, cancel := cli.closeContext()
		defer cancel()
		if err := running.CloseAndWait(closeCtx); err != nil {
			cli.inApp.closedLate(running.CloseAndWait)
		}
		if ephemeral {
			// nothing of it is left to start again, so its client need not wait out its lease (§18.8)
			if err := running.EndEphemeralClient(closeCtx); err != nil {
				log.Warningf("[ur]the ephemeral client was not ended, its lease does: %s", err)
			}
		}
	}
	remainingSidecars := func() []*sidecar.Sidecar {
		runningLock.Lock()
		defer runningLock.Unlock()
		return slices.Collect(maps.Keys(runningSidecars))
	}
	closeSidecars := func() {
		var closes sync.WaitGroup
		for _, running := range remainingSidecars() {
			closes.Go(func() { closeSidecar(running) })
		}
		closes.Wait()
	}
	defer closeSidecars()
	hosted.flushRecords = func() {
		closeCtx, cancel := cli.closeContext()
		defer cancel()
		var flushes sync.WaitGroup
		for _, running := range remainingSidecars() {
			flushes.Go(func() { running.FlushRecord(closeCtx) })
		}
		flushes.Wait()
	}
	// each network's key and evs clients (daemon_clients.go), and its local git tier under <state>, an ephemeral daemon's
	// in a directory of its own there (daemon_ephemeral_git.go), run by the system git, each mount's hooks exec'ing this
	// daemon's own ur git-hook
	urDaemonClients = &urDaemonClientsArgs{Presence: daemon.PresencePrompt, Log: log}
	if gitStateDirectory != "" {
		gitPath, err := exec.LookPath("git")
		if err == nil {
			gitPath, err = filepath.Abs(gitPath)
		}
		if err == nil {
			urDaemonClients.StateDirectory, urDaemonClients.GitPath = gitStateDirectory, gitPath
		} else {
			log.Warningf("[ur]no git found, so this daemon serves no local git tier: %s", err)
		}
		if executable, err := urHarnessExecutable(); err == nil {
			urDaemonClients.HookCommand, urDaemonClients.HookEnvironment = urDaemonGitHookCommand(executable, cli.instance)
		} else {
			log.Warningf("[ur]this daemon cannot name its own ur, so its git tier takes no push: %s", err)
		}
		// a mount that a person made, and that an earlier daemon served over http and ssh, is served again with no ur mount
		// add; an agent's opens nothing (evs_local_daemon_networks.go)
		// where the person said that git's listeners stand, before the first of them opens
		if err := loadUrGitListen(daemon, stateDirectory); err != nil {
			log.Warningf("[ur]git's http and ssh stay on this computer alone, since where they listen could not be read: %s", err)
		}
		urDaemonClients.MountsLoaded = func(running *sidecar.Sidecar, mounts *sidecar.EvsMounts) {
			if _, err := daemon.GitHttp().Serve(running, mounts); err != nil && !errors.Is(err, sidecar.ErrDaemonGitHttpNoMount) {
				log.Warningf("[ur]git's http did not start: %s", err)
			}
			if _, err := daemon.GitSsh().Serve(running, mounts); err != nil && !errors.Is(err, sidecar.ErrDaemonGitSshNoMount) &&
				!errors.Is(err, sidecar.ErrDaemonGitSshNoKey) {
				log.Warningf("[ur]git's ssh did not start: %s", err)
			}
		}
	}
	// §6.5's local engine, ur-engine's process client, and the pull its models come through: one for the instance, which
	// every network it hosts shares (cmd_models.go); none on a daemon whose state is in memory
	skills := &urSkillsHost{}
	closeLocalInference := func() {}
	if !ephemeral && urlsErr == nil {
		localInference = startUrLocalInference(ctx, stateDirectory, settings, daemon, log)
		closeLocalInference = sync.OnceFunc(localInference.close)
		defer closeLocalInference()
	}
	network = &urDaemonNetwork{inApp: cli.inApp != nil, appStarted: appStarted && autoSpawned && !ephemeral, supportLog: settings.SupportLog, log: log, instance: instance, keyStore: keyStore, daemon: daemon, stop: closeSidecar, tlsSettings: tlsacme.Settings(),
		dnsWatchSettings: sidecar.DefaultDnsWatchComponentSettings(), localInference: localInference, tuning: tunes}
	if gateway != nil {
		network.gatewayCalls = gateway.RunningCalls
	}
	if settings.Search.RemoteServe {
		network.searchBudget, err = sidecar.NewSidecarRemoteBudget(settings.Search, settings.Clock)
		if err != nil {
			daemon.Close()
			return err
		}
	}
	// the bridges and ur tun end with the daemon, the tun's routes removed, on every path Run returns by; each network's
	// bridge is built over its config follower (daemon_config.go)
	bridgeArgs := urBridgeDaemonArgsOf(cli.instance, log)
	mcpWatches := &urMcpWatches{}
	harnessEvidence := mcp.NewHarnessEvidenceStore(settings.Ingest, settings.Clock)
	bridgeArgs.Build = newUrBridgeBuild(&urBridgeBuildArgs{
		McpWatches:     mcpWatches,
		StateDirectory: stateDirectory,
		Listeners:      daemon.LocalListeners,
		DaemonBridges:  network.sharedDaemonBridges,
		Settings:       settings,
		Log:            log,
		// each network's listeners list the daemon's forwards for it (cmd_listeners_wire.go)
		Forwards: func(networkId sidecar.Id) []*sidecar.DaemonBridgeForwardStatus {
			if bridges := network.sharedDaemonBridges(); bridges != nil {
				return bridges.Forwards(networkId)
			}
			return nil
		},
		Harness: harnessEvidence,
	})
	// sidecar.json's order of enrollment, which decides who routes a block two networks hold (§17.4)
	bridgeArgs.JoinOrder = func() []sidecar.Id {
		order := []sidecar.Id{}
		for _, record := range instance.Networks() {
			order = append(order, record.NetworkId)
		}
		return order
	}
	network.bridges = newUrBridgeDaemon(ctx, bridgeArgs)
	closeBridges := sync.OnceFunc(network.bridges.close)
	defer closeBridges()
	// what the system says of its network reaches connect for the daemon's life (network_change.go)
	networkWatch := newUrNetworkWatch(&urNetworkWatchArgs{System: urNetworkPlatform(log), Clock: settings.Clock, Log: log})
	networkWatchCtx, stopNetworkWatch := context.WithCancel(ctx)
	networkWatchDone := make(chan struct{})
	go func() {
		defer close(networkWatchDone)
		networkWatch.run(networkWatchCtx)
	}()
	closeNetworkWatch := sync.OnceFunc(func() {
		stopNetworkWatch()
		<-networkWatchDone
	})
	defer closeNetworkWatch()
	endNativeHost := func() {}
	if !ephemeral {
		// URnetwork's extension reaches this daemon through its own program (native_host_keep.go)
		endNativeHost = cli.startNativeHost(ctx, log)
	}
	defer endNativeHost()
	// all of it under the instance's lock too, in the order the daemon's return has it: what writes the state, holds a
	// port or a route is gone before the next daemon starts
	hosted.closeHosted = func() {
		closeGateway()
		endNativeHost()
		closeNetworkWatch()
		closeBridges()
		closeLocalInference()
		closeSidecars()
		instance.Close()
		// last, since each of them writes through it
		closeSupportLog()
	}
	bridged.Store(network)
	// each hosted Sidecar's own wall-clock ends, its socket listeners' streams' grant ends among them, and ur share's
	// expiries read the clock again beside the bridges' at each resume and at the desktop's cap (resume.go; sidecar's
	// core_clock_check.go)
	network.bridges.addClockCheck(func() {
		for _, hosted := range daemon.Sidecars() {
			hosted.Sidecar.CheckClock()
		}
		daemon.Sockets().CheckClock()
	})
	// §16.7's restore points, which ingest and run_restore share, and which each network's executed drops reach
	// (MCP-M10-01's restore_drop.go)
	restorePoints := mcp.NewRestorePoints(&mcp.RestorePointsArgs{Clock: settings.Clock, Ingest: settings.Ingest, Log: log})
	if urlsErr != nil {
		network.noSidecar = urlsErr.Error()
		log.Warningf("[ur]%s", urlsErr)
	} else {
		// a file two networks' people redact in is one file, and a session one knows of holds it for all (§37.13)
		harnessHomes := sidecar.NewHarnessHomes()
		network.start = func(networkId *sidecar.Id) (*sidecar.Sidecar, error) {
			if cli.inApp.refusesSidecars() {
				return nil, errUrInAppEnding
			}
			// each network's own queue, over the one authenticator of this computer
			humanInputs := newUrHumanInputs(daemon, settings.Clock)
			running, err := sidecar.NewSidecar(hosted.ctx, &urSidecarHost{store: instance.Store(networkId), keyStore: keyStore, humanInputs: humanInputs, harnessHomes: harnessHomes}, nil, settings)
			if err != nil {
				return nil, err
			}
			running.SetFileFolderWatch(func(root string, changed func(string)) (func(), error) {
				return urFsnotifyWatch(root, settings.Ingest.FileEventDirectoryCount, &mcp.IngestFileWatchSink{
					Change: func(change *mcp.IngestFileChange) { changed(change.Path) },
					Lost:   func() { changed("") },
				})
			}, urFileFolderNative)
			runningLock.Lock()
			runningSidecars[running] = true
			tunes.Serve(running)
			runningLock.Unlock()
			// an executed drop deletes the restore points' copies of what only its listed versions held (D-CORE-19)
			if _, err := restorePoints.AddDropHolder(running); err != nil {
				log.Warningf("[ur]a network's restore points take no drops: %s", err)
			}
			// its events reach the events method's ring (daemon_events.go) for as long as it runs, a logout's last
			// state among them, so it stays attached
			daemon.Events().Attach(running)
			// its router's local calls run on the instance's engine (§6.5)
			localInference.attach(running, log)
			// the network's label table, which every zone its DnsClient fetches writes, and the zone's hints, from its
			// first client generation on, and D-TRUST-9's zone watch (daemon_dns.go); added before the follower, so a
			// generation attaches them first
			startUrDns(running, network.dnsWatchSettings, log)
			// its label from api's GET /sidecar/label into the same table at each generation, under the user root, so
			// `.ur` and git remotes name it from M2 (daemon_labels.go)
			startUrNetworkLabels(running, nil, log)
			// the person's Go apps, which run here from now on (daemon_go_apps.go)
			startUrGoApps(running, stateDirectory, log)
			// the skills an agent finds here (daemon_skills.go)
			skills.start(ctx, running, stateDirectory, log)
			// what ifconfig shows the network's own agents of the tunnel (tun_status.go)
			network.shownTunnel().serve(running)
			// the network's one judge of its log, which starts at the Sidecar's first client generation; one that does
			// not start leaves this network unjudged and the others following (CORE-M6-01)
			followed := &urFollowedParts{running: running, start: func(follower *sidecar.SidecarConfigFollower) func() {
				removeTls := startUrDesktopTls(ctx, running, follower, stateDirectory, network, log)
				// the private tools for the assistants outside that the person lets in (daemon_assistants.go)
				removeAssistants := running.FollowAssistants(ctx, &network.assistants)
				// the network's bridge once its follower stands, whether or not ur tun ever asks (QD-1478)
				network.bridges.follow(running, follower)
				return func() {
					removeAssistants()
					if removeTls != nil {
						removeTls()
					}
				}
			}}
			if follower := startUrConfigFollower(running, log, followed.follow); follower != nil {
				// the member's active shares on their share hosts, once the TLS component it publishes through stands
				// (§29.11; daemon_program_shares.go)
				startUrProgramShares(ctx, running, log)
			}
			startUrHostedMail(ctx, running, log)
			return running, nil
		}
		// a Sidecar per network, each on the one instance, so the key store's wrap of U opens them all
		for _, networkId := range urHostedNetworkIds(instance) {
			running, err := network.start(&networkId)
			if err != nil {
				log.Warningf("[ur]network %s runs no sidecar: %s", networkId, err)
				continue
			}
			if err := network.addSidecar(networkId, running); err != nil {
				log.Warningf("[ur]network %s: %s", networkId, err)
				closeSidecar(running)
			}
		}
		if len(daemon.Sidecars()) == 0 {
			if _, err := network.furtherSidecar(); err != nil {
				network.noSidecar = err.Error()
				log.Warningf("[ur]no sidecar runs: %s", err)
			}
		}
		// the key store's wrap of U; a pass-only instance stays Locked until ur unlock
		if err := instance.Unlock(nil); err != nil {
			if log.V(1).Enabled() {
				log.Infof("[ur]the keychain stays locked: %s", err)
			}
			// a key store that was locked or away opens it later (the root's daemon_idle.go), and mail with it
			go network.startMailOnceOpen(ctx)
		}
		// an app reads the first answer as it stands: locked or not enrolled ends its hold of this sidecar
		network.waitSettled(ctx, cli.settings.DaemonSettleTimeout)
	}
	if err := daemon.RegisterMode(sidecar.DaemonModeGit, sidecar.NewDaemonGitMode(daemon, urDaemonGitService)); err != nil {
		daemon.Close()
		return err
	}
	// a mount's git hooks, which ur git-hook relays (git_hook.go)
	if err := daemon.RegisterMode(sidecar.DaemonModeGitHook, urDaemonGitHookMode(daemon)); err != nil {
		daemon.Close()
		return err
	}
	// ur harness rpc's relay to a network's Harness, the attach link's receiving end on this device (the root's
	// harness_rpc_daemon.go)
	if err := daemon.RegisterMode(sidecar.DaemonModeHarnessRpc, sidecar.NewHarnessRpcDaemonMode(daemon)); err != nil {
		daemon.Close()
		return err
	}
	// §16's MCP, whatever the networks' states: a call on a Locked or Unenrolled one names what the person runs
	mcpServer := mcp.NewMcpServer(mcp.DaemonOf(daemon), mcp.NewMcpServerSettings(settings, sidecar.Version))
	network.serveMcp(mcpServer)
	if err := daemon.RegisterMode(sidecar.DaemonModeMcp, mcpServer.Serve); err != nil {
		daemon.Close()
		return err
	}
	// §16.7's restore points and ingest: each network's Sidecar.Record writes the entries, and the points hold
	// each PreToolUse's paths
	home, _ := os.UserHomeDir()
	ingest := mcp.NewIngest(&mcp.IngestArgs{
		Server:    mcpServer,
		Restore:   restorePoints,
		Home:      home,
		Record:    settings.Record,
		FileWatch: urFsnotifyWatch,
		// §16.18's file events, each run's worktree watched while it works there
		WorktreeWatch: newUrWorktreeWatches().watch,
		// §16.7's Run announcement row: a run's start, activity and end to its network's team directory, under the
		// claims value its session starts under (mcp's ingest_directory.go); a network with no directory hears nothing
		Lifecycle: mcp.NewDirectoryLifecycle(&mcp.DirectoryLifecycleArgs{
			Runs: func(networkId sidecar.Id) (mcp.McpDirectoryRuns, error) {
				hosted, ok := daemon.SidecarForNetwork(networkId)
				if !ok {
					return nil, nil
				}
				directory := hosted.Directory()
				if directory == nil {
					return nil, nil
				}
				runs := directory.Runs()
				if runs == nil {
					return nil, nil
				}
				return runs, nil
			},
			Claims: daemon.ResolveClaims,
			Log:    log,
		}),
	})
	// §16.18's harness OpenTelemetry (QD-822; status_telemetry.go): the telemetry listener on 127.0.0.1 at the port ur
	// install sealed, taking its token for model calls alone; it ends before the ingest it captures into
	telemetry := mcp.NewIngestTelemetryListener(&mcp.IngestTelemetryListenerArgs{Ingest: ingest, StateDirectory: stateDirectory})
	hosted.sealRuns = func() {
		telemetry.Close()
		closeCtx, cancel := cli.closeContext()
		defer cancel()
		ingest.Close(closeCtx)
	}
	defer hosted.end()
	for _, method := range urTelemetryMethods(telemetry) {
		if err := daemon.RegisterMethod(method); err != nil {
			daemon.Close()
			return err
		}
	}
	// §16.5's tools and resources keep recording W calls through ingest.
	if err := installUrMcpCatalog(ctx, mcpServer, ingest, evsReadExtension, mcpWatches); err != nil {
		daemon.Close()
		return err
	}
	network.assistants.serve(mcp.NewMcpAssistants(mcpServer))
	// §16.6's harness evidence: each PermissionRequest the capture sealed, kept for a network's gate to ask about
	// (MCP-M3-10), on the hook path after the ingest's capture
	harnessEvidence.Install(mcpServer)
	// §16.6's config check over the seals ur install wrote (cmd_install.go): a harness with none, or
	// whose files no longer hold ur's entries, taints its runs
	configHashes := mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{
		StateDirectory: stateDirectory,
		Executable:     urHarnessExecutable,
		Ingest:         settings.Ingest,
		// while a hosted network's record_required is set, a fail-open install reads changed (status_settings.go)
		RecordRequired: func() bool { return urDaemonRecordRequired(daemon.Sidecars()) },
	})
	configCheck := mcp.HarnessConfigCheck(configHashes.Check)
	mcpServer.Binder().SetConfigSha256(configHashes.ConfigSha256)
	// the skills ur install wrote kept in step with the release's set (cmd_install_refresh.go) and, where the daemon
	// runs the gateway, the gateway's harness settings with the models key (cmd_gateway_refresh.go), before each check
	refreshCtx, cancelRefresh := context.WithCancel(ctx)
	defer cancelRefresh()
	configCheck = urHarnessRefreshConfigCheck(refreshCtx, daemon, gateway != nil, stateDirectory, settings, log, configCheck)
	mcpServer.Binder().SetConfigCheck(configCheck)
	// a session of Grok Build's TUI is recorded once, by its own entries, where ur install wrote them (§38.6)
	mcpServer.SetGrokTuiInstalled(func(grokHome string) bool {
		return mcp.GrokTuiInstalled(stateDirectory, urGrokDirectory(grokHome, home), settings.Ingest)
	})
	// the events no daemon took since the last one ran are gaps of their runs (§16.7's How; mcp's hook_note.go)
	mcpServer.Binder().SetHookNotes(mcp.NewHookNotes(stateDirectory, settings.Ingest, sidecar.SystemProcessTable()))
	for _, hosted := range network.hosted() {
		if err := mcpServer.Binder().TakeHookNotes(ctx, hosted.Sidecar); err != nil {
			// they stand, and the network's next event or call takes them first
			log.Warningf("[ur]the notes of missed hook events: %s", err)
		}
	}
	// the gateway's run handles bind through the same run bindings (DESIGN-COMPUTE §8.9; mcp's hook_bind_gateway.go)
	if gateway != nil {
		gateway.SetRunBinder(mcpServer.Binder().GatewayRunBinder())
	}
	// Only the kernel peer's live, synchronized run may enter a
	// noninteractive command. No shell or person grant crosses here.
	runForPid := func(ctx context.Context, core *sidecar.Sidecar, pid int) (*sidecar.Id, error) {
		return mcpServer.Binder().RunForPid(ctx, core, pid)
	}
	// ur bash binds to the same runs, so an agent's is never taken for the person's (DESIGN-COMPUTE §37.16)
	for _, method := range []*sidecar.DaemonMethod{daemon.SshRunMethod(settings.Ingest, runForPid), daemon.HumanBashMethod(settings.Ingest, runForPid, mcpServer.Binder().AgentForPid)} {
		if err := daemon.RegisterMethod(method); err != nil {
			daemon.Close()
			return err
		}
	}
	// ur hook's hook.event, which shares the server's run bindings (§16.7)
	for _, method := range mcpServer.DaemonMethods() {
		if err := daemon.RegisterMethod(method); err != nil {
			daemon.Close()
			return err
		}
	}
	if err := registerUrDaemonMethods(daemon, cli.instance, network, keyStoreKind, sidecar.HostCredentialStores); err != nil {
		daemon.Close()
		return err
	}
	// the app's "Keep running in the background" (app_daemon_sign_in.go), which is the app's own where it runs this daemon
	if !ephemeral && cli.inApp == nil {
		signIn = newUrDaemonSignIn(cli, daemon.SetIdleExit, network, unit, autoSpawned, log)
		for _, method := range signIn.methods() {
			if err := daemon.RegisterMethod(method); err != nil {
				daemon.Close()
				return err
			}
		}
	}
	// the MCP bridge tools file and forward through the bridges ur bridge's methods use (MCP-M4-01)
	if bridges := network.sharedDaemonBridges(); bridges != nil {
		mcpServer.SetBridges(bridges)
	}
	// a sandboxed macOS app pairs and calls through its app-group container's socket (§5.9; CORE-M8-02); the paths
	// name the user's home, so only their count is logged
	if listening := daemon.ServeAppGroupSockets(); 0 < len(listening) && log.V(1).Enabled() {
		log.Infof("[ur]listening in %d app-group containers too", len(listening))
	}
	// a cloud VM's first start enrolls from its metadata's invite once everything is composed and before the daemon
	// serves, as a `ur connect --token` arriving first would (D-CORE-26; cloud_boot.go)
	if cloudBoot != "" {
		host := &cloudBootHost{Write: cloudBootSerialWrite}
		if err := runUrCloudBoot(ctx, network, cloudBoot, cli.settings.CloudBoot, host, log); err != nil {
			daemon.Close()
			return err
		}
	}
	// DESIGN-COMPUTE §45.10's daily check, and §45.8's restart at the idle minute once ur update put another release at
	// ur's stable path, which ends the daemon for its unit or the next ur to start again (daemon_update.go)
	update := &urDaemonUpdateRun{}
	if cli.inApp == nil {
		update = startUrDaemonUpdate(ctx, cli, daemon, localInference, tunes, signIn, drainGateway, unit, autoSpawned, ephemeral, appUr, log)
	}
	defer update.stop()
	// the serving context's end ends the run, which Accept alone would not see
	stopRun := context.AfterFunc(ctx, daemon.Close)
	defer stopRun()
	log.Infof("[ur]daemon of instance %s serving", cli.instance)
	if cli.inApp != nil {
		cli.inApp.started(&urInAppParts{daemon: daemon, localInference: localInference, tunes: tunes})
	}
	err = daemon.Run()
	if err != nil && !errors.Is(err, os.ErrClosed) {
		return err
	}
	return update.exitErr()
}
