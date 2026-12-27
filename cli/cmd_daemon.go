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
// links (D-MCP-1, D-MCP-2). Its logs go to stderr, never stdout.
//
// --auto-spawned is the relay's: such a daemon exits when idle. --unit is its unit's (install-daemon), and never
// idles out; neither does a daemon a person runs by hand. On a Linux release each runs the person's daily update check,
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
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/storageengines"
	"github.com/urnetwork/sidecar/tlsacme"
	"github.com/urnetwork/sidecar/tuning"
)

// The control methods ur's commands call (§5.8). Each name is a reading: §5.8 names the mode, not the methods.
const (
	urMethodStatus         = "status"
	urMethodUnlock         = "unlock"
	urMethodLock           = "lock"
	urMethodEnroll         = "enroll"
	urMethodLogout         = "logout"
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
	// Which store wraps U: keychain, dpapi, secret_service, key_file or pass.
	KeyStore string `json:"key_store"`
	// What keeps ur from that store: unreached, closed, failed or unknown (osKeyStoreWait).
	KeyStoreWait string `json:"key_store_wait,omitempty"`
	// The key store was tried and didn't open the keychain, and a pass is set, which would.
	PassOpens bool `json:"pass_opens,omitempty"`
	// How long until another pass is taken, after too many wrong ones.
	PassRetryAfterMs int64 `json:"pass_retry_after_ms,omitempty"`
	// app, extension: stores on this host holding a network credential (D-TRUST-3), by kind alone.
	CredentialStores []string `json:"credential_stores,omitempty"`
	// The same stores in a person's words, with what to do about each (SidecarHostCredentialStore.Advice).
	CredentialStoreAdvice []string              `json:"credential_store_advice,omitempty"`
	Stats                 *sidecar.SidecarStats `json:"stats,omitempty"`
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
	NetworkId sidecar.Id  `json:"network_id"`
	SidecarId *sidecar.Id `json:"sidecar_id,omitempty"`
	State     string      `json:"state"`
	Reason    string      `json:"reason,omitempty"`
	// Locked by the idle time alone: the next use opens it (SidecarStatus.IdleLocked).
	IdleLocked bool  `json:"idle_locked,omitempty"`
	Generation int64 `json:"generation,omitempty"`
	// Its keys are lost here, and the pass set before that opens it (SidecarInstance.PassOpensLostNetworks): unlock takes it.
	LostPassOpens bool `json:"lost_pass_opens,omitempty"`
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
	// Logs the hosted network networkId out, leaving the others running. params has what the person who made call said yes
	// to of the storage here.
	logout(ctx context.Context, networkId sidecar.Id, params *urLogoutParams, call *sidecar.DaemonCall) error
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
	// local model work, shared across the instance's networks
	localInference *urLocalInference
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

	// one enrollment at a time, since the further network's Sidecar joins the registry when it lands
	enrollLock sync.Mutex

	stateLock sync.Mutex
	further   *sidecar.Sidecar
	// the root's bridge methods over bridges (bridge_forward.go), built once and shared by ur bridge and the MCP tools
	daemonBridges *sidecar.DaemonBridges
}

// Hosts a newly enrolled or restarted network. Each search server draws on the same daemon budget.
func (self *urDaemonNetwork) addSidecar(networkId sidecar.Id, running *sidecar.Sidecar) error {
	if err := self.daemon.AddSidecar(networkId, running); err != nil {
		return err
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
			NetworkId:  network.NetworkId,
			State:      string(status.State),
			Reason:     string(status.Reason),
			IdleLocked: status.IdleLocked,
			Generation: status.Generation,
			IndexShare: status.IndexShare,
			// empty where nothing here compares the log with another device's
			UnwitnessedRemovals: status.UnwitnessedRevocations,
			// one whose Sidecar has not looked since the keys came back says nothing of them
			LostPassOpens:  status.Reason == sidecar.SidecarReasonKeystoreLost && slices.Contains(lostPassNetworkIds, network.NetworkId),
			KeptDevices:    network.Sidecar.DaemonKeptDevices(),
			TakeBackState:  network.Sidecar.DaemonTakeBackState(),
			StorageStart:   string(network.Sidecar.StorageStart()),
			UpdateRequired: network.Sidecar.UpdateRequired(),
		}
		if !status.DeviceLimitRetryAt.IsZero() {
			networkStatus.DeviceLimitRetryMs, networkStatus.DeviceLimit = status.DeviceLimitRetryAt.UnixMilli(), status.DeviceLimit
		}
		networkStatus.Witness = newUrNetworkWitness(&status)
		networkStatus.setNetworkStart(network.Sidecar)
		if identity := network.Sidecar.Identity(); identity != nil {
			networkStatus.SidecarId = &identity.SidecarId
		}
		if follower := network.Sidecar.ConfigFollower(); follower != nil {
			followerStatus := follower.Status()
			networkStatus.Config, networkStatus.ConfigReason = string(followerStatus.State), followerStatus.Reason
			networkStatus.ConfigPin = followerStatus.Pin.GetVersion()
			if checking := followerStatus.Checking; checking != nil {
				networkStatus.ConfigChecking = &urConfigChecking{Done: checking.Done, Total: checking.Total}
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
		if line := osKeyStoreWaitLine(self.keyStoreStanding()); line != "" && errors.Is(err, sidecar.ErrSidecarStoreLocked) {
			return fmt.Errorf("%w: %s", err, line)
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
	store, ok := self.keyStore.(osKeyStoreStander)
	if !ok {
		return "", "", passOpens
	}
	kind, wait := store.standing()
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

// The network was made a Team that nobody has paid for: its first device waits for the plan (sidecar.SidecarTeamUnpaid).
// Buying it needs no device, so ur admin team buy works on this computer.
var errUrTeamUnpaid = errors.New("this team isn't paid for yet, so nothing was set up. Its Owner or a Billing admin buys " +
	"the Team plan with ur admin team buy, or on " + urAdminTeamPageUrl + " (signed in). After that, set up this device")

// A limit of the network refused this device: a device past the number its plan connects, above all. The refusal's own
// words follow it.
var errUrAtLimit = errors.New("this device isn't set up, because your network is at one of its limits")

// The hosted Sidecar that an enrollment takes: the network's named, else the only one where it waits to re-enroll or is an
// app's. Nil for a further network's, as an invite's into another one than the app's is: inviteGenesisSha256 is the start
// of the log that its link names, nil for no invite.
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
	if len(hosted) == 1 && hosted[0].Sidecar.Paired() && inviteGenesisSha256 != nil && !urInviteLeadsTo(hosted[0].Sidecar, inviteGenesisSha256) {
		// the app keeps its network, which the Team's key could not re-enroll
		return nil, nil
	}
	if len(hosted) == 1 && (hosted[0].Sidecar.Status().State == sidecar.SidecarStateUnenrolled || hosted[0].Sidecar.Paired()) {
		// a paired sidecar's ur login unpairs it (§5.8's unpair row)
		return hosted[0].Sidecar, nil
	}
	return nil, nil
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
	if err := target.Enroll(ctx, credential); err != nil {
		if errors.Is(err, sidecar.ErrSidecarOtherMember) {
			return nil, errUrOtherMember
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
func (self *urDaemonNetwork) logout(ctx context.Context, networkId sidecar.Id, params *urLogoutParams, call *sidecar.DaemonCall) error {
	running, ok := self.daemon.SidecarForNetwork(networkId)
	if !ok {
		return fmt.Errorf("no sidecar runs for network %s", networkId)
	}
	ctx, cancel := context.WithTimeout(ctx, urEraseAnswerTimeout)
	defer cancel()
	args := &sidecar.SidecarLogoutArgs{DeleteStorage: params.DeleteStorage, KeepUnreadableStorage: params.KeepUnreadableStorage}
	if args.DeleteStorage || args.KeepUnreadableStorage {
		args.HarnessAncestor = running.HarnessAncestor(ctx, int(call.Hello.PeerPid))
		args.Origin = sidecar.SidecarActUnconfirmed
		if call.Confirmed {
			args.Origin = sidecar.SidecarActConfirmed
		}
	}
	if _, err := running.BeginLogout(ctx, args); err != nil && !errors.Is(err, sidecar.ErrSidecarErasePending) {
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

// The only hosted network's Sidecar, for a method that does not name one yet: ur approve's. Several answer
// FAILED_PRECONDITION's error naming them (CORE-M3-05).
func (self *urDaemonNetwork) onlySidecar() (*sidecar.Sidecar, error) {
	if self.daemon == nil {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	networkId, err := self.daemon.ResolveNetwork(&sidecar.DaemonHello{Mode: sidecar.DaemonModeControl}, "")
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
	return nil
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
	return methods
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
					reply.CredentialStores = append(reply.CredentialStores, store.Kind)
					reply.CredentialStoreAdvice = append(reply.CredentialStoreAdvice, store.Advice())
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
				// only a closed keyring has a dialog to show
				if _, wait, _ := host.keyStoreStanding(); wait != osKeyStoreWaitClosed {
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
			Name:    urMethodLogout,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urLogoutParams{}
				if err := decodeUrParams(call, params); err != nil || params.DeleteStorage && params.KeepUnreadableStorage {
					return nil, errors.New("logout takes a network, and one of delete_storage and keep_unreadable_storage")
				}
				return nil, target.logout(ctx, call.NetworkId, params, call)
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
	// Where its agents' private questions wait for the person's terminal. Nil in an enclave, which has no person.
	*sidecar.HumanInputQueue
	store    sidecar.SidecarStore
	keyStore sidecar.SidecarKeyStore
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

// Takes the instance's lock and its socket. One that a daemon still has is waited for where that daemon ends; where it
// answers, it stays and this one ends.
//
// One that its unit runs waits for whichever daemon answers now, the URnetwork app's among them, and serves once that has
// ended: at an error its service manager would try again at once, a few times, and then never.
func newUrDaemon(ctx context.Context, cli *urCli, unit bool, settings *sidecar.DaemonSettings) (*sidecar.Daemon, error) {
	for {
		daemon, err := sidecar.NewDaemon(ctx, settings)
		// an app attaches to the one that runs, and looks again by itself
		if !errors.Is(err, sidecar.ErrDaemonRunning) || cli.inApp != nil {
			return daemon, err
		}
		answers, err := cli.awaitDaemonLock(ctx)
		if err != nil {
			return nil, err
		}
		if answers && !unit {
			return nil, fmt.Errorf("a daemon already runs for instance %s", cli.instance)
		}
		if answers {
			if err := cli.awaitOtherDaemon(ctx, settings.StateDirectory, settings.Log); err != nil {
				return nil, err
			}
		}
	}
}

// Runs the daemon until ctx ends, Close, or an auto-spawned daemon's idle exit.
func runUrDaemon(ctx context.Context, cli *urCli, options docopt.Opts) (runErr error) {
	// what it starts is the person's, also where an agent's shell started it
	if err := sidecar.DropAgentMarks(); err != nil {
		return err
	}
	// last, once this daemon has closed all it held: what starts the next where the app is to run in the background
	var signIn *urDaemonSignIn
	var network *urDaemonNetwork
	defer func() {
		if runErr == nil && ctx.Err() == nil && !(network != nil && network.endedForGood.Load()) {
			signIn.ended(ctx)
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
	log := newUrStderrLogger(cli.stderr)
	if cli.inApp != nil {
		log = cli.inApp.args.Log
	}
	// a cloud VM's first start, its options checked before anything starts (cloud_boot.go)
	cloudBoot, err := urCloudBootProvider(options, os.Geteuid(), cloudBootSerialWrite)
	if err != nil {
		return err
	}

	settings := sidecar.DefaultSidecarSettings()
	settings.Instance = cli.instance
	settings.Log = log
	settings.Ingest.Scrub.Environment = urEnviron
	// a Community network's held store runs evs and gkm in this process (storageengines)
	settings.Connect.StorageEngines = storageengines.New(settings.Storage)
	// every network's fetches send the host's locale as their Accept-Language (cmd_fetch.go)
	urFetchSetHostLanguage(settings, cli.getenv)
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
	if !ephemeral {
		var inherited []net.Listener
		if cli.inApp == nil {
			inherited = urGatewayInheritedListeners(log)
		}
		gateway = newUrDaemonGateway(stateDirectory, settings, inherited, log)
		defer gateway.Close()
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
		keyStore, keyStoreKind, err = newOsKeyStore(&osKeyStoreArgs{
			Directory: filepath.Join(stateDirectory, urKeyStoreDirectoryName),
			Log:       log,
		})
		if err != nil {
			log.Warningf("[ur]no OS key store: the pass alone wraps the unlock key: %s", err)
			keyStore = nil
			keyStoreKind = osKeyStorePass
		}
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
	daemon, err = newUrDaemon(ctx, cli, unit, &sidecar.DaemonSettings{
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
			return localInference.pulling() || tunes.Busy() || (gatewayBusy != nil && gatewayBusy())
		},
		BeforeUnlock: func() { localInference.closePulls() },
		HoldLock:     true,
		InApp:        cli.inApp != nil,
		Log:          log,
	})
	if err != nil && unit && ctx.Err() != nil {
		// ended while it waited, as its service manager asked
		return nil
	}
	if err != nil {
		return err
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
	// §28.7's support log: this process's ring under <state>/support-log, which every Sidecar the daemon hosts writes
	// through; its stop is recorded last, after every Sidecar has closed (cmd_support.go)
	stopSupportLog, err := startUrSupportLog(daemon, stateDirectory, settings, ephemeral, autoSpawned, log)
	if err != nil {
		daemon.Close()
		return err
	}
	defer func() { stopSupportLog(urSupportStopReason(ctx, runErr, autoSpawned)) }()
	// §16.6's presence prompt: the host's authenticator, nil where it has none (presence.go)
	daemon.SetPresenceProvider(urPlatformPresenceProvider(stateDirectory, settings.Ingest, log))
	// the computer's own unlock, before a saved login's secret leaves the daemon (unlock.go; owner decision 1102)
	daemon.SetPersonUnlock(urPlatformPersonUnlock(log))
	instance, err := sidecar.NewSidecarInstance(ctx, &sidecar.SidecarInstanceArgs{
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
	}
	defer func() {
		runningLock.Lock()
		remaining := []*sidecar.Sidecar{}
		for running := range runningSidecars {
			remaining = append(remaining, running)
		}
		runningLock.Unlock()
		for _, running := range remaining {
			closeSidecar(running)
		}
	}()
	// each network's key and evs clients (daemon_clients.go), and, on a daemon whose state is on disk, its local git tier
	// under <state>, run by the system git, each mount's hooks exec'ing this daemon's own ur git-hook
	urDaemonClients = &urDaemonClientsArgs{Presence: daemon.PresencePrompt, Log: log}
	if !ephemeral {
		gitPath, err := exec.LookPath("git")
		if err == nil {
			gitPath, err = filepath.Abs(gitPath)
		}
		if err == nil {
			urDaemonClients.StateDirectory, urDaemonClients.GitPath = stateDirectory, gitPath
		} else {
			log.Warningf("[ur]no git found, so this daemon serves no local git tier: %s", err)
		}
		if executable, err := urHarnessExecutable(); err == nil {
			urDaemonClients.HookCommand, urDaemonClients.HookEnvironment = urDaemonGitHookCommand(executable, cli.instance)
		} else {
			log.Warningf("[ur]this daemon cannot name its own ur, so its git tier takes no push: %s", err)
		}
	}
	// §6.5's local engine, ur-engine's process client, and the pull its models come through: one for the instance, which
	// every network it hosts shares (cmd_models.go); none on a daemon whose state is in memory
	if !ephemeral && urlsErr == nil {
		localInference = startUrLocalInference(ctx, stateDirectory, settings, daemon, log)
		defer localInference.close()
	}
	network = &urDaemonNetwork{inApp: cli.inApp != nil, appStarted: appStarted && autoSpawned && !ephemeral, supportLog: settings.SupportLog, log: log, instance: instance, keyStore: keyStore, daemon: daemon, stop: closeSidecar, tlsSettings: tlsacme.Settings(),
		dnsWatchSettings: sidecar.DefaultDnsWatchComponentSettings(), localInference: localInference, tuning: tunes}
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
	defer network.bridges.close()
	if !ephemeral {
		// URnetwork's extension reaches this daemon through its own program (native_host_keep.go)
		go cli.keepNativeHost(ctx, log)
	}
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
		network.start = func(networkId *sidecar.Id) (*sidecar.Sidecar, error) {
			if cli.inApp.refusesSidecars() {
				return nil, errUrInAppEnding
			}
			running, err := sidecar.NewSidecar(ctx, &urSidecarHost{HumanInputQueue: sidecar.NewHumanInputQueue(daemon.PresencePrompt), store: instance.Store(networkId), keyStore: keyStore}, nil, settings)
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
			// the network's one judge of its log, which starts at the Sidecar's first client generation; one that does
			// not start leaves this network unjudged and the others following (CORE-M6-01)
			followed := &urFollowedParts{running: running, start: func(follower *sidecar.SidecarConfigFollower) func() {
				removeTls := startUrDesktopTls(ctx, running, follower, stateDirectory, network, log)
				// the network's bridge once its follower stands, whether or not ur tun ever asks (QD-1478)
				network.bridges.follow(running, follower)
				return removeTls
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
		if err := instance.Unlock(nil); err != nil && log.V(1).Enabled() {
			log.Infof("[ur]the keychain stays locked: %s", err)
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
	network.mcpServer = mcpServer
	if settings.Directory.SearchInstructions {
		// §16.11's instructions from M10: search_agents as their tool, and a personal network's text
		mcpServer.SetClaimsInstructions(mcp.DirectoryInstructionsSearch)
	}
	if err := daemon.RegisterMode(sidecar.DaemonModeMcp, mcpServer.Serve); err != nil {
		daemon.Close()
		return err
	}
	// §16.7's restore points and ingest: each network's Sidecar.Record writes the entries, and the points hold
	// each PreToolUse's paths
	home, _ := os.UserHomeDir()
	ingest := mcp.NewIngest(&mcp.IngestArgs{
		Server:  mcpServer,
		Restore: restorePoints,
		Home:    home,
		Record:  settings.Record,
		// §16.18's file events, which Ingest.FileEvents turns on (M6's, off by default): fsnotify on each run's worktree
		FileWatch: urFsnotifyWatch,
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
	defer func() {
		closeCtx, cancel := cli.closeContext()
		defer cancel()
		ingest.Close(closeCtx)
	}()
	// §16.18's harness OpenTelemetry (QD-822; status_telemetry.go): the telemetry listener on 127.0.0.1 at the port ur
	// install sealed, taking its token for model calls alone, while Ingest.ModelCalls is on (M6's, off by
	// default); it ends before the ingest it captures into
	telemetry := mcp.NewIngestTelemetryListener(&mcp.IngestTelemetryListenerArgs{Ingest: ingest, StateDirectory: stateDirectory})
	defer telemetry.Close()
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
	// §16.6's harness evidence: each PermissionRequest the capture sealed, kept for a network's gate to ask about
	// (MCP-M3-10), on the hook path after the ingest's capture
	mcp.NewHarnessEvidenceStore(settings.Ingest, settings.Clock).Install(mcpServer)
	// §16.6's config check over the seals ur install wrote (cmd_install.go): a harness with none, or
	// whose files no longer hold ur's entries, taints its runs
	configCheck := mcp.HarnessConfigCheck(mcp.NewHarnessConfigHashes(&mcp.HarnessConfigHashesArgs{
		StateDirectory: stateDirectory,
		Executable:     urHarnessExecutable,
		Ingest:         settings.Ingest,
		// while a hosted network's record_required is set, a fail-open install reads changed (status_settings.go)
		RecordRequired: func() bool { return urDaemonRecordRequired(daemon.Sidecars()) },
	}).Check)
	// the skills ur install wrote kept in step with the release's set (cmd_install_refresh.go) and, where the daemon
	// runs the gateway, the gateway's harness settings with the models key (cmd_gateway_refresh.go), before each check
	refreshCtx, cancelRefresh := context.WithCancel(ctx)
	defer cancelRefresh()
	configCheck = urHarnessRefreshConfigCheck(refreshCtx, daemon, gateway != nil, stateDirectory, settings, log, configCheck)
	mcpServer.Binder().SetConfigCheck(configCheck)
	// the gateway's run handles bind through the same run bindings (DESIGN-COMPUTE §8.9; mcp's hook_bind_gateway.go)
	if gateway != nil {
		gateway.SetRunBinder(mcpServer.Binder().GatewayRunBinder())
	}
	// Only the kernel peer's live, synchronized run may enter a
	// noninteractive command. No shell or person grant crosses here.
	sshRun := daemon.SshRunMethod(settings.Ingest, func(ctx context.Context, core *sidecar.Sidecar, pid int) (*sidecar.Id, error) {
		return mcpServer.Binder().RunForPid(ctx, core, pid)
	})
	if err := daemon.RegisterMethod(sshRun); err != nil {
		daemon.Close()
		return err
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
		update = startUrDaemonUpdate(ctx, cli, daemon, localInference, tunes, signIn, unit, autoSpawned, ephemeral, appUr, log)
	}
	defer update.stop()
	// an interrupt or a terminate ends the run, which Accept alone would not see
	stopOnSignal := context.AfterFunc(ctx, daemon.Close)
	defer stopOnSignal()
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
