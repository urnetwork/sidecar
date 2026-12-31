// ur's dispatch (§4.10, §5.8): one registry of commands, each in its own cmd_<name>.go, which registers itself with
// registerUrCommand at init, so an area adds a command without touching a shared file (C-21). --instance is global,
// taken off the arguments before a command parses its own with docopt. Bare ur prints help, on a terminal and off one: the
// console is ur harness's (§7.11) and MCP ur mcp's (CO-257). help.go has every command's help. ur run as
// git-remote-ur goes to that entry, which §11's track registers, and run as git-credential-ur it is ur git-credential.
//
// Spellings DESIGN.md does not state follow plan-CORE-cli-ui-missing's answers (ur keychain pass, ur lock, --replace,
// ur login --recover, --port), each a one-line rename here once cli/UI.md is copied in (QD-024).
//
// Nothing here writes a log to stdout, which an MCP relay owns: a command's output is for the person and its logs go
// to stderr. Nothing here takes a secret from argv, the environment or stdin: a pass comes only from the terminal
// (tty.go). Two credentials are the exceptions. `ur connect --token` carries a single-use auth key in argv, spent by
// the enrollment it starts. `ur share get <link> <out>` carries a share's link in argv, as §9.9 spells the command,
// and the link's fragment is the share's 256-bit secret, which redeems until the share's uses are spent or it expires,
// up to 30 days. That is the plain form's residual: while a get runs, another user of the host reads the link through
// ps or /proc/<pid>/cmdline, and the shell keeps it in its history. `ur share get - <out>` takes the link from stdin
// instead, one line, or from /dev/tty with echo off when stdin is a terminal, and so out of all three (owner decision
// 336). A link only redeems a get and approves nothing, so taking it from stdin, which an agent driving ur could
// fill, gives no one an authority a person's terminal gives.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur's exit codes.
const (
	urExitOk     = 0
	urExitFailed = 1
	urExitUsage  = 2
	// ur harness without a terminal: the run holds a question that only a person answers
	urExitWaitsForPerson = 4
	// Ctrl-C, as a shell reports a program SIGINT ended.
	urExitInterrupted = 130
	urProgramName     = "ur"
	// argv[0] that makes this binary git's remote helper (§4.10)
	urGitRemoteName = "git-remote-ur"
	// argv[0] that makes it git's credential helper, which git runs for credential.helper=ur (gitcredentials(7);
	// sidecar.EvsLocalRepo's ConfigureCredential): ur git-credential
	urGitCredentialName = "git-credential-ur"
)

// A command a person types after ur.
type urCommand struct {
	// The word that selects it.
	name string
	// Its docopt usage lines, each starting "ur <name>", without the "Usage:" heading.
	usage string
	// What it does, in one line, beside its registration. Help prints the text in package urhelp, which every command has.
	summary string
	// Runs it with what docopt parsed. An error is printed to stderr, and ur exits 1.
	run func(ctx context.Context, cli *urCli, options docopt.Opts) error
	// Answers why the arguments past its name are refused, or empty: an option of another command, whose usage line
	// alone would not say where it belongs. Printed to stderr, and ur exits as for a usage error. Nil refuses nothing.
	refuses func(args []string) string
	// Answers the arguments past its name as docopt takes them, and the usage lines that they are of, for a command whose
	// first word may be any text. Nil takes them as they are, by every line.
	arrange func(args []string) (arranged []string, usage string)
	// Runs it with argv as given past its name, docopt's parse and ur's -h left out, answering the exit status: a
	// command that passes another program's argv on, as ur git does. Set, run is not called.
	raw func(ctx context.Context, cli *urCli, args []string) int
}

// Every command, by name. Written only by registerUrCommand, at init.
var urCommands = map[string]*urCommand{}

// The entry ur runs as git-remote-ur, which §11's track registers. Nil until then.
var urGitRemoteEntry func(ctx context.Context, cli *urCli, args []string) int

// Adds a command. A second command of one name is a programming error, found at start.
func registerUrCommand(command *urCommand) {
	if command == nil || command.name == "" || (command.run == nil && command.raw == nil) || urCommands[command.name] != nil {
		panic(fmt.Sprintf("ur command %q registered twice or without a run", command.name))
	}
	urCommands[command.name] = command
}

// Tunables of the ur process itself.
type urSettings struct {
	// How long a script of ur bash may run here.
	ScriptTimeout time.Duration
	// What such a script has as /tmp, "" for the computer's own, and with it where the script starts, "" for /tmp.
	ScriptTemporary string
	ScriptFolder    string
	// What such a script's environment, zone and clock are, nil for the usual, for the network's zone and for the
	// computer's clock.
	ScriptEnvironment map[string]string
	ScriptZone        *time.Location
	ScriptClock       sidecar.Clock
	// Where such a script reads whether an agent started it, nil for the computer's processes.
	ScriptProcesses sidecar.ProcessTable
	// How long a script waits for the daemon to say the network's zone, one that has to be started included, before it goes
	// by this device's own: 10 s.
	ScriptZoneTimeout time.Duration
	// How long a relay, a control call or an app's start waits for a daemon it spawned to answer: 20 s, past a cold
	// start's keychain and Argon2id run on a slow host and past DaemonSettleTimeout.
	SpawnWaitTimeout time.Duration
	// How often it dials again while it waits: 50 ms.
	SpawnRetryInterval time.Duration
	// How long a starting daemon waits, before it answers, for its sidecars to take up the opened keychain.
	DaemonSettleTimeout time.Duration
	// How long ur login waits, once the device is enrolled, for the daemon to read whether the network's log names it: 15
	// s, a connection and a read of the log on a slow link. Past it the person is pointed at ur status.
	LoginStandingTimeout time.Duration
	// How long ur login waits for the person to have the URnetwork app set this computer up, and how often it looks: 10
	// min and 1 s (cmd_login_app.go).
	AppSetUpTimeout  time.Duration
	AppSetUpInterval time.Duration
	// How often a unit's daemon that waits for another one to end looks again: 1 s (daemon_once_free.go).
	UnitWaitInterval time.Duration
	// How long a unit's daemon that asked the running one to hand over waits before it asks again, for one spawned since:
	// 20 min, past the keychain's auto-lock, which each question holds off as any request does.
	HandOverAskInterval time.Duration
	// How long an auto-spawned daemon asked to hand over was quiet before it ends: 5 s, so that the commands of one task,
	// a script's or a person's, mostly find the same daemon.
	HandOverQuietTimeout time.Duration
	// How long ur uninstall-daemon --purge waits for the instance's daemon to end: 90 s, a unit's own time to stop one.
	DaemonEndTimeout time.Duration
	// How long a control call may take, a person's confirmation aside: SidecarLocalSettings.RequestTimeout's 30 s
	// and a little more, so the daemon's own bound answers first, and so past an events call's wait, which the daemon
	// caps at EventWaitTimeout's 25 s.
	CallTimeout time.Duration
	// The most a read, write or delete in Linux's Secret Service may take, connecting included: 10 s (§5.9), past the
	// start of a keyring the bus starts on the first call, and under SpawnWaitTimeout, since a daemon reads it before
	// it answers.
	KeyStoreOperationTimeout time.Duration
	// How long ur status's host probes run, all at once, each a dial and a tls handshake: 10 s, past a cold dial
	// through a proxy on a slow link (cmd_status_hosts.go).
	HostProbeTimeout time.Duration
	// The longest message ur native-host reads from a browser: SidecarLocalSettings.RequestByteCount's 4 MiB, the
	// daemon's own bound on a request. A longer one ends the session.
	NativeHostRequestByteCount int64
	// The most of a reply one native messaging frame carries before the reply goes as chunks: 512 KiB, whose base64
	// and envelope stay under Chrome's 1 MiB limit on a host's message (native_host_frame.go).
	NativeHostChunkByteCount int
	// The longest request id ur native-host keeps: 256 B, so a chunked reply's envelope stays within a frame; ids are a
	// number or a short string in practice. A request with a longer one is refused.
	NativeHostIdByteCount int
	// The longest line `ur mcp` takes from its harness: SidecarLocalSettings.RequestByteCount's 4 MiB, the daemon's
	// own bound on a session's line. A longer one is answered as an invalid request and goes no further.
	RelayRequestByteCount int64
	// The longest line `ur mcp` takes from the daemon: 64 MiB, far past a result's 256 KiB cap (§16.4), so a broken
	// daemon cannot make the relay hold more; a longer one counts as the daemon lost.
	RelayAnswerByteCount int64
	// Optional EVS meter identifier for the daemon and relay. A command
	// can supply its own identifier. Empty enables no server extension.
	RelayEvsReadExtension string
	// How long `ur mcp` waits after a failed reconnect before it dials, and spawns, again: 1 s.
	RelayReconnectInterval time.Duration
	// How long ur daemon waits at its end for each Sidecar, and for the ingest, to close: 30 s, a generation's
	// components joining and the ingest's last flush on a slow disk.
	CloseTimeout time.Duration
	// How long ur mail address add waits, once it turned mail on, for this computer to ask its person whether it may
	// receive the network's mail, and how often it looks: 15 s and 250 ms (cmd_mail_address.go).
	MailReceivingWait     time.Duration
	MailReceivingInterval time.Duration
	// How long systemd gives a stopping daemon past the gateway's PlannedRestartWait before it kills it: 90 s, systemd's
	// own time to stop a service that names none (unit.go).
	UnitCloseTimeout time.Duration
	// The longest line `ur share get -` takes as the link, from stdin or the terminal (cmd_share.go): 1 KiB, far past
	// the longest link's 161 B (a 63-character label, share/, a 26-character token and a 64-character fragment), so a
	// file piped in by mistake is not read whole. A longer line is refused; zero or less refuses every line.
	ShareLinkByteCount int
	// The maximum ACL policy source the parser accepts (§8.8).
	AclSourceMaxByteCount int64
	// The most member-directory pages ur acl push reads for a policy's emails, each its own one-command Owner/Admin
	// authorization, a page past the first by the after member_id its command's signed body carries (QD-1162): 8, past
	// §20.4's 5,000 Team admissions at api's 1,000 members a page. A policy naming a member past them is refused before
	// it is planned. Positive.
	AclMemberPageCount int
	// How long ur search waits for a page where it names no --wait and stdout is a terminal: 10 s (§16.10's wire row);
	// off a terminal it names none, and the daemon takes the MCP tool's default. Positive.
	SearchTerminalWait time.Duration
	// The most pages ur search --format jsonl reads, each a control call of at most its wait, before it prints its
	// summary as it stands: 64, past a search's ten-minute cursor at 10 s a page. Positive.
	SearchPageCount int
	// How long one of ur harness's harness.events calls asks the daemon to wait for an event: the daemon's own cap,
	// HarnessSettings.DaemonViewWait's 25 s, under CallTimeout (cmd_harness.go). Non-positive polls without waiting.
	HarnessEventsWait time.Duration
	// How long ur harness request asks to manage another member's device where it names no --for: 1 h, a requested
	// grant's own default (§8.6). Positive.
	HarnessRequestDuration time.Duration
	// How far ur calendar reads where it names no --to: 7 days from its start, a week's agenda, well inside
	// calendar_list's 92-day window. Positive.
	CalendarListWindow time.Duration
	// How often ur storage export asks its job again while it runs, the daemon answering at once (storage.export): 1 s,
	// a line a second at most. Non-positive asks again at once.
	StorageExportPollInterval time.Duration
	// How long ur storage restore waits, right after a sign-in too, for the daemon to know this computer's storage: 1
	// min, past the plan's read and a store's opening on a slow disk (cmd_storage_restore.go).
	StorageRestoreStateWait time.Duration
	// How long ur storage restore waits for a call that answers at its end: 10 min, past the person's own unlock, the
	// opening of a large store and the removal of the other devices, or of all that a stopped restore wrote.
	StorageRestoreGoOnTimeout time.Duration
	// How long ur waits until what this computer just filed or approved is in what its daemon reads, 10 s with hosted
	// storage on a slow connection, and how long between two looks: 250 ms (approve_here.go).
	ApprovalSeenWait     time.Duration
	ApprovalSeenInterval time.Duration
	// How long ur support erase shows an erasure that it began, 1 min, and how long between two looks: 1 s. The daemon
	// goes on with it afterwards.
	SupportEraseWait     time.Duration
	SupportEraseInterval time.Duration
	// How long ur admin team create waits for the payment that the person makes on its page, 30 min, past a bank's own
	// confirmation, and how long between two looks: 3 s.
	TeamPaidWait     time.Duration
	TeamPaidInterval time.Duration
	// How long ur waits before it asks a second time how much unsaved work this computer keeps: 3 s, past a daemon's
	// first look into the folders after its start (cmd_threads_unsaved.go).
	KeptCountRetryWait time.Duration
	// How many lists ur storage join reads before it says that the network has no store: 15, one each
	// StorageExportPollInterval, since a store just made on another device is listed some seconds after that device says
	// so, and one whose device restarts is away about as long. Below 1 reads one.
	StorageJoinListCount int
	// How long one of ur storage migrate's events calls asks the daemon to wait for a storage event while a migration
	// moves: the daemon's own cap, SidecarLocalSettings.EventWaitTimeout's 25 s, under CallTimeout
	// (cmd_storage_migrate.go). Non-positive polls without waiting.
	StorageEventsWait time.Duration
	// A cloud VM's first start under ur daemon --cloud-boot: its metadata read's bounds and the serial port its boot
	// record goes to (cloud_boot.go).
	CloudBoot *cloudBootSettings
	// ur update's caps, times and paths (cmd_update.go).
	Update *urUpdateSettings
	// The independent check deadlines and the administrator's update policy.
	Doctor *urDoctorSettings
	// The bounds of the key ur signup --agent mints (cmd_signup.go).
	Signup *urSignupSettings
	// ur logout's review and tries (cmd_logout.go).
	Logout *urLogoutSettings
	// A prompt of ur harness (cmd_harness_prompt.go).
	HarnessPrompt *urHarnessPromptSettings
	// The size of the daemon's own log under <state>/log (daemon_log_file.go).
	DaemonLog *urDaemonLogSettings
}

// The defaults, a fresh value each call.
func defaultUrSettings() *urSettings {
	return &urSettings{
		SpawnWaitTimeout:         20 * time.Second,
		SpawnRetryInterval:       50 * time.Millisecond,
		DaemonSettleTimeout:      10 * time.Second,
		LoginStandingTimeout:     15 * time.Second,
		AppSetUpTimeout:          10 * time.Minute,
		AppSetUpInterval:         1 * time.Second,
		UnitWaitInterval:         1 * time.Second,
		HandOverAskInterval:      20 * time.Minute,
		HandOverQuietTimeout:     5 * time.Second,
		DaemonEndTimeout:         90 * time.Second,
		ScriptTimeout:            10 * time.Minute,
		ScriptZoneTimeout:        10 * time.Second,
		CallTimeout:              35 * time.Second,
		KeyStoreOperationTimeout: 10 * time.Second,
		HostProbeTimeout:         10 * time.Second,
		// the daemon's own request bound, so nothing the daemon would refuse is read whole
		NativeHostRequestByteCount: sidecar.DefaultSidecarSettings().LocalSettings.RequestByteCount,
		NativeHostChunkByteCount:   512 * 1024,
		NativeHostIdByteCount:      256,
		RelayRequestByteCount:      sidecar.DefaultSidecarSettings().LocalSettings.RequestByteCount,
		RelayAnswerByteCount:       64 * 1024 * 1024,
		RelayReconnectInterval:     1 * time.Second,
		CloseTimeout:               30 * time.Second,
		MailReceivingWait:          15 * time.Second,
		MailReceivingInterval:      250 * time.Millisecond,
		UnitCloseTimeout:           90 * time.Second,
		ShareLinkByteCount:         1024,
		AclSourceMaxByteCount:      4 * 1024 * 1024,
		AclMemberPageCount:         8,
		SearchTerminalWait:         10 * time.Second,
		SearchPageCount:            64,
		// the daemon's own cap on a harness.events wait, so the two have one default
		HarnessEventsWait:         sidecar.DefaultHarnessSettings().DaemonViewWait,
		HarnessRequestDuration:    1 * time.Hour,
		CalendarListWindow:        7 * 24 * time.Hour,
		StorageExportPollInterval: 1 * time.Second,
		StorageRestoreStateWait:   1 * time.Minute,
		StorageRestoreGoOnTimeout: 10 * time.Minute,
		ApprovalSeenWait:          10 * time.Second,
		ApprovalSeenInterval:      250 * time.Millisecond,
		SupportEraseWait:          1 * time.Minute,
		SupportEraseInterval:      1 * time.Second,
		TeamPaidWait:              30 * time.Minute,
		TeamPaidInterval:          3 * time.Second,
		KeptCountRetryWait:        3 * time.Second,
		StorageJoinListCount:      15,
		// the daemon's own cap on an events wait, so the two have one default
		StorageEventsWait: sidecar.DefaultSidecarSettings().LocalSettings.EventWaitTimeout,
		CloudBoot:         defaultCloudBootSettings(),
		Update:            defaultUrUpdateSettings(),
		Logout:            defaultUrLogoutSettings(),
		Doctor:            defaultUrDoctorSettings(),
		Signup:            defaultUrSignupSettings(),
		DaemonLog:         defaultUrDaemonLogSettings(),
		HarnessPrompt:     defaultUrHarnessPromptSettings(),
	}
}

// What `ur login` gets from TEAM-M1-08's ur-cli in this process (§5.6, §7.8): a single-use, user-owned auth key of
// at most 5 min, and drop, which erases the OAuth token it was minted with. invite is --invite's, nil for none; its login
// notes the membership it gave.
type urLoginFunction func(ctx context.Context, cli *urCli, invite *urLoginInvite) (authKey string, drop func(), err error)

// One ur process: its instance, its streams and the seams a test replaces. Every field is set by newUrCli.
type urCli struct {
	// The measured CLI has no desktop daemon fallback.
	container bool
	// a desktop app's program as a browser's native host: it starts no daemon (native_host_keep.go)
	attachOnly bool
	// Only an explicit --instance restricts the local doctor report to one instance.
	instanceSelected  bool
	statusNeedsDoctor bool
	settings          *urSettings
	instance          string
	stdin             io.Reader
	stdout            io.Writer
	stderr            io.Writer
	// whether stdin is a terminal, which decides what ur harness and ur bash do
	stdinIsTerminal func() bool
	// Whether stderr is one, which decides whether ur harness says there what its agent does.
	stderrIsTerminal func() bool
	// Whether a person typed this command with words among its own, and whether it can ask at the terminal now
	// (cmd_harness_typed_unix.go).
	typedHere func(words ...string) (typed bool, foreground bool)
	// whether stdout is a terminal, which decides whether ur search shows untrusted text and drops control characters
	// (cmd_search.go)
	stdoutIsTerminal func() bool
	// opens the controlling terminal for a pass or a confirmation, never stdin
	openTty func() (urTty, error)
	// marks a saved file as one that came from the internet, where the system keeps such a mark (cmd_mail_save.go)
	markFileFromInternet func(path string) error
	// The full-screen entry requires the terminal and session owners to register together.
	harnessConsole *urHarnessConsole
	// Its view ran, and said what stays above its pills.
	harnessConsoleRan bool
	// the instance's socket or pipe
	socketPath func(instance string) (string, error)
	// dials the daemon and sends the hello
	dialDaemon func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error)
	// starts `ur daemon` detached with args after "daemon", its output going nowhere near stdout
	spawnDaemon func(args []string) error
	// The requests this command has waited on (urApproveInPlace), which each of its calls names: a no to one of them answers
	// it, and one that was given before it began doesn't.
	waitedOn []sidecar.Id
	// Runs in ur daemon once its Sidecars have closed, before it gives the instance's lock back: nil, but in a test.
	beforeDaemonUnlock func(stateDirectory string)
	// Called once a daemon that this command had to start answers; nil calls nothing.
	daemonStarted func()
	// This command works on the network's mail, so callDaemon waits for a daemon that just started to have it.
	waitsForMail bool
	// Starts the daemon command of a copy of this ur, detached (app_daemon_copy.go).
	spawnCopy func(command *exec.Cmd) error
	// TEAM-M1-08's ur-cli login, nil until it lands
	login urLoginFunction
	// ur login --device's: the same login by RFC 8628's device grant (cmd_login_device.go)
	loginDevice urLoginFunction
	// shows what an invitation is for, and asks whether to go on (cmd_login_invite_review.go)
	reviewInvite func(ctx context.Context, cli *urCli, invite *urLoginInvite) (bool, error)
	// the network the sign-in of either must be for, which runUrLogin sets before each; nil for a login into any
	loginNetwork *urAdminNetwork
	// §16.7's hook bounds, which ur hook reads
	ingest *sidecar.SidecarIngestSettings
	// §16's offer to register a presence key after a login (cmd_keys_presence.go)
	offerPresenceKey func(ctx context.Context, cli *urCli, network string) error
	// fills a daemon's service urls from §18.9's host table (cmd_daemon.go)
	serviceUrls func(settings *sidecar.SidecarSettings) error
	// §18.9's host table, which ur status probes (cmd_status_hosts.go)
	hostList func() (*sidecar.SidecarHostList, error)
	// how ur status probes each host
	hostProber *urHostProber
	// URnetwork's extension ids, which ur native-host serves and its manifests name (native_host_manifest.go)
	nativeHostIds func() (*nativeHostIds, error)
	// where and as whom a unit installs, and what runs its commands (unit.go)
	unitEnv    func() (*unitEnv, error)
	unitRunner func(cli *urCli) unitRunner
	// <state> of an instance
	stateDirectory func(instance string) (string, error)
	// The host's own key store for the instance with this state, nil where it has none (newOsKeyStore).
	systemKeyStore func(stateDirectory string) (sidecar.SidecarKeyStore, error)
	// a socket session past its status line, the daemon's dial answered (cmd_socket.go): socketSession, unless a test
	// stands a stream in
	openSocketSession func(ctx context.Context, hello *sidecar.DaemonHello) (sidecar.DaemonSessionStream, func(), error)
	// a process's environment, for UR_INSTANCE and HTTPS_PROXY
	getenv func(name string) string
	// the working directory and pid a hello names
	cwd func() (string, error)
	pid int
	// the person's jj, from their PATH, which ur jj setup and ur mount add --jj run
	lookJj func() (string, error)
	// ur signup's: the sign-in page offers a new account first (urcli_where.go)
	newAccount bool
	// The desktop app whose process runs this daemon, nil in ur itself (in_app.go).
	inApp *urInAppDaemon
	// what ur update reads of the computer and runs on it (cmd_update.go); nil is the system's
	updateHost         *urUpdateHost
	installSettings    *urInstallSettings
	installDisclosures *[]string
}

// This process's ur.
func newUrCli() *urCli {
	cli := &urCli{
		settings:        defaultUrSettings(),
		stdin:           os.Stdin,
		stdout:          os.Stdout,
		stderr:          os.Stderr,
		stdinIsTerminal: func() bool { return isTerminal(os.Stdin) },
		openTty:         openOsTty,
		socketPath:      sidecar.DaemonSocketPath,
		dialDaemon:      sidecar.DialDaemon,
		spawnDaemon:     spawnDetachedDaemon,
		spawnCopy:       spawnDetached,
		login:           urcliLoginEntry,
		loginDevice:     urcliDeviceLoginEntry,
		reviewInvite:    reviewUrLoginInvite,
		ingest:          sidecar.DefaultSidecarSettings().Ingest,
		// §16.6's first run row (cmd_keys_presence.go)
		offerPresenceKey: urOfferPresenceKey,
		serviceUrls:      urServiceUrlsFromHostTable,
		hostList:         sidecar.SidecarHostListV1,
		hostProber:       newUrHostProber(),
		nativeHostIds:    embeddedNativeHostIds,
		unitEnv:          hostUnitEnv,
		unitRunner:       execUnitRunner,
		stateDirectory:   sidecar.SidecarStateDirectory,
		systemKeyStore: func(stateDirectory string) (sidecar.SidecarKeyStore, error) {
			store, _, err := newOsKeyStore(&osKeyStoreArgs{
				Directory:        filepath.Join(stateDirectory, urKeyStoreDirectoryName),
				OperationTimeout: defaultUrSettings().KeyStoreOperationTimeout,
			})
			return store, err
		},
		getenv:          os.Getenv,
		cwd:             os.Getwd,
		pid:             os.Getpid(),
		lookJj:          func() (string, error) { return exec.LookPath("jj") },
		updateHost:      newUrUpdateHost(),
		installSettings: defaultUrInstallSettings(),

		markFileFromInternet: sidecar.MarkFileFromInternet,
	}
	if urContainerSocketPath != "" {
		cli.container = true
		cli.socketPath = func(string) (string, error) {
			return urEnclaveImageSocketPath(urEnclaveControlPath, urContainerSocketPath), nil
		}
		cli.dialDaemon = dialContainerDaemon
		cli.spawnDaemon = func([]string) error { return sidecar.ErrEnclaveContainerCaller }
		cli.spawnCopy = func(*exec.Cmd) error { return sidecar.ErrEnclaveContainerCaller }
	}
	cli.openSocketSession = cli.socketSession
	cli.stdoutIsTerminal = func() bool { return isTerminal(os.Stdout) }
	cli.stderrIsTerminal = func() bool { return isTerminal(os.Stderr) }
	cli.typedHere = urTypedHere
	return cli
}

// Dials the socket the enclave's daemon binds into its agents' container.
func dialContainerDaemon(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
	return sidecar.DialDaemonWithSettings(ctx, socketPath, hello, sidecar.DefaultContainerDaemonClientSettings())
}

// The ur-cli login TEAM-M1-08 registers (urcli_login.go). Nil, `ur login` refuses (C-14).
var urcliLoginEntry urLoginFunction

// The device-grant login CORE-M6-03 registers (cmd_login_device.go). Nil, `ur login --device` refuses.
var urcliDeviceLoginEntry urLoginFunction

// Runs one ur invocation, args as os.Args gives them, and answers the exit code.
func (self *urCli) main(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return urExitUsage
	}
	// Older clones saved the helper itself as their LFS executable. Its saved argument pair is distinct from
	// git's <remote> <url>, even for a remote named lfs-agent.
	savedLfsAgent := len(args) == 3 && args[1] == "lfs-agent" && strings.HasPrefix(args[2], "--repo=")
	// Windows runs git-remote-ur.exe, and its file names keep no one case (§4.10)
	switch base := strings.TrimSuffix(strings.ToLower(filepath.Base(args[0])), ".exe"); {
	case base == urGitRemoteName && !savedLfsAgent:
		if urGitRemoteEntry == nil {
			fmt.Fprintln(self.stderr, "git-remote-ur: this ur was built without its git remote helper")
			return urExitFailed
		}
		return urGitRemoteEntry(ctx, self, args[1:])
	case base == urGitCredentialName:
		args = slices.Concat([]string{args[0], "git-credential"}, args[1:])
	}
	rest, instanceFlag, err := takeInstanceFlag(args[1:])
	if err != nil {
		fmt.Fprintf(self.stderr, "ur: %s\n", err)
		return urExitUsage
	}
	self.instanceSelected = instanceFlag != ""
	instance := instanceFlag
	if instance == "" {
		instance = self.getenv("UR_INSTANCE")
	}
	self.instance, err = sidecar.SidecarInstanceName(instance)
	if err != nil {
		fmt.Fprintf(self.stderr, "ur: %s\n", err)
		return urExitUsage
	}

	if len(rest) == 0 {
		// with a terminal too: ur harness opens the console, and ur mcp alone speaks MCP (CO-257)
		self.printHelp(self.stdout)
		return urExitOk
	}
	rest = urCommandFirst(rest)
	if command, asked := self.helpAsked(rest); asked {
		return self.commandHelp(ctx, command)
	}
	// ur mail read is a person's command too, which hands an agent's call on itself (cmd_mail_read.go)
	if usage, reads := sidecar.HarnessCommandUsage(rest); usage != "" && !slices.Equal(rest[:2], []string{"mail", "read"}) {
		return self.runHarnessCommand(ctx, rest, usage, reads)
	}
	if rest[0] == "--version" || rest[0] == "version" {
		fmt.Fprintf(self.stdout, "ur %s\n", sidecar.Version)
		return urExitOk
	}
	if said := urGuessedCommand(rest); said != "" {
		fmt.Fprintln(self.stderr, said)
		return urExitUsage
	}
	command, ok := urCommands[rest[0]]
	if !ok {
		if usage := urAgentUsages()[rest[0]]; usage != "" {
			return self.wrongUse(rest)
		}
		return self.unknownCommand(rest)
	}
	return self.runCommand(ctx, command, rest)
}

// Parses args with command's usage and runs it.
func (self *urCli) runCommand(ctx context.Context, command *urCommand, args []string) int {
	if command == nil {
		fmt.Fprintln(self.stderr, "ur: this ur was built without that command")
		return urExitFailed
	}
	// The bare picker has no argument. The explicit --template=<name>
	// form below still requires --repo and keeps its ordinary parser.
	if command == urProgramCommand && slices.Equal(args, []string{"program", "new", "--template"}) {
		return self.commandExit(command.name, self.chooseProgramTemplate(ctx))
	}
	if command.raw != nil {
		return command.raw(ctx, self, args[1:])
	}
	usage := command.usage
	if command.name == "models" && slices.Contains(args[1:], "--harness") {
		// docopt assigns a single arity to each option. The bare
		// --harness filter exists only in the first (listing) form.
		// All settings forms retain --harness=<h> in the registry.
		usage, _, _ = strings.Cut(urModelsUsage, "\n")
	}
	if command.name == "evs" && slices.Contains(args[1:], "--network") {
		// the same of ur evs reseed's bare --network; a value after it is read by the whole usage below
		usage = urEvsReseedOnlyUsage
	}
	if command.refuses != nil {
		if refusal := command.refuses(args[1:]); refusal != "" {
			fmt.Fprintln(self.stderr, refusal)
			return urExitUsage
		}
	}
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	given := args
	if command.arrange != nil {
		arranged, lines := command.arrange(args[1:])
		args, usage = append([]string{command.name}, arranged...), lines
	}
	options, err := parseUrCommandUsage(parser, usage, args)
	if err != nil && usage != command.usage && command.arrange == nil {
		options, err = parseUrCommandUsage(parser, command.usage, args)
	}
	if err != nil {
		return self.wrongUse(given)
	}
	if err := self.readRepoOptions(ctx, command.name, options); err != nil {
		return self.commandExit(command.name, err)
	}
	code := self.commandExit(command.name, command.run(ctx, self, options))
	self.sayNewerVersion(ctx, command.name)
	return code
}

// args as usage's options. Where several lines of a usage take the same repeated option, docopt reads each line into the
// one first value it parsed, and so answers some of the values twice: these are read again from the line args are of.
func parseUrCommandUsage(parser *docopt.Parser, usage string, args []string) (docopt.Opts, error) {
	options, err := parser.ParseArgs("Usage:\n"+usage+"\n", args, "")
	if err != nil {
		return nil, err
	}
	for line := range strings.SplitSeq(usage, "\n") {
		// a usage may end in prose
		if !strings.HasPrefix(line, "  ur ") {
			continue
		}
		read, err := parser.ParseArgs("Usage:\n"+line+"\n", args, "")
		if err != nil {
			continue
		}
		for name, value := range read {
			if values, ok := value.([]string); ok {
				if _, repeated := options[name].([]string); repeated {
					options[name] = values
				}
			}
		}
		break
	}
	return options, nil
}

// Reports a command's error after its view has returned and released its terminal.
func (self *urCli) commandExit(name string, err error) int {
	if silent, ok := err.(*urExitError); ok && silent.err == nil {
		return silent.code
	}
	if err != nil {
		// a credential never reaches an error's text: errors carry codes, and RedactCredentials covers a key or an invite.
		// What an error quotes may be a server's or another member's text, which a terminal takes no control from
		reason := urTerminalText(urPlainReason(sidecar.RedactCredentials(err.Error())))
		// a command whose exit code is part of its contract names it (ur record verify's 2)
		code := urExitFailed
		var exit *urExitError
		if errors.As(err, &exit) {
			code = exit.code
		}
		// an interrupt is the person's own, with nothing to repair, and a whole sentence names its next step itself
		if (name == "install" || name == "setup" || name == "uninstall") && code != urExitInterrupted &&
			!strings.HasSuffix(reason, ".") && !strings.Contains(reason, "ur doctor") {
			reason += ", or run ur doctor"
		}
		fmt.Fprintf(self.stderr, "ur %s: %s\n", name, reason)
		return code
	}
	return urExitOk
}

// args without the global --instance, given as --instance <name> or --instance=<name> anywhere before a lone --,
// and its value.
func takeInstanceFlag(args []string) ([]string, string, error) {
	rest := []string{}
	instance := ""
	for i := 0; i < len(args); i += 1 {
		arg := args[i]
		if arg == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if value, ok := strings.CutPrefix(arg, "--instance="); ok {
			instance = value
			continue
		}
		if arg == "--instance" {
			if len(args) <= i+1 {
				return nil, "", errors.New("--instance takes a name")
			}
			instance = args[i+1]
			i += 1
			continue
		}
		rest = append(rest, arg)
	}
	return rest, instance, nil
}

// The hello of a session of mode, naming this process.
func (self *urCli) hello(mode string) *sidecar.DaemonHello {
	hello := &sidecar.DaemonHello{Mode: mode, Version: sidecar.Version, Pid: int64(self.pid)}
	if cwd, err := self.cwd(); err == nil {
		hello.Cwd = cwd
	}
	return hello
}

// Waits while a daemon has the instance's lock and answers no more: one gives it back only once its Sidecars have closed,
// and another started beside it would open the state it still writes. True where a daemon answers, one that was only
// starting among them. After CloseTimeout it says what it waited for.
func (self *urCli) awaitDaemonLock(ctx context.Context) (answers bool, err error) {
	stateDirectory, err := self.stateDirectory(self.instance)
	if err != nil {
		return false, err
	}
	socketPath, err := self.socketPath(self.instance)
	if err != nil {
		return false, err
	}
	waitCtx, cancel := context.WithTimeout(ctx, self.settings.CloseTimeout)
	defer cancel()
	for waits := 0; ; waits += 1 {
		held, err := sidecar.DaemonLockHeld(stateDirectory)
		if err != nil || !held {
			return false, err
		}
		client, err := self.dialDaemon(waitCtx, socketPath, self.hello(sidecar.DaemonModeControl))
		if err == nil {
			client.Close()
			return true, nil
		}
		var refusal *sidecar.DaemonHelloRefusal
		if errors.As(err, &refusal) {
			return true, nil
		}
		if waits == 1 {
			fmt.Fprintf(self.stderr, "ur: waiting for the last daemon of instance %s to close what it had open\n", self.instance)
		}
		select {
		case <-waitCtx.Done():
			if err := ctx.Err(); errors.Is(err, context.Canceled) {
				return false, err
			}
			// the time that passed isn't wrapped: a call that ends on it would say that alone (urUntakenError)
			return false, fmt.Errorf("the last daemon of instance %s still has what it opened: it neither answers nor ends, and ur starts none beside it, "+
				"since both would write the same files (lock %s)", self.instance, filepath.Join(stateDirectory, "lock"))
		case <-time.After(self.settings.SpawnRetryInterval):
		}
	}
}

// No daemon of the instance runs, and none could be started: err says why, in its own words.
type urNoDaemonError struct {
	err error
}

func (self *urNoDaemonError) Error() string {
	return self.err.Error()
}

func (self *urNoDaemonError) Unwrap() error {
	return self.err
}

// A session of hello's mode with the instance's daemon, spawning one when none answers (§5.8). spawnArgs are what
// follows `ur daemon` for a daemon spawned here. A daemon of another version is refused, never relayed through.
func (self *urCli) connectDaemon(ctx context.Context, hello *sidecar.DaemonHello, spawnArgs []string) (*sidecar.DaemonClient, error) {
	socketPath, err := self.socketPath(self.instance)
	if err != nil {
		return nil, err
	}
	refused := func(err error) error {
		var refusal *sidecar.DaemonHelloRefusal
		if !errors.As(err, &refusal) {
			return nil
		}
		// each wraps the refusal, so a relay that reconnects can tell it from a daemon that is gone
		if refusal.Code == sidecar.DaemonHelloErrorVersionSkew {
			if refusal.InApp {
				return fmt.Errorf("%s (%w)", urAppOtherReleaseText(refusal.Version, sidecar.Version), refusal)
			}
			return fmt.Errorf("the daemon of instance %s runs version %q, and this ur is %q: stop it and run ur again (%w)", self.instance, refusal.Version, sidecar.Version, refusal)
		}
		return fmt.Errorf("the daemon refused the session: %w", refusal)
	}
	client, err := self.dialDaemon(ctx, socketPath, hello)
	if err == nil {
		return client, nil
	}
	if self.container || self.attachOnly {
		return nil, &urNoDaemonError{err: err}
	}
	if refusal := refused(err); refusal != nil {
		return nil, refusal
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// none answers: spawn one, once, and wait for it, unless a newer ur ran the instance last (daemon_release.go)
	if err := self.checkDaemonRelease(); err != nil {
		return nil, err
	}
	answers, err := self.awaitDaemonLock(ctx)
	if err != nil {
		return nil, err
	}
	if !answers {
		if err := self.spawnDaemon(append([]string{"--instance", self.instance, "--auto-spawned"}, spawnArgs...)); err != nil {
			return nil, &urNoDaemonError{err: fmt.Errorf("no daemon answers and none could start: %w", err)}
		}
	}
	deadline := time.After(self.settings.SpawnWaitTimeout)
	for {
		client, err := self.dialDaemon(ctx, socketPath, hello)
		if err == nil {
			if self.daemonStarted != nil && !answers {
				self.daemonStarted()
			}
			return client, nil
		}
		if refusal := refused(err); refusal != nil {
			return nil, refusal
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline:
			err = fmt.Errorf("the daemon it started did not answer: %w", err)
			if stateDirectory, stateErr := self.stateDirectory(self.instance); stateErr == nil {
				if path, written := urDaemonLogPath(stateDirectory); written {
					err = fmt.Errorf("%w; its log is %s", err, path)
				}
				// each start moves an earlier one's away, so this is the one that was started
				if crash, crashed := urDaemonCrashAt(stateDirectory, 0); crashed {
					err = fmt.Errorf("%w; it crashed, as %s says", err, crash.path)
				}
			}
			return nil, &urNoDaemonError{err: err}
		case <-time.After(self.settings.SpawnRetryInterval):
		}
	}
}

// Calls a control method of the instance's daemon, spawning one when none answers. confirmed says the person
// confirmed it on /dev/tty (D-CORE-13). CallTimeout is of the daemon's own work on it: while the call waits for a person,
// or a save for a base another device holds, or for the network's log (sayLogWait), the timeout stands still as the
// daemon's does.
func (self *urCli) callDaemon(ctx context.Context, method string, params any, confirmed bool, result any, spawnArgs ...string) error {
	return self.callDaemonWithin(ctx, self.settings.CallTimeout, method, params, confirmed, result, spawnArgs...)
}

// callDaemon for a method that waits on another service, for at most timeout, which stands still as CallTimeout does.
func (self *urCli) callDaemonWithin(ctx context.Context, timeout time.Duration, method string, params any, confirmed bool, result any, spawnArgs ...string) error {
	callCtx, cancel := sidecar.WithRequestTimeout(sidecar.WithPersonWaits(ctx, self.waitedOn...), nil, timeout)
	defer cancel()
	client, err := self.connectDaemon(callCtx, self.hello(sidecar.DaemonModeControl), spawnArgs)
	if err != nil {
		return &urUntakenError{err: err}
	}
	defer client.Close()
	err = client.CallNotified(callCtx, method, params, confirmed, result, self.sayLogWait)
	for self.waitsForMail && isUrMailUnready(err) {
		select {
		case <-callCtx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errUrMailUnready
		case <-time.After(self.settings.SpawnRetryInterval):
		}
		// each with its whole time: a call that finds mail ready must not be cut short and told as nothing done
		err = func() error {
			againCtx, cancelAgain := sidecar.WithRequestTimeout(sidecar.WithPersonWaits(ctx, self.waitedOn...), nil, timeout)
			defer cancelAgain()
			return client.CallNotified(againCtx, method, params, confirmed, result, self.sayLogWait)
		}()
	}
	return err
}

// callDaemon's error where no daemon took the call: what it asks for was asked of none, so none of it can stand.
type urUntakenError struct {
	err error
}

// err's text, and for a bare deadline what it means for the person. A wait for a daemon that doesn't close ends at a deadline
// too, and to run this again helps nobody there, so that one's words, which name the lock that is held, wrap no deadline
// (awaitDaemonLock).
func (self *urUntakenError) Error() string {
	if errors.Is(self.err, context.DeadlineExceeded) {
		return "the daemon took no call in time, so nothing was asked of it: run this again"
	}
	return self.err.Error()
}

// The error of the connection.
func (self *urUntakenError) Unwrap() error {
	return self.err
}

// Says on stderr that the call waits for the network's log (sidecar.DaemonLogWait), up to when and what keeps this device
// from it. The daemon tells of that wait as of every other too, so CallTimeout stands still meanwhile.
func (self *urCli) sayLogWait(notified string, params json.RawMessage) {
	wait := &sidecar.DaemonLogWait{}
	if notified != sidecar.DaemonLogWaitMethod || json.Unmarshal(params, wait) != nil || wait.TimeoutMs <= 0 {
		return
	}
	timeout := min(time.Duration(wait.TimeoutMs)*time.Millisecond, self.settings.CallTimeout)
	line := fmt.Sprintf("ur: waiting up to %d s for this device to read the network's log", int(timeout.Round(time.Second)/time.Second))
	if wait.Reason != "" {
		line += ": " + sidecar.HarnessSanitizeLine(wait.Reason)
	}
	fmt.Fprintln(self.stderr, line)
}

// err, a callDaemon's, with what the person does next where a daemon took the call and gave no answer to it, so that what
// was asked for may stand all the same: CallTimeout passed, the daemon's own shorter bound did (sidecar.DaemonRpcTimeout),
// after either of which it finishes the call, or the daemon ended. A refusal, a call no daemon took and one ctx ended are
// err.
func (self *urCli) unansweredError(ctx context.Context, err error, next string) error {
	var untaken *urUntakenError
	var answered *sidecar.DaemonRpcError
	switch {
	case ctx.Err() != nil || errors.As(err, &untaken):
		return err
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("the daemon had not answered after %s and may still do it: %s", self.settings.CallTimeout, next)
	case !errors.As(err, &answered):
		return fmt.Errorf("the daemon left the call without an answer (%w) and may have done it: %s", err, next)
	case answered.Code == sidecar.DaemonRpcTimeout:
		return fmt.Errorf("the daemon had not finished in time and may still do it: %s", next)
	}
	return err
}

// callDaemon for a method that waits for the person's approval and then for work with a bound of its own, or for one
// whose work is as long as what it is given (sidecar.DaemonMethod's Long and Finishes): only the connection is under
// CallTimeout, and the wait ends with ctx. The daemon finishes a call its caller left, but a Long method's, which it
// stops.
func (self *urCli) awaitDaemon(ctx context.Context, method string, params any, confirmed bool, result any) error {
	connectCtx, cancel := context.WithTimeout(ctx, self.settings.CallTimeout)
	defer cancel()
	client, err := self.connectDaemon(connectCtx, self.hello(sidecar.DaemonModeControl), nil)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Call(sidecar.WithPersonWaits(ctx, self.waitedOn...), method, params, confirmed, result)
}

// awaitDaemon for a method that asks the person at this computer to unlock: a terminal without a desktop around it shows
// the prompt itself.
func (self *urCli) awaitDaemonUnlocking(ctx context.Context, method string, params any, confirmed bool, result any) error {
	connectCtx, cancel := context.WithTimeout(ctx, self.settings.CallTimeout)
	defer cancel()
	client, err := self.connectDaemon(connectCtx, self.hello(sidecar.DaemonModeControl), nil)
	if err != nil {
		return err
	}
	defer client.Close()
	defer urUnlockOnTerminal(ctx, client.DaemonPid())()
	return client.Call(sidecar.WithPersonWaits(ctx, self.waitedOn...), method, params, confirmed, result)
}

// callDaemon for a confirmed method whose act the person's presence key may have to approve: it waits as long as that
// prompt may stand.
func (self *urCli) callDaemonPresence(ctx context.Context, method string, params any, result any) error {
	return self.callDaemonWithin(ctx, urPresenceCheckTimeout()+self.settings.CallTimeout, method, params, true, result)
}

// callDaemon for a confirmed method that asks the person at this computer to unlock: it waits as long as that prompt
// may stand, and the presence key's after it, and a terminal without a desktop around it shows the prompt itself.
func (self *urCli) callDaemonUnlocking(ctx context.Context, method string, params any, result any) error {
	return self.callDaemonUnlockingFor(ctx, 0, method, params, result)
}

// callDaemonUnlocking that waits more on top, for what else the person is asked.
func (self *urCli) callDaemonUnlockingFor(ctx context.Context, more time.Duration, method string, params any, result any) error {
	return self.callDaemonUnlocks(ctx, more, method, params, true, result)
}

// callDaemonUnlocking for a method that may be a read, which nobody confirms and which asks for the unlock all the same.
func (self *urCli) callDaemonUnlocks(ctx context.Context, more time.Duration, method string, params any, confirmed bool, result any) error {
	callCtx, cancel := context.WithTimeout(sidecar.WithPersonWaits(ctx, self.waitedOn...), more+sidecar.DefaultPersonUnlockSettings().PromptTimeout+urPresenceCheckTimeout()+self.settings.CallTimeout)
	defer cancel()
	client, err := self.connectDaemon(callCtx, self.hello(sidecar.DaemonModeControl), nil)
	if err != nil {
		return &urUntakenError{err: err}
	}
	defer client.Close()
	defer urUnlockOnTerminal(callCtx, client.DaemonPid())()
	return client.CallNotified(callCtx, method, params, confirmed, result, self.sayLogWait)
}

// Prints to stdout, for the person, as printed writes it.
func (self *urCli) printf(format string, args ...any) {
	fmt.Fprintf(self.printed(), format, args...)
}

// Stdout for what a person reads, each write a whole text.
//
// At a terminal the text takes no control of its own (urTerminalText), since a name, a path, a line or a reason in it is
// often another member's, an agent's or a server's; a pipe or a file gets it as it is. A view that draws with sequences
// of its own writes to stdout itself.
func (self *urCli) printed() io.Writer {
	return &urPrinted{out: self.stdout, piped: self.stdoutIsTerminal == nil || !self.stdoutIsTerminal()}
}

// See urCli.printed.
type urPrinted struct {
	out   io.Writer
	piped bool
}

func (self *urPrinted) Write(p []byte) (int, error) {
	return writeUrTerminal(self.out, p, self.piped)
}

// Decodes exactly one JSON value into value, refusing a field it does not know.
func jsonUnmarshalStrict(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("more than one value")
	}
	return nil
}
