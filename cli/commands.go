// ur's dispatch (§4.10, §5.8): one registry of commands, each in its own cmd_<name>.go, which registers itself with
// registerUrCommand at init, so an area adds a command without touching a shared file (C-21). --instance is global,
// taken off the arguments before a command parses its own with docopt. Bare ur speaks MCP when stdin is not a
// terminal and opens the console on a foreground terminal (§7.11). ur run as git-remote-ur goes to that entry, which
// §11's track registers.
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
	urProgramName        = "ur"
	// argv[0] that makes this binary git's remote helper (§4.10)
	urGitRemoteName = "git-remote-ur"
	// argv[0] that makes it git's credential helper, which git runs for credential.helper=ur (gitcredentials(7))
	urGitCredentialName = "git-credential-ur"
)

// A command a person types after ur.
type urCommand struct {
	// The word that selects it.
	name string
	// Its docopt usage lines, each starting "ur <name>", without the "Usage:" heading.
	usage string
	// Lines that `ur <name> --help` prints below the usage, each a command with what it does; "" for none.
	examples string
	// One line for the help listing.
	summary string
	// Runs it with what docopt parsed. An error is printed to stderr, and ur exits 1.
	run func(ctx context.Context, cli *urCli, options docopt.Opts) error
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
	// How long a relay, a control call or an app's start waits for a daemon it spawned to answer: 20 s, past a cold
	// start's keychain and Argon2id run on a slow host and past DaemonSettleTimeout.
	SpawnWaitTimeout time.Duration
	// How often it dials again while it waits: 50 ms.
	SpawnRetryInterval time.Duration
	// How often a daemon that its unit runs looks whether the one that ran before it has ended: 2 s.
	UnitRetryInterval time.Duration
	// How long a starting daemon waits, before it answers, for its sidecars to take up the opened keychain.
	DaemonSettleTimeout time.Duration
	// How long ur login waits, once the device is enrolled, for the daemon to read whether the network's log names it: 15
	// s, a connection and a read of the log on a slow link. Past it the person is pointed at ur status.
	LoginStandingTimeout time.Duration
	// How long ur login waits for the person to have the URnetwork app set this computer up, and how often it looks: 10
	// min and 1 s (cmd_login_app.go).
	AppSetUpTimeout  time.Duration
	AppSetUpInterval time.Duration
	// How long a control call may take, a person's confirmation aside: SidecarLocalSettings.RequestTimeout's 30 s
	// and a little more, so the daemon's own bound answers first, and so past an events call's wait, which the daemon
	// caps at EventWaitTimeout's 25 s.
	CallTimeout time.Duration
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
}

// The defaults, a fresh value each call.
func defaultUrSettings() *urSettings {
	return &urSettings{
		SpawnWaitTimeout:     20 * time.Second,
		SpawnRetryInterval:   50 * time.Millisecond,
		UnitRetryInterval:    2 * time.Second,
		DaemonSettleTimeout:  10 * time.Second,
		LoginStandingTimeout: 15 * time.Second,
		AppSetUpTimeout:      10 * time.Minute,
		AppSetUpInterval:     1 * time.Second,
		CallTimeout:          35 * time.Second,
		HostProbeTimeout:     10 * time.Second,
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
		ShareLinkByteCount:         1024,
		AclSourceMaxByteCount:      4 * 1024 * 1024,
		AclMemberPageCount:         8,
		SearchTerminalWait:         10 * time.Second,
		SearchPageCount:            64,
		// the daemon's own cap on a harness.events wait, so the two have one default
		HarnessEventsWait:         sidecar.DefaultHarnessSettings().DaemonViewWait,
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
		// the daemon's own cap on an events wait, so the two have one default
		StorageEventsWait: sidecar.DefaultSidecarSettings().LocalSettings.EventWaitTimeout,
		CloudBoot:         defaultCloudBootSettings(),
		Update:            defaultUrUpdateSettings(),
		Doctor:            defaultUrDoctorSettings(),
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
	// Only an explicit --instance restricts the local doctor report to one instance.
	instanceSelected  bool
	statusNeedsDoctor bool
	settings          *urSettings
	instance          string
	stdin             io.Reader
	stdout            io.Writer
	stderr            io.Writer
	// whether stdin is a terminal, which decides what bare ur does
	stdinIsTerminal func() bool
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
	// §16.7's hook bounds, which ur hook reads
	ingest *sidecar.SidecarIngestSettings
	// §16's offer to register a presence key after a login (cmd_keys_presence.go)
	offerPresenceKey func(ctx context.Context, cli *urCli) error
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
		getenv:           os.Getenv,
		cwd:              os.Getwd,
		pid:              os.Getpid(),
		lookJj:           func() (string, error) { return exec.LookPath("jj") },
		updateHost:       newUrUpdateHost(),
		installSettings:  defaultUrInstallSettings(),

		markFileFromInternet: sidecar.MarkFileFromInternet,
	}
	if urContainerSocketPath != "" {
		cli.container = true
		cli.socketPath = func(string) (string, error) { return urContainerSocketPath, nil }
		cli.dialDaemon = dialContainerDaemon
		cli.spawnDaemon = func([]string) error { return sidecar.ErrEnclaveContainerCaller }
		cli.spawnCopy = func(*exec.Cmd) error { return sidecar.ErrEnclaveContainerCaller }
	}
	cli.openSocketSession = cli.socketSession
	cli.stdoutIsTerminal = func() bool { return isTerminal(os.Stdout) }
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
	// Windows runs git-remote-ur.exe, and its file names keep no one case (§4.10)
	// Older clones saved the helper itself as their LFS executable. Its saved argument pair is distinct from
	// git's <remote> <url>, even for a remote named lfs-agent.
	savedLfsAgent := len(args) == 3 && args[1] == "lfs-agent" && strings.HasPrefix(args[2], "--repo=")
	if base := strings.TrimSuffix(strings.ToLower(filepath.Base(args[0])), ".exe"); base == urGitRemoteName && !savedLfsAgent {
		if urGitRemoteEntry == nil {
			fmt.Fprintln(self.stderr, "git-remote-ur: this ur was built without its git remote helper")
			return urExitFailed
		}
		return urGitRemoteEntry(ctx, self, args[1:])
	} else if base == urGitCredentialName {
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
		if !self.stdinIsTerminal() {
			// A harness spawned bare ur on a pipe speaks MCP (owner decision 57).
			return self.runCommand(ctx, urCommands["mcp"], []string{"mcp"})
		}
		if !self.stdoutIsTerminal() {
			return self.runCommand(ctx, urCommands["harness"], []string{"harness", "--plain"})
		}
		if handled, err := self.tryHarnessConsole(ctx, urHarnessConsoleArgs{}); handled {
			return self.commandExit("harness", err)
		}
		// Neither stream may take over a display the foreground command does not own.
		rest = []string{"--help"}
	}
	if len(rest) == 1 && rest[0] == "--plain" {
		return self.runCommand(ctx, urCommands["harness"], []string{"harness", "--plain"})
	}
	if len(rest) > 1 && rest[0] == "help" {
		if usage := sidecar.HarnessCommandHelp(rest[1:]); usage != "" {
			fmt.Fprintln(self.stdout, usage)
			return urExitOk
		}
	}
	// ur mail read is a person's command too, which hands an agent's call on itself (cmd_mail_read.go)
	if usage, reads := sidecar.HarnessCommandUsage(rest); usage != "" && !slices.Equal(rest[:2], []string{"mail", "read"}) {
		return self.runHarnessCommand(ctx, rest, usage, reads)
	}
	switch rest[0] {
	case "--version", "version":
		fmt.Fprintf(self.stdout, "ur %s\n", sidecar.Version)
		return urExitOk
	case "-h", "--help", "help":
		self.printHelp(self.stdout)
		return urExitOk
	}
	command, ok := urCommands[rest[0]]
	if !ok {
		fmt.Fprintf(self.stderr, "ur: no command %q\n", rest[0])
		self.printHelp(self.stderr)
		return urExitUsage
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
	display, usage := command.usage, command.usage
	if command.name == "models" {
		// docopt assigns a single arity to each option. The bare
		// --harness filter exists only in the first (listing) form.
		// All settings forms retain --harness=<h> in the registry.
		display = urModelsUsage
		if slices.Contains(args[1:], "--harness") {
			usage, _, _ = strings.Cut(display, "\n")
		}
	}
	if slices.Contains(args[1:], "-h") || slices.Contains(args[1:], "--help") {
		fmt.Fprintf(self.stdout, "Usage:\n%s\n", display)
		if command.examples != "" {
			fmt.Fprintf(self.stdout, "\nExamples:\n%s\n", command.examples)
		}
		return urExitOk
	}
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	options, err := parser.ParseArgs("Usage:\n"+usage+"\n", args, "")
	if err != nil && usage != command.usage {
		options, err = parser.ParseArgs("Usage:\n"+command.usage+"\n", args, "")
	}
	if err != nil {
		fmt.Fprintf(self.stderr, "Usage:\n%s\n", display)
		return urExitUsage
	}
	code := self.commandExit(command.name, command.run(ctx, self, options))
	self.sayNewerVersion(ctx, command.name)
	return code
}

// Reports a command's error after its view has returned and released its terminal.
func (self *urCli) commandExit(name string, err error) int {
	if silent, ok := err.(*urExitError); ok && silent.err == nil {
		return silent.code
	}
	if err != nil {
		// a credential never reaches an error's text: errors carry codes, and RedactAuthKey covers a key
		reason := urPlainReason(sidecar.RedactAuthKey(err.Error()))
		if (name == "install" || name == "setup" || name == "uninstall") && !strings.Contains(reason, "ur doctor") {
			reason += ", or run ur doctor"
		}
		fmt.Fprintf(self.stderr, "ur %s: %s\n", name, reason)
		// a command whose exit code is part of its contract names it (ur record verify's 2)
		var exit *urExitError
		if errors.As(err, &exit) {
			return exit.code
		}
		return urExitFailed
	}
	return urExitOk
}

// Every command's summary, sorted.
func (self *urCli) printHelp(out io.Writer) {
	fmt.Fprintln(out, "ur: the URnetwork sidecar. Run with no command on a pipe, ur speaks MCP.")
	fmt.Fprintln(out, "")
	fmt.Fprintln(out, "Usage: ur [--instance=<name>] <command> [options]")
	fmt.Fprintln(out, "")
	names := []string{}
	for name := range urCommands {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		fmt.Fprintf(out, "  %-18s %s\n", name, urCommands[name].summary)
	}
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
			return false, fmt.Errorf("the last daemon of instance %s still has what it opened: it neither answers nor ends, and ur starts none beside it, "+
				"since both would write the same files (lock %s): %w", self.instance, filepath.Join(stateDirectory, "lock"), waitCtx.Err())
		case <-time.After(self.settings.SpawnRetryInterval):
		}
	}
}

// Waits for as long as the daemon that answers now runs.
func (self *urCli) awaitOtherDaemon(ctx context.Context, stateDirectory string, log sidecar.Logger) error {
	log.Infof("[ur]another daemon of instance %s runs: this one starts once that has ended", self.instance)
	for {
		held, err := sidecar.DaemonLockHeld(stateDirectory)
		if err != nil || !held {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(self.settings.UnitRetryInterval):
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
	if self.container {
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
			return nil, &urNoDaemonError{err: fmt.Errorf("the daemon it started did not answer: %w", err)}
		case <-time.After(self.settings.SpawnRetryInterval):
		}
	}
}

// Calls a control method of the instance's daemon, spawning one when none answers. confirmed says the person
// confirmed it on /dev/tty (D-CORE-13).
func (self *urCli) callDaemon(ctx context.Context, method string, params any, confirmed bool, result any, spawnArgs ...string) error {
	return self.callDaemonWithin(ctx, self.settings.CallTimeout, method, params, confirmed, result, spawnArgs...)
}

// callDaemon for a method that waits on the person or on another service, for at most timeout.
func (self *urCli) callDaemonWithin(ctx context.Context, timeout time.Duration, method string, params any, confirmed bool, result any, spawnArgs ...string) error {
	callCtx, cancel := context.WithTimeout(sidecar.WithPersonWaits(ctx, self.waitedOn...), timeout)
	defer cancel()
	client, err := self.connectDaemon(callCtx, self.hello(sidecar.DaemonModeControl), spawnArgs)
	if err != nil {
		return err
	}
	defer client.Close()
	err = client.Call(callCtx, method, params, confirmed, result)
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
			againCtx, cancelAgain := context.WithTimeout(sidecar.WithPersonWaits(ctx, self.waitedOn...), timeout)
			defer cancelAgain()
			return client.Call(againCtx, method, params, confirmed, result)
		}()
	}
	return err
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
	callCtx, cancel := context.WithTimeout(sidecar.WithPersonWaits(ctx, self.waitedOn...), more+sidecar.DefaultPersonUnlockSettings().PromptTimeout+urPresenceCheckTimeout()+self.settings.CallTimeout)
	defer cancel()
	client, err := self.connectDaemon(callCtx, self.hello(sidecar.DaemonModeControl), nil)
	if err != nil {
		return err
	}
	defer client.Close()
	defer urUnlockOnTerminal(callCtx, client.DaemonPid())()
	return client.Call(callCtx, method, params, true, result)
}

// Prints to stdout, for the person.
func (self *urCli) printf(format string, args ...any) {
	fmt.Fprintf(self.stdout, format, args...)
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
