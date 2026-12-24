// ur update (DESIGN-COMPUTE §45, D-UPD-1 to D-UPD-17; DESIGN §4.10; CO-105, CO-107): ur checks the release statement
// both release keys signed and, on Linux, updates itself.
//
//	ur update [--yes]            check now; for a newer release, the preview and one question on /dev/tty, then the
//	                             update; otherwise "ur <version> is the newest", or who updates this ur (45.5)
//	ur update --check            check and say, changing nothing: exit 0 up to date, 2 a newer release is out, 1 the
//	                             check failed
//	ur update --dry-run          the preview, every step as it would run, and nothing done, with no sudo
//	ur update --rollback [--yes] a script install back to the kept previous release, after one question
//	ur update --self-test        what the update runs on a new release once its link moved: this build's pinned release
//	                             keys parse, and its folder holds itself
//	ur update --restart now      after the check and any update, the person's daemons restart at once, whatever is
//	                             open, instead of at their idle minute (45.8, D-UPD-9)
//	ur update --daily on|off     this person's daily check (45.10, D-UPD-11); on is refused while /etc/ur/update.json
//	                             says off, which it names
//
// Who updates which ur is cmd_update_install.go's (45.5): ur writes files only for a script install on Linux and runs
// a package manager only for a package of URnetwork's it recognizes; everywhere else it checks and names who updates
// it. The ur of URnetwork's app and a build from source name it without a check: they take no release of ur's. The
// check and its trust are cmd_update_check.go's and cmd_update_keys.go's (45.7), the script install's switch
// cmd_update_switch.go's (45.8), the package install's cmd_update_package.go's (45.9), and the rule that keeps an
// agent from answering for the person cmd_update_caller.go's (45.12).
//
// Refusals, before anything is read or written: as root, "Run ur update as yourself. It asks sudo for the steps that
// need root." (ur never runs as root, R-UPD-8); an update, a rollback or --yes to a caller with a harness process among
// its ancestors (DESIGN §5.8), while --check, --dry-run and --self-test change nothing and run anywhere. With no
// terminal and no --yes, ur update checks and says, changing nothing; --yes with no terminal goes on only where
// `sudo -n` needs no password (D-UPD-13).
//
// The daily check and --daily are cmd_update_daily.go's (45.10, D-UPD-11), `ur status`'s line and the console's hint
// cmd_update_status.go's, and the daemon's half, the daily check's runs and the restart at its idle minute once another
// release is at ur's stable path, daemon_update.go's (45.8, D-UPD-9).

package main

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// What `ur update` answers as root.
var errUrUpdateAsRoot = errors.New("Run ur update as yourself. It asks sudo for the steps that need root.")

// What it answers an agent: an update is the person's own act (D-UPD-13, DESIGN §5.8).
var errUrUpdateUnderHarness = errors.New("ur update installs only at the person's own act, never under a harness process (an agent's shell); ur update --check and --dry-run change nothing and run anywhere")

// ur update's tunables and the places it reads and writes (§45.6, §45.7). The paths are settings so a test lays an
// install out under a temporary folder; their defaults are §45.6's.
type urUpdateSettings struct {
	// Where ur's releases are, and the one place their address is written: the releases of the sidecar's own repository
	// on GitHub (owner decision 1149, DESIGN §2.8's ext-17). latestFileUrl, releaseFileUrl and releaseNotesUrl make
	// every address from it.
	ReleasesBaseUrl string

	// ur-release.json's cap before it is verified: 64 KiB (D-UPD-17).
	StatementByteCount int64
	// SHA256SUMS's cap before it is verified: 1 MiB, as ur release verify reads it (D-UPD-17).
	SumsByteCount int64
	// Each signature's cap before it is verified: 16 KiB (D-UPD-17).
	SignatureByteCount int64
	// Each key statement's cap before it is verified: 64 KiB (D-UPD-17).
	KeyStatementByteCount int64
	// The most key statements one check reads past this build's pair: 64, far past a rotation a year; a chain longer
	// than this stops the check, which names it.
	KeyStatementCount int

	// How long one read of a statement, the sums, a signature or a key statement may take: 1 min.
	FileTimeout time.Duration
	// How long one archive or package download may take: 30 min, a release on a slow link.
	ArtifactTimeout time.Duration
	// How many redirects one request follows: 10, past GitHub's one to its object store.
	RedirectCount int
	// How long each half of the new release's self-test may run: 30 s (§45.8's test).
	SelfTestTimeout time.Duration
	// Time for a local caller or clock read, 5 s. On timeout or a non-positive bound, use process names for
	// the caller and the local clock and verified signing time for release age.
	CallerTimeout time.Duration
	// How many of a process's ancestors the caller rule reads: 64, past any terminal, multiplexer and harness chain.
	CallerAncestorDepthCount int
	// The process names that read as a harness when no daemon answers (cmd_update_caller.go), as GatewaySettings'
	// HarnessProcessNames read: node runs Claude Code from npm. A name matches as itself or followed by "-".
	HarnessProcessNames []string

	// How far ahead of the api's time the computer's clock may run before ur names it and judges by the api's time:
	// a day (§45.7's ahead).
	ClockAheadAllowance time.Duration
	// How far behind the later of the api's time and the newest signed time the clock may run before ur names it:
	// 1 h, past ordinary skew; any distance behind a statement's own signed time is named (§45.7's behind and before).
	ClockBehindAllowance time.Duration
	// Maximum elapsed time since an api reply, one day (§45.7). Non-positive disables the observation.
	ApiTimeLife time.Duration

	// Where a script install's link lives: /usr/local/bin, holding ur, git-remote-ur and git-credential-ur (§45.6).
	ScriptBinDirectory string
	// Where a script install keeps its releases: /usr/local/lib/ur, a folder for each and .incoming (§45.6).
	ScriptLibDirectory string
	// How many releases a script install keeps: 2, the one in use and the one before it (§45.6, D-UPD-6). Less than 2
	// keeps 2: the update's way back needs the one before.
	ScriptKeptReleaseCount int
	// The most entries a release archive may hold, read in its second check: 256, far past ur, ur-engine and their
	// notices.
	ArchiveEntryCount int
	// Where a package puts ur: /usr/bin/ur (DESIGN §4.10).
	PackageBinPath string
	// Where the URnetwork app's own ur is, which the app's package or bundle updates (§18.4): on Linux beside its
	// service, /usr/lib/urnetwork/ur, or /usr/local/lib/urnetwork/ur on a system whose /usr is fixed; in a macOS
	// bundle under the suffix; on Windows beside the program.
	AppBinPaths     []string
	AppBundleSuffix string
	AppProgramName  string
	// Where the next package is checked in root's folder before its manager installs it: /var/cache/ur (§45.9).
	PackageCacheDirectory string
	// The package name and the vendor URnetwork's packages carry (build/all/ur/nfpm.yaml): ur, URnetwork. A package
	// of another name or vendor owning ur is named "not URnetwork's" and left alone.
	PackageName   string
	PackageVendor string
	// A cloud indexer's or enclave's image marker: /etc/ur/image (§45.5, §11.3).
	ImageMarkerPath string
	// Where a snap's files are: /snap.
	SnapDirectory string
	// Homebrew's prefixes: an executable under one came by brew.
	HomebrewPrefixes []string

	// How often each person's daemons check by themselves: once a period, 24 h, at a minute drawn at random within the
	// period after the one the last check passed in, drawn again each period (§45.10).
	CheckPeriod time.Duration
	// How long after a failed daily check it is tried again, one delay for each failure in a row: 1 h, then 3 h; past
	// the last, at the next period's drawn minute (§45.10's retry).
	CheckRetryDelays []time.Duration
	// How long after the last check a daemon checks within StaleCheckWithin instead of at its drawn minute: two days
	// (§45.10, "a daemon that starts more than two days after the last check").
	StaleCheckAfter time.Duration
	// The window a stale or first check is drawn within: an hour.
	StaleCheckWithin time.Duration
	// How often a daemon looks at the person's update state and at ur's stable path: a minute, the idle minute's grain.
	WatchInterval time.Duration
	// How long a daemon has had nothing open before it takes another release at its stable path: a minute (§45.8's
	// idle minute).
	RestartIdleTimeout time.Duration
	// How long a daemon waits for that idle minute before it restarts whatever is open: 24 h (D-UPD-9).
	RestartTimeout time.Duration
	// How long the daemon's ask of its unit to restart it may take: 30 s.
	RestartCommandTimeout time.Duration
	// The administrator's file that turns the daily checks off for everyone on the computer, and wins:
	// /etc/ur/update.json, {"daily": "off"} (§45.10's off).
	SystemConfigPath string
	// Its cap: 16 KiB; a larger file reads as off.
	SystemConfigByteCount int64
	// How long the console's hint line waits before it names the same release again: a day (DESIGN-UI.md CN1).
	HintInterval time.Duration
}

// The defaults, a fresh value each call.
func defaultUrUpdateSettings() *urUpdateSettings {
	return &urUpdateSettings{
		ReleasesBaseUrl: "https://github.com/urnetwork/sidecar/releases",

		StatementByteCount:    64 * 1024,
		SumsByteCount:         1024 * 1024,
		SignatureByteCount:    16 * 1024,
		KeyStatementByteCount: 64 * 1024,
		KeyStatementCount:     64,

		FileTimeout:              1 * time.Minute,
		ArtifactTimeout:          30 * time.Minute,
		RedirectCount:            10,
		SelfTestTimeout:          30 * time.Second,
		CallerTimeout:            5 * time.Second,
		CallerAncestorDepthCount: 64,
		HarnessProcessNames:      []string{"claude", "node", "codex", "gemini", "grok", "opencode", "cursor-agent", "agy", "qwen"},

		ClockAheadAllowance:  24 * time.Hour,
		ClockBehindAllowance: 1 * time.Hour,
		ApiTimeLife:          24 * time.Hour,

		ScriptBinDirectory:     "/usr/local/bin",
		ScriptLibDirectory:     "/usr/local/lib/ur",
		ScriptKeptReleaseCount: 2,
		ArchiveEntryCount:      256,
		PackageBinPath:         "/usr/bin/ur",
		AppBinPaths:            []string{"/usr/lib/urnetwork/ur", "/usr/local/lib/urnetwork/ur"},
		AppBundleSuffix:        "/Contents/Helpers/ur.app/Contents/MacOS/ur",
		AppProgramName:         "URnetwork.exe",
		PackageCacheDirectory:  "/var/cache/ur",
		PackageName:            "ur",
		PackageVendor:          "URnetwork",
		ImageMarkerPath:        "/etc/ur/image",
		SnapDirectory:          "/snap",
		HomebrewPrefixes:       []string{"/opt/homebrew", "/home/linuxbrew/.linuxbrew", "/usr/local/Cellar"},

		CheckPeriod:           24 * time.Hour,
		CheckRetryDelays:      []time.Duration{1 * time.Hour, 3 * time.Hour},
		StaleCheckAfter:       48 * time.Hour,
		StaleCheckWithin:      1 * time.Hour,
		WatchInterval:         1 * time.Minute,
		RestartIdleTimeout:    1 * time.Minute,
		RestartTimeout:        24 * time.Hour,
		RestartCommandTimeout: 30 * time.Second,
		SystemConfigPath:      "/etc/ur/update.json",
		SystemConfigByteCount: 16 * 1024,
		HintInterval:          24 * time.Hour,
	}
}

// A file of the release GitHub marks Latest. GitHub never marks a draft or a prerelease Latest, and it answers this
// address without its API, whose limit for a computer that is not signed in is 60 requests an hour.
func (self *urUpdateSettings) latestFileUrl(name string) string {
	return self.ReleasesBaseUrl + "/latest/download/" + name
}

// A file of exactly version's release, by its tag.
func (self *urUpdateSettings) releaseFileUrl(version urUpdateVersion, name string) string {
	return self.ReleasesBaseUrl + "/download/v" + version.text + "/" + name
}

// The page of version's release, with its notes.
func (self *urUpdateSettings) releaseNotesUrl(version urUpdateVersion) string {
	return self.ReleasesBaseUrl + "/tag/v" + version.text
}

// What ur update reads of the computer and runs on it: the system's in production, a test's stand-ins otherwise.
type urUpdateHost struct {
	// The system and architecture this ur was built for: runtime's.
	goos   string
	goarch string
	// This build's release, empty in a build from source: sidecar.Version as urReleaseName names it.
	version string
	// The wall clock.
	now func() time.Time
	// The effective user id: 0 is root; -1 where the system has none (Windows).
	euid func() int
	// The running executable, as os.Executable names it.
	executable func() (string, error)
	// A program's path on PATH.
	lookPath func(name string) (string, error)
	// Runs argv, answering its standard output and standard error together; a step through sudo has sudo first.
	run func(ctx context.Context, argv []string) ([]byte, error)
	// This person's update state and download folders: $XDG_STATE_HOME/ur and $XDG_CACHE_HOME/ur/update on Linux.
	stateDirectory func(cli *urCli) (string, error)
	cacheDirectory func(cli *urCli) (string, error)
	// The release keys this build checks with (cmd_update_keys.go). An error in a source build, which pins none.
	releaseKeys func(settings *urUpdateSettings) (urReleaseKeys, error)
	// The api's time from a recent reply (§45.7). Nil selects the instance's running daemon.
	apiTime func(ctx context.Context) (time.Time, bool)
	// Whether a harness process is among this process's ancestors (cmd_update_caller.go). An error refuses.
	underHarness func(ctx context.Context, cli *urCli, settings *urUpdateSettings) (bool, error)
	// The line the preview gives for the person's daemons after the switch, from the release before to after.
	daemonsLine func(from string, to string) string
	// A number drawn at random from 0 up to n, which is above 0: the daily check's minute (§45.10). math/rand/v2's.
	random func(n int64) int64
}

// The system's.
func newUrUpdateHost() *urUpdateHost {
	return &urUpdateHost{
		goos:       runtime.GOOS,
		goarch:     runtime.GOARCH,
		version:    urReleaseName(sidecar.Version),
		now:        time.Now,
		euid:       os.Geteuid,
		executable: os.Executable,
		lookPath:   exec.LookPath,
		run:        urUpdateRunCommand,
		stateDirectory: func(cli *urCli) (string, error) {
			// the instances' folders' parent: $XDG_STATE_HOME/ur on Linux, §45.10's state
			directory, err := cli.stateDirectory(cli.instance)
			if err != nil {
				return "", err
			}
			return filepath.Dir(directory), nil
		},
		cacheDirectory: func(cli *urCli) (string, error) {
			directory, err := os.UserCacheDir()
			if err != nil {
				return "", err
			}
			return filepath.Join(directory, "ur", "update"), nil
		},
		// The two offline keys of owner decisions 821 and 822, which no build pins. Owner decision 1149 replaces them
		// with cmd_update_keys_app.go's.
		releaseKeys:  urOfflineReleaseKeysBuiltIn,
		underHarness: urUpdateUnderHarness,
		daemonsLine:  urUpdateDaemonsLine,
		random:       rand.Int64N,
	}
}

// The preview's line for the person's daemons (§45.8's daemons, DESIGN-UI.md CN21): each restarts through its unit at
// its next idle minute (within RestartTimeout whatever is open, daemon_update.go), and `--restart now` restarts them at
// once.
func urUpdateDaemonsLine(from string, to string) string {
	return fmt.Sprintf("each of your daemons keeps %s until its next idle minute, then restarts on %s; ur update --restart now restarts them at once", from, to)
}

// Runs argv with no terminal of its own beyond what sudo opens for a password.
func urUpdateRunCommand(ctx context.Context, argv []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("no command")
	}
	return exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
}

func init() {
	registerUrCommand(&urCommand{
		name: "update",
		usage: "  ur update [--yes] [--restart=<when>]\n" +
			"  ur update --check\n" +
			"  ur update --dry-run\n" +
			"  ur update --rollback [--yes]\n" +
			"  ur update --self-test\n" +
			"  ur update --daily=<setting>",
		summary: "check the signed release statement and update ur to the newest release",
		run:     runUrUpdate,
	})
}

// One ur update. Not safe for concurrent use: one command runs it.
type urUpdater struct {
	cli      *urCli
	settings *urUpdateSettings
	host     *urUpdateHost
	// the client its requests share, made at the first (cmd_update_check.go)
	client *http.Client
}

// An updater on this ur's settings and host.
func (self *urCli) updater() *urUpdater {
	settings := self.settings.Update
	if settings == nil {
		settings = defaultUrUpdateSettings()
	}
	host := self.updateHost
	if host == nil {
		host = newUrUpdateHost()
	}
	// Each invocation owns its clock reader. Status reuses its reply and the daily job reads its daemon directly.
	localHost := *host
	if localHost.apiTime == nil {
		localHost.apiTime = func(ctx context.Context) (time.Time, bool) {
			if settings.ApiTimeLife <= 0 || ctx.Err() != nil {
				return time.Time{}, false
			}
			reply := &urStatusReply{}
			params := &urStatusParams{ClockOnly: true}
			if !urUpdateDaemonRead(ctx, self, settings, urMethodStatus, params, reply) {
				return time.Time{}, false
			}
			return reply.updateClock(self.instance).current(settings.ApiTimeLife)
		}
	}
	return &urUpdater{cli: self, settings: settings, host: &localHost}
}

// ur update: the refusals, then --self-test, --daily, --rollback, or the check and what follows it for this install,
// and --restart's request after it.
func runUrUpdate(ctx context.Context, cli *urCli, options docopt.Opts) error {
	updater := cli.updater()
	if updater.host.euid() == 0 {
		return errUrUpdateAsRoot
	}
	if urOptionBool(options, "--self-test") {
		return updater.selfTest()
	}
	check := urOptionBool(options, "--check")
	dryRun := urOptionBool(options, "--dry-run")
	rollback := urOptionBool(options, "--rollback")
	yes := urOptionBool(options, "--yes")
	daily, _ := options["--daily"].(string)
	restart, _ := options["--restart"].(string)
	if restart != "" && restart != urUpdateRestartNow {
		return fmt.Errorf("--restart takes %s", urUpdateRestartNow)
	}
	if !check && !dryRun {
		// an update, a rollback, --daily and --restart are the person's own acts
		under, err := updater.host.underHarness(ctx, cli, updater.settings)
		if err != nil || under {
			return errUrUpdateUnderHarness
		}
	}
	if daily != "" {
		return updater.setDaily(daily)
	}
	err := updater.update(ctx, check, dryRun, rollback, yes)
	if restart != "" {
		// the daemons take what is installed now, whatever the update did
		return errors.Join(err, updater.requestRestart())
	}
	return err
}

// --restart's one value.
const urUpdateRestartNow = "now"

// The check and what follows it for this install, or --rollback.
func (self *urUpdater) update(ctx context.Context, check bool, dryRun bool, rollback bool, yes bool) error {
	cli := self.cli
	install, err := self.findInstall(ctx)
	if err != nil {
		return err
	}
	if rollback {
		return self.rollback(ctx, install, yes)
	}
	if install.kind == urUpdateInstallSource || install.kind == urUpdateInstallApp {
		// a build from source has no release to compare, and the app's own ur would never install one of ur's: neither
		// asks GitHub anything
		if check {
			return &urExitError{code: urExitFailed, err: errors.New(install.who)}
		}
		cli.printf("%s\n", install.who)
		return nil
	}
	result, err := self.check(ctx)
	if err != nil {
		if check {
			return &urExitError{code: urExitFailed, err: err}
		}
		return err
	}
	preview := !check && result.newer() && (install.kind == urUpdateInstallScript || install.kind == urUpdateInstallPackage)
	self.printCheck(result, preview)
	if check {
		if result.newer() {
			return &urExitError{code: urUpdateExitNewer, err: fmt.Errorf("ur %s is out (this is %s)", result.statement.Version, self.host.version)}
		}
		return nil
	}
	if !result.newer() {
		return nil
	}
	switch install.kind {
	case urUpdateInstallScript:
		return self.updateScript(ctx, install, result, dryRun, yes)
	case urUpdateInstallPackage:
		return self.updatePackage(ctx, install, result, dryRun, yes)
	}
	cli.printf("%s\n", install.who)
	return nil
}

// `ur update --check`'s exit when a newer release is out (§45.12).
const urUpdateExitNewer = 2
