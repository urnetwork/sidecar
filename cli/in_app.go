// ur's daemon in a desktop app's own process (§5.8, §18.4; owner decisions 1226 and 1227): sidecar.StartInAppDaemon runs
// runUrDaemon here as `ur daemon` does, over the same state, lock and socket, with what differs in one place:
//
//	programs  the process is the app, never ur: whatever names ur takes the one the person installed, and where none is,
//	          git's hooks and the harnesses' files name none (urRunningExecutable). ur-engine lies where the app says
//	release   the state's record names the app, which updates with its package. No update job, no unit, no idle exit
//	signals   none are taken: the app ends it, or the process does
//	close     one deadline for all of it, in place of CloseTimeout for each part
//
// A crash of the app is a killed daemon: the state is written to be taken up again. The wiring that cli keeps for the
// whole process (urDaemonClients) allows one at a time, which sidecar.StartInAppDaemon holds to.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/tuning"
)

// The path the app is started by, for the state's record: an AppImage's own file, since its program lies in a folder that
// is another one at each start.
func urInAppProgramPath() (string, error) {
	if path := os.Getenv("APPIMAGE"); runtime.GOOS == "linux" && filepath.IsAbs(path) {
		return path, nil
	}
	return os.Executable()
}

// How long all of an in-app daemon's parts have to close, within the app's own bound for its Quit.
const urInAppCloseTimeout = 5 * time.Second

func init() {
	sidecar.RegisterInAppDaemon(startUrInAppDaemon)
}

// What this process gives its daemon, nil in ur itself. It stays once the daemon has ended: the process is still no ur.
var urInAppArgs atomic.Pointer[sidecar.InAppDaemonArgs]

var (
	// Nothing on this computer is ur, which the app cannot stand in for.
	errUrInAppNoUr = errors.New("ur is not installed on this computer")
	// The app is quitting.
	errUrInAppEnding = errors.New("the app is closing")
)

// The program this process's ur runs from: its own, or in the app the one the person installed.
func urRunningExecutable() (string, error) {
	args := urInAppArgs.Load()
	if args == nil {
		return os.Executable()
	}
	if args.UrPath != nil {
		if path := args.UrPath(); path != "" {
			return path, nil
		}
	}
	return "", errUrInAppNoUr
}

// The folder of what the app ships for its daemon, "" in ur and where the app names none: what is there then lies beside
// the running program.
func urHelperDirectory() string {
	if args := urInAppArgs.Load(); args != nil {
		return args.HelperDirectory
	}
	return ""
}

// The program name, without .exe, in urHelperDirectory, "" for none.
func urHelperPath(name string) string {
	directory := urHelperDirectory()
	if directory == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(directory, name)
}

// The folder of the Go compiler that the app ships: go-apps in urHelperDirectory, or beside the app's own program.
func urInAppGoAppsFolder() (string, error) {
	directory := urHelperDirectory()
	if directory == "" {
		executable, err := os.Executable()
		if err != nil {
			return "", err
		}
		directory = filepath.Dir(executable)
	}
	return filepath.Join(directory, "go-apps"), nil
}

// The window that the system's password prompt belongs to, 0 for none.
func urPromptWindow() uint64 {
	if args := urInAppArgs.Load(); args != nil && args.PromptWindow != nil {
		return args.PromptWindow()
	}
	return 0
}

// The parts of a daemon that its app asks about, given once they stand.
type urInAppParts struct {
	daemon         *sidecar.Daemon
	localInference *urLocalInference
	tunes          *tuning.Service
}

// See sidecar.InAppDaemon.
type urInAppDaemon struct {
	args   *sidecar.InAppDaemonArgs
	cancel context.CancelFunc
	ready  chan struct{}
	done   chan struct{}

	stateLock sync.Mutex
	parts     *urInAppParts
	draining  bool
	// when Close was first called
	closeAt time.Time
	// waits for each Sidecar that did not close within its bound
	late []func(context.Context) error
	// set before done closes
	err error
}

// See sidecar.InAppDaemonStart.
func startUrInAppDaemon(ctx context.Context, args *sidecar.InAppDaemonArgs) (sidecar.InAppDaemon, error) {
	if args.Instance == "" || args.Log == nil {
		return nil, errors.New("an in-app daemon needs its instance and its log")
	}
	runCtx, cancel := context.WithCancel(context.Background())
	running := &urInAppDaemon{args: args, cancel: cancel, ready: make(chan struct{}), done: make(chan struct{})}
	urInAppArgs.Store(args)
	go running.run(runCtx)
	select {
	case <-running.ready:
		return running, nil
	case <-running.done:
	case <-ctx.Done():
		running.Close()
		<-running.done
	}
	if err := running.Err(); err != nil {
		return nil, err
	}
	return nil, context.Cause(ctx)
}

// ur, for an app's process. A test replaces it.
var newUrInAppCli = newUrCli

// The command line's ur over this app's instance: no terminal, no stdin, and nothing of it asks or prints.
func (self *urInAppDaemon) cli() *urCli {
	cli := newUrInAppCli()
	cli.inApp = self
	cli.instance, cli.instanceSelected = self.args.Instance, true
	cli.stdin, cli.stdout, cli.stderr = eofReader{}, io.Discard, io.Discard
	cli.stdinIsTerminal = func() bool { return false }
	cli.stdoutIsTerminal = func() bool { return false }
	return cli
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }

func (self *urInAppDaemon) run(ctx context.Context) {
	defer close(self.done)
	defer self.cancel()
	err := func() (err error) {
		// a fault while it starts or ends is the daemon's end, not the app's: what runUrDaemon opened has closed by now
		defer func() {
			if fault := recover(); fault != nil {
				self.args.Log.Errorf("[ur]the daemon ended: %v\n%s", fault, debug.Stack())
				err = fmt.Errorf("the daemon ended: %v", fault)
			}
		}()
		return runUrDaemon(ctx, self.cli(), docopt.Opts{})
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = urInAppError(err)
}

// The refusals as the app tells them apart.
func urInAppError(err error) error {
	var newer *urNewerStateError
	switch {
	case errors.As(err, &newer):
		return &sidecar.InAppDaemonNewerState{Version: urReleaseName(newer.release.Version)}
	case errors.Is(err, sidecar.ErrDaemonRunning):
		return sidecar.ErrInAppDaemonOther
	}
	return err
}

// Called by runUrDaemon once all of it stands, just before it serves.
func (self *urInAppDaemon) started(parts *urInAppParts) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.parts = parts
	}()
	close(self.ready)
}

func (self *urInAppDaemon) startedParts() *urInAppParts {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.parts
}

// See sidecar.InAppDaemon.
func (self *urInAppDaemon) Busy() bool {
	parts := self.startedParts()
	return parts != nil && !self.ended() && (parts.daemon.Working() || parts.localInference.pulling() || parts.tunes.Busy())
}

// See sidecar.InAppDaemon.
func (self *urInAppDaemon) LosesEnclave() bool {
	parts := self.startedParts()
	return parts != nil && !self.ended() && parts.daemon.EndingLosesEnclave()
}

// See sidecar.InAppDaemon.
func (self *urInAppDaemon) StopsMail() bool {
	parts := self.startedParts()
	return parts != nil && !self.ended() && parts.daemon.EndingStopsMail()
}

// See sidecar.InAppDaemon. Each Sidecar closes while its device is still in its network, so its agents' runs are given
// back for another device or the next start, and what is being written ends.
func (self *urInAppDaemon) Drain(ctx context.Context) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.draining = true
	}()
	parts := self.startedParts()
	if parts == nil || self.ended() {
		return
	}
	var closing sync.WaitGroup
	for _, hosted := range parts.daemon.Sidecars() {
		closing.Go(func() { hosted.Sidecar.CloseAndWait(ctx) })
	}
	closing.Wait()
}

// Whether no Sidecar may start any more. Nil is ur, which never drains.
func (self *urInAppDaemon) refusesSidecars() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.draining || !self.closeAt.IsZero()
}

// Whether what this process starts leaves outside the person's VPN. Nil is ur, whose programs go where its own calls go.
func (self *urInAppDaemon) programsLeaveVpn() bool {
	return self != nil && self.args.ProgramsLeaveVpn
}

// See sidecar.InAppDaemon.
func (self *urInAppDaemon) Close() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closeAt.IsZero() {
			self.closeAt = time.Now()
		}
	}()
	self.cancel()
}

// The bound of everything that closes: the same moment for all of it, once the app has asked for the end.
func (self *urInAppDaemon) closeContext() (context.Context, context.CancelFunc) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	from := self.closeAt
	if from.IsZero() {
		from = time.Now()
	}
	return context.WithDeadline(context.Background(), from.Add(urInAppCloseTimeout))
}

// Notes a Sidecar that still closes past its bound, by its wait. Nil is ur, whose process ends now, and the Sidecar with
// it.
func (self *urInAppDaemon) closedLate(wait func(context.Context) error) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.late = append(self.late, wait)
}

// Waits for each of those, with no bound, before the instance's lock goes back and Done closes: this process lives on, so
// a daemon that started now would open a store that is still being written. An app that quits doesn't wait for it, and
// its process's end is the Sidecar's.
func (self *urInAppDaemon) waitForLate() {
	if self == nil {
		return
	}
	late := func() []func(context.Context) error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.late
	}()
	for _, wait := range late {
		wait(context.Background())
	}
}

func (self *urInAppDaemon) ended() bool {
	select {
	case <-self.done:
		return true
	default:
		return false
	}
}

// See sidecar.InAppDaemon.
func (self *urInAppDaemon) Done() <-chan struct{} {
	return self.done
}

// See sidecar.InAppDaemon.
func (self *urInAppDaemon) Err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.err
}

// The bound of one part's close as the daemon ends.
func (self *urCli) closeContext() (context.Context, context.CancelFunc) {
	if self.inApp != nil {
		return self.inApp.closeContext()
	}
	return context.WithTimeout(context.Background(), self.settings.CloseTimeout)
}
