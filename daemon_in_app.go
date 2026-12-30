//go:build !ios_extension && !sidecar_http && !js

// ur daemon inside a desktop app (§5.8, §18.4; owner decisions 1226 and 1227): the app's own process holds the
// instance's lock and serves its socket, as `ur daemon` does, and starts no program for it. The daemon is put together
// in sidecar/cli, which this package may not import, so cli registers how it starts one, and a build that links cli has
// it. The sdk asks here and never names cli: the C library of Windows and Linux links it; the phones, the Mac's apps and
// the page do not, and StartInAppDaemon answers them ErrInAppDaemonNone.
//
// A process has one at most, since cli keeps some of its wiring for the whole process.

package sidecar

import (
	"context"
	"errors"
	"sync"
)

var (
	// This build has no daemon to run in the app.
	ErrInAppDaemonNone = errors.New("this app runs no ur daemon in its own process")
	// Another daemon holds the instance's lock: the person's own ur, or another app. It is attached to, never replaced.
	ErrInAppDaemonOther = errors.New("another ur daemon runs for this instance")
	// This process runs one already, or one that has not ended.
	ErrInAppDaemonHeld = errors.New("this app's ur daemon runs already, or is still ending")
)

// A newer release last ran the instance, or one whose state this release cannot read: nothing was opened or changed.
type InAppDaemonNewerState struct {
	// The release that ran it.
	Version string
}

// Says which version ran this instance last, and that this app is older.
func (self *InAppDaemonNewerState) Error() string {
	return "ur " + self.Version + " last ran this instance, and this app is older"
}

// What an app gives the daemon it runs.
type InAppDaemonArgs struct {
	// The instance (§5.9).
	Instance string
	// Where its log goes. Never nil: an app has no stderr that anybody reads.
	Log Logger
	// The ur that is installed on this computer, "" for none. Git's hooks and the harnesses' settings name it, since
	// this process's own program is the app and must never be started as ur.
	UrPath func() string
	// The folder of what the app ships for the daemon: ur-engine, which runs local models, and go-apps, which builds Go
	// apps. "" for the running program's own.
	HelperDirectory string
	// The window that the system's own password prompt belongs to, 0 for none: Windows' HWND.
	PromptWindow func() uint64
	// Whether the programs that this process starts leave outside the person's VPN and past its kill switch, as the app's
	// own calls do: the Linux app's. The daemon then keeps them off every network (EvsSettings.GitLocalOnly).
	ProgramsLeaveVpn bool
}

// A daemon that runs in this process. Safe for concurrent use.
type InAppDaemon interface {
	// Whether it has work that ending it would cut: an agent's turn, a model's download, a storage move or export.
	Busy() bool
	// Whether ending it now loses an enclave that is being made in the person's own cloud (Daemon.EndingLosesEnclave):
	// an app asks about it before it quits (owner decision 1260).
	LosesEnclave() bool
	// Whether ending it now stops a mail that this computer itself is sending (Daemon.EndingStopsMail). It goes on at
	// the next start, and an app says so before it quits (owner decision 1319).
	StopsMail() bool
	// Takes on no new work from now on and brings what runs to a point it can go on from, within the bound that ctx
	// has. Close is still to come.
	Drain(ctx context.Context)
	// Ends it: every session, every Sidecar, then the instance's lock. Returns at once. Safe to call again.
	Close()
	// Closed once it has ended and the lock is free.
	Done() <-chan struct{}
	// Why it ended, nil for Close and before Done.
	Err() error
}

// Starts a daemon and answers once its socket serves. ctx bounds the start alone. It refuses with ErrInAppDaemonOther
// or an *InAppDaemonNewerState, having changed nothing.
type InAppDaemonStart func(ctx context.Context, args *InAppDaemonArgs) (InAppDaemon, error)

// This build's start, and the one daemon of the process.
var inAppDaemon struct {
	stateLock sync.Mutex
	start     InAppDaemonStart
	// one is starting
	starting bool
	running  InAppDaemon
}

// Registers how this build runs a daemon in the app, from cli's init. The first counts.
func RegisterInAppDaemon(start InAppDaemonStart) {
	inAppDaemon.stateLock.Lock()
	defer inAppDaemon.stateLock.Unlock()
	if inAppDaemon.start == nil {
		inAppDaemon.start = start
	}
}

// Whether this build can run a daemon in the app.
func HasInAppDaemon() bool {
	inAppDaemon.stateLock.Lock()
	defer inAppDaemon.stateLock.Unlock()
	return inAppDaemon.start != nil
}

// Starts this process's daemon: ErrInAppDaemonNone, ErrInAppDaemonHeld, or as InAppDaemonStart refuses.
func StartInAppDaemon(ctx context.Context, args *InAppDaemonArgs) (InAppDaemon, error) {
	start, err := func() (InAppDaemonStart, error) {
		inAppDaemon.stateLock.Lock()
		defer inAppDaemon.stateLock.Unlock()
		switch {
		case inAppDaemon.start == nil:
			return nil, ErrInAppDaemonNone
		case inAppDaemon.starting, inAppDaemon.running != nil && !inAppDaemonEnded(inAppDaemon.running):
			return nil, ErrInAppDaemonHeld
		}
		inAppDaemon.starting, inAppDaemon.running = true, nil
		return inAppDaemon.start, nil
	}()
	if err != nil {
		return nil, err
	}
	var running InAppDaemon
	defer func() {
		inAppDaemon.stateLock.Lock()
		defer inAppDaemon.stateLock.Unlock()
		inAppDaemon.starting, inAppDaemon.running = false, running
	}()
	started, err := start(ctx, args)
	if err != nil {
		return nil, err
	}
	running = started
	return started, nil
}

// Whether the daemon is done, without waiting for it.
func inAppDaemonEnded(daemon InAppDaemon) bool {
	select {
	case <-daemon.Done():
		return true
	default:
		return false
	}
}
