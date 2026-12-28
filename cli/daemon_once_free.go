// The daemon waits its turn (§5.8): one daemon holds an instance's lock, and the next takes it once that one has let go.
//
//	spawned  a ur that finds no daemon answering spawns one, also while the last one still sends its record and closes. The
//	         new one waits for the lock as long as that ur waits for it, and leaves where another answers meanwhile
//	unit     a unit's daemon waits however long the one that runs now takes. It asks one that a ur spawned to hand over
//	         (the root's daemon_end.go), which is how `ur login` and then `ur install-daemon` end on the unit: a daemon
//	         that failed instead would have systemd give its unit up after five tries, and leave the computer without one
//	         as soon as the spawned daemon idled out
//	by hand  fails at once, and says that a daemon runs
//
// `ur uninstall-daemon --purge` ends whatever daemon still runs and holds the lock itself while it deletes the state.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/urnetwork/sidecar"
)

// The control method that ends the instance's daemon, now or once it is quiet (the root's daemon_end.go).
const urMethodDaemonEnd = "daemon.end"

// A daemon to start once its instance is free.
type urDaemonOnceFree struct {
	Unit        bool
	AutoSpawned bool
	// Takes the lock and listens: sidecar.ErrDaemonRunning while another daemon holds it.
	Start func() (*sidecar.Daemon, error)
	// Whether a daemon answers the instance's socket.
	Answers func(ctx context.Context) bool
	// Asks the running daemon to hand over, false where none answered.
	AskHandOver func(ctx context.Context) bool
	Settings    *urSettings
	Log         sidecar.Logger
}

// Starts it, waiting for its turn as its kind does.
func (self *urDaemonOnceFree) start(ctx context.Context) (*sidecar.Daemon, error) {
	spawnTimeout := time.After(self.Settings.SpawnWaitTimeout)
	retryInterval := self.Settings.SpawnRetryInterval
	if self.Unit {
		retryInterval = self.Settings.UnitWaitInterval
	}
	waiting := false
	var asked time.Time
	for {
		daemon, err := self.Start()
		if !errors.Is(err, sidecar.ErrDaemonRunning) {
			return daemon, err
		}
		switch {
		case self.Unit:
			if !waiting {
				waiting = true
				self.Log.Infof("[ur]another daemon serves this instance: this one waits until it ends")
			}
			if now := time.Now(); asked.IsZero() || self.Settings.HandOverAskInterval <= now.Sub(asked) {
				if self.AskHandOver(ctx) {
					asked = now
				}
			}
		case !self.AutoSpawned || self.Answers(ctx):
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-spawnTimeout:
			if !self.Unit {
				return nil, err
			}
		case <-time.After(retryInterval):
		}
	}
}

// Whether a daemon answers the instance's socket, one that refuses this ur's version too.
func (self *urCli) daemonAnswers(ctx context.Context) bool {
	dialCtx, cancel := context.WithTimeout(ctx, self.settings.SpawnWaitTimeout)
	defer cancel()
	socketPath, err := self.socketPath(self.instance)
	if err != nil {
		return false
	}
	client, err := self.dialDaemon(dialCtx, socketPath, self.hello(sidecar.DaemonModeControl))
	if err != nil {
		var refusal *sidecar.DaemonHelloRefusal
		return errors.As(err, &refusal)
	}
	client.Close()
	return true
}

// Calls the daemon that runs now to end, with no other spawned where none does: for good as the person confirmed it, or to
// hand over (urDaemonEndOver). False where none answered.
func (self *urCli) askDaemonEnd(ctx context.Context, params *sidecar.DaemonEndParams) (bool, *sidecar.DaemonEndReply, error) {
	callCtx, cancel := context.WithTimeout(ctx, self.settings.CallTimeout)
	defer cancel()
	socketPath, err := self.socketPath(self.instance)
	if err != nil {
		return false, nil, err
	}
	client, err := self.dialDaemon(callCtx, socketPath, self.hello(sidecar.DaemonModeControl))
	if err != nil {
		// one of another version answers too, and refuses
		var refusal *sidecar.DaemonHelloRefusal
		return errors.As(err, &refusal), nil, err
	}
	defer client.Close()
	reply := &sidecar.DaemonEndReply{}
	if err := client.Call(callCtx, urMethodDaemonEnd, params, !params.HandOver, reply); err != nil {
		return true, nil, err
	}
	return true, reply, nil
}

// The lock of the instance's state once no daemon runs for it, a daemon that runs being asked to end: one a ur spawned,
// or one whose unit has gone and that still closes. Nil with no error where there is no state.
func (self *urCli) lockStateOnceFree(ctx context.Context, stateDirectory string) (io.Closer, error) {
	timeout := time.After(self.settings.DaemonEndTimeout)
	for {
		lock, err := sidecar.LockDaemonState(stateDirectory)
		if !errors.Is(err, sidecar.ErrDaemonRunning) {
			return lock, err
		}
		_, _, endErr := self.askDaemonEnd(ctx, &sidecar.DaemonEndParams{})
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timeout:
			if endErr != nil {
				err = fmt.Errorf("%w: %w", err, endErr)
			}
			return nil, err
		case <-time.After(self.settings.SpawnRetryInterval):
		}
	}
}

// A target with work of its own under way that a hand over waits for.
type urHandOverTarget interface {
	workUnderWay() bool
}

// A model's pull, a gateway's call in flight or a Harness's open run, as at an update's restart (daemon_update.go).
func (self *urDaemonNetwork) workUnderWay() bool {
	return self.localInference.pulling() || self.gatewayCalls != nil && 0 < self.gatewayCalls() || self.daemon != nil && urDaemonHarnessRunOpen(self.daemon)
}

// The daemon's end over target.
func urDaemonEndMethod(daemon *sidecar.Daemon, target urDaemonTarget) *sidecar.DaemonMethod {
	args := &sidecar.DaemonEndArgs{Name: urMethodDaemonEnd, QuietTimeout: defaultUrSettings().HandOverQuietTimeout}
	if working, ok := target.(urHandOverTarget); ok {
		args.Working = working.workUnderWay
	}
	return daemon.EndMethod(args)
}
