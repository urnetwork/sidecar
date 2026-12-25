//go:build !js && !ios && !android && !sdk_mobile_bind

// How a daemon ends at another process's word (§5.8), and what a ur that deletes an instance's state holds meanwhile.
//
//	end        `ur uninstall-daemon --purge` deletes <state> once no daemon has it. Its unit stops the daemon the unit
//	           runs; one a ur spawned runs from none, so the purge asks it to end, whatever it has open
//	hand over  a unit's daemon that finds an auto-spawned one serving the instance, as after `ur login` and then
//	           `ur install-daemon`, waits for the instance's lock and asks that one to hand over: it ends at its next
//	           quiet moment, with no session open and no run or job under way, though mail, a share's grant or an
//	           indexer's standing would keep it up, since the unit's daemon serves them from then on
//
// Whoever removes <state> holds its lock until the state is gone, so no daemon starts on the half of it.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// What EndMethod's caller asks.
type DaemonEndParams struct {
	// Only an auto-spawned daemon ends, and not before it is quiet; without it the daemon ends at once.
	HandOver bool `json:"hand_over,omitempty"`
}

// Whether the daemon ends: false for one that is not auto-spawned, asked to hand over.
type DaemonEndReply struct {
	Ends bool `json:"ends"`
}

// What the daemon's host settles for EndMethod as it registers it, and no caller can change.
type DaemonEndArgs struct {
	// The method's name.
	Name string
	// How long no session was open and none asked anything before the daemon hands over, so a person's next command
	// finds the one it talked to. Positive.
	QuietTimeout time.Duration
	// The host's own work under way, which a hand over waits for: a run, a model's pull. Nil is none.
	Working func() bool
}

// The control method that ends this daemon, now or once it is quiet. It needs no confirmation: any process of the
// person's may end the daemon's process as well. A container's session is refused.
func (self *Daemon) EndMethod(args *DaemonEndArgs) *DaemonMethod {
	var handOver sync.Once
	return &DaemonMethod{
		Name:       args.Name,
		KeepsLocks: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.fromContainer {
				return nil, errors.New("only a ur on this computer ends its daemon")
			}
			params := &DaemonEndParams{}
			if 0 < len(call.Params) {
				decoder := json.NewDecoder(bytes.NewReader(call.Params))
				decoder.DisallowUnknownFields()
				if err := decoder.Decode(params); err != nil {
					return nil, errors.New("the daemon's end takes hand_over alone")
				}
			}
			if !params.HandOver {
				self.log.Infof("[daemon]asked to end")
				go self.endAfter(call.SessionDone)
				return &DaemonEndReply{Ends: true}, nil
			}
			if !self.settings.AutoSpawned {
				return &DaemonEndReply{}, nil
			}
			handOver.Do(func() {
				self.log.Infof("[daemon]the instance's unit takes over once this daemon is quiet")
				go self.handOver(args.QuietTimeout, args.Working)
			})
			return &DaemonEndReply{Ends: true}, nil
		},
	}
}

// Closes the daemon once the caller that asked has its answer and its session ended, within a request's bound.
func (self *Daemon) endAfter(sessionDone <-chan struct{}) {
	select {
	case <-self.ctx.Done():
		return
	case <-sessionDone:
	case <-ClockAfterAt(self.clock, self.clock.Now().Add(self.settings.Local.RequestTimeout)):
	}
	self.Close()
}

// Closes the daemon once it was quiet for quiet and nothing works in it.
func (self *Daemon) handOver(quiet time.Duration, working func() bool) {
	for {
		_, changed := self.activity.Get()
		if (working == nil || !working()) && self.closeQuiet(quiet) {
			return
		}
		select {
		case <-self.ctx.Done():
			return
		case <-changed:
		case <-ClockAfterAt(self.clock, self.clock.Now().Add(quiet)):
		}
	}
}

// Ends the daemon where it is Quiet, with no session admitted between the look and the end. Reports whether it did.
func (self *Daemon) closeQuiet(quiet time.Duration) bool {
	if !self.Quiet(quiet) {
		return false
	}
	closing := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if 0 < len(self.sessions) || 0 < self.cloudCreateCount || self.clock.Now().Before(self.lastActivity.Add(quiet)) {
			return false
		}
		self.closed = true
		return true
	}()
	if closing {
		self.log.Infof("[daemon]quiet, exiting for the unit's daemon")
		self.Close()
	}
	return closing
}

// The lock of an instance whose state is to be deleted, held so that no daemon serves it. ErrDaemonRunning while one
// does. Nil with no error where there is no state, which it does not make.
func LockDaemonState(stateDirectory string) (io.Closer, error) {
	if _, err := os.Lstat(stateDirectory); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return acquireDaemonLock(stateDirectory)
}

// Deletes the state of an instance whose lock is held, and lets go of it: the lock's file goes last, so a daemon that
// starts meanwhile waits for it and then finds no state, never a part of the old one. On an error the rest stays, for
// another try.
func RemoveDaemonState(stateDirectory string, lock io.Closer) error {
	if lock == nil {
		return nil
	}
	defer lock.Close()
	entries, err := os.ReadDir(stateDirectory)
	if err != nil {
		return err
	}
	var removeErr error
	for _, entry := range entries {
		if entry.Name() != daemonLockFileName {
			removeErr = errors.Join(removeErr, os.RemoveAll(filepath.Join(stateDirectory, entry.Name())))
		}
	}
	if removeErr != nil {
		return fmt.Errorf("not all of %s could be deleted: %w", stateDirectory, removeErr)
	}
	// Windows keeps a file that is open
	lockPath := filepath.Join(stateDirectory, daemonLockFileName)
	if os.Remove(lockPath) != nil {
		lock.Close()
		if err := os.Remove(lockPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if err := os.Remove(stateDirectory); err != nil && !errors.Is(err, fs.ErrNotExist) {
		if left, readErr := os.ReadDir(stateDirectory); readErr != nil || len(left) == 0 {
			return err
		}
		// a daemon that waited for the lock has begun a new state there
	}
	return nil
}
