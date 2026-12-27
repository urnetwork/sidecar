//go:build !js && !ios_extension

// The network log on the real file system (state_network_log_test.go has the rest, on every leg): a process killed at
// every step.

package sidecar

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

// The real file system, killed at every step: what was written stays, as a killed process's writes do, and every step
// after the kill does nothing.
func TestNetworkLogOnDiskSurvivesAKillAtEveryStep(t *testing.T) {
	keyStore := newFakeKeyStore()
	run := func(directory string, killAt int) (*networkLogTestRun, *killedOsBackend, error) {
		backend, err := NewSidecarOsBackend(directory)
		if err != nil {
			t.Fatal(err)
		}
		openNetworkLogTestInstance(t, backend, keyStore).Close()
		killed := &killedOsBackend{osStoreBackend: backend.(*osStoreBackend)}
		stores := networkLogTestStores(t, openNetworkLogTestInstance(t, killed, keyStore))
		killed.arm(killAt)
		ran, err := runNetworkLogTest(stores, networkLogTestSteps())
		return ran, killed, err
	}
	whole, killed, err := run(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	stepCount := killed.stepCount()
	if stepCount == 0 || len(whole.states) == 0 {
		t.Fatal("the workload took no step")
	}
	root := t.TempDir()
	for killAt := 1; killAt <= stepCount; killAt += 1 {
		directory := filepath.Join(root, fmt.Sprint(killAt))
		ran, killed, _ := run(directory, killAt)
		if killed.stepCount() < killAt {
			t.Fatalf("step %d of %d never came", killAt, stepCount)
		}
		backend, err := NewSidecarOsBackend(directory)
		if err != nil {
			t.Fatal(err)
		}
		stores := networkLogTestStores(t, openNetworkLogTestInstance(t, backend, keyStore))
		if _, err := checkNetworkLogTestState(stores, ran); err != nil {
			t.Fatalf("killed at step %d: %v", killAt, err)
		}
	}
}

// The file system's backend, whose steps stop at one a test names.
type killedOsBackend struct {
	*osStoreBackend
	stateLock sync.Mutex
	steps     int
	killAt    int
}

// Counts from here, dying at killAt where it is not zero.
func (self *killedOsBackend) arm(killAt int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.steps, self.killAt = 0, killAt
}

// The steps taken since.
func (self *killedOsBackend) stepCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.steps
}

// Takes a step, unless the process is dead.
func (self *killedOsBackend) step() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.killAt != 0 && self.killAt <= self.steps+1 {
		self.steps = self.killAt
		return errKilled
	}
	self.steps += 1
	return nil
}

func (self *killedOsBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.osStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &killedOsFile{SidecarStoreBackendFile: file, backend: self}, nil
}

func (self *killedOsBackend) SyncDirectory(path string) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.SyncDirectory(path)
}

func (self *killedOsBackend) Remove(path string) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.Remove(path)
}

func (self *killedOsBackend) RemoveDirectory(path string) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.RemoveDirectory(path)
}

func (self *killedOsBackend) WriteUnsynced(path string, content []byte) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.WriteUnsynced(path, content)
}

func (self *killedOsBackend) SyncFiles(paths []string) error {
	if err := self.step(); err != nil {
		return err
	}
	return self.osStoreBackend.SyncFiles(paths)
}

func (self *killedOsBackend) OpenAppend(path string) (SidecarStoreBackendAppendFile, bool, error) {
	if err := self.step(); err != nil {
		return nil, false, err
	}
	file, created, err := self.osStoreBackend.OpenAppend(path)
	if err != nil {
		return nil, false, err
	}
	return &killedOsAppendFile{SidecarStoreBackendAppendFile: file, backend: self}, created, nil
}

// A temp file of a process that may be dead.
type killedOsFile struct {
	SidecarStoreBackendFile
	backend *killedOsBackend
}

func (self *killedOsFile) Sync() error {
	return errors.Join(self.backend.step(), self.SidecarStoreBackendFile.Sync())
}

func (self *killedOsFile) Rename(path string) error {
	if err := self.backend.step(); err != nil {
		return err
	}
	return self.SidecarStoreBackendFile.Rename(path)
}

// An appender of a process that may be dead, whose last write lands in half.
type killedOsAppendFile struct {
	SidecarStoreBackendAppendFile
	backend *killedOsBackend
}

func (self *killedOsAppendFile) Write(p []byte) (int, error) {
	before := self.backend.stepCount()
	if err := self.backend.step(); err != nil {
		if before < self.backend.stepCount() {
			self.SidecarStoreBackendAppendFile.Write(p[:len(p)/2])
		}
		return 0, err
	}
	return self.SidecarStoreBackendAppendFile.Write(p)
}

func (self *killedOsAppendFile) Truncate(byteCount int64) error {
	if err := self.backend.step(); err != nil {
		return err
	}
	return self.SidecarStoreBackendAppendFile.Truncate(byteCount)
}

func (self *killedOsAppendFile) Sync() error {
	if err := self.backend.step(); err != nil {
		return err
	}
	return self.SidecarStoreBackendAppendFile.Sync()
}
