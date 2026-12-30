//go:build !ios_extension && !sidecar_http

// A test's device that keeps its plan logins as an app's device does (plan_device_store.go): in its own state and its own
// keychain, both in memory here, beside the seal's test world, which holds the repos that the person's other devices and
// our servers can reach.

package sidecar

import (
	"bytes"
	"slices"
	"strings"
	"sync"
	"testing"
)

// One device's own state and keychain. They outlive a restart. Safe for concurrent use.
type testPlanState struct {
	*searchMemoryStore
	secrets *testPlanSecrets

	hookLock sync.Mutex
	// runs before each login's file is written; nil for none
	beforeWrite func()
	// what each write of a login's file answers in its place; nil for none
	writeErr error
	// what each list of the logins answers in its place; nil for none
	listErr error
	// how many times a login was written or deleted
	changeCount int
}

func newTestPlanState() *testPlanState {
	return &testPlanState{searchMemoryStore: newSearchMemoryStore(), secrets: &testPlanSecrets{values: map[string][]byte{}}}
}

// See SidecarStore.
func (self *testPlanState) Create(name string) (SidecarStoreWriter, error) {
	hold, err := func() (func(), error) {
		self.hookLock.Lock()
		defer self.hookLock.Unlock()
		return self.beforeWrite, self.writeErr
	}()
	if hold != nil {
		hold()
	}
	if err != nil {
		return nil, err
	}
	return self.searchMemoryStore.Create(name)
}

// See SidecarStore.
func (self *testPlanState) List(prefix string) ([]SidecarStoreEntry, error) {
	self.hookLock.Lock()
	err := self.listErr
	self.hookLock.Unlock()
	if err != nil {
		return nil, err
	}
	return self.searchMemoryStore.List(prefix)
}

// Counts a change.
func (self *testPlanState) changed() {
	self.hookLock.Lock()
	defer self.hookLock.Unlock()
	self.changeCount += 1
}

// Every file's bytes, as the sealed store gets them.
func (self *testPlanState) everything() [][]byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	everything := [][]byte{}
	for _, content := range self.files {
		everything = append(everything, bytes.Clone(content))
	}
	return everything
}

// A keychain's namespace.
type testPlanSecrets struct {
	stateLock sync.Mutex
	values    map[string][]byte
}

// See SidecarSecrets.
func (self *testPlanSecrets) Get(name string) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	value, ok := self.values[name]
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	return bytes.Clone(value), nil
}

// See SidecarSecrets.
func (self *testPlanSecrets) Put(name string, value []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.values[name] = bytes.Clone(value)
	return nil
}

// See SidecarSecrets.
func (self *testPlanSecrets) Delete(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.values, name)
	return nil
}

// See SidecarSecrets.
func (self *testPlanSecrets) List(prefix string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for name := range self.values {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// The connection store of the plan logins of repos' device over state, the device approval-capable where capable says and its
// person consented to it. repos are what it would share a login through, which it does not.
func newTestPlanConnections(t testing.TB, repos *testConnectionRepos, state *testPlanState, settings *OauthSettings, log Logger, capable bool) *ConnectionStore {
	t.Helper()
	testStandInsOnly(t)
	device := repos.testDeviceSealDevice
	store, err := newConnectionStore(&connectionStoreArgs{Sealer: device.sealer, Repos: repos,
		Settings: settings, Clock: device.world.clock, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	store = planConnectionStoreOf(store, &planDeviceArgs{
		Self: func() (*deviceSealSelf, error) {
			me, err := device.self()
			if err != nil {
				return nil, err
			}
			consented := false
			if me.MemberId != nil {
				if consented, err = device.consented(me.SidecarId, *me.MemberId); err != nil {
					return nil, err
				}
			}
			return planDeviceHolder(me, capable && consented && !me.ReadOnly, false)
		},
		Files:   func() (SidecarStore, error) { return state, nil },
		Secrets: func() (SidecarSecrets, error) { return state.secrets, nil },
		Changed: state.changed,
	})
	if device.platform == DeviceSealPlatformPage {
		// as on the page's own build
		store.sealer.pagePurpose = planPagePurpose
	}
	return store
}

// repoId's login as this device's state holds it, nil for none: what a restarted device reads.
func (self *PlanDeviceForTest) Login(repoId Id) *Connection {
	self.t.Helper()
	entry, err := self.Plans.connections.read(self.t.Context(), repoId)
	if err != nil {
		self.t.Fatalf("the login %s: %v", repoId, err)
	}
	if entry == nil {
		return nil
	}
	return entry.Connection
}

// How many logins this device's state holds.
func (self *PlanDeviceForTest) LoginCount() int {
	entries, err := self.state.List("")
	if err != nil {
		self.t.Fatal(err)
	}
	return len(entries)
}

// Runs hold before each write of a login on this device, with no lock held but the store's own; nil runs none.
func (self *PlanDeviceForTest) HoldLoginWrites(hold func()) {
	self.state.hookLock.Lock()
	defer self.state.hookLock.Unlock()
	self.state.beforeWrite = hold
}

// This device's state takes no write of a login, answering err, until err is nil.
func (self *PlanDeviceForTest) FailLoginWrites(err error) {
	self.state.hookLock.Lock()
	defer self.state.hookLock.Unlock()
	self.state.writeErr = err
}

// This device's state lists no login, answering err, until err is nil.
func (self *PlanDeviceForTest) FailLoginLists(err error) {
	self.state.hookLock.Lock()
	defer self.state.hookLock.Unlock()
	self.state.listErr = err
}

// Every byte this device keeps of its plan logins, before its state seals them, and every file of the member's repos.
func (self *PlanDeviceForTest) Everything() [][]byte {
	return append(self.state.everything(), self.Device.world.Files()...)
}
