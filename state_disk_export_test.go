//go:build !sidecar_http && !ios_extension

// The disk of state_disk_test.go for the external suites, which run the record and the session journal on it.

package sidecar

import (
	"strings"
	"testing"
)

// A disk with the test network enrolled, and the instance now open on it.
type DiskForTest struct {
	t        *testing.T
	disk     *testDisk
	keyStore *fakeKeyStore
	instance *SidecarInstance
}

// What a power cut may leave of what no sync covered, by index.
var DiskCutsForTest = testDiskCuts

// A machine just started, with nothing on it but the network.
func NewDiskForTest(t *testing.T) *DiskForTest {
	t.Helper()
	self := &DiskForTest{t: t, disk: newTestDisk(), keyStore: newFakeKeyStore()}
	openNetworkLogTestInstance(t, self.disk, self.keyStore).Close()
	self.disk.reboot(testDiskCutAll)
	self.instance = openNetworkLogTestInstance(t, self.disk, self.keyStore)
	return self
}

// The same disk under a process that keeps no log, whose files are those of a release of before it.
func NewDiskWithoutLogForTest(t *testing.T) *DiskForTest {
	t.Helper()
	self := NewDiskForTest(t)
	self.instance.Close()
	self.instance = openNetworkLogTestInstance(t, struct{ SidecarStoreBackend }{SidecarStoreBackend: self.disk}, self.keyStore)
	return self
}

// The network's store of class, in the directory of that name.
func (self *DiskForTest) Store(class string) SidecarStore {
	self.t.Helper()
	return storeOf(self.t, self.instance, testNetworkId, class)
}

// The steps made so far, writes, syncs, renames and removals.
func (self *DiskForTest) Steps() int {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	return self.disk.steps
}

// Turns the machine off at the count-th step from here.
func (self *DiskForTest) DieAfter(count int) {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	self.disk.dieAt = self.disk.steps + count
}

// Fails the count-th step from here, once, after its change where appliesFirst says so.
func (self *DiskForTest) FaultAfter(count int, appliesFirst bool) {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	self.disk.faultAt, self.disk.faultAppliesFirst = self.disk.steps+count, appliesFirst
}

// Has one sync in interval fail from here, 1 for all and 0 for none.
func (self *DiskForTest) FailSyncs(interval int) {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	self.disk.syncFaultInterval = interval
}

// How many times one writer appends under others' failed syncs.
func (self *DiskForTest) AppendRounds() int {
	return self.instance.settings.LogAppendRounds
}

// Sets that, before any writer starts.
func (self *DiskForTest) SetAppendRounds(rounds int) {
	self.instance.settings.LogAppendRounds = rounds
}

// The syncs made so far of files and directories, those of the network's log and every other.
func (self *DiskForTest) Syncs() (log int, other int) {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	for _, step := range self.disk.trace {
		if !strings.HasPrefix(step, "sync ") && !strings.HasPrefix(step, "dirsync ") {
			continue
		}
		if strings.Contains(step+"/", "/"+networkLogName+"/") {
			log += 1
		} else {
			other += 1
		}
	}
	return log, other
}

// The bytes written so far.
func (self *DiskForTest) WrittenByteCount() int {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	return self.disk.writtenByteCount
}

// Runs onSync inside each sync of an appended file, before it covers anything, and onAppended after each append.
func (self *DiskForTest) OnAppendSync(onSync func(), onAppended func()) {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	self.disk.onAppendSync, self.disk.onAppended = onSync, onAppended
}

// The appends made so far to files that grow.
func (self *DiskForTest) Appends() int {
	self.disk.stateLock.Lock()
	defer self.disk.stateLock.Unlock()
	return self.disk.kindCounts["append"]
}

// The power cut now, leaving cut, and the machine started again: another disk, so one run can be cut many ways.
func (self *DiskForTest) Cut(cut testDiskCut) *DiskForTest {
	self.t.Helper()
	restarted := &DiskForTest{t: self.t, disk: self.disk.clone(), keyStore: self.keyStore}
	restarted.disk.reboot(cut)
	restarted.instance = openNetworkLogTestInstance(self.t, restarted.disk, restarted.keyStore)
	return restarted
}

// Has the network's log checkpoint itself in the background each time it reaches byteCount.
func (self *DiskForTest) CheckpointPast(byteCount int64) {
	self.t.Helper()
	opened, err := self.Store("record").(*sealedStore).openKeychain()
	if err != nil {
		self.t.Fatal(err)
	}
	self.instance.settings.LogCheckpointByteCount = byteCount
	opened.log.stateLock.Lock()
	defer opened.log.stateLock.Unlock()
	opened.log.checkpointByteCount = byteCount
}

// Cuts the network's log now, as its size would have it.
func (self *DiskForTest) Checkpoint() error {
	return CheckpointSidecarStore(self.Store("record"))
}
