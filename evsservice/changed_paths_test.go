// What a request fetches ahead of the newest rule, from a window whose records outgrow the process's cache of them. Each
// push writes so many files that its digest rules no path out, as each push of a mail app's import does, so only the
// paths the pushes are known to change (changed_paths.go) tell the one a request needs from the rest.

package evsservice

import (
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar"
)

const (
	// how many pushes a crowded window holds, and the files each writes
	crowdedPushCount = 8
	crowdedFileCount = 128
	// holds the records of about two of those pushes with what they were checked to
	crowdedRecordCacheByteCount = 320 * 1024
)

// A ref of crowded pushes and its oldest push's first file, read until the cache has settled on the one record that holds
// it and knows the paths of every push.
func newCrowdedFixture(t *testing.T) (*pushFixture, sidecar.EvsTokenPath) {
	t.Helper()
	fixture := newPushFixture(t, func(settings *EvsSettings) { settings.RecordCacheByteCount = crowdedRecordCacheByteCount })
	for push := range crowdedPushCount {
		plan := fixture.plan()
		for file := range crowdedFileCount {
			fixture.create(plan, fmt.Sprintf("push %d", push), fmt.Sprintf("file %d", file))
		}
		fixture.requireCommitted(fixture.push(plan), uint64(push+1))
		fixture.awaitStepEights()
	}
	path := checkTestPath("push 0", "file 0")
	window, err := EvsHeadWindow(fixture.head().Head)
	if err != nil || len(window) != crowdedPushCount {
		t.Fatalf("a window of %d pushes: %v", len(window), err)
	}
	for index, entry := range window {
		if !entry.PathsDigest.MayChange(path) {
			t.Fatalf("the digest of push %d rules the file out, so nothing is left to the paths it changes", index)
		}
	}
	_, _, before := fixture.engine.Records().Counts()
	for range 2 {
		fixture.requireOldestFile(path)
	}
	if _, _, evicted := fixture.engine.Records().Counts(); evicted == before {
		t.Fatal("the cache holds every record of the window, so a needless fetch costs nothing")
	}
	return fixture, path
}

// Reads path at the head by a reader pinned there, and requires the version the oldest push wrote.
func (self *pushFixture) requireOldestFile(path sidecar.EvsTokenPath) {
	self.t.Helper()
	reply := self.readPath(self.token(self.check.signerId, "r"), crowdedPushCount, false, path)
	if len(reply.paths) != 1 || reply.paths[0].GetVersion().GetCommitVersion() != 1 {
		self.t.Fatalf("the file answered %v", reply.paths)
	}
}

// How many records do reads from the store.
func (self *pushFixture) recordReads(do func()) int {
	_, before, _ := self.engine.Records().Counts()
	do()
	_, after, _ := self.engine.Records().Counts()
	return after - before
}

// A read fetches no record of a push known not to change its path: each one fetched puts out of the cache a record that
// it or another request needs, so every read of a large mailbox read the whole window again (MAIL-7).
func TestReadFetchesNoPushKnownToLeaveItsPathAlone(t *testing.T) {
	fixture, path := newCrowdedFixture(t)
	if readCount := fixture.recordReads(func() { fixture.requireOldestFile(path) }); readCount != 0 {
		t.Errorf("a read whose one record is in the cache read %d from the store", readCount)
	}
}

// As a read, so step 4 of a push: a mail sent while a mailbox downloads waited for the whole window's records (MAIL-7).
func TestPushStep4FetchesNoPushKnownToLeaveItsPathsAlone(t *testing.T) {
	fixture, _ := newCrowdedFixture(t)
	plan := fixture.plan()
	fixture.write(plan, 1, "push 0", "file 0")
	body := fixture.body(plan)
	token := fixture.token(fixture.check.signerId)
	readCount := fixture.recordReads(func() { fixture.requireCommitted(fixture.post(token, body), crowdedPushCount+1) })
	fixture.awaitStepEights()
	if readCount != 0 {
		t.Errorf("a push whose one record is in the cache read %d from the store", readCount)
	}
}
