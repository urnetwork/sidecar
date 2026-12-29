// What a device brings to a store that has an earlier state of the repo, days after that store came in (§11.13's re-seed row): a
// full copy that took the lost holder's place, or an export that was brought back.

package sidecartest

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Every object of the world's site, as a full copy or an export takes them.
func (self *epochWorld) siteContents() map[string][]byte {
	self.t.Helper()
	contents := map[string][]byte{}
	for _, key := range self.clusterKeys(self.cluster.ClusterId(), "") {
		object, err := self.cluster.Get(self.ctx, key)
		if err != nil {
			self.t.Fatal(err)
		}
		if contents[key], err = readAllAndClose(object); err != nil {
			self.t.Fatal(err)
		}
	}
	return contents
}

// Loses the site, and gives the new one, whose reseed gate is on, contents.
func (self *epochWorld) loseSiteTo(contents map[string][]byte) {
	self.t.Helper()
	self.loseSiteUnplaced(&depositAuthState{networkId: self.networkId, kind: self.kind})
	for key, body := range contents {
		if _, err := self.cluster.PutIfNoneMatch(self.ctx, key, body, nil); err != nil {
			self.t.Fatalf("%s: %v", key, err)
		}
	}
}

// The writer's device brings what it holds, as one does after a taking over or a restore.
func (self *epochWorld) bringHeld(device *epochDevice, args *sidecar.EvsReseedArgs) *sidecar.EvsReseedResult {
	self.t.Helper()
	result, err := sidecar.NewStorageRecoverDeviceRepos(device.client, nil).Reseed(self.ctx, self.repoId, args)
	self.waitStepEights()
	if err != nil {
		self.t.Fatal(err)
	}
	return result
}

// The store has the repo as it was two days ago. The version with a large file that the device holds past that is there once
// the device brought its part: what the store has already, whose segments are older than a push may name, stops nothing.
func TestADeviceBringsWhatAStoreFromTwoDaysAgoLacks(t *testing.T) {
	for _, restored := range []bool{false, true} {
		world, writer, _ := newMirrorWorld(t)
		mirrorWorldAdmin(world, "w")
		refId := world.mainRefId(writer)
		contents, copied := world.siteContents(), world.head(refId)
		inUse, copyStore := world.currentStore(), (*migrateStore)(nil)
		if !restored {
			world.loseSiteTo(contents)
			copyStore = world.currentStore()
			world.useStore(inUse)
		}
		large := bytes.Repeat([]byte("written past the copy; "), 20000)
		if _, err := writer.write("ledger/c", large); err != nil {
			t.Fatal(err)
		}
		if _, err := newWorldMirror(t, world, writer).Sync(world.ctx); err != nil {
			t.Fatal(err)
		}
		mirrored := world.head(refId)
		if restored {
			world.loseSiteTo(contents)
		} else {
			world.useStore(copyStore)
		}
		world.clock.Advance(48 * time.Hour)
		if has := world.head(refId); has.GetVersion() != copied.GetVersion() || mirrored.GetVersion() <= copied.GetVersion() {
			t.Fatalf("restored %t: the store has the ref to %d, the copy to %d, the device to %d", restored, has.GetVersion(), copied.GetVersion(), mirrored.GetVersion())
		}

		result := world.bringHeld(writer, &sidecar.EvsReseedArgs{IncidentId: []byte("a taking over")})
		for _, ref := range result.Refs {
			if ref.Stopped != nil {
				t.Fatalf("restored %t: ref %s stopped at %d of %d: %v", restored, ref.RefId, ref.Version, ref.MirrorVersion, ref.Stopped)
			}
		}
		if head := world.head(refId); head.GetVersion() != mirrored.GetVersion() || !bytes.Equal(head.GetChain(), mirrored.GetChain()) {
			t.Fatalf("restored %t: the store has the ref to %d of %d", restored, head.GetVersion(), mirrored.GetVersion())
		}
		world.requireReads("after the device brought its part", "ledger/c", large)
	}
}

// The connection breaks in the middle of what a device brings. Its shorter history isn't signed as all there is, though that is
// asked, and the next try brings the rest without sending again what went.
func TestABringingThatStopsMidwayIsNotSignedAndGoesOn(t *testing.T) {
	world, writer, _ := newMirrorWorld(t)
	mirrorWorldAdmin(world, "w")
	contents := world.siteContents()
	refId := world.mainRefId(writer)
	copied := world.head(refId)
	first, second := bytes.Repeat([]byte("the first past the copy; "), 20000), bytes.Repeat([]byte("the second past the copy; "), 20000)
	if _, err := writer.write("ledger/c", first); err != nil {
		t.Fatal(err)
	}
	between := world.head(refId)
	if _, err := writer.write("ledger/d", second); err != nil {
		t.Fatal(err)
	}
	if _, err := newWorldMirror(t, world, writer).Sync(world.ctx); err != nil {
		t.Fatal(err)
	}
	mirrored := world.head(refId)
	world.loseSiteTo(contents)
	world.clock.Advance(48 * time.Hour)

	// nothing passes once the first version past the copy is there
	broken := errors.New("the connection broke")
	sent := world.logSent(func(device *epochDevice, request *http.Request) error {
		if request.Method == http.MethodPut && strings.Contains(request.URL.Path, "/segments/") && between.GetVersion() <= world.head(refId).GetVersion() {
			return broken
		}
		return nil
	})
	args := &sidecar.EvsReseedArgs{IncidentId: []byte("a taking over"), SignReseed: true}
	cut := reseedRefOf(t, world.bringHeld(writer, args), refId)
	if cut.Stopped == nil || cut.Ended() || cut.Version != between.GetVersion() || copied.GetVersion() == between.GetVersion() {
		t.Fatalf("the bringing that broke went to %d of %d: %v", cut.Version, cut.MirrorVersion, cut.Stopped)
	}
	if cut.Filed || !errors.Is(cut.FileError, sidecar.ErrEvsReseedShorter) {
		t.Fatalf("a shorter history was signed: %t, %v", cut.Filed, cut.FileError)
	}

	allUploads, _ := sent.take()
	sent = world.logSent(nil)
	args.Sent = map[sidecar.Id]uint64{refId: cut.Version}
	rest := reseedRefOf(t, world.bringHeld(writer, args), refId)
	if rest.Stopped != nil || rest.Version != mirrored.GetVersion() || !rest.Filed {
		t.Fatalf("the next try went to %d of %d: %v, signed %t %v", rest.Version, rest.MirrorVersion, rest.Stopped, rest.Filed, rest.FileError)
	}
	if uploads, _ := sent.take(); len(uploads) == 0 || len(allUploads) <= len(uploads) {
		t.Fatalf("the next try sent %d segments, the first one %d", len(uploads), len(allUploads))
	}
	world.requireReads("after the next try", "ledger/c", first)
	world.requireReads("after the next try", "ledger/d", second)
}
