// §11.13's re-seed of content that was written with versioning off and that a later version keeps (§11.7's on row), run
// again after a lost connection: the store takes the rest, and its purge leaves the kept version whole.

package sidecartest

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

// The second run sends the first version's content again, as the mirror still holds it. The file's newest version doesn't
// name it, but the one between does.
func TestReseedRunAgainKeepsContentThatAVersionTookOverEndToEnd(t *testing.T) {
	world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_GENERAL)
	writer := world.device("w", nil)
	mirrorWorldAdmin(world, "w")
	first, second := bytes.Repeat([]byte("abc"), 200000), bytes.Repeat([]byte("xyz"), 200000)
	for _, step := range []struct {
		path, versioning string
		content          []byte
	}{
		{path: "a", versioning: sidecar.EvsVersioningOff, content: first},
		{path: "a", versioning: sidecar.EvsVersioningOn, content: first},
		{path: "a", versioning: sidecar.EvsVersioningOn, content: second},
		{path: "b", versioning: sidecar.EvsVersioningOn, content: bytes.Repeat([]byte("kept"), 100000)},
	} {
		if _, err := writer.writeSetting(step.path, step.content, step.versioning); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := newWorldMirror(t, world, writer).Sync(world.ctx); err != nil {
		t.Fatal(err)
	}

	purger := world.loseSiteReseedCutOff(4)
	args := &sidecar.EvsReseedArgs{IncidentId: []byte("site-loss")}
	refId := world.mainRefId(writer)
	result, err := world.reseed(writer, args)
	if err != nil {
		t.Fatal(err)
	}
	if ref := reseedRefOf(t, result, refId); ref.Version != 3 || ref.Stopped == nil {
		t.Fatalf("the first run ended at %d, stopped by %v", ref.Version, ref.Stopped)
	}
	world.setIntercept(nil)
	if result, err = world.reseed(writer, args); err != nil {
		t.Fatal(err)
	}
	if ref := reseedRefOf(t, result, refId); !result.Whole() {
		t.Errorf("the second run ended at %d of %d, stopped by %v", ref.Version, ref.MirrorVersion, ref.Stopped)
	}
	if stats := world.purgeDue(purger); stats.DeletedCount != 0 {
		t.Errorf("the purge deleted %d of the segments that versions name", stats.DeletedCount)
	}
	reader := world.device("r", nil)
	for version, want := range map[uint64][]byte{2: first, 3: second} {
		read := &bytes.Buffer{}
		if _, err := reader.repo.ReadVersion(world.ctx, &sidecar.EvsReadArgs{Path: "a", Version: version}, read); err != nil || !bytes.Equal(read.Bytes(), want) {
			t.Errorf("version %d of a: %d bytes, %v", version, read.Len(), err)
		}
	}
}

// The mirror still holds a removed file's content, which its own history says is gone. A walk that starts over doesn't send
// it, so evs, which lets go of it, has nothing to refuse.
func TestReseedRunAgainLeavesARemovedFilesContentEndToEnd(t *testing.T) {
	world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_GENERAL)
	writer := world.device("w", nil)
	mirrorWorldAdmin(world, "w")
	mirror := newWorldMirror(t, world, writer)
	kept := bytes.Repeat([]byte("kept"), 100000)
	if _, err := writer.writeSetting("a", bytes.Repeat([]byte("abc"), 200000), sidecar.EvsVersioningOff); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.Sync(world.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.repo.Write(world.ctx, &sidecar.EvsWriteArgs{Path: "a", Remove: true}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"b", "c"} {
		if _, err := writer.writeSetting(path, kept, sidecar.EvsVersioningOn); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := mirror.Sync(world.ctx); err != nil {
		t.Fatal(err)
	}
	if held := mirrorKeys(t, mirror, sidecar.EvsMirrorSegments); len(held) != 3 {
		t.Fatalf("the mirror holds %d segments", len(held))
	}

	purger := world.loseSiteReseedCutOff(4)
	args := &sidecar.EvsReseedArgs{IncidentId: []byte("site-loss")}
	refId := world.mainRefId(writer)
	result, err := world.reseed(writer, args)
	if err != nil {
		t.Fatal(err)
	}
	if ref := reseedRefOf(t, result, refId); ref.Version != 3 || ref.Stopped == nil {
		t.Fatalf("the first run ended at %d, stopped by %v", ref.Version, ref.Stopped)
	}
	world.purgeDue(purger)
	world.setIntercept(nil)
	if result, err = world.reseed(writer, args); err != nil {
		t.Fatal(err)
	}
	if ref := reseedRefOf(t, result, refId); !result.Whole() || result.CollectedCount != 1 {
		t.Errorf("the second run ended at %d of %d, stopped by %v, %d segments gone", ref.Version, ref.MirrorVersion, ref.Stopped, result.CollectedCount)
	}
	if held := world.segmentKeys(); len(held) != 2 {
		t.Errorf("the store holds %d segments", len(held))
	}
	read := &bytes.Buffer{}
	if _, err := world.device("r", nil).repo.ReadHead(world.ctx, &sidecar.EvsReadArgs{Path: "c"}, read); err != nil || !bytes.Equal(read.Bytes(), kept) {
		t.Errorf("c: %d bytes, %v", read.Len(), err)
	}
}

// Loses the site and starts the new one's purge; each re-seed call from the callCount-th on gets no answer, until
// setIntercept clears it.
func (self *epochWorld) loseSiteReseedCutOff(callCount int) *evsservice.Purger {
	self.t.Helper()
	self.loseSite()
	purger := self.startPurger()
	gates := fmt.Sprintf("sidecar:\n  evs: {enabled: true, networks: [%q]}\n  reseed: true\n  format2: {purge: on}\n", connect.Id(self.networkId).String())
	if err := self.host.Gates.Set(gates); err != nil {
		self.t.Fatal(err)
	}
	calls := 0
	self.setIntercept(func(device *epochDevice, request *http.Request) error {
		if request.Method != http.MethodPost || !strings.HasSuffix(request.URL.Path, "/reseed") {
			return nil
		}
		calls += 1
		if callCount <= calls {
			return errors.New("the connection is lost")
		}
		return nil
	})
	return purger
}
