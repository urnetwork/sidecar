// The bound on a read's look for absences below the window (read.go's absent row; §11.9's reply and budget rows): a
// reader pinned further below the window than EvsSettings.ReadAbsenceScanCount passes its catch-up budget and re-pins
// at the head, so evs sends it the window's proofs alone and reads no log page for the rest, which on a long ref is the
// whole log at every first read of an old path. On T2's fakes, through the engine's guard and the client's own checks.

package evsservice

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// x.txt written at 1, written again under changes_root at 2, and again so once 2 has left the window: a path never
// written, whose reader has to be shown that both rooted statements left it alone. The rooted write in the window.
func (self *pushFixture) absenceBoundHistory() uint64 {
	self.t.Helper()
	path := checkTestPath("x.txt")
	self.commitOne(protocol.EvsRefMode_EVS_REF_FILE, "x.txt")
	if version := self.presentTestRootedWrite(path, 1, "below"); version != 2 {
		self.t.Fatalf("the first rooted write at %d", version)
	}
	self.commitOthers("n", 70)
	self.foldRef()
	self.commitOthers("m", 70)
	rooted := self.presentTestRootedWrite(path, 2, "within")
	if first := EvsHeadWindowFirstVersion(self.head().Head); first <= 40 || rooted < first {
		self.t.Fatalf("the window from %d, the second rooted write at %d", first, rooted)
	}
	return rooted
}

// The versions whose statements reply's one path is shown to be left alone by.
func absenceBoundVersions(reply *readTestReply) map[uint64]bool {
	versions := map[uint64]bool{}
	for _, absence := range reply.paths[0].GetAbsences() {
		versions[absence.GetVersion()] = true
	}
	return versions
}

// Reads path at pin through a new engine, whose caches hold no log page: the reply, and the log page reads it cost.
func (self *pushFixture) readOnANewEngine(scanCount int, pin uint64, path sidecar.EvsTokenPath) (*readTestReply, int) {
	self.t.Helper()
	engine := self.otherEngineWith(func(settings *EvsSettings) { settings.ReadAbsenceScanCount = scanCount })
	body, err := proto.Marshal(&protocol.EvsReadRequest{
		RefId: self.check.refId.Bytes(), PinVersion: pin, Fresh: true,
		Paths: []*protocol.EvsReadPath{{TokenPaths: []*protocol.EvsSourcePath{{Epoch: 1, TokenPath: path.Components()}}}},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	requests := self.host.Blobs.WatchRequests("meta-1")
	recorder := self.requestOn(engine, http.MethodPost, "/read", self.token(self.check.signerId), body)
	pageReads := 0
	for _, request := range requests() {
		if strings.Contains(request, " "+logKeyPrefix) {
			pageReads += 1
		}
	}
	if recorder.Code != http.StatusOK {
		self.t.Fatalf("read: status %d", recorder.Code)
	}
	reply := decodeReadFrames(self.t, recorder.Body.Bytes())
	if len(reply.paths) != 1 || !reply.ended {
		self.t.Fatalf("read: %d paths, ended %v", len(reply.paths), reply.ended)
	}
	return reply, pageReads
}

// A reader pinned at 0 whose pin is past the bound below the window costs no log page read and is sent the proofs of
// the window's statements alone; its own check, once its budget is passed, takes the reply as it is. One within the
// bound is sent the proof of the rooted statement below the window too, and its walk of the log verifies with it and
// refuses the reply without it.
func TestReadFarBelowTheWindowLooksThroughNoLogPage(t *testing.T) {
	fixture := newPushFixture(t, nil)
	rooted := fixture.absenceBoundHistory()
	path := checkTestPath("never")

	near, pageReads := fixture.readOnANewEngine(fixture.settings.ReadAbsenceScanCount, 0, path)
	if versions := absenceBoundVersions(near); !versions[2] || !versions[rooted] || pageReads == 0 {
		t.Fatalf("within the bound: absences at %v after %d log page reads, want 2 and %d", versions, pageReads, rooted)
	}
	walker := newWalkedTestReader(fixture)
	if verified, err := walker.verify(near, 0, nil, 0, path); err != nil || !verified.Absent {
		t.Fatalf("the walk within the bound: %+v %v", verified, err)
	}

	far, pageReads := fixture.readOnANewEngine(32, 0, path)
	if versions := absenceBoundVersions(far); versions[2] || !versions[rooted] || pageReads != 0 {
		t.Fatalf("past the bound: absences at %v after %d log page reads, want %d alone after none", versions, pageReads, rooted)
	}
	if _, err := walker.verify(far, 0, nil, 0, path); !errors.Is(err, sidecar.ErrEvsEntryRefused) {
		t.Fatalf("a walk of the whole log with the window's proofs alone: %v", err)
	}
	gapped := newWalkedTestReaderWith(fixture, func(settings *sidecar.EvsSettings) { settings.CatchUpByteCount = 16 * 1024 })
	if verified, err := gapped.verify(far, 0, nil, 0, path); err != nil || !verified.Absent {
		t.Fatalf("a reader past its budget: %+v %v", verified, err)
	}
	if alarms := gapped.raised(); len(alarms) != 0 {
		t.Fatalf("alarms %v", alarms)
	}
}

// The bound's edge: a reader whose pin leaves exactly ReadAbsenceScanCount versions between it and the window is sent
// the proof of the last statement below the window, and one a version further behind is not.
func TestReadAtTheAbsenceBoundIsSentTheProofsBelowTheWindow(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.absenceBoundHistory()
	path := checkTestPath("never")
	// pinned at 1, the versions 2 to first - 1 lie between
	between := int(EvsHeadWindowFirstVersion(fixture.head().Head) - 2)
	if reply, _ := fixture.readOnANewEngine(between, 1, path); !absenceBoundVersions(reply)[2] {
		t.Fatalf("%d versions below the window under a bound of %d: absences at %v", between, between, absenceBoundVersions(reply))
	}
	if reply, _ := fixture.readOnANewEngine(between-1, 1, path); absenceBoundVersions(reply)[2] {
		t.Fatalf("%d versions below the window under a bound of %d: absences at %v", between, between-1, absenceBoundVersions(reply))
	}
}

// Whoever is past the bound is past the client's catch-up budget too: that many statements weigh more by their
// signatures alone, so no reader that walks the log to its pin misses a proof.
func TestReadAbsenceBoundLiesPastTheCatchUpBudget(t *testing.T) {
	scanCount := int64(DefaultEvsSettings().ReadAbsenceScanCount)
	if budget := sidecar.DefaultEvsSettings().CatchUpByteCount; scanCount*bridge.SigningSignatureSize <= budget {
		t.Fatalf("%d statements of a %d B signature weigh no more than the catch-up budget of %d B", scanCount, bridge.SigningSignatureSize, budget)
	}
}
