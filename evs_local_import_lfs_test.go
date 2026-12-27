//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// An import's git-lfs objects while the device does not know its network's format2 gate, as when its network has just
// come back, or knows it to be closed: the import waits for the gate and uploads them, or ends with the reason and no
// push, and never finishes without them.

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A foreign repository whose one commit needs one git-lfs object, and an importer whose gate is what the test says.
type evsTestLfsImport struct {
	publisher *evsTestPublisher
	dir       string
	content   []byte
	oid       EvsLfsOid
	tip       EvsGitOid
	// how often the gate was asked, and from which time on it is known; never when negative
	askedCount int
	knownFrom  int
}

// That repository and importer, whose gate knows that the store takes format 2 from the ask numbered knownFrom on.
func newEvsTestLfsImport(t *testing.T, knownFrom int) *evsTestLfsImport {
	t.Helper()
	publisher, _ := newEvsTestImporter(t)
	writer := publisher.writer
	writer.server.format2 = true
	writer.test.client.EnableFormat2Reader()
	writer.world.otherRef(EvsLfsRefName).mode = protocol.EvsRefMode_EVS_REF_FILE
	content := []byte("a large object")
	pointer, oid := evsTestLfsPointerOf(content)
	writer.server.know(EvsLfsPath(oid))
	tip := publisher.foreignCommit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "big.bin": pointer})
	self := &evsTestLfsImport{publisher: publisher, dir: publisher.sourceRepository(tip), content: content, oid: oid, tip: tip, knownFrom: knownFrom}
	self.setGate(func() (bool, bool) {
		known := 0 <= self.knownFrom && self.knownFrom <= self.askedCount
		return known, known
	})
	return self
}

// A commit by someone whose own repository this is.
func (self *evsTestPublisher) foreignCommit(files map[string]string) EvsGitOid {
	email := self.email
	self.email = "someone@example.invalid"
	defer func() { self.email = email }()
	return self.commit(files)
}

// Has the client ask gate for the network's gate, each time counted.
func (self *evsTestLfsImport) setGate(gate func() (admitted bool, known bool)) {
	client := self.publisher.writer.test.client
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	client.format2Source = func() (bool, bool) {
		self.askedCount += 1
		return gate()
	}
}

// The network is known to be outside the gate.
func (self *evsTestLfsImport) closeGate() {
	self.setGate(func() (bool, bool) { return false, true })
}

// Puts the object where git-lfs keeps it in the source.
func (self *evsTestLfsImport) giveSourceObject(t *testing.T) {
	t.Helper()
	text := self.oid.String()
	folder := filepath.Join(self.dir, "lfs", "objects", text[0:2], text[2:4])
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, text), self.content, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Imports the repository.
func (self *evsTestLfsImport) run() (*EvsImportResult, error) {
	return self.publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: self.dir})
}

// The import ended with its object stored and its tip published.
func (self *evsTestLfsImport) checkWhole(t *testing.T, result *EvsImportResult, err error) {
	t.Helper()
	if err != nil || result.Tip != self.tip {
		t.Fatalf("the import %+v %v", result, err)
	}
	newest, err := NewEvsLfsStore(self.publisher.writer.repo).Newest(context.Background(), []EvsLfsOid{self.oid}, true)
	if err != nil || !newest[0].Present() {
		t.Fatalf("the import finished without its git-lfs object: %+v %v", newest, err)
	}
}

// An import whose network's gate is not known yet asks until it is, and then brings the objects too.
func TestEvsLocalImportWaitsForTheGateBeforeItsLfsObjects(t *testing.T) {
	importing := newEvsTestLfsImport(t, 4)
	importing.giveSourceObject(t)
	result, err := importing.run()
	importing.checkWhole(t, result, err)
}

// An import brings the objects its tip needs and says that the source holds others, as an older commit's, so that a person
// does not delete the only copy of them unawares.
func TestEvsLocalImportSaysWhatLfsObjectsStayInTheSource(t *testing.T) {
	for _, older := range []bool{false, true} {
		importing := newEvsTestLfsImport(t, 0)
		importing.giveSourceObject(t)
		if older {
			_, oid := evsTestLfsPointerOf([]byte("the large object as it was"))
			folder := filepath.Join(importing.dir, "lfs", "objects", oid.String()[0:2], oid.String()[2:4])
			if err := os.MkdirAll(folder, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(folder, oid.String()), []byte("the large object as it was"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		result, err := importing.run()
		importing.checkWhole(t, result, err)
		if result.LfsLeft != older {
			t.Errorf("an import whose source holds an older object (%t) says %t", older, result.LfsLeft)
		}
	}
}

// An import whose gate stays unknown ends at ImportGateWaitTimeout with nothing pushed, and the same command goes
// through once the device is online.
func TestEvsLocalImportStopsWhileTheGateIsUnknown(t *testing.T) {
	importing := newEvsTestLfsImport(t, -1)
	importing.giveSourceObject(t)
	if result, err := importing.run(); !errors.Is(err, ErrEvsFormat2GateUnknown) || 0 < len(result.PushIds) {
		t.Fatalf("an import whose gate stays unknown: %+v %v", result, err)
	}
	client := importing.publisher.writer.test.client
	if waited := client.settings.ImportGateWaitTimeout / client.settings.ReadRetryWait; importing.askedCount != int(waited)+1 {
		t.Fatalf("the gate was asked %d times", importing.askedCount)
	}
	// the same command once the device is online
	importing.knownFrom = 0
	result, err := importing.run()
	importing.checkWhole(t, result, err)
}

// An import whose git-lfs object neither store holds is refused before it pushes.
func TestEvsLocalImportRefusesAnLfsObjectNoStoreHolds(t *testing.T) {
	importing := newEvsTestLfsImport(t, 0)
	result, err := importing.run()
	if !errors.Is(err, ErrEvsLfsObjectsMissing) || !strings.Contains(err.Error(), importing.oid.String()) || strings.Contains(err.Error(), "big.bin") {
		t.Fatalf("an import whose object no store holds: %v", err)
	}
	if 0 < len(result.PushIds) {
		t.Fatalf("it pushed %d times", len(result.PushIds))
	}
	importing.giveSourceObject(t)
	result, err = importing.run()
	importing.checkWhole(t, result, err)
}

// Outside the gate no store takes the object, so the import is refused with its reason before anything is sent, and
// leaves no unfinished import: the source holds the only copy, and its owner may take the object out of it instead. The
// same command imports it whole once the network has the store.
func TestEvsLocalImportRefusesLfsObjectsOutsideTheGate(t *testing.T) {
	importing := newEvsTestLfsImport(t, 0)
	importing.giveSourceObject(t)
	importing.closeGate()
	result, err := importing.run()
	if !errors.Is(err, ErrEvsImportRefused) || !errors.Is(err, ErrEvsFormatUnsupported) ||
		!strings.Contains(err.Error(), "needs 1 git-lfs object(s)") || !strings.Contains(err.Error(), "keep the source") || strings.Contains(err.Error(), "big.bin") {
		t.Fatalf("an import whose object no store takes: %v", err)
	}
	if posted := len(importing.publisher.writer.server.postedStatements); 0 < len(result.PushIds) || posted != 0 {
		t.Fatalf("the refused import sent %d statements, %d pushes", posted, len(result.PushIds))
	}
	if result, err := importing.publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: importing.dir, Abandon: true}); !errors.Is(err, ErrEvsImportRefused) {
		t.Fatalf("the refused import stayed unfinished: %+v %v", result, err)
	}
	importing.setGate(func() (bool, bool) { return true, true })
	result, err = importing.run()
	importing.checkWhole(t, result, err)
}

// An import begun while the gate was unknown, and refused once it is known to be closed, stays resumable.
func TestEvsLocalImportResumedOutsideTheGateIsRefused(t *testing.T) {
	importing := newEvsTestLfsImport(t, -1)
	importing.giveSourceObject(t)
	if _, err := importing.run(); !errors.Is(err, ErrEvsFormat2GateUnknown) {
		t.Fatalf("an import whose gate stays unknown: %v", err)
	}
	importing.closeGate()
	if result, err := importing.run(); !errors.Is(err, ErrEvsFormatUnsupported) || 0 < len(result.PushIds) {
		t.Fatalf("the import resumed outside the gate: %+v %v", result, err)
	}
	if _, err := importing.publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: importing.dir, Abandon: true}); err != nil {
		t.Fatalf("abandon the import: %v", err)
	}
}

// The gate that opens while the import waits for it stores the object, as one open from the start does.
func TestEvsLocalImportTakesTheGateThatOpensDuringTheWait(t *testing.T) {
	importing := newEvsTestLfsImport(t, 0)
	importing.giveSourceObject(t)
	importing.setGate(func() (bool, bool) { return 3 <= importing.askedCount, 3 <= importing.askedCount })
	result, err := importing.run()
	importing.checkWhole(t, result, err)
	if importing.askedCount < 3 {
		t.Fatalf("the gate was asked %d times", importing.askedCount)
	}
}

// Without such objects an import needs no gate: outside it, and while it is unknown, it goes on at once. So does one
// into a locked repo, whose versioned objects its readers take, and a storage merge's, which carries them by itself.
func TestEvsLocalImportOutsideTheGateGoesOn(t *testing.T) {
	for name, gate := range map[string]func() (bool, bool){
		"closed":  func() (bool, bool) { return false, true },
		"unknown": func() (bool, bool) { return false, false },
	} {
		publisher, _ := newEvsTestImporter(t)
		tip := publisher.foreignCommit(map[string]string{"notes.md": "Plain text.\n"})
		client := publisher.writer.test.client
		started := client.clock.Now()
		func() {
			client.stateLock.Lock()
			defer client.stateLock.Unlock()
			client.format2Source = gate
		}()
		result, err := publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: publisher.sourceRepository(tip)})
		if err != nil || result.Tip != tip {
			t.Fatalf("%s: an import without git-lfs objects: %+v %v", name, result, err)
		}
		if waited := client.clock.Now().Sub(started); client.settings.ReadRetryWait <= waited {
			t.Fatalf("%s: an import without git-lfs objects waited %v", name, waited)
		}
	}

	merging := newEvsTestLfsImport(t, 0)
	merging.closeGate()
	result, err := merging.publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: merging.dir, StoreExport: true})
	if err != nil || result.Tip != merging.tip {
		t.Fatalf("a storage merge's import outside the gate: %+v %v", result, err)
	}

	locked := newEvsTestLfsImport(t, 0)
	locked.giveSourceObject(t)
	locked.closeGate()
	config := locked.publisher.writer.world.config
	func() {
		config.stateLock.Lock()
		defer config.stateLock.Unlock()
		repo := proto.Clone(config.repo).(*protocol.AclRepo)
		repo.Lock = protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED
		config.repo = repo
	}()
	result, err = locked.run()
	locked.checkWhole(t, result, err)
}
