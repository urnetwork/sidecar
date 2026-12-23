//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// An import's git-lfs objects while the device does not know its network's format2 gate, as when its network has just
// come back: the import waits for the gate and uploads them, or ends with the reason and no push, and never finishes
// without them.

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	email := publisher.email
	publisher.email = "someone@example.invalid"
	tip := publisher.commit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "big.bin": pointer})
	publisher.email = email
	self := &evsTestLfsImport{publisher: publisher, dir: publisher.sourceRepository(tip), content: content, oid: oid, tip: tip, knownFrom: knownFrom}
	client := writer.test.client
	client.stateLock.Lock()
	defer client.stateLock.Unlock()
	client.format2Source = func() (bool, bool) {
		self.askedCount += 1
		known := 0 <= self.knownFrom && self.knownFrom <= self.askedCount
		return known, known
	}
	return self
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

func TestEvsLocalImportWaitsForTheGateBeforeItsLfsObjects(t *testing.T) {
	importing := newEvsTestLfsImport(t, 4)
	importing.giveSourceObject(t)
	result, err := importing.run()
	importing.checkWhole(t, result, err)
}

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
