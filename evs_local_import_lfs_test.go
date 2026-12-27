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

// A foreign repository whose one commit needs one git-lfs object, and an importer.
type evsTestLfsImport struct {
	publisher *evsTestPublisher
	dir       string
	content   []byte
	oid       EvsLfsOid
	tip       EvsGitOid
}

// That repository and importer.
func newEvsTestLfsImport(t *testing.T) *evsTestLfsImport {
	t.Helper()
	publisher, _ := newEvsTestImporter(t)
	writer := publisher.writer
	writer.world.otherRef(EvsLfsRefName).mode = protocol.EvsRefMode_EVS_REF_FILE
	content := []byte("a large object")
	pointer, oid := evsTestLfsPointerOf(content)
	writer.server.know(EvsLfsPath(oid))
	tip := publisher.foreignCommit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "big.bin": pointer})
	return &evsTestLfsImport{publisher: publisher, dir: publisher.sourceRepository(tip), content: content, oid: oid, tip: tip}
}

// A commit by someone whose own repository this is.
func (self *evsTestPublisher) foreignCommit(files map[string]string) EvsGitOid {
	email := self.email
	self.email = "someone@example.invalid"
	defer func() { self.email = email }()
	return self.commit(files)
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

// An import brings the objects its tip needs and says that the source holds others, as an older commit's, so that a person
// does not delete the only copy of them unawares.
func TestEvsLocalImportSaysWhatLfsObjectsStayInTheSource(t *testing.T) {
	for _, older := range []bool{false, true} {
		importing := newEvsTestLfsImport(t)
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

// An import whose git-lfs object neither store holds is refused before it pushes.
func TestEvsLocalImportRefusesAnLfsObjectNoStoreHolds(t *testing.T) {
	importing := newEvsTestLfsImport(t)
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

// A storage merge's import leaves the git-lfs objects to the merge, which carries them by itself, and one into a locked
// repo stores them, which its readers take as versioned.
func TestEvsLocalImportOfAMergeAndIntoALockedRepo(t *testing.T) {
	merging := newEvsTestLfsImport(t)
	result, err := merging.publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: merging.dir, StoreExport: true})
	if err != nil || result.Tip != merging.tip {
		t.Fatalf("a storage merge's import: %+v %v", result, err)
	}

	locked := newEvsTestLfsImport(t)
	locked.giveSourceObject(t)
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
