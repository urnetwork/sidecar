//go:build !js && !ios_extension && !sidecar_http

// A repository's bundle: stock git clones it with the oids that Export writes, over a spool of several sealed chunks;
// an erased blob is in it as its stub; and none of it stands in the clear on the disk while it is made.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The bundle of refNames as a file, what it says it holds, and the reader that made it.
func evsTestBundle(t *testing.T, repo *EvsRepo, refNames ...[]byte) (string, *EvsExportBundleResult) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "repository.bundle")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	result, err := repo.ExportBundle(context.Background(), &EvsExportBundleArgs{RefNames: refNames}, file)
	if err != nil {
		t.Fatal(err)
	}
	return path, result
}

func TestEvsExportBundleIsClonedByGit(t *testing.T) {
	world := newEvsTestWorld(t)
	large := make([]byte, 3*blobChunkByteCount)
	rand.NewChaCha8(sha256.Sum256([]byte("bundle"))).Read(large)
	changed := bytes.Clone(large)
	copy(changed[blobChunkByteCount:], "a line that changed")
	first := world.pushGit(nil, &evsTestGitCommit{files: map[string][]byte{"README": []byte("hello\n"), "src/large.bin": large}})
	tip := world.pushGit(&first,
		&evsTestGitCommit{files: map[string][]byte{"src/large.bin": changed}},
		&evsTestGitCommit{files: map[string][]byte{"README": nil, "docs/a.md": []byte("# a\n")}},
	)
	repo := world.reader(t, evsTestId("bundler")).client.Repo(world.repoId)
	standing, err := repo.standingRefs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	refNames := standing.names()
	if standing.UnreadCount != 0 || standing.OwnedCount != 0 || standing.Lfs != nil || len(refNames) != 1 || !bytes.Equal(refNames[0], EvsMainRefName) {
		t.Fatalf("refs %q: %+v", refNames, standing)
	}
	path, result := evsTestBundle(t, repo, refNames...)
	if len(result.Refs) != 1 || result.Refs[0].Tip != tip || result.ObjectCount == 0 {
		t.Fatalf("bundled %+v", result)
	}
	dir := t.TempDir()
	// git verifies a bundle only inside a repository, and an empty one has nothing that the bundle could lack
	evsTestGit(t, dir, "init", "--quiet", "empty")
	evsTestGit(t, filepath.Join(dir, "empty"), "bundle", "verify", path)
	evsTestGit(t, dir, "clone", path, "clone")
	clone := filepath.Join(dir, "clone")
	evsTestGit(t, clone, "fsck", "--strict", "--no-dangling")
	if head := strings.TrimSpace(evsTestGit(t, clone, "rev-parse", "HEAD")); head != hex.EncodeToString(tip[:]) {
		t.Errorf("cloned at %s", head)
	}
	if content, err := os.ReadFile(filepath.Join(clone, "src", "large.bin")); err != nil || !bytes.Equal(content, changed) {
		t.Errorf("the large file is another: %v", err)
	}
	if old := evsTestGit(t, clone, "show", hex.EncodeToString(first[:])+":src/large.bin"); old != string(large) {
		t.Error("the large file's first version is another")
	}
}

// A bundle that an import overtook begins again, and holds what one that met no import does.
func TestEvsExportBundleBeginsAgainAfterAnImport(t *testing.T) {
	evsTestExportOverAnImport(t, func(repo *EvsRepo) ([]*EvsExportedRef, map[string]string, error) {
		result, err := repo.ExportBundle(t.Context(), &EvsExportBundleArgs{RefNames: [][]byte{EvsMainRefName}}, io.Discard)
		if err != nil {
			return nil, nil, err
		}
		return result.Refs, map[string]string{"objects": strconv.Itoa(result.ObjectCount)}, nil
	})
}

func TestEvsExportBundleHasAnErasedBlobAsItsStub(t *testing.T) {
	world := newEvsTestWorld(t)
	const secret = "the line that was erased for good\n"
	email := evsTestId("world client").String() + evsCommitterDomain
	history := &evsTestGitHistory{t: t, store: newEvsTestGitStore(), email: email}
	readme := history.blob("hello\n")
	first, sealedFirst := history.commit(history.tree(map[string]EvsGitOid{"README": readme}, nil), email)
	world.pushGitUpdate(&evsTestGitUpdate{
		refName: EvsMainRefName, newTip: &first, commits: []*protocol.EvsSealedCommit{sealedFirst},
		changes: []*evsTestChange{{path: "README", content: []byte("hello\n")}},
	})
	slotId := NewEvsSlotId()
	second, sealedSecond := history.commit(history.tree(map[string]EvsGitOid{"README": readme, "secret.txt": history.blob(secret)}, nil), email, first)
	world.pushGitUpdate(&evsTestGitUpdate{
		oldTip: &first, newTip: &second, commits: []*protocol.EvsSealedCommit{sealedSecond},
		changes: []*evsTestChange{{path: "secret.txt", content: []byte(secret), slotId: &slotId}},
	})
	evsTestEraseJudged(t, EvsErasedKey{SlotId: slotId})
	world.eraseSlotKey(t, slotId)
	path, _ := evsTestBundle(t, world.reader(t, evsTestId("bundler")).client.Repo(world.repoId), EvsMainRefName)
	dir := t.TempDir()
	evsTestGit(t, dir, "clone", path, "clone")
	clone := filepath.Join(dir, "clone")
	if content, err := os.ReadFile(filepath.Join(clone, "secret.txt")); err != nil || !strings.HasPrefix(string(content), "ur-erased ") {
		t.Errorf("the erased file reads %q: %v", content, err)
	}
	if all := evsTestGit(t, clone, "log", "-p", "--all"); strings.Contains(all, strings.TrimSpace(secret)) {
		t.Error("the erased line is in the history")
	}
}

// What stands, as a copy of the person's data takes it: a branch made again between two rotations of the repo's key by its
// name, and one the store holds no name of counted as not read.
func TestEvsStandingRefsNameABranchMadeAgainBetweenTwoKeys(t *testing.T) {
	refs := newEvsTestExportRefs(t)
	refs.madeAgainBetweenTwoKeys()
	refs.unnamed("nameless")
	standing, err := refs.world.reader(t, evsTestId("standing")).client.Repo(refs.world.repoId).standingRefs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if names := standing.names(); len(names) != 2 || !bytes.Equal(names[0], EvsMainRefName) || string(names[1]) != "again" || standing.UnreadCount != 1 {
		t.Errorf("%q stand, and %d unread", names, standing.UnreadCount)
	}
}

// The spool on a disk holds no line of the repository while an object is read back from it, and nothing once closed.
func TestEvsGitScratchFilesAreSealedAndGo(t *testing.T) {
	root := t.TempDir()
	backend, err := NewSidecarOsBackend(root)
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	files, err := newEvsGitScratchFiles(storeOf(t, instance, testNetworkId, evsComponentName))
	if err != nil {
		t.Fatal(err)
	}
	writer := &evsGitObjectWriter{files: files}
	random := rand.New(rand.NewChaCha8(sha256.Sum256([]byte("scratch"))))
	contents, oids := [][]byte{}, []EvsGitOid{}
	for count := range 40 {
		content := make([]byte, random.IntN(2*blobChunkByteCount))
		for i := range content {
			content[i] = byte(random.Uint32())
		}
		copy(content, "plain words of the person")
		oid, err := writer.write(evsGitBlobKind, content)
		if err != nil {
			t.Fatal(err)
		}
		contents, oids = append(contents, content), append(oids, oid)
		// one that stands already is cut off again, over a chunk's edge too
		byteCount := files.byteCount
		if again, err := writer.write(evsGitBlobKind, contents[random.IntN(count+1)]); err != nil || !files.has(again) || files.byteCount != byteCount {
			t.Fatalf("an object written twice: %d bytes where %d stood: %v", files.byteCount, byteCount, err)
		}
	}
	for i, oid := range oids {
		read := &bytes.Buffer{}
		if _, err := writer.CopyBlob(context.Background(), oid, read); err != nil || !bytes.Equal(read.Bytes(), contents[i]) {
			t.Fatalf("object %d reads another: %v", i, err)
		}
	}
	chunks := func() (count int) {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if bytes.Contains(content, []byte("plain words of the person")) {
				t.Errorf("%s holds the clear", path)
			}
			if blobChunkByteCount <= len(content) {
				count += 1
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return count
	}
	if chunks() == 0 {
		t.Error("the spool never reached the disk")
	}
	if err := files.close(); err != nil {
		t.Fatal(err)
	}
	if left := chunks(); left != 0 {
		t.Errorf("%d chunks left", left)
	}
}
