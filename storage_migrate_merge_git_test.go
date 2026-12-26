//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// A git repo's merge (storage-migrate-clash; §11.12's merge table's git row, DESIGN-UI ST8 and D-UI-6; FS-133) on a
// desktop leg: the source's branch exported with its oids and imported through the destination's mount. A branch the
// destination lacks comes over under its name; one it holds at the same tip, or whose history holds the source's,
// moves nothing; one with other history comes over beside it as <branch>-<device>, the destination's own untouched,
// or stops a same-id replay as a conflict; with no scratch directory, git or mount the merge refuses before it writes.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The source's published branch, and a merge's args into a destination that imports through its mount.
func storageMergeGitTest(t *testing.T) (*evsTestPublisher, *evsTestPublisher, *StorageMergeArgs) {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no system git")
	}
	source := newEvsTestPublisher(t)
	destination, _ := newEvsTestImporter(t)
	// the stand-in names each change's path by the ones a test registers
	destination.writer.server.know("lib.c")
	args := &StorageMergeArgs{
		MigrationId: evsTestId("git merge migration"), Source: source.writer.repo, Destination: destination.writer.repo,
		SourceLabel: "sam phone", Store: newEvsTestStore(t), ScratchDir: t.TempDir(), GitPath: gitPath, KeepBoth: true,
		Settings: DefaultStorageMergeSettings(),
	}
	return source, destination, args
}

// The tip of the destination's branch of name, as a fresh reader exports it.
func storageMergeGitTestTip(t *testing.T, publisher *evsTestPublisher, name string) EvsGitOid {
	t.Helper()
	_, exported := publisher.export(name)
	for _, ref := range exported.Refs {
		if ref.GitRef == EvsGitRefOfName([]byte(name)) {
			return ref.Tip
		}
	}
	t.Fatalf("no %s exported", name)
	return EvsGitOid{}
}

// A branch the destination lacks comes over under its own name with its oids, and a rerun moves nothing.
func TestStorageMigrateMergeGitBringsABranchTheDestinationLacks(t *testing.T) {
	source, destination, args := storageMergeGitTest(t)
	first := source.commit(map[string]string{"lib.c": "the source's first\n"})
	tip := source.commit(map[string]string{"lib.c": "the source's second\n"}, first)
	if _, err := source.publish("main", &tip); err != nil {
		t.Fatal(err)
	}
	result := &StorageMergeResult{}
	if err := storageMergeGit(t.Context(), args, EvsMainRefName, result); err != nil {
		t.Fatal(err)
	}
	if result.Refs != 1 {
		t.Fatalf("the merge: %+v", result)
	}
	if got := storageMergeGitTestTip(t, destination, "main"); got != tip {
		t.Fatalf("the destination's main at %s, the source's at %s", got, tip)
	}
	again := &StorageMergeResult{}
	if err := storageMergeGit(t.Context(), args, EvsMainRefName, again); err != nil || again.Refs != 0 {
		t.Fatalf("a rerun: %+v, %v", again, err)
	}
}

// A branch whose tip needs a git-lfs object comes over with it, though the store lists the branch first, and so does one
// whose object the source lost: that is nothing the merge could lose. Outside the format2 gate the destination has no
// store for the object, and the merge ends there, before the branch. The source's search index stays behind.
func TestStorageMigrateMergeGitBringsItsLfsObjects(t *testing.T) {
	for _, row := range []struct {
		name               string
		held, admitted, on bool
	}{{name: "held", held: true, admitted: true, on: true}, {name: "lost", held: false, admitted: true, on: true}, {name: "outside the gate", held: true, admitted: false, on: false}} {
		func() {
			defer nameTestCase(t, row.name)()
			source, destination, args := storageMergeGitTest(t)
			content := []byte("a large object")
			oid := EvsLfsOid(sha256.Sum256(content))
			pointer := fmt.Sprintf("version %s\noid sha256:%s\nsize %d\n", evsLfsPointerVersions[0], oid, len(content))
			gate := func(publisher *evsTestPublisher, admitted bool) {
				client := publisher.writer.test.client
				client.stateLock.Lock()
				defer client.stateLock.Unlock()
				client.format2Source = func() (bool, bool) { return admitted, true }
			}
			for _, publisher := range []*evsTestPublisher{source, destination} {
				for _, path := range []string{EvsLfsPath(oid), "big.bin", ".gitattributes"} {
					publisher.writer.server.know(path)
				}
				publisher.writer.server.format2 = true
				publisher.writer.test.client.EnableFormat2Reader()
				objects := publisher.writer.world.otherRef(EvsLfsRefName)
				objects.mode = protocol.EvsRefMode_EVS_REF_FILE
				evsPrefixTestSealName(t, objects, string(EvsLfsRefName))
				gate(publisher, true)
			}
			index := source.writer.world.otherRef(EvsIndexRefName)
			index.mode = protocol.EvsRefMode_EVS_REF_FILE
			evsPrefixTestSealName(t, index, string(EvsIndexRefName))
			storageMergeIndexTestPush(index)
			if row.held {
				if _, err := NewEvsLfsStore(source.writer.repo).Put(t.Context(), oid, int64(len(content)), bytes.NewReader(content)); err != nil {
					t.Fatal(err)
				}
			}
			tip := source.commit(map[string]string{".gitattributes": "*.bin filter=lfs\n", "big.bin": pointer})
			if _, err := source.publish("main", &tip); err != nil {
				t.Fatal(err)
			}
			listing, err := source.writer.repo.ListRefs(t.Context(), nil)
			if err != nil || len(listing.Refs) == 0 || listing.Refs[0].GetRefMode() != protocol.EvsRefMode_EVS_REF_GIT || (len(listing.Refs) == 3) != row.held {
				t.Fatalf("the source lists %+v, %v", listing, err)
			}
			gate(destination, row.admitted)
			result, err := storageMergeGeneral(t.Context(), args)
			if !row.on {
				posted := len(destination.writer.server.postedStatements)
				if !errors.Is(err, ErrStorageMergeRefused) || !errors.Is(err, ErrEvsFormatUnsupported) || posted != 0 {
					t.Fatalf("the merge: %+v, %v, with %d pushes", result, err, posted)
				}
				return
			}
			if err != nil || result.Refs != 1 || (result.Written == 1) != row.held {
				t.Fatalf("the merge: %+v, %v", result, err)
			}
			if got := storageMergeGitTestTip(t, destination, "main"); got != tip {
				t.Fatalf("the destination's main at %s, the source's at %s", got, tip)
			}
			out := &bytes.Buffer{}
			if _, err := NewEvsLfsStore(destination.writer.repo).Get(t.Context(), oid, out); row.held && (err != nil || !bytes.Equal(out.Bytes(), content)) {
				t.Fatalf("the destination gives %d bytes: %v", out.Len(), err)
			}
			if again, err := storageMergeGeneral(t.Context(), args); err != nil || again.Written != 0 || again.Beside != 0 || again.Refs != 0 {
				t.Fatalf("a rerun: %+v, %v", again, err)
			}
		}()
	}
}

// Writes one file every reader takes on ur/index, under directories that list it: a merge that walks the ref finds it.
func storageMergeIndexTestPush(index *evsTestWorld) {
	root := indexRootPrefix + "1"
	index.push(&evsTestChange{path: "", children: []string{root}}, &evsTestChange{path: root, children: []string{"settings"}},
		&evsTestChange{path: root + "/settings", content: []byte("the source's own index")})
}

// A same-id replay carries the git-lfs objects the source stored past the fork and the window it set there. Where both
// stores set one, the destination's stays, with no copy beside it, which nothing would read.
func TestStorageMigrateReplayCarriesTheGitLfsStore(t *testing.T) {
	for _, row := range []struct {
		name          string
		moved, window uint32
	}{{name: "the source alone set a window", moved: 0, window: 30}, {name: "both set one", moved: 45, window: 45}} {
		func() {
			defer nameTestCase(t, row.name)()
			test := newStorageSameIdTest(t, map[string]string{"a.txt": "at the fork"})
			content := []byte("a large object")
			oid := EvsLfsOid(sha256.Sum256(content))
			setWindow := func(writer *evsTestWriter, days uint32) {
				if _, err := NewEvsLfsStore(writer.repo).SetWindow(t.Context(), days); err != nil {
					t.Fatal(err)
				}
			}
			forks := []*StorageMigrateFork{}
			for _, writer := range []*evsTestWriter{test.source, test.destination} {
				client := writer.test.client
				client.EnableFormat2Reader()
				client.stateLock.Lock()
				client.format2Source = func() (bool, bool) { return true, true }
				client.stateLock.Unlock()
				writer.server.format2 = true
				for _, path := range []string{EvsLfsPath(oid), EvsLfsSettingsPath, "settings (Pixel)"} {
					writer.server.know(path)
				}
				objects := writer.world.otherRef(EvsLfsRefName)
				objects.mode = protocol.EvsRefMode_EVS_REF_FILE
				evsPrefixTestSealName(t, objects, string(EvsLfsRefName))
				setWindow(writer, 14)
				if writer == test.destination {
					version, _ := objects.head()
					mainVersion, _ := writer.world.head()
					forks = append(forks, &StorageMigrateFork{RefId: objects.refId, Version: version},
						&StorageMigrateFork{RefId: writer.world.refId, Version: mainVersion})
				}
			}
			index := test.source.world.otherRef(EvsIndexRefName)
			index.mode = protocol.EvsRefMode_EVS_REF_FILE
			evsPrefixTestSealName(t, index, string(EvsIndexRefName))
			storageMergeIndexTestPush(index)
			setWindow(test.source, 30)
			if _, err := NewEvsLfsStore(test.source.repo).Put(t.Context(), oid, int64(len(content)), bytes.NewReader(content)); err != nil {
				t.Fatal(err)
			}
			if row.moved != 0 {
				setWindow(test.destination, row.moved)
			}
			args := &StorageMergeArgs{
				Source: test.source.repo, Destination: test.destination.repo, Store: test.records, SourceLabel: "Pixel", KeepBoth: true, Forks: forks,
			}
			if result, err := storageMigrateReplay(t.Context(), args); err != nil || result.Beside != 0 {
				t.Fatalf("the replay: %+v, %v", result, err)
			}
			listing, err := test.destination.repo.ListRefs(t.Context(), nil)
			if err != nil || slices.ContainsFunc(listing.Refs, func(head *protocol.EvsHeadSummary) bool { return bytes.Equal(head.GetRefId(), index.refId.Bytes()) }) {
				t.Fatalf("with the source's own index the destination lists %+v, %v", listing, err)
			}
			out := &bytes.Buffer{}
			if _, err := NewEvsLfsStore(test.destination.repo).Get(t.Context(), oid, out); err != nil || !bytes.Equal(out.Bytes(), content) {
				t.Fatalf("the destination gives %d bytes: %v", out.Len(), err)
			}
			settings := &bytes.Buffer{}
			_, err = test.destination.repo.ReadHead(t.Context(), &EvsReadArgs{RefName: EvsLfsRefName, Path: EvsLfsSettingsPath, Fresh: true}, settings)
			if err != nil || !bytes.Equal(settings.Bytes(), EncodeEvsLfsSettings(row.window)) {
				t.Fatalf("the destination's settings: %q, %v", settings, err)
			}
			if again, err := storageMigrateReplay(t.Context(), args); err != nil || again.Written != 0 || again.Beside != 0 {
				t.Fatalf("a rerun: %+v, %v", again, err)
			}
		}()
	}
}

// A same-named branch with other history comes over beside the destination's as main-sam-phone, the destination's
// own untouched; a same-id replay meeting it stops as a conflict.
func TestStorageMigrateMergeGitSuffixesABranchWithOtherHistory(t *testing.T) {
	source, destination, args := storageMergeGitTest(t)
	tip := source.commit(map[string]string{"lib.c": "the source's\n"})
	if _, err := source.publish("main", &tip); err != nil {
		t.Fatal(err)
	}
	own := destination.commit(map[string]string{"lib.c": "the destination's own\n"})
	if _, err := destination.publish("main", &own); err != nil {
		t.Fatal(err)
	}
	args.KeepBoth = false
	if err := storageMergeGit(t.Context(), args, EvsMainRefName, &StorageMergeResult{}); !errors.Is(err, ErrStorageMergeConflict) {
		t.Fatalf("a replay meeting other history: %v", err)
	}
	args.KeepBoth = true
	result := &StorageMergeResult{}
	if err := storageMergeGit(t.Context(), args, EvsMainRefName, result); err != nil {
		t.Fatal(err)
	}
	if result.Refs != 1 {
		t.Fatalf("the merge: %+v", result)
	}
	if got := storageMergeGitTestTip(t, destination, "main-sam-phone"); got != tip {
		t.Fatalf("main-sam-phone at %s, the source's main at %s", got, tip)
	}
	if got := storageMergeGitTestTip(t, destination, "main"); got != own {
		t.Fatalf("the destination's main moved to %s", got)
	}
	again := &StorageMergeResult{}
	if err := storageMergeGit(t.Context(), args, EvsMainRefName, again); err != nil || again.Refs != 0 {
		t.Fatalf("a rerun: %+v, %v", again, err)
	}
}

// A destination whose branch holds the source's history already moves nothing, even for a same-id replay.
func TestStorageMigrateMergeGitTakesNothingTheDestinationHolds(t *testing.T) {
	source, destination, args := storageMergeGitTest(t)
	tip := source.commit(map[string]string{"lib.c": "the shared start\n"})
	if _, err := source.publish("main", &tip); err != nil {
		t.Fatal(err)
	}
	// the destination holds the same commit, made alike, and one past it
	held := destination.commit(map[string]string{"lib.c": "the shared start\n"})
	if held != tip {
		t.Fatalf("the two histories made different commits: %s, %s", held, tip)
	}
	later := destination.commit(map[string]string{"lib.c": "the destination's later\n"}, held)
	if _, err := destination.publish("main", &later); err != nil {
		t.Fatal(err)
	}
	args.KeepBoth = false
	result := &StorageMergeResult{}
	if err := storageMergeGit(t.Context(), args, EvsMainRefName, result); err != nil || result.Refs != 0 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	if got := storageMergeGitTestTip(t, destination, "main"); got != later {
		t.Fatalf("the destination's main moved to %s", got)
	}
}

// A git merge's seams, each checked before anything is written.
func TestStorageMigrateMergeGitRefusesWithNoSeam(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no system git")
	}
	plain := newEvsTestPublisher(t)
	importer, _ := newEvsTestImporter(t)
	for name, args := range map[string]*StorageMergeArgs{
		"no scratch directory": {Destination: importer.writer.repo, GitPath: gitPath},
		"a relative git":       {Destination: importer.writer.repo, ScratchDir: t.TempDir(), GitPath: "git"},
		"no mount":             {Destination: plain.writer.repo, ScratchDir: t.TempDir(), GitPath: gitPath},
	} {
		if err := storageMergeGitCheck(args); !errors.Is(err, ErrStorageMergeRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := storageMergeGitCheck(&StorageMergeArgs{Destination: importer.writer.repo, ScratchDir: t.TempDir(), GitPath: gitPath}); err != nil {
		t.Fatalf("every seam: %v", err)
	}
}

// A branch's name beside another: the source's name, each byte a refname refuses a hyphen.
func TestStorageMigrateMergeGitBesideName(t *testing.T) {
	for label, want := range map[string]string{
		"sam phone":       "main-sam-phone",
		"Pixel":           "main-Pixel",
		"export 20 Nov":   "main-export-20-Nov",
		"..lock~^:?*[\\ ": "main-lock",
		"":                "main-moved",
	} {
		if got := string(StorageMergeGitBesideName(EvsMainRefName, label)); got != want {
			t.Errorf("%q: %q, wanted %q", label, got, want)
		}
	}
}
