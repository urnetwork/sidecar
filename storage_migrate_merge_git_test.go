//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// A git repo's merge (storage-migrate-clash; §11.12's merge table's git row, DESIGN-UI ST8 and D-UI-6; FS-133) on a
// desktop leg: the source's branch exported with its oids and imported through the destination's mount. A branch the
// destination lacks comes over under its name; one it holds at the same tip, or whose history holds the source's,
// moves nothing; one with other history comes over beside it as <branch>-<device>, the destination's own untouched,
// or stops a same-id replay as a conflict; with no scratch directory, git or mount the merge refuses before it writes.

package sidecar

import (
	"errors"
	"os/exec"
	"testing"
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
