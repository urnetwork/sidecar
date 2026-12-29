//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// Files compared with what is here and copied into a repo of their own (storage_back_files.go).

import (
	"bytes"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A picked repo, the one of its name that is here, and one that was made for what is missing, each on a store of its own.
type storageBackFilesTest struct {
	*storageMergeTest
	made    *evsTestWriter
	tree    *storageBackRepoTree
	against *storageBackAgainst
}

func newStorageBackFilesTest(t *testing.T) *storageBackFilesTest {
	t.Helper()
	test := &storageBackFilesTest{storageMergeTest: newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_GENERAL)}
	// the comparing asks the present repo what a person deleted for good there: its store answers, with nothing
	test.destination.world.nothingErased = true
	test.made, _ = storageClashTestWriter(t, storageMergeTestWorld(t, "made repo"))
	test.tree = &storageBackRepoTree{
		repo: test.source.repo, refs: []*storageBackRef{{name: EvsMainRefName, mode: protocol.EvsRefMode_EVS_REF_FILE}},
	}
	test.against = &storageBackAgainst{present: test.destination.repo}
	return test
}

// Brings what stands as state into the made repo, under names that every stand-in knows.
func (self *storageBackFilesTest) bring(state storageBackFileState, paths ...string) {
	self.t.Helper()
	self.made.server.know(paths...)
	self.against.made = self.made.repo
	if err := self.against.bring(self.t.Context(), self.tree, state, "export 20 Nov", self.args.Store, nil); err != nil {
		self.t.Fatal(err)
	}
}

// Requires path of the made repo to read content, "" for no such file.
func (self *storageBackFilesTest) requireMade(path string, content string) {
	self.t.Helper()
	read, _, err := self.made.read(self.t, path)
	if content == "" {
		if err == nil {
			self.t.Errorf("%s came in: %q", path, read)
		}
		return
	}
	if err != nil || string(read) != content {
		self.t.Errorf("%s reads %q, %v; wanted %q", path, read, err, content)
	}
}

// A picked repo that has an index opens, and so does one with a branch from before its key last rotated: each branch goes by
// its name, the git-lfs store too, and the index, which each storage builds anew, is no part of it.
func TestAPickedRepoWithAnIndexAndAnOlderBranchOpens(t *testing.T) {
	refs := newEvsTestExportRefs(t)
	refs.madeAgainBetweenTwoKeys()
	refs.unnamed(string(EvsIndexRefName))
	refs.unnamed(string(EvsLfsRefName))
	picked, err := storageBackRefs(t.Context(), refs.world.reader(t, evsTestId("the person's device")).client.Repo(refs.world.repoId))
	if err != nil {
		t.Fatalf("the picked repo doesn't open: %v", err)
	}
	names := []string{}
	for _, ref := range picked {
		names = append(names, string(ref.name))
	}
	if slices.Sort(names); !slices.Equal(names, []string{"again", "main", string(EvsLfsRefName)}) {
		t.Errorf("the picked repo has the refs %q", names)
	}
}

// A file that is gone here and one that changed come into the repo made for them, one that is the same doesn't, and the
// present repo takes no write. A run after a kill writes nothing again, and leaves what people changed or removed there.
func TestMissingFilesComeIntoARepoOfTheirOwn(t *testing.T) {
	test := newStorageBackFilesTest(t)
	test.write(test.source, "notes/same.txt", []byte("the same"))
	test.write(test.source, "notes/changed.txt", []byte("as it was"))
	test.write(test.source, "notes/gone.txt", []byte("deleted since"))
	test.write(test.destination, "notes/same.txt", []byte("the same"))
	test.write(test.destination, "notes/changed.txt", []byte("as it is"))
	posted := test.posted()

	count, err := test.against.count(t.Context(), test.tree)
	if err != nil || count.all != 3 || count.missing != 2 || count.erased != 0 || count.missingBytes != int64(len("as it was")+len("deleted since")) {
		t.Fatalf("the count: %+v, %v", count, err)
	}
	test.bring(storageBackFileMissing, "notes/changed.txt", "notes/gone.txt", "notes/same.txt")
	test.requireMade("notes/changed.txt", "as it was")
	test.requireMade("notes/gone.txt", "deleted since")
	test.requireMade("notes/same.txt", "")
	test.require("notes/changed.txt", []byte("as it is"))
	if test.posted() != posted {
		t.Errorf("the repo that is here took %d pushes", test.posted()-posted)
	}
	if count, err := test.against.count(t.Context(), test.tree); err != nil || count.missing != 0 {
		t.Errorf("after they came: %+v, %v", count, err)
	}
	made, _ := test.made.server.sentCounts()
	test.bring(storageBackFileMissing)
	if again, _ := test.made.server.sentCounts(); again != made {
		t.Errorf("a second run made %d pushes", again-made)
	}
	if _, err := test.made.write(t, "notes/gone.txt", nil); err != nil {
		t.Fatal(err)
	}
	test.bring(storageBackFileMissing)
	test.requireMade("notes/gone.txt", "")
}

// What a person has at a path of the made repo stays theirs, and the file goes beside it.
func TestAFileOfTheirsInTheMadeRepoStays(t *testing.T) {
	test := newStorageBackFilesTest(t)
	test.write(test.source, "notes/a.txt", []byte("from the export"))
	if _, err := test.made.write(t, "notes/a.txt", []byte("written since")); err != nil {
		t.Fatal(err)
	}
	test.bring(storageBackFileMissing, "notes/a (export 20 Nov).txt")
	test.requireMade("notes/a.txt", "written since")
	test.requireMade("notes/a (export 20 Nov).txt", "from the export")
}

// A repo that was erased here: everything of it is marked, nothing comes by the ordinary choice, and all of it by the
// person's own tick.
func TestAnErasedRepoComesByItsOwnTickAlone(t *testing.T) {
	test := newStorageBackFilesTest(t)
	test.write(test.source, "notes/a.txt", []byte("erased"))
	test.against = &storageBackAgainst{erased: true}
	count, err := test.against.count(t.Context(), test.tree)
	if err != nil || count.all != 1 || count.missing != 0 || count.erased != 1 {
		t.Fatalf("the count: %+v, %v", count, err)
	}
	test.bring(storageBackFileMissing, "notes/a.txt")
	test.requireMade("notes/a.txt", "")
	test.bring(storageBackFileErased)
	test.requireMade("notes/a.txt", "erased")
}

// The marks of the run that wrote a file come along: one that had read something from outside, and one whose content is
// kept from general use.
func TestTheMarksOfAFileComeAlong(t *testing.T) {
	test := newStorageBackFilesTest(t)
	for _, file := range []*EvsWriteArgs{
		{Path: "plain.txt"}, {Path: "tainted.txt", Tainted: true}, {Path: "limited.txt", LimitedUse: true},
	} {
		test.source.server.know(file.Path)
		content := []byte("content of " + file.Path)
		file.Content, file.Size = bytes.NewReader(content), int64(len(content))
		if _, err := test.source.repo.Write(t.Context(), file); err != nil {
			t.Fatal(err)
		}
	}
	test.bring(storageBackFileMissing, "plain.txt", "tainted.txt", "limited.txt")
	for path, want := range map[string]storageBackMarks{"plain.txt": {}, "tainted.txt": {tainted: true}, "limited.txt": {limitedUse: true}} {
		info, err := test.made.repo.ReadHead(t.Context(), &EvsReadArgs{Path: path, Provenance: true, Fresh: true}, &bytes.Buffer{})
		if err != nil {
			t.Fatal(err)
		}
		if got := storageBackMarksOf(info.Provenance); got != want {
			t.Errorf("%s came with %+v, wanted %+v", path, got, want)
		}
	}
	if !storageBackMarksOf(nil).tainted {
		t.Error("a file nobody can say the origin of passes for one from here")
	}
}
