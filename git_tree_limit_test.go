//go:build !ios_extension && !sidecar_http && !js

// What a walk of git's objects takes (DESIGN-COMPUTE §13.7's file count; evs_git_tree_limit.go): each walk of a tree by
// its paths refuses one past the settings' depth, files, folders, path bytes, or bytes held open or read, and reads
// every tree within them; each walk by oid keeps an object waiting once; and no function reads a tree beside these.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

// The objects a test wrote, by oid.
type gitTestTreeSource map[EvsGitOid][]byte

func (self gitTestTreeSource) ReadGitObject(ctx context.Context, oid EvsGitOid) (string, []byte, error) {
	content, found := self[oid]
	if !found {
		return "", nil, ErrEvsGitObjectMissing
	}
	return evsGitTreeKind, content, nil
}

func (self gitTestTreeSource) WriteGitObject(kind string, content []byte) (EvsGitOid, error) {
	oid := evsGitObjectOid(kind, content)
	self[oid] = content
	return oid, nil
}

// A tree of levelCount folders inside one another, each holding the next under every one of names, the last leaf.
func gitTestNestedTree(t *testing.T, write func(kind string, content []byte) (EvsGitOid, error), levelCount int, leaf EvsGitOid, names ...string) EvsGitOid {
	t.Helper()
	oid := leaf
	for range levelCount {
		tree := &bytes.Buffer{}
		for _, name := range names {
			fmt.Fprintf(tree, "40000 %s\x00", name)
			tree.Write(oid[:])
		}
		var err error
		if oid, err = write(evsGitTreeKind, tree.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	return oid
}

// A tree of one file.
func gitTestLeafTree(t *testing.T, write func(kind string, content []byte) (EvsGitOid, error), blob EvsGitOid) EvsGitOid {
	t.Helper()
	oid, err := write(evsGitTreeKind, append([]byte("100644 file\x00"), blob[:]...))
	if err != nil {
		t.Fatal(err)
	}
	return oid
}

// A worktree's walks: the files of a checkout, the files of a push that tell a host what to run, and the change a
// thread's commits make.
func TestGitWorktreeTreeLimits(t *testing.T) {
	ctx := context.Background()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFileSystem() })
	open := func(fileCount int, folderCount int) *GitRepository {
		settings := DefaultGitSettings()
		if 0 < fileCount {
			settings.FileCount = fileCount
		}
		if 0 < folderCount {
			settings.TreeFolderCount = folderCount
		}
		repository := &GitRepository{fileSystem: fileSystem, settings: settings, state: &gitRepositoryState{Version: gitRepositoryStateVersion}}
		repository.wire(&GitWorktreeHabits{})
		return repository
	}
	objects := open(0, 0).objects
	blob, err := objects.WriteGitObject(evsGitBlobKind, []byte("one\n"))
	if err != nil {
		t.Fatal(err)
	}
	leaf := gitTestLeafTree(t, objects.WriteGitObject, blob)
	for _, test := range []struct {
		name string
		tree EvsGitOid
		// The most files and folders of a tree, 0 for the defaults.
		fileCount   int
		folderCount int
		// The files the tree holds, negative for a tree that is refused.
		want int
	}{
		{name: "64 files", tree: gitTestNestedTree(t, objects.WriteGitObject, 6, leaf, "a", "b"), fileCount: 64, folderCount: 127, want: 64},
		{name: "128 files of 64 allowed", tree: gitTestNestedTree(t, objects.WriteGitObject, 7, leaf, "a", "b"), fileCount: 64, folderCount: 0, want: -1},
		{name: "64 files in one folder more than allowed", tree: gitTestNestedTree(t, objects.WriteGitObject, 6, leaf, "a", "b"), fileCount: 64, folderCount: 126, want: -1},
		{name: "folders with no file", tree: gitTestNestedTree(t, objects.WriteGitObject, 14, EvsGitEmptyTreeOid, "a", "b"), fileCount: 0, folderCount: 1000, want: -1},
		{name: "2,048 folders inside one another", tree: gitTestNestedTree(t, objects.WriteGitObject, 2048, leaf, "d"), fileCount: 0, folderCount: 0, want: 1},
		{name: "2,049 folders inside one another", tree: gitTestNestedTree(t, objects.WriteGitObject, 2049, leaf, "d"), fileCount: 0, folderCount: 0, want: -1},
		{name: "long names inside one another", tree: gitTestNestedTree(t, objects.WriteGitObject, 16, leaf, strings.Repeat("n", 1<<20)), fileCount: 0, folderCount: 0, want: -1},
	} {
		repository := open(test.fileCount, test.folderCount)
		judge := func(walk string, count int, err error) {
			t.Helper()
			if test.want < 0 && !errors.Is(err, ErrGitFileTooLarge) || 0 <= test.want && (err != nil || count != test.want) {
				t.Errorf("%s: %s: %d files, %v", test.name, walk, count, err)
			}
		}
		files, err := repository.worktree.treeFiles(ctx, test.tree)
		judge("a checkout's files", len(files), err)

		commit, err := objects.WriteGitObject(evsGitCommitKind, fmt.Appendf(nil, "tree %s\nauthor a <a@people.example> 1 +0000\ncommitter a <a@people.example> 1 +0000\n\none\n", test.tree))
		if err != nil {
			t.Fatal(err)
		}
		maker := &gitHostPushMaker{repository: repository, settings: DefaultGitHostSettings()}
		if _, err := maker.runs(ctx, nil, commit); (err != nil) != (test.want < 0) || err != nil && !errors.Is(err, ErrGitFileTooLarge) {
			t.Errorf("%s: a push's files to run: %v", test.name, err)
		}
	}

	scan := &threadScan{ctx: ctx, scan: DefaultThreadScanSettings(), objects: objects}
	if id, err := scan.treePatchId(nil, gitTestNestedTree(t, objects.WriteGitObject, 2048, leaf, "d")); err != nil || len(id) == 0 {
		t.Errorf("the patch id of a tree within the depth: %x, %v", id, err)
	}
	if _, err := scan.treePatchId(nil, gitTestNestedTree(t, objects.WriteGitObject, 2049, leaf, "d")); err == nil {
		t.Error("the patch id of a tree past the depth was made")
	}
}

// The pack of a push to an outside host names each tree once, whatever number of paths lead to it, and refuses one
// past the depth.
func TestGitHostPackTreeLimits(t *testing.T) {
	ctx := context.Background()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFileSystem() })
	repository := &GitRepository{fileSystem: fileSystem, settings: DefaultGitSettings(), state: &gitRepositoryState{Version: gitRepositoryStateVersion}}
	repository.wire(&GitWorktreeHabits{})
	objects := repository.objects
	blob, err := objects.WriteGitObject(evsGitBlobKind, []byte("one\n"))
	if err != nil {
		t.Fatal(err)
	}
	leaf := gitTestLeafTree(t, objects.WriteGitObject, blob)
	for _, test := range []struct {
		name  string
		tree  EvsGitOid
		count int
	}{
		{name: "many paths to one file", tree: gitTestNestedTree(t, objects.WriteGitObject, 40, leaf, "a", "b"), count: 43},
		{name: "2,048 folders inside one another", tree: gitTestNestedTree(t, objects.WriteGitObject, 2048, leaf, "d"), count: 2051},
		{name: "2,049 folders inside one another", tree: gitTestNestedTree(t, objects.WriteGitObject, 2049, leaf, "d"), count: -1},
	} {
		commit, err := objects.WriteGitObject(evsGitCommitKind, fmt.Appendf(nil, "tree %s\nauthor a <a@people.example> 1 +0000\ncommitter a <a@people.example> 1 +0000\n\none\n", test.tree))
		if err != nil {
			t.Fatal(err)
		}
		maker := &gitHostPushMaker{repository: repository, settings: DefaultGitHostSettings()}
		inputs, err := maker.inputs(ctx, []EvsGitOid{commit}, nil)
		if test.count < 0 && !errors.Is(err, ErrGitFileTooLarge) || 0 <= test.count && (err != nil || len(inputs) != test.count) {
			t.Errorf("%s: %d objects, %v", test.name, len(inputs), err)
		}
		for _, input := range inputs {
			// the name a file is packed near others by stays its whole path's
			if input.oid == blob && test.count == 2051 && input.nameHash != gitPackNameHash([]byte(strings.Repeat("d/", 2048)+"file")) {
				t.Errorf("%s: the file's name hash is %x", test.name, input.nameHash)
			}
		}
	}
}

// A push to evs: the changes of the commits it seals, its net change, and the files it asks a rule about.
func TestEvsGitPublishTreeLimits(t *testing.T) {
	ctx := context.Background()
	source := gitTestTreeSource{}
	leaf := gitTestLeafTree(t, source.WriteGitObject, EvsGitOid{1})
	for _, test := range []struct {
		name string
		tree EvsGitOid
		// The files the tree holds, negative for a tree that is refused.
		want int
	}{
		{name: "64 files", tree: gitTestNestedTree(t, source.WriteGitObject, 6, leaf, "a", "b"), want: 64},
		{name: "more folders than a push takes", tree: gitTestNestedTree(t, source.WriteGitObject, 20, EvsGitEmptyTreeOid, "a", "b"), want: -1},
		{name: "2,048 folders inside one another", tree: gitTestNestedTree(t, source.WriteGitObject, 2048, leaf, "d"), want: 1},
		{name: "2,049 folders inside one another", tree: gitTestNestedTree(t, source.WriteGitObject, 2049, leaf, "d"), want: -1},
	} {
		judge := func(walk string, count int, err error) {
			t.Helper()
			if test.want < 0 && err == nil || 0 <= test.want && (err != nil || count != test.want) {
				t.Errorf("%s: %s: %d files, %v", test.name, walk, count, err)
			}
		}
		changes, _, err := EvsGitCommitChanges(ctx, source, nil, test.tree)
		judge("a commit's changes", len(changes), err)

		net, err := evsGitNetChangeWithin(ctx, source, nil, test.tree, DefaultEvsGitTreeSettings())
		fileCount := 0
		for _, change := range net {
			if path.Base(change.Path) == "file" {
				fileCount += 1
			}
		}
		judge("the net change", fileCount, err)

		fileCount, err = 0, nil
		for range evsGitTreeFiles(ctx, newEvsGitCachedTrees(source, 1<<20), test.tree, DefaultEvsGitTreeSettings(), &err) {
			fileCount += 1
		}
		judge("the files asked about", fileCount, err)
	}
}

// How many entries each folder of the trees below has beside the one that leads on.
const gitTestWideEntryCount = 500

// levelCount folders inside one another, each naming the next first and then gitTestWideEntryCount entries of mode that
// name beside, the last one root.
func gitTestWideTree(t *testing.T, write func(kind string, content []byte) (EvsGitOid, error), levelCount int, root EvsGitOid, mode string, beside EvsGitOid) EvsGitOid {
	t.Helper()
	oid := root
	for range levelCount {
		tree := &bytes.Buffer{}
		tree.WriteString("40000 a\x00")
		tree.Write(oid[:])
		for at := range gitTestWideEntryCount {
			fmt.Fprintf(tree, "%s b%04d\x00", mode, at)
			tree.Write(beside[:])
		}
		var err error
		if oid, err = write(evsGitTreeKind, tree.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	return oid
}

// The bytes one folder of such a tree counts.
func gitTestWideByteCount(mode string) int64 {
	entries := []EvsGitRawEntry{{ModeText: []byte("40000"), Name: []byte("a")}}
	for range gitTestWideEntryCount {
		entries = append(entries, EvsGitRawEntry{ModeText: []byte(mode), Name: []byte("b0000")})
	}
	return evsGitTreeEntriesByteCount(entries)
}

// A repository over a directory of its own with settings.
func gitTestLimitRepository(t *testing.T, settings *GitSettings) *GitRepository {
	t.Helper()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFileSystem() })
	repository := &GitRepository{fileSystem: fileSystem, settings: settings, state: &gitRepositoryState{Version: gitRepositoryStateVersion}}
	repository.wire(&GitWorktreeHabits{})
	return repository
}

// A commit of tree over parents.
func gitTestLimitCommit(t *testing.T, objects *GitObjectStore, tree EvsGitOid, parents ...EvsGitOid) EvsGitOid {
	t.Helper()
	text := fmt.Sprintf("tree %s\n", tree)
	for _, parent := range parents {
		text += fmt.Sprintf("parent %s\n", parent)
	}
	commit, err := objects.WriteGitObject(evsGitCommitKind, []byte(text+"author a <a@people.example> 1 +0000\ncommitter a <a@people.example> 1 +0000\n\none\n"))
	if err != nil {
		t.Fatal(err)
	}
	return commit
}

// A walk by paths counts the entries of a folder as soon as it is read: ten folders whose entries are within what it may
// hold open are taken, and an eleventh is refused, though the files met on the way are none yet.
func TestGitTreeWalksCountWhatTheyHoldOpen(t *testing.T) {
	ctx := context.Background()
	const levelCount = 10
	settings := DefaultGitSettings()
	leafByteCount := evsGitTreeEntriesByteCount([]EvsGitRawEntry{{ModeText: []byte("100644"), Name: []byte("file")}})
	settings.TreeOpenByteCount = levelCount*gitTestWideByteCount("100644") + leafByteCount
	repository := gitTestLimitRepository(t, settings)
	objects := repository.objects
	blob, err := objects.WriteGitObject(evsGitBlobKind, []byte("one\n"))
	if err != nil {
		t.Fatal(err)
	}
	leaf := gitTestLeafTree(t, objects.WriteGitObject, blob)
	evsSettings := DefaultEvsGitTreeSettings()
	evsSettings.OpenByteCount = settings.TreeOpenByteCount
	scanSettings := DefaultThreadScanSettings()
	scanSettings.Tree = evsSettings
	for _, levels := range []int{levelCount, levelCount + 1} {
		tree := gitTestWideTree(t, objects.WriteGitObject, levels, leaf, "100644", blob)
		judge := func(walk string, err error, refusal error) {
			t.Helper()
			if levels == levelCount && err != nil || levels != levelCount && !errors.Is(err, refusal) {
				t.Errorf("%s of %d folders: %v", walk, levels, err)
			}
		}
		files, err := repository.worktree.treeFiles(ctx, tree)
		judge("a checkout's files", err, ErrGitFileTooLarge)
		if err == nil && len(files) != levels*gitTestWideEntryCount+1 {
			t.Errorf("a checkout of %d folders has %d files", levels, len(files))
		}
		commit := gitTestLimitCommit(t, objects, tree)
		maker := &gitHostPushMaker{repository: repository, settings: DefaultGitHostSettings()}
		_, err = maker.runs(ctx, nil, commit)
		judge("a push's files to run", err, ErrGitFileTooLarge)
		_, err = maker.inputs(ctx, []EvsGitOid{commit}, nil)
		judge("a push's pack", err, ErrGitFileTooLarge)
		base := gitTestLimitCommit(t, objects, EvsGitEmptyTreeOid)
		added := gitTestLimitCommit(t, objects, tree, base)
		_, err = importPack(ctx, objects, &programPullProposal{Base: base.String(), Commits: []string{added.String()}, NewHead: added.String()}, &templatePackSpool{})
		judge("an import's pack", err, ErrGitFileTooLarge)

		diff := &evsGitDiffWalk{ctx: ctx, source: objects, tally: evsGitTreeTally{settings: evsSettings}}
		judge("a commit's changes", diff.trees(nil, nil, &tree), ErrEvsGitTreeTooLarge)
		_, err = evsGitNetChangeWithin(ctx, objects, nil, tree, evsSettings)
		judge("the net change", err, ErrEvsGitTreeTooLarge)
		err = nil
		for range evsGitTreeFiles(ctx, objects, tree, evsSettings, &err) {
		}
		judge("the files asked about", err, ErrEvsGitUpdateInvalid)
		_, err = (&threadScan{ctx: ctx, scan: scanSettings, objects: objects}).treePatchId(nil, tree)
		judge("a patch id", err, ErrEvsGitTreeTooLarge)
		template := &templateObjects{guest: &gitTestTreeGuest{objects: objects}, settings: DefaultProgramTemplateDeliverySettings()}
		err = template.addTree(ctx, newTemplatePack(template.settings.PackMaxByteCount), &evsGitTreeTally{settings: evsSettings}, "", tree, nil)
		judge("a template's branch", err, ErrEvsGitTreeTooLarge)
	}
}

// A guest whose checkout has what objects holds.
type gitTestTreeGuest struct {
	ProgramTemplateRepositoryGuest
	objects *GitObjectStore
}

func (self *gitTestTreeGuest) TemplateObject(ctx context.Context, checkout ProgramTemplateCheckout, name string) (string, []byte, error) {
	oid, err := evsGitOidDecodeHex([]byte(name))
	if err != nil {
		return "", nil, err
	}
	return self.objects.ReadGitObject(ctx, oid)
}

// What a template reads of a repository is held to its folders too, each counted once for each path to it: a few objects
// that name one another often have many folders and not one file.
func TestGitTemplateReadCountsFolders(t *testing.T) {
	repository := gitTestLimitRepository(t, DefaultGitSettings())
	tree := gitTestWideTree(t, repository.objects.WriteGitObject, 1, EvsGitEmptyTreeOid, "40000", EvsGitEmptyTreeOid)
	commit := gitTestLimitCommit(t, repository.objects, tree)
	// the root, the folder that leads on and those beside it
	const folderCount = gitTestWideEntryCount + 2
	read := func(maxCount int) (*programTemplateTree, error) {
		settings := DefaultProgramSettings()
		settings.TemplateTreeFileMaxCount = maxCount
		return (&programTemplateRepository{settings: settings, git: repository}).read(context.Background(), commit)
	}
	if held, err := read(folderCount); err != nil || len(held.entries) != 0 {
		t.Fatalf("%d folders where as many are taken: %v", folderCount, err)
	}
	_, err := read(folderCount - 1)
	refused := (*ProgramTemplateRefusedError)(nil)
	if !errors.As(err, &refused) || refused.Code != ProgramTemplateRefusedLarge || !errors.Is(err, ErrEvsGitTreeTooLarge) {
		t.Fatalf("%d folders where one less is taken: %v", folderCount, err)
	}
	if reason := templateRefused(err).Error(); reason != "The repository has more folders than a template reads." {
		t.Errorf("%q", reason)
	}
}

// A comparison counts what is alike on both sides too, each time it is read: two trees that differ in their last file
// alone are taken where the limit has room for all their folders' entries, and refused a byte under it.
func TestGitTreeWalksCountWhatIsAlike(t *testing.T) {
	ctx := context.Background()
	const levelCount = 10
	writer := gitTestLimitRepository(t, DefaultGitSettings()).objects
	trees, commits := []EvsGitOid{}, []EvsGitOid{}
	var beside EvsGitOid
	for at, content := range []string{"one\n", "two\n"} {
		blob, err := writer.WriteGitObject(evsGitBlobKind, []byte(content))
		if err != nil {
			t.Fatal(err)
		}
		leaf := gitTestLeafTree(t, writer.WriteGitObject, blob)
		if at == 0 {
			beside = leaf
		}
		trees = append(trees, gitTestWideTree(t, writer.WriteGitObject, levelCount, leaf, "40000", beside))
		commits = append(commits, gitTestLimitCommit(t, writer, trees[at]))
	}
	sideByteCount := levelCount*gitTestWideByteCount("40000") + evsGitTreeEntriesByteCount([]EvsGitRawEntry{{ModeText: []byte("100644"), Name: []byte("file")}})
	for _, short := range []int64{0, 1} {
		judge := func(walk string, err error, refusal error) {
			t.Helper()
			if short == 0 && err != nil || short != 0 && !errors.Is(err, refusal) {
				t.Errorf("%s, %d bytes short: %v", walk, short, err)
			}
		}
		settings := DefaultGitSettings()
		settings.TreeReadByteCount = sideByteCount - short
		maker := &gitHostPushMaker{repository: &GitRepository{fileSystem: writer.fileSystem, settings: settings, objects: writer}, settings: DefaultGitHostSettings()}
		_, err := maker.runs(ctx, &commits[0], commits[1])
		judge("a push's files to run", err, ErrGitFileTooLarge)

		evsSettings := DefaultEvsGitTreeSettings()
		evsSettings.ReadByteCount = 2*sideByteCount - short
		diff := &evsGitDiffWalk{ctx: ctx, source: writer, tally: evsGitTreeTally{settings: evsSettings}}
		judge("a commit's changes", diff.trees(nil, &trees[0], &trees[1]), ErrEvsGitTreeTooLarge)
		if short == 0 && len(diff.changes) != 1 {
			t.Errorf("a commit's changes: %d, not 1", len(diff.changes))
		}
		_, err = evsGitNetChangeWithin(ctx, writer, &trees[0], trees[1], evsSettings)
		judge("the net change", err, ErrEvsGitTreeTooLarge)
		scanSettings := DefaultThreadScanSettings()
		scanSettings.Tree = evsSettings
		_, err = (&threadScan{ctx: ctx, scan: scanSettings, objects: writer}).treePatchId(&trees[0], trees[1])
		judge("a patch id", err, ErrEvsGitTreeTooLarge)
	}
}

// A context that counts how often its walk asks whether to go on, once for each object it takes up.
type gitTestCountingContext struct {
	context.Context
	asked int
}

// Counts one more ask, and answers as the context does.
func (self *gitTestCountingContext) Err() error {
	self.asked += 1
	return self.Context.Err()
}

// A template's read of a repository ends at the most folders it takes, by path: a few trees that name one another twice
// are more folders than any walk could finish, and hold no file that would end it.
func TestTemplateRepositoryFoldersEnd(t *testing.T) {
	git := gitTestLimitRepository(t, DefaultGitSettings())
	empty, err := git.objects.WriteGitObject(evsGitTreeKind, nil)
	if err != nil {
		t.Fatal(err)
	}
	commit := gitTestLimitCommit(t, git.objects, gitTestNestedTree(t, git.objects.WriteGitObject, 40, empty, "a", "b"))
	repository := &programTemplateRepository{git: git, settings: &ProgramSettings{TemplateTreeFileMaxCount: 100}}
	tree, err := repository.read(t.Context(), commit)
	var refusal *programTemplateRefusal
	if tree != nil || !errors.As(err, &refusal) || refusal.refused == nil || refusal.refused.Code != ProgramTemplateRefusedLarge {
		t.Fatalf("%+v, %v", tree, err)
	}
}

// A walk by oid takes up each object once, however many entries, parents or roots name it.
func TestGitObjectWalksTakeEachObjectOnce(t *testing.T) {
	const levelCount = 10
	objects := gitTestLimitRepository(t, DefaultGitSettings()).objects
	blob, err := objects.WriteGitObject(evsGitBlobKind, []byte("one\n"))
	if err != nil {
		t.Fatal(err)
	}
	// each folder names the next by all its entries
	tree := gitTestLeafTree(t, objects.WriteGitObject, blob)
	for range levelCount {
		tree = gitTestWideTree(t, objects.WriteGitObject, 1, tree, "40000", tree)
	}
	commit := gitTestLimitCommit(t, objects, tree)
	for range levelCount {
		commit = gitTestLimitCommit(t, objects, tree, slices.Repeat([]EvsGitOid{commit}, gitTestWideEntryCount)...)
	}
	open := func(ctx context.Context, oid EvsGitOid) (string, int64, io.ReadCloser, error) {
		return objects.OpenGitObject(context.Background(), oid)
	}
	// each object once, and the few more that reading one asks
	const most = 10 * (2*levelCount + 3)
	for _, test := range []struct {
		name string
		walk func(ctx context.Context) error
	}{
		{name: "what a store's roots reach", walk: func(ctx context.Context) error {
			reached := map[EvsGitOid]bool{}
			err := gitWalkReached(ctx, open, []EvsGitOid{commit, commit}, reached)
			if err == nil && len(reached) != 2*levelCount+3 {
				err = fmt.Errorf("%d objects reached", len(reached))
			}
			return err
		}},
		{name: "the blobs a push carries", walk: func(ctx context.Context) error {
			blobs, err := (&gitPushSource{store: objects}).carriedBlobs(ctx, []EvsGitOid{commit}, nil)
			if err == nil && (len(blobs) != 1 || !blobs[blob]) {
				err = fmt.Errorf("%d blobs", len(blobs))
			}
			return err
		}},
		{name: "a commit graph's commits", walk: func(ctx context.Context) error {
			nodes, err := gitGraphNodes(ctx, open, []EvsGitOid{commit})
			if err == nil && len(nodes) != levelCount+1 {
				err = fmt.Errorf("%d commits", len(nodes))
			}
			return err
		}},
	} {
		ctx := &gitTestCountingContext{Context: context.Background()}
		if err := test.walk(ctx); err != nil {
			t.Errorf("%s: %v", test.name, err)
		}
		if most < ctx.asked {
			t.Errorf("%s took up %d objects, at most %d stand there", test.name, ctx.asked, most)
		}
	}

	one, two, three := EvsGitOid{1}, EvsGitOid{2}, EvsGitOid{3}
	done := map[EvsGitOid]bool{three: true}
	queue := newEvsGitObjectQueue(func(oid EvsGitOid) bool { return done[oid] }, one, one, three)
	queue.push(two, one, two)
	if queue.count() != 2 {
		t.Fatalf("%d wait, not 2", queue.count())
	}
	if first := queue.takeFirst(); first != one {
		t.Errorf("took %x first", first[:1])
	}
	queue.push(one)
	if last := queue.takeLast(); last != one || queue.count() != 1 {
		t.Errorf("took %x last, %d left", last[:1], queue.count())
	}
}

// Every function that reads a tree counts it (openTrees) or takes each object once (evsGitObjectQueue), but for these,
// which read one tree, or those along the paths they were given, or as many as were listed one by one: a new walk joins
// the shared two.
func TestGitTreeReadersCount(t *testing.T) {
	single := map[string]string{
		"evs_git_build.go useRaw":                     "one tree",
		"evs_git_build.go readTree":                   "one tree, a reader",
		"evs_git_build.go read":                       "one tree, a reader",
		"evs_git_check.go evsGitPrefixEntries":        "one tree, a reader",
		"evs_git_check.go trees":                      "a verified ref's trees, each path of which a push listed; every reader must judge them alike",
		"evs_git_publish.go EntriesAt":                "those along one path",
		"evs_git_publish_tree.go evsGitFileAt":        "those along one path",
		"evs_git_publish_tree.go evsGitSortedEntries": "one tree, a reader",
		"evs_git_write_at_tip.go gitTreeWithPath":     "those along one path",
		"evs_local_import_trees.go checkTrees":        "each tree git's own listing names, one at a time",
		"evs_local_sync.go checkChanges":              "those along the paths a push lists",
		"git_borrow.go gitObjectNames":                "one object",
		"git_host_store.go see":                       "one object",
		"git_objects.go ReadTree":                     "one tree, a reader",
		"git_show.go showPath":                        "those along one path",
		"git_store.go gitPackNames":                   "each tree of a pack, one at a time",
		"jj_tree.go readTree":                         "one tree, a reader",
		"program_template_branch.go file":             "those along one path",
		"program_template_branch.go write":            "those along the paths a change names",
		"thread_drop_snapshot.go threadDropChildren":  "one object",
	}
	readers := []string{"ReadTree", "EvsGitTreeRead", "evsGitSortedEntries", "evsGitPrefixEntries"}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	walkCount := 0
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		source, err := os.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(readers, func(reader string) bool { return bytes.Contains(source, []byte(reader)) }) {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), source, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			function, isFunction := decl.(*ast.FuncDecl)
			if !isFunction || function.Body == nil {
				continue
			}
			reads, counts := false, false
			ast.Inspect(function.Body, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.Ident:
					reads = reads || slices.Contains(readers, node.Name)
					counts = counts || node.Name == "newEvsGitObjectQueue"
				case *ast.SelectorExpr:
					counts = counts || node.Sel.Name == "openTrees" || node.Sel.Name == "push"
				}
				return true
			})
			at := entry.Name() + " " + function.Name.Name
			switch _, isSingle := single[at]; {
			case reads && isSingle:
				delete(single, at)
			case reads && counts:
				walkCount += 1
			case reads:
				t.Errorf("%s reads trees and counts none of them: read them through evsGitTreeTally.openTrees, or keep them in an evsGitObjectQueue", at)
			}
		}
	}
	if walkCount < 10 {
		t.Errorf("found %d walks that count", walkCount)
	}
	for at := range single {
		t.Errorf("%s reads no tree any more: take it off the list", at)
	}
}
