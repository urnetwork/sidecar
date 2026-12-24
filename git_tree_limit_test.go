//go:build !ios_extension && !sidecar_http && !js

// What a walk of one tree takes (DESIGN-COMPUTE §13.7's file count; evs_git_tree_limit.go): each walk of a tree by its
// paths refuses one past the settings' depth, files, folders or path bytes, and reads every tree within them.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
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
		{"64 files", gitTestNestedTree(t, objects.WriteGitObject, 6, leaf, "a", "b"), 64, 127, 64},
		{"128 files of 64 allowed", gitTestNestedTree(t, objects.WriteGitObject, 7, leaf, "a", "b"), 64, 0, -1},
		{"64 files in one folder more than allowed", gitTestNestedTree(t, objects.WriteGitObject, 6, leaf, "a", "b"), 64, 126, -1},
		{"folders with no file", gitTestNestedTree(t, objects.WriteGitObject, 14, EvsGitEmptyTreeOid, "a", "b"), 0, 1000, -1},
		{"2,048 folders inside one another", gitTestNestedTree(t, objects.WriteGitObject, 2048, leaf, "d"), 0, 0, 1},
		{"2,049 folders inside one another", gitTestNestedTree(t, objects.WriteGitObject, 2049, leaf, "d"), 0, 0, -1},
		{"long names inside one another", gitTestNestedTree(t, objects.WriteGitObject, 16, leaf, strings.Repeat("n", 1<<20)), 0, 0, -1},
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
		{"many paths to one file", gitTestNestedTree(t, objects.WriteGitObject, 40, leaf, "a", "b"), 43},
		{"2,048 folders inside one another", gitTestNestedTree(t, objects.WriteGitObject, 2048, leaf, "d"), 2051},
		{"2,049 folders inside one another", gitTestNestedTree(t, objects.WriteGitObject, 2049, leaf, "d"), -1},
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
		{"64 files", gitTestNestedTree(t, source.WriteGitObject, 6, leaf, "a", "b"), 64},
		{"more folders than a push takes", gitTestNestedTree(t, source.WriteGitObject, 20, EvsGitEmptyTreeOid, "a", "b"), -1},
		{"2,048 folders inside one another", gitTestNestedTree(t, source.WriteGitObject, 2048, leaf, "d"), 1},
		{"2,049 folders inside one another", gitTestNestedTree(t, source.WriteGitObject, 2049, leaf, "d"), -1},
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
		for range evsGitTreeFiles(ctx, newEvsGitCachedTrees(source, 1<<20), test.tree, &err) {
			fileCount += 1
		}
		judge("the files asked about", fileCount, err)
	}
}
