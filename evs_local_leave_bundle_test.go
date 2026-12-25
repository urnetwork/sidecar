//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// The branches a device that left writes out, though another of the push is broken.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Of the pushes that stay, each branch that reads whole comes out though another is broken, with what a later push took off
// it, and of the broken one the push before what broke. The index names the push that broke and every file whose content
// git-lfs keeps beside the bundle.
func TestStorageLeftWritesOutTheBranchesThatReadWhole(t *testing.T) {
	own, _ := newEvsTestImporter(t)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	left.writer.world.otherRef([]byte("topic"))
	later := left.receiver.clone()
	left.receiver.commit(later, map[string]string{"edit.txt": "a second push"})
	if output, ok := left.receiver.push(later, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatal(output)
	}
	content := []byte("a large object")
	held, oid := evsTestLfsPointerOf(content)
	nowhere, _ := evsTestLfsPointerOf([]byte("an object that is gone"))
	tips := []EvsGitOid{}
	for _, files := range []map[string]string{
		{".gitattributes": "*.bin filter=lfs\n", "held.bin": held},
		{".gitattributes": "*.bin filter=lfs\n", "held.bin": held, "gone.bin": nowhere},
	} {
		// a history of its own, so the second push takes the first one's commit off the branch
		dir := left.receiver.clone()
		evsTestGit(t, dir, "checkout", "-q", "--orphan", "topic")
		evsTestGit(t, dir, "rm", "-q", "-f", "edit.txt")
		tips = append(tips, left.receiver.commit(dir, files))
		if output, ok := left.receiver.push(dir, "origin", "+HEAD:refs/heads/topic"); !ok {
			t.Fatal(output)
		}
	}
	left.leave(t)
	bareDir := left.receiver.mount.BareDir
	blob := strings.TrimSpace(evsTestGit(t, bareDir, "rev-parse", "refs/heads/main:edit.txt"))
	evsTestGit(t, bareDir, "repack", "-adq")
	if err := evsTestBreakInPack(t, bareDir, blob); err != nil {
		t.Fatal(err)
	}
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 4 {
		t.Fatalf("taken %t, %v, and %d pushes stay", taken, err, stays)
	}
	checkout := t.TempDir()
	folder := filepath.Join(checkout, ".git", "lfs", "objects", oid.String()[0:2], oid.String()[2:4])
	if err := errors.Join(os.MkdirAll(folder, 0o700), os.WriteFile(filepath.Join(folder, oid.String()), content, 0o600)); err != nil {
		t.Fatal(err)
	}
	left.receiver.mount.Dir = checkout

	export, index := left.export(t)
	lines, bundle, refs := []string{}, "", []string{}
	for _, line := range index {
		if line.File != "" {
			bundle, refs = filepath.Join(export.Dir, filepath.FromSlash(line.File)), append(refs, line.Ref)
		}
		lines = append(lines, strings.TrimSpace(line.Name+" "+line.Path+" "+strings.ReplaceAll(line.Error, checkout, "<checkout>")))
	}
	slices.Sort(lines)
	want := []string{
		"main",
		"main  its history does not read whole on this device",
		"topic",
		"topic",
		"topic gone.bin the bundle has its git-lfs pointer alone: this device does not hold its content",
		"topic held.bin the bundle has its git-lfs pointer alone: git-lfs keeps its content with the checkout at <checkout>",
	}
	if !slices.Equal(lines, want) || export.UnwrittenCount != 3 {
		t.Fatalf("%d are not there, and the index says\n%s\nwant\n%s", export.UnwrittenCount, strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	cloned := filepath.Join(t.TempDir(), "cloned")
	evsTestGit(t, filepath.Dir(cloned), "clone", "-q", "--mirror", bundle, cloned)
	if got := strings.TrimSpace(evsTestGit(t, cloned, "rev-parse", "refs/heads/topic")); got != tips[1].String() {
		t.Errorf("topic comes out at %s, want %s", got, tips[1])
	}
	evsTestGit(t, cloned, "cat-file", "-e", tips[0].String()+":held.bin")
	evsTestGit(t, cloned, "cat-file", "-e", left.tip.String()+":edit.txt")
	// the index says where in the bundle each push lies, which a plain clone shows of the branches alone
	at := []string{}
	for _, ref := range refs {
		at = append(at, strings.TrimSpace(evsTestGit(t, cloned, "rev-parse", "--verify", ref)))
	}
	slices.Sort(at)
	pushed := []string{left.tip.String(), tips[0].String(), tips[1].String()}
	if slices.Sort(pushed); !slices.Equal(at, pushed) {
		t.Errorf("by the index the bundle's refs %v hold %v, want %v", refs, at, pushed)
	}
}

// Writes what stays into a new folder, and answers it with its index.
func (self *evsTestLeftPush) export(t *testing.T) (*StorageLeftExport, []*storageLeftIndexLine) {
	t.Helper()
	records, names, err := self.queue.leftBehind([32]byte{3}, true)
	if err != nil {
		t.Fatal(err)
	}
	out := &storageLeftExporter{queue: self.queue, names: names, export: &StorageLeftExport{Dir: t.TempDir()}}
	if out.root, err = os.OpenRoot(out.export.Dir); err != nil {
		t.Fatal(err)
	}
	defer out.root.Close()
	if err := out.run(t.Context(), records, nil); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(filepath.Join(out.export.Dir, "index.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	index := []*storageLeftIndexLine{}
	for _, each := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		line := &storageLeftIndexLine{}
		if err := json.Unmarshal([]byte(each), line); err != nil || (line.File == "") == (line.Error == "") {
			t.Fatalf("an index line is %s, %v", each, err)
		}
		index = append(index, line)
	}
	return out.export, index
}

// A power failure that takes back both refs of a push that stays, its branch and its pin, takes no commit: the push comes out
// by its own commit, and the mount has no ref more than before.
func TestStorageLeftWritesOutAPushWhoseRefsAPowerFailureTookBack(t *testing.T) {
	own, sync := newEvsTestImporter(t)
	own.mainKeepsFiles(sync)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	left.leave(t)
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 1 {
		t.Fatalf("taken %t, %v, and %d pushes stay", taken, err, stays)
	}
	records, _, err := left.queue.leftBehind([32]byte{3}, true)
	if err != nil {
		t.Fatal(err)
	}
	bareDir := left.receiver.mount.BareDir
	for _, ref := range []string{"refs/heads/main", evsGitQueuePin(records[0].QueueId)} {
		if err := os.WriteFile(filepath.Join(bareDir, filepath.FromSlash(ref)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	export, index := left.export(t)
	if len(index) != 1 || index[0].Error != "" || export.UnwrittenCount != 0 {
		t.Fatalf("the index says %+v, and %d are not there", index[0], export.UnwrittenCount)
	}
	fetched := filepath.Join(t.TempDir(), "fetched")
	evsTestGit(t, filepath.Dir(fetched), "init", "-q", "--bare", fetched)
	evsTestGit(t, fetched, "fetch", "-q", filepath.Join(export.Dir, filepath.FromSlash(index[0].File)), index[0].Ref+":refs/heads/main")
	if got := strings.TrimSpace(evsTestGit(t, fetched, "rev-parse", "refs/heads/main")); got != left.tip.String() {
		t.Errorf("main comes out at %s, want %s", got, left.tip)
	}
	if refs, err := left.receiver.mount.Git(t.Context(), "for-each-ref", evsLocalDaemonRefPrefix+"/queue/"); err != nil || len(refs) != 0 {
		t.Errorf("the bundle left %q in the mount, %v", refs, err)
	}
}
