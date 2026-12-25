//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// The branches a device that left writes out, though another of the push is broken.

import (
	"encoding/json"
	"errors"
	"fmt"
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
	lines, bundle, refs := []string{}, "", [][2]string{}
	for _, line := range index {
		if line.File != "" {
			bundle, refs = filepath.Join(export.Dir, filepath.FromSlash(line.File)), append(refs, [2]string{line.Name, line.Ref})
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
	// the index says where in the bundle each push lies, which a plain clone shows of the branches alone, and a fetch by that
	// ref brings it
	fetched := t.TempDir()
	evsTestGit(t, fetched, "init", "-q")
	at := []string{}
	for _, ref := range refs {
		evsTestGit(t, fetched, "fetch", "-q", bundle, ref[1])
		oid := strings.TrimSpace(evsTestGit(t, cloned, "rev-parse", "--verify", ref[1]))
		if got := strings.TrimSpace(evsTestGit(t, fetched, "rev-parse", "FETCH_HEAD")); got != oid {
			t.Errorf("a fetch of %s by %s brings %s, want %s", ref[0], ref[1], got, oid)
		}
		at = append(at, ref[0]+" "+oid)
	}
	slices.Sort(at)
	pushed := []string{"main " + left.tip.String(), "topic " + tips[0].String(), "topic " + tips[1].String()}
	if slices.Sort(pushed); !slices.Equal(at, pushed) {
		t.Errorf("by the index the bundle's refs %v hold %v, want %v", refs, at, pushed)
	}
	// a plain clone takes branches alone: each push comes to a git that asks for the ref the index names it by
	fetched := t.TempDir()
	evsTestGit(t, fetched, "init", "-q")
	for name, want := range map[string]EvsGitOid{"main": left.tip, "topic": tips[0]} {
		got := []string{}
		for _, line := range index {
			if line.Name == name && line.File != "" {
				evsTestGit(t, fetched, "fetch", "-q", bundle, line.Ref)
				got = append(got, strings.TrimSpace(evsTestGit(t, fetched, "rev-parse", "FETCH_HEAD")))
			}
		}
		if !slices.Contains(got, want.String()) {
			t.Errorf("the refs the index names for the pushes of %s have %v, not %s", name, got, want)
		}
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

// Where a power failure took back a push's refs, a tag with words of its own comes out by its own object as a commit does,
// and a commit whose history does not read is told as that, not as one the mount does not hold.
func TestStorageLeftBundlesWhatAPowerFailureLeftNoRefOf(t *testing.T) {
	own, _ := newEvsTestImporter(t)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "tagged"}, own)
	mount, dir := left.receiver.mount, left.receiver.clone()
	evsTestGit(t, dir, "tag", "-a", "-m", "words", "v1", left.tip.String())
	broken := left.receiver.commit(dir, map[string]string{"edit.txt": "its parent is gone"})
	child := left.receiver.commit(dir, map[string]string{"edit.txt": "a later commit"})
	evsTestGit(t, mount.BareDir, "fetch", "-q", "--no-tags", dir, "v1", "HEAD")
	if err := os.Remove(filepath.Join(mount.BareDir, "objects", broken.String()[:2], broken.String()[2:])); err != nil {
		t.Fatal(err)
	}
	tag := strings.TrimSpace(evsTestGit(t, dir, "rev-parse", "v1"))
	records := []*evsQueueRecord{}
	for name, pushed := range map[string]string{evsGitTagRefPrefix + "v1": tag, "topic": child.String()} {
		records = append(records, &evsQueueRecord{QueueId: NewId(), Kind: EvsQueueKindGit, RepoId: mount.RepoId, RefName: []byte(name), Git: &evsQueueGit{New: pushed}})
	}
	path := filepath.Join(t.TempDir(), "kept.bundle")
	bundle, err := left.receiver.mounts.bundleGit(t.Context(), path, records)
	if err != nil {
		t.Fatal(err)
	}
	for i, record := range records {
		if string(record.RefName) == "topic" {
			if err := bundle.Unread[i]; err == nil || !strings.Contains(err.Error(), "does not read whole") {
				t.Errorf("a commit whose parent is gone: %v", err)
			}
			continue
		}
		if err := bundle.Unread[i]; err != nil {
			t.Errorf("the tag: %v", err)
			continue
		}
		if heads := evsTestGit(t, mount.BareDir, "bundle", "list-heads", path); !strings.Contains(heads, tag+" "+bundle.Refs[i]) {
			t.Errorf("the bundle has %q, not the tag at %s", heads, bundle.Refs[i])
		}
	}
	if refs, err := mount.Git(t.Context(), "for-each-ref", "--format=%(refname)", evsLocalDaemonRefPrefix+"/queue/"); err != nil || strings.Contains(string(refs), evsLocalBundledRefSuffix) {
		t.Errorf("the bundle left %q in the mount, %v", refs, err)
	}
}

// Of a branch with many pushes that broke at one of them, those before it come out and those from it on do not, and the
// history is judged for few of them, for each judgment takes as long as the repository is large. A power failure took back the
// pin of the one that answers for the others: it comes out by a ref made for the bundle, and so do they.
func TestStorageLeftJudgesFewOfABranchsPushes(t *testing.T) {
	own, _ := newEvsTestImporter(t)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "push 0"}, own)
	dir, tips := left.receiver.clone(), []EvsGitOid{left.tip}
	for i := 1; i < 9; i += 1 {
		tips = append(tips, left.receiver.commit(dir, map[string]string{"edit.txt": fmt.Sprint("push ", i)}))
		if output, ok := left.receiver.push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatal(output)
		}
	}
	const broken = 5
	mount := left.receiver.mount
	blob := strings.TrimSpace(evsTestGit(t, mount.BareDir, "rev-parse", tips[broken].String()+":edit.txt"))
	if err := os.Remove(filepath.Join(mount.BareDir, "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	records, _, err := left.queue.leftBehind([32]byte{3}, false)
	if err != nil || len(records) != len(tips) {
		t.Fatalf("%d pushes stay, %v", len(records), err)
	}
	const middle = 4
	of := func(push int) *evsQueueRecord {
		return records[slices.IndexFunc(records, func(record *evsQueueRecord) bool { return record.Git.New == tips[push].String() })]
	}
	pin := evsGitQueuePin(of(middle).QueueId)
	if err := os.WriteFile(filepath.Join(mount.BareDir, filepath.FromSlash(pin)), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	judged := filepath.Join(t.TempDir(), "judged")
	mount.git = evsTestGitNoting(t, "fsck", judged)
	path := filepath.Join(t.TempDir(), "kept.bundle")
	bundle, err := left.receiver.mounts.bundleGit(t.Context(), path, records)
	if err != nil {
		t.Fatal(err)
	}
	cloned := filepath.Join(t.TempDir(), "cloned")
	evsTestGit(t, filepath.Dir(cloned), "clone", "-q", "--mirror", path, cloned)
	for i, record := range records {
		at := slices.IndexFunc(tips, func(tip EvsGitOid) bool { return tip.String() == record.Git.New })
		if at < 0 || (bundle.Unread[i] == nil) != (at < broken) {
			t.Errorf("push %d comes out with %v", at, bundle.Unread[i])
			continue
		}
		if at < broken {
			if bundle.Refs[i] != pin+evsLocalBundledRefSuffix {
				t.Errorf("push %d comes out by %s", at, bundle.Refs[i])
			}
			evsTestGit(t, cloned, "merge-base", "--is-ancestor", record.Git.New, bundle.Refs[i])
		}
	}
	if refs, err := mount.Git(t.Context(), "for-each-ref", "--format=%(refname)", pin+evsLocalBundledRefSuffix); err != nil || len(refs) != 0 {
		t.Errorf("the bundle left %q in the mount, %v", refs, err)
	}
	noted, err := os.ReadFile(judged)
	if err != nil {
		t.Fatal(err)
	}
	// all that goes in at once, the branch, then the middle of what is not answered yet: push 4, push 6 and push 5
	if count := strings.Count(string(noted), "\n"); count != 5 {
		t.Errorf("git was asked %d times whether a history is whole", count)
	}
}

// The system git, which adds a line to the file at path for each command with argument.
func evsTestGitNoting(t *testing.T, argument string, path string) *EvsGitRunner {
	t.Helper()
	wrapper := filepath.Join(t.TempDir(), "git")
	text := "#!/bin/sh\nfor arg in \"$@\"; do\n\tif [ \"$arg\" = " + argument + " ]; then\n\t\techo noted >> '" + path + "'\n\tfi\ndone\nexec '" +
		evsTestGitRunner(t).Path() + "' \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	runner, err := NewEvsGitRunner(t.Context(), wrapper, t.TempDir(), DefaultEvsSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}
