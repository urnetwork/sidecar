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

	records, names, err := left.queue.leftBehind([32]byte{3}, true)
	if err != nil {
		t.Fatal(err)
	}
	out := &storageLeftExporter{queue: left.queue, names: names, export: &StorageLeftExport{Dir: t.TempDir()}}
	if out.root, err = os.OpenRoot(out.export.Dir); err != nil {
		t.Fatal(err)
	}
	defer out.root.Close()
	if err := out.run(t.Context(), records, nil); err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(filepath.Join(out.export.Dir, "index.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines, bundle, refs := []string{}, "", map[string]string{}
	for _, text := range strings.Split(strings.TrimSpace(string(index)), "\n") {
		line := &storageLeftIndexLine{}
		if err := json.Unmarshal([]byte(text), line); err != nil || (line.File == "") == (line.Error == "") {
			t.Fatalf("an index line is %s, %v", text, err)
		}
		if line.File != "" {
			bundle = filepath.Join(out.export.Dir, filepath.FromSlash(line.File))
		}
		own := ""
		if line.Ref != "" {
			refs[line.Name], own = line.Ref, "by a ref of its own"
		}
		lines = append(lines, strings.TrimSpace(line.Name+" "+line.Path+own+" "+strings.ReplaceAll(line.Error, checkout, "<checkout>")))
	}
	slices.Sort(lines)
	want := []string{
		"main  its history does not read whole on this device",
		"main by a ref of its own",
		"topic",
		"topic by a ref of its own",
		"topic gone.bin the bundle has its git-lfs pointer alone: this device does not hold its content",
		"topic held.bin the bundle has its git-lfs pointer alone: git-lfs keeps its content with the checkout at <checkout>",
	}
	if !slices.Equal(lines, want) || out.export.UnwrittenCount != 3 {
		t.Fatalf("%d are not there, and the index says\n%s\nwant\n%s", out.export.UnwrittenCount, strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	cloned := filepath.Join(t.TempDir(), "cloned")
	evsTestGit(t, filepath.Dir(cloned), "clone", "-q", "--mirror", bundle, cloned)
	if got := strings.TrimSpace(evsTestGit(t, cloned, "rev-parse", "refs/heads/topic")); got != tips[1].String() {
		t.Errorf("topic comes out at %s, want %s", got, tips[1])
	}
	evsTestGit(t, cloned, "cat-file", "-e", tips[0].String()+":held.bin")
	evsTestGit(t, cloned, "cat-file", "-e", left.tip.String()+":edit.txt")
	// a plain clone takes branches alone: the index says by which ref the rest comes
	fetched := t.TempDir()
	evsTestGit(t, fetched, "init", "-q")
	for name, want := range map[string]EvsGitOid{"main": left.tip, "topic": tips[0]} {
		evsTestGit(t, fetched, "fetch", "-q", bundle, refs[name])
		if got := strings.TrimSpace(evsTestGit(t, fetched, "rev-parse", "FETCH_HEAD")); got != want.String() {
			t.Errorf("the ref the index names for a push of %s has %s, want %s", name, got, want)
		}
	}
}
