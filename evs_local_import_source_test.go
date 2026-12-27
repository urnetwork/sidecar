//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// What an import refuses of its source before it sends anything, and what is left of a source it did not take
// (DESIGN-DETAILS 8.2.5, 8.2.6; evs_local_import.go, evs_local_import_trees.go).

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The refs under refs/ur/import/ of the publisher's mount.
func (self *evsTestPublisher) importSources() string {
	self.t.Helper()
	return strings.TrimSpace(evsTestGit(self.t, self.mount.repo.BareDir, "for-each-ref", "--format=%(refname)", evsLocalImportRefPrefix))
}

// A tree git walks and no path can name, one entry twice or a slash in a name, refuses the import before its first
// push, though it lies in the newest commit of a history that goes as several pushes: the target keeps no part of it,
// the refusal names the tree, and nothing of the source stays on the device.
func TestEvsLocalImportRefusesATreeNoPathNamesBeforeItsFirstPush(t *testing.T) {
	for _, names := range [][]string{{"a.txt", "a.txt"}, {"lib/a.txt"}} {
		publisher, _ := newEvsTestImporter(t)
		history := publisher.mount.history
		line := publisher.foreignLine(40, "lib.c", nil)
		blob := history.blob("a\n")
		raw := []byte{}
		for _, name := range names {
			raw = append(append(raw, []byte("100644 "+name+"\x00")...), blob[:]...)
		}
		bad, err := history.store.WriteGitObject(evsGitTreeKind, raw)
		if err != nil {
			t.Fatal(err)
		}
		root := append([]byte("40000 vendor\x00"), bad[:]...)
		rootOid, err := history.store.WriteGitObject(evsGitTreeKind, root)
		if err != nil {
			t.Fatal(err)
		}
		commit := []byte("tree " + rootOid.String() + "\nparent " + line.String() + "\n" +
			"author someone <someone@example.invalid> 1767225600 +0000\ncommitter someone <someone@example.invalid> 1767225600 +0000\n\nvendor\n")
		tip, err := history.store.WriteGitObject(evsGitCommitKind, commit)
		if err != nil {
			t.Fatal(err)
		}
		dir := publisher.sourceRepository(tip)
		posted := publisher.posted()
		_, err = publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir})
		if !errors.Is(err, ErrEvsImportRefused) || !strings.Contains(err.Error(), hex.EncodeToString(bad[:])) {
			t.Errorf("a tree of entries %q: %v", names, err)
		}
		if publisher.posted() != posted {
			t.Errorf("a tree of entries %q: %d pushes went before the refusal", names, publisher.posted()-posted)
		}
		if left := publisher.importSources(); left != "" {
			t.Errorf("a tree of entries %q left %s", names, left)
		}
	}
}

// A look over the source's trees that git breaks off, as where it has no memory for a long history, is no look: the
// import ends there with nothing sent and nothing of the source left, and the next one looks at every tree.
func TestEvsLocalImportSendsNothingAfterALookCutShort(t *testing.T) {
	publisher, _ := newEvsTestImporter(t)
	dir := publisher.sourceRepository(publisher.foreignLine(3, "lib.c", nil))
	git := publisher.mount.repo.git
	wrapper := filepath.Join(t.TempDir(), "git")
	text := "#!/bin/sh\nfor arg in \"$@\"; do\n\tif [ \"$arg\" = --filter=blob:none ]; then\n" +
		"\t\t'" + git.Path() + "' \"$@\" | { read -r line; echo \"$line\"; }\n\t\texit 128\n\tfi\ndone\nexec '" + git.Path() + "' \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	cut, err := NewEvsGitRunner(t.Context(), wrapper, t.TempDir(), DefaultEvsSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	publisher.mount.repo.git = cut
	posted := publisher.posted()
	if _, err := publisher.writer.repo.Import(t.Context(), &EvsImportArgs{Dir: dir}); !errors.Is(err, ErrEvsGitFailed) || errors.Is(err, ErrEvsImportRefused) {
		t.Errorf("an import whose look was cut short: %v", err)
	}
	if publisher.posted() != posted {
		t.Errorf("%d pushes went after a look cut short", publisher.posted()-posted)
	}
	if left := publisher.importSources(); left != "" {
		t.Errorf("a look cut short left %s", left)
	}
	publisher.mount.repo.git = git
	if _, err := publisher.writer.repo.Import(t.Context(), &EvsImportArgs{Dir: dir}); err != nil {
		t.Errorf("the import after it: %v", err)
	}
}

// A source ref that names no commit, a tag of a tree, is refused in words, and what was fetched of it does not stay in
// the mount with nothing to name it.
func TestEvsLocalImportRefusesATagOfNoCommit(t *testing.T) {
	publisher, _ := newEvsTestImporter(t)
	dir := publisher.sourceRepository(publisher.foreignLine(1, "lib.c", nil))
	// a tag has a tagger, and a host may give git no name for one
	evsTestGit(t, dir, "-c", "user.name=T", "-c", "user.email=t@x.example", "tag", "-m", "a tree", "tree", "main^{tree}")
	if _, err := publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir, Ref: "refs/tags/tree"}); !errors.Is(err, ErrEvsImportRefused) {
		t.Errorf("a tag of a tree: %v", err)
	}
	if left := publisher.importSources(); left != "" {
		t.Errorf("a refused import left %s", left)
	}
}

// An import a stop ended between its fetch and its record has no record to resume it and none to abandon it by: the next
// import drops what it fetched. One that has a record keeps its source.
func TestEvsLocalImportDropsASourceNoRecordNames(t *testing.T) {
	publisher, _ := newEvsTestImporter(t)
	tip := publisher.foreignLine(1, "lib.c", nil)
	dir := publisher.sourceRepository(tip)
	unrecorded := evsLocalImportRefPrefix + NewEvsImportId().String()
	evsTestGit(t, publisher.mount.repo.BareDir, "fetch", "-q", "--no-tags", dir, "+HEAD:"+unrecorded)
	stopped := errors.New("stopped")
	defer func() { evsImportKillHook = nil }()
	evsImportKillHook = func(point string) error { return stopped }
	if _, err := publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir}); !errors.Is(err, stopped) {
		t.Fatalf("an import stopped after its first push: %v", err)
	}
	left := publisher.importSources()
	if left == "" || strings.Contains(left, "\n") || left == unrecorded {
		t.Fatalf("the sources kept after a stop: %q", left)
	}
	evsImportKillHook = nil
	if _, err := publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir}); err != nil {
		t.Fatal(err)
	}
	if left := publisher.importSources(); left != "" {
		t.Errorf("a finished import left %s", left)
	}
}

// A second import of a repo while one runs is refused, and the one that runs is not disturbed.
func TestEvsLocalImportRunsOneAtATime(t *testing.T) {
	publisher, _ := newEvsTestImporter(t)
	dir := publisher.sourceRepository(publisher.foreignLine(1, "lib.c", nil))
	defer func() { evsImportKillHook = nil }()
	var second error
	evsImportKillHook = func(point string) error {
		_, second = publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir})
		return nil
	}
	if _, err := publisher.writer.repo.Import(context.Background(), &EvsImportArgs{Dir: dir}); err != nil {
		t.Fatalf("the import that runs: %v", err)
	}
	// no refusal, at which a left device's carry would give its branch up
	if !errors.Is(second, ErrEvsImportRunning) || errors.Is(second, ErrEvsImportRefused) {
		t.Errorf("a second import meanwhile: %v", second)
	}
}

// The same command right after a person stopped an import goes on with it, though the stopped one is still on its way out
// on this device: the second waits for the first one's end, for as long as its own caller stays, and sends only the rest.
func TestEvsLocalImportGoesOnRightAfterAStop(t *testing.T) {
	publisher, _ := newEvsTestImporter(t)
	tip := publisher.foreignLine(40, "lib.c", nil)
	args := &EvsImportArgs{Dir: publisher.sourceRepository(tip)}
	type outcome struct {
		result *EvsImportResult
		err    error
	}
	again := make(chan *outcome, 1)
	waiting := newTestWaitedContext()
	stoppedCtx, stop := context.WithCancel(t.Context())
	defer stop()
	var left error
	defer func() { evsImportKillHook = nil }()
	evsImportKillHook = func(point string) error {
		// the first push went, and the person stops the import here
		evsImportKillHook = nil
		stop()
		leftCtx, leave := context.WithCancel(t.Context())
		leave()
		_, left = publisher.writer.repo.Import(leftCtx, args)
		go func() {
			result, err := publisher.writer.repo.Import(waiting, args)
			again <- &outcome{result: result, err: err}
		}()
		select {
		case <-waiting.waited:
		case answered := <-again:
			t.Errorf("the same import, before the stopped one had ended: %+v, %v", answered.result, answered.err)
			again <- answered
		}
		return stoppedCtx.Err()
	}
	if _, err := publisher.writer.repo.Import(stoppedCtx, args); !errors.Is(err, context.Canceled) {
		t.Errorf("the import a person stopped: %v", err)
	}
	if !errors.Is(left, context.Canceled) {
		t.Errorf("an import whose caller left while it waited: %v", left)
	}
	if rerun := <-again; rerun.err != nil || len(rerun.result.PushIds) != 2 || rerun.result.Tip != tip {
		t.Errorf("the same import again: %+v, %v", rerun.result, rerun.err)
	}
}
