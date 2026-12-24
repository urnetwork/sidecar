//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The person drops a worktree on their phone while the laptop that holds it is away. The laptop carries it out from the
// record once it is back, archive first, and asks again where the work changed since, where the removal would delete a
// file no archive keeps or where the folder isn't there, and never acts on a device that may not speak for the person.
func TestThreadWaitingDropIsCarriedOutByItsHolder(t *testing.T) {
	for _, variant := range []struct {
		name    string
		ignored bool
		changed bool
		foreign bool
		// the folder is on a disk that isn't plugged in, or no longer one the person added
		away    bool
		removed bool
		next    string
	}{
		{name: "carried out"},
		{name: "a file no archive keeps", ignored: true, next: "Dropping this deletes files no archive keeps. Look at it again on sam-laptop"},
		{name: "changed since", changed: true, next: "This changed after you dropped it. Look at it again"},
		{name: "a folder that isn't there", away: true, next: "The folder repo isn't there now. Look at it again on sam-laptop"},
		{name: "a folder no longer added", removed: true, next: "This folder isn't one you added. Add it, then drop this again on sam-laptop"},
		{name: "a device that takes no approval", foreign: true, next: "Drop waits for sam-laptop"},
	} {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		repo, linked := filepath.Join(root, "repo"), filepath.Join(root, "feature")
		threadTestGit(t, root, "init", "-q", "-b", "main", repo)
		threadTestWrite(t, repo, ".gitignore", "build.cache\n")
		threadTestGit(t, repo, "add", ".")
		threadTestGit(t, repo, "commit", "-q", "-m", "Initial")
		threadTestGit(t, repo, "worktree", "add", "-qb", "feature", linked)
		threadTestWrite(t, linked, "notes", "untracked\n")
		if variant.ignored {
			threadTestWrite(t, linked, "build.cache", "built\n")
		}
		h, store, evs := threadDropFixture(t, root)
		ctx, drops, log := t.Context(), h.threads.work.drops, store.log.(*threadTestLog)
		laptop, phone := evs.place.Holder, NewId()
		drops.name = func(device Id) string {
			return map[Id]string{laptop: "sam-laptop", phone: "sam-phone"}[device]
		}
		drops.asker = func(device Id) bool { return device == phone && !variant.foreign }
		drops.waiting = h.threads.work.carryDrops
		drops.wake = make(chan struct{}, 1)
		scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repo})
		if err != nil {
			t.Fatal(err)
		}
		finding := threadTestFindings(scan)["worktree:feature"]
		if finding == nil {
			t.Fatalf("%s: the scan found %+v", variant.name, scan.Findings)
		}
		finding.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
		filed := threadActionFixture(t, store, finding)

		log.writer, evs.place.Holder = phone, phone
		choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
		sheet, err := h.PreviewThread(ctx, choice)
		if err != nil || !slices.Contains(sheet.Lines, "Drop waits for sam-laptop") || sheet.Loss.Worktree != linked {
			t.Fatalf("%s: the phone's sheet %+v, %v", variant.name, sheet, err)
		}
		if err := h.ApplyThread(ctx, choice, sheet.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		waiting, err := store.Get(ctx, filed.Thread.Id)
		if err != nil || waiting.Thread.State != ThreadStateOpen || waiting.Thread.Next != "Drop waits for sam-laptop" || waiting.Thread.DropMillis == 0 {
			t.Fatalf("%s: the thread on the phone %+v, %v", variant.name, waiting, err)
		}
		if err := h.threads.work.carryDrops(ctx); err != nil || len(evs.body) != 0 {
			t.Fatalf("%s: the phone carried out the laptop's part: %v", variant.name, err)
		}

		log.writer, evs.place.Holder = laptop, laptop
		if variant.changed {
			threadTestWrite(t, linked, "notes", "untracked, and written since\n")
		}
		disk := t.TempDir()
		if variant.away {
			for _, folder := range []string{repo, linked} {
				if err := os.Rename(folder, filepath.Join(disk, filepath.Base(folder))); err != nil {
					t.Fatal(err)
				}
			}
		}
		if variant.removed {
			if err := (&ThreadMonitor{local: drops.local, folders: map[string]map[string]threadFolderFinding{}}).saveFolders(); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.ThreadReview(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case <-drops.wake:
		default:
			t.Errorf("%s: reading the review on the laptop woke no one", variant.name)
		}
		if err := h.threads.work.carryDrops(ctx); (err != nil) != variant.foreign {
			t.Fatalf("%s: %v", variant.name, err)
		}
		after, err := store.Get(ctx, filed.Thread.Id)
		if err != nil {
			t.Fatal(err)
		}
		if variant.away {
			// back again, its work is still the open thread's
			for _, folder := range []string{repo, linked} {
				if err := os.Rename(filepath.Join(disk, filepath.Base(folder)), folder); err != nil {
					t.Fatal(err)
				}
			}
			if again := threadActionFixture(t, store, finding.Clone()); again.Thread.Id != filed.Thread.Id || again.Thread.State != ThreadStateOpen {
				t.Errorf("the scan once the folder is back filed %+v", again.Thread)
			}
		}
		_, gone := os.Stat(linked)
		if variant.next != "" {
			if gone != nil || len(evs.body) != 0 || after.Thread.State != ThreadStateOpen || after.Thread.Next != variant.next ||
				(after.Thread.DropMillis != 0) != variant.foreign {
				t.Errorf("%s: gone %v, archived %d bytes, %+v", variant.name, gone, len(evs.body), after.Thread)
			}
			continue
		}
		if !os.IsNotExist(gone) || len(evs.body) == 0 || after.Thread.State != ThreadStateDropped || after.Thread.DropMillis != 0 || after.Thread.Next != "" {
			t.Errorf("%s: gone %v, archived %d bytes, %+v", variant.name, gone, len(evs.body), after.Thread)
		}
		if branch := strings.TrimSpace(threadTestGit(t, repo, "branch", "--list", "feature")); branch == "" {
			t.Errorf("%s: the drop of a worktree took its branch", variant.name)
		}
	}
}

// The sheet reads the folder again where the work moved on since the last scan, so what it lists is what is there. It does
// so too for a thread the vault has yet to take (THR-12).
func TestThreadDropSheetShowsTheWorkAsItIsNow(t *testing.T) {
	for _, pending := range []bool{false, true} {
		root, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		repo, linked := filepath.Join(root, "repo"), filepath.Join(root, "feature")
		threadTestGit(t, root, "init", "-q", "-b", "main", repo)
		threadTestGit(t, repo, "commit", "-q", "--allow-empty", "-m", "Initial")
		threadTestGit(t, repo, "worktree", "add", "-qb", "feature", linked)
		threadTestWrite(t, linked, "notes", "first\n")
		h, store, evs := threadDropFixture(t, root)
		ctx := t.Context()
		scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repo})
		if err != nil {
			t.Fatal(err)
		}
		finding := threadTestFindings(scan)["worktree:feature"]
		finding.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
		store.log.(*threadTestLog).held = pending
		filed := threadActionFixture(t, store, finding)
		choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
		first, err := h.PreviewThread(ctx, choice)
		if err != nil {
			t.Fatal(err)
		}
		threadTestWrite(t, linked, "notes", "first\nsecond\n")
		if err := h.ApplyThread(ctx, choice, first.Digest, SidecarActConfirmed); err == nil || len(evs.body) != 0 {
			t.Fatalf("a changed file was removed under the earlier sheet: %v", err)
		}
		second, err := h.PreviewThread(ctx, choice)
		if err != nil || second.Digest == first.Digest || len(second.Loss.Files) != 1 || second.Loss.Files[0].Size != int64(len("first\nsecond\n")) {
			t.Fatalf("the sheet after the change %+v, %v", second, err)
		}
		if err := h.ApplyThread(ctx, choice, second.Digest, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(linked); !os.IsNotExist(err) {
			t.Fatalf("the worktree stands after its drop: %v", err)
		}
	}
}
