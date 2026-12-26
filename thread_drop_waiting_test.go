//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// A drop that waits for the device that holds the work (thread_drop_waiting.go).

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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
		if variant.foreign {
			if err := h.threads.work.carryDrops(ctx); err == nil {
				t.Fatalf("%s: a drop its device takes no approval of was carried out", variant.name)
			}
		} else if next := drops.nextCleanup(ctx); next.Equal(h.clock.Now().Add(drops.settings.FolderInterval)) {
			// the monitor's round, which comes again that soon only where a part of it failed
			t.Fatalf("%s: the laptop's round failed", variant.name)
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

// The laptop's scan wrote a version of the thread before it saw the phone's drop. The drop still waits, whichever of the
// two came later, and the laptop carries it out where the work is what the person dropped, or asks again; either way the
// thread is one again, and the person can decide on it.
func TestThreadWaitingDropStandsBesideAScanOfItsHolder(t *testing.T) {
	for _, variant := range []struct {
		name string
		// the scan came after the drop, and found other work than it
		later   bool
		changed bool
	}{
		{name: "seen again before"},
		{name: "seen again after", later: true},
		{name: "changed before", changed: true},
		{name: "changed after", later: true, changed: true},
	} {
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
		ctx, drops, log, clock := t.Context(), h.threads.work.drops, store.log.(*threadTestLog), h.clock.(*harnessTestClock)
		laptop, phone := evs.place.Holder, NewId()
		drops.name = func(device Id) string { return map[Id]string{laptop: "sam-laptop", phone: "sam-phone"}[device] }
		drops.asker = func(device Id) bool { return device == phone }
		found := func() *Thread {
			scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repo})
			if err != nil {
				t.Fatal(err)
			}
			finding := threadTestFindings(scan)["worktree:feature"]
			finding.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
			return finding
		}
		filed := threadActionFixture(t, store, found())

		write := func(writer Id, thread *Thread) {
			clock.Advance(time.Minute)
			log.writer = writer
			if _, err := store.Put(ctx, &ThreadPutArgs{Thread: thread, Replaces: filed}); err != nil {
				t.Fatal(err)
			}
		}
		scan := func() {
			if variant.changed {
				threadTestWrite(t, linked, "notes", "first\nsecond\n")
			}
			again, _ := threadMergeFiling(filed.Thread, found(), false, clock.Now().Add(24*time.Hour).UnixMilli(), store.Settings())
			write(laptop, again)
		}
		drop := func() {
			dropped := filed.Thread.Clone()
			dropped.DropMillis, dropped.Next = clock.Now().UnixMilli(), "Drop waits for sam-laptop"
			dropped.Source.SidecarId = &laptop
			write(phone, dropped)
		}
		for _, step := range map[bool][]func(){false: {scan, drop}, true: {drop, scan}}[variant.later] {
			step()
		}

		waiting, err := store.Get(ctx, filed.Thread.Id)
		if err != nil || !waiting.Forked || waiting.Thread.DropMillis == 0 || waiting.Thread.Next != "Drop waits for sam-laptop" {
			t.Fatalf("%s: the drop beside the scan %+v, %v", variant.name, waiting, err)
		}
		log.writer = laptop
		if err := h.threads.work.carryDrops(ctx); err != nil {
			t.Fatalf("%s: %v", variant.name, err)
		}
		after, err := store.Get(ctx, filed.Thread.Id)
		if err != nil || after.Forked || after.Thread.DropMillis != 0 {
			t.Fatalf("%s: the thread after %+v, %v", variant.name, after, err)
		}
		if _, gone := os.Stat(linked); variant.changed != (gone == nil) || variant.changed != (len(evs.body) == 0) {
			t.Fatalf("%s: gone %v, archived %d bytes", variant.name, gone, len(evs.body))
		}
		if !variant.changed {
			if after.Thread.State != ThreadStateDropped {
				t.Errorf("%s: carried out, the thread reads %+v", variant.name, after.Thread)
			}
			continue
		}
		if after.Thread.State != ThreadStateOpen || after.Thread.Next != threadDropChanged {
			t.Errorf("%s: asked again, the thread reads %+v", variant.name, after.Thread)
		}
		if _, err := h.PreviewThread(ctx, &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}); err != nil {
			t.Errorf("%s: the drop looked at again: %v", variant.name, err)
		}
	}
}

// The person drops a worktree on their phone, and a file in it is larger than an archive holds. The laptop removes nothing
// and says why, instead of leaving the thread to wait for it on every sweep.
func TestThreadWaitingDropOfALargeFileAsksAgain(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo, linked := filepath.Join(root, "repo"), filepath.Join(root, "feature")
	threadTestGit(t, root, "init", "-q", "-b", "main", repo)
	threadTestGit(t, repo, "commit", "-q", "--allow-empty", "-m", "Initial")
	threadTestGit(t, repo, "worktree", "add", "-qb", "feature", linked)
	threadTestWrite(t, linked, "capture.bin", strings.Repeat("0123456789abcdef", 256))
	h, store, evs := threadDropFixture(t, root)
	ctx, drops, log := t.Context(), h.threads.work.drops, store.log.(*threadTestLog)
	laptop, phone := evs.place.Holder, NewId()
	drops.name = func(device Id) string { return map[Id]string{laptop: "sam-laptop", phone: "sam-phone"}[device] }
	drops.asker = func(device Id) bool { return device == phone }
	scan, err := ThreadScanRepository(ctx, &ThreadScanArgs{Path: repo})
	if err != nil {
		t.Fatal(err)
	}
	finding := threadTestFindings(scan)["worktree:feature"]
	if finding == nil {
		t.Fatalf("the scan found %+v", scan.Findings)
	}
	finding.Source = ThreadSource{Kind: ThreadSourceFolder, Folder: root}
	filed := threadActionFixture(t, store, finding)

	log.writer, evs.place.Holder = phone, phone
	choice := &ThreadChoice{Id: threadReviewId(filed.Thread.Id), Verb: ThreadDrop}
	sheet, err := h.PreviewThread(ctx, choice)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyThread(ctx, choice, sheet.Digest, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}

	log.writer, evs.place.Holder = laptop, laptop
	settings := store.Settings()
	settings.Scan.Git.FileByteCount = 1024
	if err := h.threads.work.carryDrops(ctx); err != nil {
		t.Errorf("the drop goes on waiting: %v", err)
	}
	after, err := store.Get(ctx, filed.Thread.Id)
	if err != nil {
		t.Fatal(err)
	}
	// the sentence, with the limits that people have, is whole in the thread's next step
	why := threadDropRefused(ErrGitFileTooLarge, DefaultThreadSettings()).Error()
	if !strings.Contains(why, "128 MB at most and 50 MB a file") || settings.NextMaxCharCount < len(why) {
		t.Errorf("%d characters of %d: %q", len(why), settings.NextMaxCharCount, why)
	}
	if after.Thread.State != ThreadStateOpen || after.Thread.DropMillis != 0 || !strings.Contains(after.Thread.Next, "more work than an archive takes") {
		t.Errorf("the thread %+v", after.Thread)
	}
	if _, err := os.Lstat(filepath.Join(linked, "capture.bin")); err != nil || len(evs.body) != 0 {
		t.Errorf("the file %v, archived %d bytes", err, len(evs.body))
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
