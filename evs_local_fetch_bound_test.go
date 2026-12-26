//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// When a git fetch ends: at git's silence, never at its length.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// A clock the test moves that counts how often its time is read.
type evsTestCountedClock struct {
	*testEnvelopeClock
	readCount *MonitorValue[int]
}

// Counts the reading.
func (self *evsTestCountedClock) Now() time.Time {
	now := self.testEnvelopeClock.Now()
	self.readCount.Update(func(readCount int) int { return readCount + 1 })
	return now
}

// Waits until the time was read count times.
func (self *evsTestCountedClock) awaitReadCount(count int) {
	for {
		readCount, notify := self.readCount.Get()
		if count <= readCount {
			return
		}
		<-notify
	}
}

// Whatever its time bound, a fetch ends only where git says nothing new for that long.
func TestEvsFetchOfALargeRepositoryIsNotCutWhileItMoves(t *testing.T) {
	ctx := t.Context()
	own, _ := newEvsTestImporter(t)
	island := own.mount.repo
	dir, tip := evsTestFetchSource(t)
	turn := filepath.Join(t.TempDir(), "turn")
	if err := syscall.Mkfifo(turn, 0o600); err != nil {
		t.Fatal(err)
	}
	clock := &evsTestCountedClock{testEnvelopeClock: newTestEnvelopeClock(), readCount: NewMonitorValue(0)}
	clock.firesWaits = true
	island.git = evsTestGitOnClock(t, clock, "echo moved >&2; read line < '"+turn+"'; echo moved >&2; read line < '"+turn+"'")
	next := func() {
		file, err := os.OpenFile(turn, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteString("\n"); err != nil {
			t.Error(err)
		}
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}
	reads, _ := clock.readCount.Get()
	waits, _ := clock.waitCount.Get()
	step := DefaultEvsSettings().GitCommandTimeout * 4 / 5
	fetched := make(chan error, 1)
	go func() { fetched <- island.fetchPack(ctx, dir, "+HEAD:refs/ur/test") }()

	// its start and its first word
	clock.awaitReadCount(reads + 2)
	clock.Advance(step)
	next()
	clock.awaitReadCount(reads + 3)
	// past the bound since its start, and not since its last word: it is looked at again later
	clock.Advance(step)
	for {
		waitCount, notify := clock.waitCount.Get()
		if waits+2 <= waitCount {
			break
		}
		select {
		case <-notify:
		case err := <-fetched:
			t.Fatalf("the fetch was cut while it moved: %v", err)
		}
	}
	next()
	if err := <-fetched; err != nil {
		t.Fatal(err)
	}
	if output, err := island.Git(ctx, "rev-parse", "refs/ur/test"); err != nil || string(output) != tip {
		t.Errorf("the fetched tip %q, %v, want %q", output, err, tip)
	}
}

// A fetch that says nothing ends, and the next may be silent for twice as long, up to the settings' most, until one
// comes over.
func TestEvsFetchThatWasSilentTooLongGetsMoreTimeAtItsNextTry(t *testing.T) {
	ctx := t.Context()
	own, _ := newEvsTestImporter(t)
	island := own.mount.repo
	dir, _ := evsTestFetchSource(t)
	silent := filepath.Join(t.TempDir(), "silent")
	if err := syscall.Mkfifo(silent, 0o600); err != nil {
		t.Fatal(err)
	}
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	island.git = evsTestGitOnClock(t, clock, "[ ! -e '"+silent+"' ] || read line < '"+silent+"'")
	timeouts, stateLock := []time.Duration{}, sync.Mutex{}
	clock.onAfter = func(timeout time.Duration) {
		stateLock.Lock()
		defer stateLock.Unlock()
		timeouts = append(timeouts, timeout)
	}
	silentFor := func(timeout time.Duration) {
		waits, _ := clock.waitCount.Get()
		fetched := make(chan error, 1)
		go func() { fetched <- island.fetchPack(ctx, dir, "+HEAD:refs/ur/test") }()
		clock.awaitWaitCount(waits + 1)
		clock.Advance(timeout)
		if err := <-fetched; err == nil {
			t.Error("a silent fetch is taken as done")
		}
	}
	want := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour}
	for range want {
		silentFor(time.Hour)
	}
	if err := os.Rename(silent, silent+".gone"); err != nil {
		t.Fatal(err)
	}
	if err := island.fetchPack(ctx, dir, "+HEAD:refs/ur/test"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(silent+".gone", silent); err != nil {
		t.Fatal(err)
	}
	silentFor(time.Hour)
	want = append(want, time.Hour, 5*time.Minute)
	stateLock.Lock()
	defer stateLock.Unlock()
	if !slices.Equal(timeouts, want) {
		t.Errorf("the fetches may be silent for %v, want %v", timeouts, want)
	}
}

// A command that says nothing of its progress has its whole time bounded, whatever it writes, and the end of what a
// command wrote is kept.
func TestEvsGitBoundEndsACommandAtItsTime(t *testing.T) {
	for _, moves := range []bool{false, true} {
		clock := newTestEnvelopeClock()
		clock.firesWaits = true
		ended := make(chan struct{})
		bound := &evsGitBound{clock: clock, byteCount: 4, timeout: 5 * time.Minute, moves: moves, cancel: sync.OnceFunc(func() { close(ended) }), movedAt: clock.Now()}
		bound.after(bound.timeout)
		clock.Advance(4 * time.Minute)
		if _, err := bound.Write([]byte("moved")); err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Minute)
		if moves {
			clock.awaitWaitCount(2)
			clock.Advance(4 * time.Minute)
		}
		<-ended
		if passed, output := bound.close(); !passed || string(output) != "oved" {
			t.Errorf("moves %t: ended by its bound %t, with %q", moves, passed, output)
		}
	}
}

// What a command says early, or in two writes, is heard though only the end of its error output is kept.
func TestEvsGitBoundHearsTheWholeErrorOutput(t *testing.T) {
	bound := &evsGitBound{clock: newTestEnvelopeClock(), byteCount: 32, words: slices.Concat(evsGitDiskFullWords, evsGitStarvedWords)}
	for _, part := range []string{"Reading: 1\rfatal: Out of mem", "ory, malloc failed\n", strings.Repeat("Reading: 2\r", 8)} {
		if _, err := bound.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	if !bound.said(evsGitStarvedWords) || bound.said(evsGitDiskFullWords) {
		t.Errorf("it heard %v", bound.heard)
	}
}

// Only git's own answer about its input says that the same input fails again. A git the system starved, that found no
// room, or that its time bound ended, may do it the next time.
func TestEvsGitRefusedIsItsAnswerAboutItsInput(t *testing.T) {
	for _, c := range []struct {
		exit EvsGitExitError
		want bool
	}{
		{exit: EvsGitExitError{Command: "fetch", Code: 128}, want: true},
		{exit: EvsGitExitError{Command: "rev-list", Code: 1}, want: true},
		{exit: EvsGitExitError{Command: "fetch", Code: 128, Starved: true}},
		{exit: EvsGitExitError{Command: "fetch", Code: 128, DiskFull: true}},
		{exit: EvsGitExitError{Command: "fetch", Code: -1, TimedOut: true}},
	} {
		if refused := evsGitRefused(fmt.Errorf("main: %w", &c.exit)); refused != c.want {
			t.Errorf("%+v is git's refusal: %t, want %t", c.exit, refused, c.want)
		}
	}
}

// git says that a file it streams does not match its name, and goes on to end as if it had read it: the branch that
// reaches it does not read whole.
func TestEvsGitReadsNoBranchWholeWhoseFileMismatchesItsName(t *testing.T) {
	for _, c := range []struct {
		says string
		want bool
	}{
		{says: "Reading: 1", want: true},
		{says: "error: hash mismatch 1234"},
	} {
		dir := t.TempDir()
		git := filepath.Join(dir, "git")
		if err := os.WriteFile(git, []byte("#!/bin/sh\necho '"+c.says+"' >&2\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		mount := &EvsLocalRepo{BareDir: dir, git: &EvsGitRunner{gitPath: git, home: dir, clock: newTestEnvelopeClock(), settings: DefaultEvsSettings()}}
		if whole, err := mount.readsWhole(t.Context(), EvsGitOid{1}); err != nil || whole != c.want {
			t.Errorf("a git that says %q read the branch whole: %t, %v", c.says, whole, err)
		}
	}
}

// A command that says a word now and then ends all the same, or a disk that gives a byte an hour would hold it for good.
func TestEvsGitBoundEndsACommandThatOnlyTrickles(t *testing.T) {
	clock := newTestEnvelopeClock()
	clock.firesWaits = true
	settings := DefaultEvsSettings()
	settings.GitMovingMaxTimeout = 12 * time.Minute
	runner := &EvsGitRunner{clock: clock, settings: settings}
	ended := make(chan struct{})
	start := clock.Now()
	bound := runner.bound(&EvsGitRunArgs{SilentTimeout: 5 * time.Minute}, sync.OnceFunc(func() { close(ended) }))
	bound.after(bound.timeout)
	for i, step := range []time.Duration{4 * time.Minute, 3 * time.Minute, 2 * time.Minute} {
		clock.awaitWaitCount(i + 1)
		clock.Advance(step)
		if _, err := bound.Write([]byte("moved")); err != nil {
			t.Fatal(err)
		}
		// the look it asked for at its last word
		clock.Advance(time.Minute)
	}
	<-ended
	if took := clock.Now().Sub(start); took != settings.GitMovingMaxTimeout {
		t.Errorf("it ended after %v, want %v", took, settings.GitMovingMaxTimeout)
	}
	if passed, _ := bound.close(); !passed {
		t.Error("its bound did not end it")
	}
}

// What `ur status` says of a repo that waits.
func TestEvsQueueSaysWhyALeftRepoWaits(t *testing.T) {
	for want, err := range map[string]error{
		StorageMovingSlow:     fmt.Errorf("main: %w", &EvsGitExitError{Command: "fetch", Code: -1, TimedOut: true}),
		StorageMovingDiskFull: fmt.Errorf("main: %w", &EvsGitExitError{Command: "fetch", Code: 128, DiskFull: true}),
		StorageMovingAgain:    errors.New("synthetic"),
		StorageMovingNow:      fmt.Errorf("main: %w", errEvsQueueLeftMoves),
	} {
		if got := evsQueueLeftWhy(err); got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
}

// A repository with one commit, and rev-parse's line of it.
func evsTestFetchSource(t *testing.T) (string, string) {
	t.Helper()
	git, dir := evsTestGitRunner(t), t.TempDir()
	for _, args := range [][]string{
		{"init", "--quiet"},
		{"-c", "user.name=Synthetic", "-c", "user.email=synthetic@example.com", "commit", "--quiet", "--allow-empty", "-m", "one"},
	} {
		if _, err := git.Run(context.Background(), dir, args...); err != nil {
			t.Fatal(err)
		}
	}
	tip, err := git.Run(context.Background(), dir, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return dir, string(tip)
}

// The system git on clock, whose fetch runs script first.
func evsTestGitOnClock(t *testing.T, clock Clock, script string) *EvsGitRunner {
	t.Helper()
	wrapper := filepath.Join(t.TempDir(), "git")
	text := "#!/bin/sh\nfor arg in \"$@\"; do\n\tif [ \"$arg\" = fetch ]; then\n\t\t" + script + "\n\tfi\ndone\nexec '" + evsTestGitRunner(t).Path() + "' \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	runner, err := NewEvsGitRunner(t.Context(), wrapper, t.TempDir(), DefaultEvsSettings(), clock)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}
