//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The git-lfs prune's reads on a real mount that stock git pushes to: the commits pushes introduced within the window,
// with and without marks; a push, a touch, a force push to an ancestor and a new ref at old history racing the prune
// after its start and before its removal; a ref evs leaves out and a commit git gc took each removing nothing; and the
// age git gc prunes by in a repo that keeps git-lfs objects.

package sidecar

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A mounted repo with a git-lfs store, a stock git clone of it, and the prune over both.
type evsTestMountPrune struct {
	t         *testing.T
	publisher *evsTestPublisher
	receiver  *evsTestReceiver
	repo      *EvsRepo
	store     *EvsLfsStore
	dir       string
	marks     map[Id]EvsLfsPruneMark
}

// That repo, taking format 2, with its clone; no object is pushed yet.
func newEvsTestMountPrune(t *testing.T) *evsTestMountPrune {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	writer := publisher.writer
	writer.server.format2 = true
	writer.test.client.SetFormat2Source(func() bool { return true })
	writer.test.client.EnableFormat2Reader()
	writer.world.otherRef(EvsLfsRefName).mode = protocol.EvsRefMode_EVS_REF_FILE
	receiver := newEvsTestReceiver(t, publisher)
	return &evsTestMountPrune{
		t: t, publisher: publisher, receiver: receiver, repo: writer.repo, store: NewEvsLfsStore(writer.repo),
		dir: receiver.clone(), marks: map[Id]EvsLfsPruneMark{},
	}
}

// The clock the repo's writer runs on.
func (self *evsTestMountPrune) clock() *evsTestClock {
	return self.publisher.writer.test.clock
}

// The clone's git, its commits dated at.
func (self *evsTestMountPrune) git(at time.Time, args ...string) string {
	self.t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		self.t.Skip("no system git")
	}
	command := exec.Command(gitPath, append([]string{"-C", self.dir}, args...)...)
	command.Env = []string{
		"HOME=" + self.t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "PATH=" + os.Getenv("PATH"),
		"GIT_COMMITTER_DATE=" + at.UTC().Format(time.RFC3339), "GIT_AUTHOR_DATE=" + at.UTC().Format(time.RFC3339),
	}
	out, err := command.CombinedOutput()
	if err != nil {
		self.t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// Commits files, a nil one removed, dated at.
func (self *evsTestMountPrune) commit(at time.Time, message string, files map[string]*string) EvsGitOid {
	self.t.Helper()
	for path, content := range files {
		self.publisher.writer.server.know(path)
		full := filepath.Join(self.dir, path)
		if content == nil {
			if err := os.Remove(full); err != nil {
				self.t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(full, []byte(*content), 0o600); err != nil {
			self.t.Fatal(err)
		}
	}
	self.git(at, "add", "-A")
	self.git(at, "commit", "-q", "--allow-empty", "-m", message)
	return self.head()
}

// The commit the clone's HEAD names.
func (self *evsTestMountPrune) head() EvsGitOid {
	self.t.Helper()
	oid, err := evsGitOidDecodeHex([]byte(self.git(self.clock().Now(), "rev-parse", "HEAD")))
	if err != nil {
		self.t.Fatal(err)
	}
	return oid
}

// Pushes what evs has to take.
func (self *evsTestMountPrune) push(args ...string) {
	self.t.Helper()
	for _, arg := range args {
		// the stand-in serves a ref once its world is made
		if _, name, found := strings.Cut(arg, ":refs/heads/"); found {
			self.publisher.ref(name)
		} else if _, name, found := strings.Cut(arg, ":refs/tags/"); found {
			self.publisher.ref(evsGitTagPrefix + name)
		}
	}
	if out, ok := self.receiver.push(self.dir, append([]string{"origin"}, args...)...); !ok {
		self.t.Fatalf("push %v: %s", args, out)
	}
}

// Stores content, answering its pointer and oid.
func (self *evsTestMountPrune) put(content string) (*string, EvsLfsOid) {
	self.t.Helper()
	pointer, oid := evsTestLfsPointerOf([]byte(content))
	self.publisher.writer.server.know(EvsLfsPath(oid))
	if _, err := self.store.Put(context.Background(), oid, int64(len(content)), strings.NewReader(content)); err != nil {
		self.t.Fatal(err)
	}
	return &pointer, oid
}

// Whether the store says that it still has oid.
func (self *evsTestMountPrune) present(oid EvsLfsOid) bool {
	self.t.Helper()
	objects, err := NewEvsLfsStore(self.repo).Newest(context.Background(), []EvsLfsOid{oid}, true)
	if err != nil {
		self.t.Fatal(err)
	}
	return objects[0].Present()
}

// The prune's arguments over the mount and the store, as a host gives them.
func (self *evsTestMountPrune) args() *EvsLfsPruneArgs {
	mount := self.receiver.mount
	return &EvsLfsPruneArgs{
		Store: self.store, Git: &EvsLfsGitRepo{Git: mount.git, Dir: mount.BareDir, Settings: self.repo.client.settings},
		Tips: EvsLfsMountTips(mount, self.repo), PushedSince: EvsLfsMountPushedSince(mount, self.repo, self.marks),
		IsAdmin: evsTestLfsAdmin(true),
	}
}

// The commits pushed since, sorted, read with marks.
func (self *evsTestMountPrune) pushedSince(since time.Time, marks map[Id]EvsLfsPruneMark) ([]EvsGitOid, error) {
	self.t.Helper()
	ctx := context.Background()
	tips, err := EvsLfsMountTips(self.receiver.mount, self.repo)(ctx)
	if err != nil {
		self.t.Fatal(err)
	}
	commits, err := EvsLfsMountPushedSince(self.receiver.mount, self.repo, marks)(ctx, tips, since)
	slices.SortFunc(commits, func(a EvsGitOid, b EvsGitOid) int { return strings.Compare(a.String(), b.String()) })
	return commits, err
}

// A pointer to text, for the fields where none is nil.
func evsTestText(text string) *string {
	return &text
}

// The attributes that make a .bin a pointer.
const evsTestLfsAttributes = "*.bin filter=lfs\n"

// The commits of the window are those its pushes introduced, whatever their dates: an old commit pushed late, one on a
// branch deleted since and one forced away since are, a branch made anew at old history adds none, and what was pushed
// before the window is none but the tip that stood as it began and was moved since. A mark changes no answer: not one that stands, nor one of a longer window or another log.
func TestEvsLfsMountPushedSince(t *testing.T) {
	prune := newEvsTestMountPrune(t)
	clock := prune.clock()
	const day = 24 * time.Hour
	begin := clock.Now()
	aged := prune.commit(begin.Add(-100*day), "aged", map[string]*string{"aged.txt": evsTestText("aged")})
	prune.push("HEAD:refs/heads/main")
	clock.advance(40 * day)
	since := clock.Now().Add(-1 * day)
	longSince := begin.Add(-1 * day)
	// a commit dated long ago, pushed now on a branch that goes again
	prune.git(clock.Now(), "checkout", "-q", "-b", "gone")
	gone := prune.commit(begin.Add(-90*day), "gone", map[string]*string{"gone.txt": evsTestText("gone")})
	prune.push("HEAD:refs/heads/gone")
	prune.push(":refs/heads/gone")
	// one on main, forced away for another
	prune.git(clock.Now(), "checkout", "-q", "--detach", aged.String())
	forced := prune.commit(begin.Add(-80*day), "forced", map[string]*string{"forced.txt": evsTestText("forced")})
	prune.push("HEAD:refs/heads/main")
	prune.git(clock.Now(), "checkout", "-q", "--detach", aged.String())
	stands := prune.commit(begin.Add(-70*day), "stands", map[string]*string{"stands.txt": evsTestText("stands")})
	prune.push("--force", "HEAD:refs/heads/main")
	prune.push(aged.String() + ":refs/heads/again")
	want := func(commits ...EvsGitOid) []EvsGitOid {
		slices.SortFunc(commits, func(a EvsGitOid, b EvsGitOid) int { return strings.Compare(a.String(), b.String()) })
		return commits
	}
	marks := map[Id]EvsLfsPruneMark{}
	for _, c := range []struct {
		what  string
		since time.Time
		marks map[Id]EvsLfsPruneMark
		want  []EvsGitOid
	}{
		{what: "no marks", since: since, want: want(aged, gone, forced, stands)},
		{what: "marks made", since: since, marks: marks, want: want(aged, gone, forced, stands)},
		{what: "marks used", since: since, marks: marks, want: want(aged, gone, forced, stands)},
		{what: "a longer window than the marks'", since: longSince, marks: marks, want: want(aged, gone, forced, stands)},
		{what: "a window past every push", since: clock.Now().Add(time.Hour), marks: marks, want: want()},
		{what: "back to the window", since: since, marks: marks, want: want(aged, gone, forced, stands)},
	} {
		if got, err := prune.pushedSince(c.since, c.marks); err != nil || !slices.Equal(got, c.want) {
			t.Fatalf("%s: %v, %v, want %v", c.what, got, err, c.want)
		}
	}
	mainId := prune.publisher.ref("main").refId
	mark := marks[mainId]
	if mark.Version != 1 || mark.BeforeMs != since.UnixMilli() {
		t.Fatalf("main's mark %+v", mark)
	}
	mark.Chain[0] ^= 1
	marks[mainId] = mark
	if got, err := prune.pushedSince(since, marks); err != nil || !slices.Equal(got, want(aged, gone, forced, stands)) {
		t.Fatalf("a mark of another log: %v, %v", got, err)
	}
	if marks[mainId].Chain == mark.Chain {
		t.Fatal("a mark of another log was kept")
	}
}

// A write that races the prune, after its start's clock read or between its reads and its removal, never loses an
// object: a push whose tip needs the aged object, a touch, a force push back to the ancestor that needs it and a new
// ref there each keep it, while an object nothing needs goes in the same prune.
func TestEvsLfsPruneRacedByAWrite(t *testing.T) {
	const day = 24 * time.Hour
	races := []struct {
		what string
		race func(prune *evsTestMountPrune, ancestor EvsGitOid, pointer *string, oid EvsLfsOid)
	}{
		{what: "a push", race: func(prune *evsTestMountPrune, _ EvsGitOid, pointer *string, _ EvsLfsOid) {
			prune.commit(prune.clock().Now(), "needs it again", map[string]*string{"o.bin": pointer})
			prune.push("HEAD:refs/heads/main")
		}},
		{what: "a touch", race: func(prune *evsTestMountPrune, _ EvsGitOid, _ *string, oid EvsLfsOid) {
			other := NewEvsLfsStore(prune.repo)
			objects, err := other.Newest(context.Background(), []EvsLfsOid{oid}, true)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := other.Touch(context.Background(), objects); err != nil {
				t.Fatal(err)
			}
		}},
		{what: "a force push to an ancestor", race: func(prune *evsTestMountPrune, ancestor EvsGitOid, _ *string, _ EvsLfsOid) {
			prune.push("--force", ancestor.String()+":refs/heads/main")
		}},
		{what: "a new ref at old history", race: func(prune *evsTestMountPrune, ancestor EvsGitOid, _ *string, _ EvsLfsOid) {
			prune.push(ancestor.String() + ":refs/heads/old")
		}},
	}
	for _, race := range races {
		for _, atStart := range []bool{true, false} {
			prune := newEvsTestMountPrune(t)
			pointer, raced := prune.put("a raced object")
			_, unneeded := prune.put("an unneeded object")
			ancestor := prune.commit(prune.clock().Now(), "A", map[string]*string{".gitattributes": evsTestText(evsTestLfsAttributes), "o.bin": pointer})
			prune.push("HEAD:refs/heads/main")
			prune.commit(prune.clock().Now(), "B", map[string]*string{"o.bin": nil})
			prune.push("HEAD:refs/heads/main")
			prune.clock().advance(31 * day)
			args := prune.args()
			ran := false
			run := func(context.Context) {
				if !ran {
					ran = true
					race.race(prune, ancestor, pointer, raced)
				}
			}
			reruns := 1
			if atStart {
				args.afterStart, reruns = run, 0
			} else {
				args.beforeRemove = run
			}
			result, err := EvsLfsPrune(context.Background(), args)
			if err != nil || !ran || result.RerunCount != reruns || len(result.Removed) != 1 || result.Removed[0] != unneeded {
				t.Fatalf("%s, at the start %t: %+v, %v", race.what, atStart, result, err)
			}
			if !prune.present(raced) || prune.present(unneeded) {
				t.Fatalf("%s, at the start %t: the raced object stands %t, the unneeded one %t", race.what, atStart, prune.present(raced), prune.present(unneeded))
			}
		}
	}
}

// What a ref's tip needed as the window began stays for the window after the ref let go of it, however old its commit
// and its object are: a file a push takes out, one of a branch deleted or forced back to an ancestor, and one of an
// annotated tag deleted. The branch or tag put back within the window finds it, and past the window it goes.
func TestEvsLfsPruneKeepsWhatStoodInTheWindow(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		what string
		// where the commit that needs the object is pushed, and what lets go of it and puts it back
		ref     string
		letGo   func(prune *evsTestMountPrune, ancestor EvsGitOid)
		putBack string
	}{
		{what: "a file taken out", ref: "refs/heads/main", putBack: "refs/heads/again", letGo: func(prune *evsTestMountPrune, _ EvsGitOid) {
			prune.commit(prune.clock().Now(), "without it", map[string]*string{"o.bin": nil})
			prune.push("HEAD:refs/heads/main")
		}},
		{what: "a branch forced back", ref: "refs/heads/main", putBack: "refs/heads/main", letGo: func(prune *evsTestMountPrune, ancestor EvsGitOid) {
			prune.push("--force", ancestor.String()+":refs/heads/main")
		}},
		{what: "a branch deleted", ref: "refs/heads/side", putBack: "refs/heads/side", letGo: func(prune *evsTestMountPrune, _ EvsGitOid) {
			prune.push(":refs/heads/side")
		}},
		{what: "a tag deleted", ref: "refs/tags/v1", putBack: "refs/tags/v1", letGo: func(prune *evsTestMountPrune, _ EvsGitOid) {
			prune.push(":refs/tags/v1")
		}},
	} {
		for _, back := range []bool{false, true} {
			prune := newEvsTestMountPrune(t)
			pointer, needed := prune.put("a needed object")
			_, unneeded := prune.put("an unneeded object")
			ancestor := prune.commit(prune.clock().Now(), "before it", map[string]*string{".gitattributes": evsTestText(evsTestLfsAttributes)})
			prune.push("HEAD:refs/heads/main")
			prune.commit(prune.clock().Now(), "with it", map[string]*string{"o.bin": pointer})
			tip := "HEAD"
			if strings.HasPrefix(c.ref, evsGitTagPrefix) {
				tip = "refs/tags/local"
				prune.git(prune.clock().Now(), "tag", "-a", "-m", "a release", "local")
			}
			prune.push(tip + ":" + c.ref)
			tip = prune.git(prune.clock().Now(), "rev-parse", tip)
			prune.clock().advance(60 * day)
			run := func(what string, want ...EvsLfsOid) {
				t.Helper()
				result, err := EvsLfsPrune(context.Background(), prune.args())
				if err != nil || !slices.Equal(result.Removed, want) {
					t.Fatalf("%s, %s: %+v, %v, want %v removed", c.what, what, result, err, want)
				}
			}
			run("while it stands", unneeded)
			c.letGo(prune, ancestor)
			prune.clock().advance(1 * day)
			run("a day later")
			prune.clock().advance(28 * day)
			run("late in the window")
			if back {
				prune.push("--force", tip+":"+c.putBack)
				prune.clock().advance(60 * day)
				run("put back")
				if !prune.present(needed) {
					t.Fatalf("%s: what was put back lacks its object", c.what)
				}
				continue
			}
			prune.clock().advance(2 * day)
			run("past the window", needed)
		}
	}
}

// A replacement a person keeps in the mount's repository (git-replace(1)) hides no requirement: every other device
// checks out the commit as it is.
func TestEvsLfsPrunePassesOverAReplacement(t *testing.T) {
	prune := newEvsTestMountPrune(t)
	ctx := context.Background()
	pointer, needed := prune.put("a needed object")
	without := prune.commit(prune.clock().Now(), "without it", map[string]*string{".gitattributes": evsTestText(evsTestLfsAttributes)})
	with := prune.commit(prune.clock().Now(), "with it", map[string]*string{"o.bin": pointer})
	prune.push("HEAD:refs/heads/main")
	if _, err := prune.receiver.mount.Git(ctx, "update-ref", "refs/replace/"+with.String(), without.String()); err != nil {
		t.Fatal(err)
	}
	prune.clock().advance(60 * 24 * time.Hour)
	if result, err := EvsLfsPrune(ctx, prune.args()); err != nil || len(result.Removed) != 0 || result.RequiredCount != 1 || !prune.present(needed) {
		t.Fatalf("a tip with a replacement: %+v, %v", result, err)
	}
}

// What the mount cannot vouch for removes nothing: a ref it holds that evs leaves out of its listing, and a commit
// pushed within the window that git gc took from its repository. With both back the prune runs.
func TestEvsLfsPruneRefusesWhatItsMountCannotTell(t *testing.T) {
	const day = 24 * time.Hour
	prune := newEvsTestMountPrune(t)
	ctx := context.Background()
	_, unneeded := prune.put("an unneeded object")
	first := prune.commit(prune.clock().Now(), "first", map[string]*string{"first.txt": evsTestText("first")})
	prune.push("HEAD:refs/heads/main")
	prune.push("HEAD:refs/heads/side")
	prune.clock().advance(31 * day)
	refused := func(what string, want error) {
		t.Helper()
		if result, err := EvsLfsPrune(ctx, prune.args()); !errors.Is(err, want) || len(result.Removed) != 0 || !prune.present(unneeded) {
			t.Fatalf("%s: %+v, %v", what, result, err)
		}
	}
	side := prune.publisher.writer.server.worldOf(prune.publisher.ref("side").refId)
	var withheld []*evsTestCommit
	// swaps side's commits for none, and back
	swap := func() {
		side.stateLock.Lock()
		defer side.stateLock.Unlock()
		side.commits, withheld = withheld, side.commits
	}
	swap()
	refused("a ref evs leaves out", ErrEvsLfsPruneRefMissing)
	swap()

	prune.commit(prune.clock().Now(), "forced away", map[string]*string{"away.txt": evsTestText("away")})
	prune.push("HEAD:refs/heads/main")
	prune.push("--force", first.String()+":refs/heads/main")
	if _, err := prune.receiver.mount.Git(ctx, "gc", "--quiet", "--prune=now"); err != nil {
		t.Fatal(err)
	}
	refused("a commit of the window git gc took", ErrEvsLfsPruneCommitMissing)
	prune.clock().advance(31 * day)
	if result, err := EvsLfsPrune(ctx, prune.args()); err != nil || len(result.Removed) != 1 || prune.present(unneeded) {
		t.Fatalf("once the commit is out of the window: %+v, %v", result, err)
	}
}

// Git gc keeps what nothing reaches for its own age, and in a repo that keeps git-lfs objects for the prune window
// besides, the longest one where the window cannot be told.
func TestEvsGitSyncGcKeepsTheWindowsCommits(t *testing.T) {
	const day = 24 * time.Hour
	prune := newEvsTestMountPrune(t)
	ctx := context.Background()
	engine := prune.receiver.mount.Sync()
	check := func(what string, want time.Duration) {
		t.Helper()
		if age, err := engine.gcPruneAge(ctx); err != nil || age != want {
			t.Fatalf("%s: git gc prunes past %s, %v, want %s", what, age, err, want)
		}
	}
	check("no git-lfs store", 14*day)
	prune.put("an object")
	check("the default window", 44*day)
	prune.publisher.writer.server.know(EvsLfsSettingsPath)
	write := &EvsPathWrite{
		Path: EvsLfsSettingsPath, Content: strings.NewReader("no settings"),
		Options: &EvsWriteOptions{Reserved: EvsReservedLfs, Versioning: EvsVersioningOn},
	}
	if _, err := prune.repo.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsLfsRefName, Writes: []*EvsPathWrite{write}}); err != nil {
		t.Fatal(err)
	}
	check("a window that cannot be told", 379*day)
}
