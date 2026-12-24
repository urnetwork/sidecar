//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A repository of one commit whose tree needs the git-lfs object of content, as the pruning device's mount holds it.
type lfsPruneRepository struct {
	git *sidecar.EvsLfsGitRepo
	tip sidecar.EvsGitOid
}

func newLfsPruneRepository(t *testing.T, content []byte, clock sidecar.Clock) *lfsPruneRepository {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no system git")
	}
	dir := t.TempDir()
	at := clock.Now().UTC().Format(time.RFC3339)
	git := func(args ...string) string {
		t.Helper()
		command := exec.Command(gitPath, append([]string{"-C", dir}, args...)...)
		command.Env = []string{
			"HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "PATH=" + os.Getenv("PATH"), "GIT_COMMITTER_DATE=" + at, "GIT_AUTHOR_DATE=" + at,
			"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.invalid", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.invalid",
		}
		out, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "--bare", "store.git")
	git("init", "-q", "work")
	for name, body := range map[string]string{
		".gitattributes": "*.bin filter=lfs\n",
		"o.bin":          fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%x\nsize %d\n", sha256.Sum256(content), len(content)),
	} {
		if err := os.WriteFile(filepath.Join(dir, "work", name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(dir, "work")
	git("-C", work, "-c", "filter.lfs.clean=cat", "add", ".")
	git("-C", work, "commit", "-q", "-m", "with its object")
	git("-C", work, "push", "-q", filepath.Join(dir, "store.git"), "HEAD:refs/heads/main")
	oid, err := hex.DecodeString(git("-C", work, "rev-parse", "HEAD"))
	if err != nil {
		t.Fatal(err)
	}
	settings := sidecar.DefaultEvsSettings()
	runner, err := sidecar.NewEvsGitRunner(t.Context(), gitPath, t.TempDir(), settings, clock)
	if err != nil {
		t.Fatal(err)
	}
	return &lfsPruneRepository{git: &sidecar.EvsLfsGitRepo{Git: runner, Dir: filepath.Join(dir, "store.git"), Settings: settings}, tip: sidecar.EvsGitOid(oid)}
}

// The daily prune by device, whose mount holds the repository's one tip.
func (self *lfsPruneRepository) prune(device *epochDevice, refuse func(ctx context.Context) error) (*sidecar.EvsLfsPruneResult, error) {
	return sidecar.EvsLfsPrune(device.world.ctx, &sidecar.EvsLfsPruneArgs{
		Store: sidecar.NewEvsLfsStore(device.repo),
		Git:   self.git,
		Tips: func(ctx context.Context) ([]*sidecar.EvsLfsPruneTip, error) {
			return []*sidecar.EvsLfsPruneTip{{RefId: sidecar.NewId(), RefName: []byte("main"), Version: 1, Tip: &self.tip}}, nil
		},
		PushedSince: func(context.Context, []*sidecar.EvsLfsPruneTip, time.Time) ([]sidecar.EvsGitOid, error) {
			return nil, nil
		},
		IsAdmin: func(sidecar.Id, uint64) (bool, error) { return true, nil },
		Refuse:  refuse,
	})
}

// The daily git-lfs prune on a device of the store a repo leaves, at every step of the repo's move, run whole there or
// with its reads done before the move began and its removal held until then, and the store's purge right after it. Until
// the cut the removal is a write like any other and moves with the repo; from the cut on the store takes none, so
// nothing is removed. The move ends done each time, the object the branch needs whole in the new store, and the next
// prune there takes the one nothing needs.
func TestStorageMigrateBesideAGitLfsPrune(t *testing.T) {
	for _, point := range []struct {
		name string
		// the engine's barrier, or the request it is
		barrier sidecar.StorageMigrateBarrier
		cut     bool
	}{
		{name: "before the copy", barrier: sidecar.StorageMigrateBarrierCopy},
		{name: "during the copy"},
		{name: "right before the cut"},
		{name: "after the cut", barrier: sidecar.StorageMigrateBarrierFinal, cut: true},
		{name: "before the check", barrier: sidecar.StorageMigrateBarrierVerify, cut: true},
		{name: "before the new store opens", barrier: sidecar.StorageMigrateBarrierActivate, cut: true},
		{name: "before the old store lets go", barrier: sidecar.StorageMigrateBarrierFree, cut: true},
	} {
		for _, held := range []bool{false, true} {
			what := fmt.Sprintf("%s, held %t", point.name, held)
			store := newVersionlessWorld(t)
			mirrorWorldAdmin(store, "w")
			writer := store.format2Device("w")
			needed, unneeded := versionlessContent("an object the branch needs", 40*1024), versionlessContent("an object nothing needs", 40*1024)
			for _, content := range [][]byte{needed, unneeded} {
				if _, err := sidecar.NewEvsLfsStore(writer.repo).Put(store.ctx, sha256.Sum256(content), int64(len(content)), bytes.NewReader(content)); err != nil {
					t.Fatal(err)
				}
			}
			repository := newLfsPruneRepository(t, needed, store.clock)
			store.clock.Advance(31 * 24 * time.Hour)
			// a month on, a device's next write turns the repo's key, which this world's groups step brings over only
			// where it turned before the move
			if _, err := writer.write("notes", []byte("a month later")); err != nil {
				t.Fatal(err)
			}
			world := newMigrateWorldOf(t, store, writer)
			world.admitFormat2(world.destination.host, "  reseed: true\n")
			purger := world.startPurger()

			var result *sidecar.EvsLfsPruneResult
			var pruneErr error
			run := func() { result, pruneErr = repository.prune(writer, nil) }
			if held {
				read, remove, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
				go func() {
					defer close(done)
					asked := 0
					result, pruneErr = repository.prune(writer, func(context.Context) error {
						if asked += 1; asked == 2 {
							close(read)
							<-remove
						}
						return nil
					})
				}()
				select {
				case <-read:
				case <-done:
					t.Fatalf("%s: the prune ended before its removal: %+v, %v", what, result, pruneErr)
				}
				run = func() {
					close(remove)
					<-done
				}
			}
			ran := false
			reach := func() {
				if ran {
					return
				}
				ran = true
				run()
				world.purgeDue(purger)
				if !point.cut {
					// what the purge took is no longer the source's to keep
					world.held = world.sourceSegments()
				}
			}
			switch point.name {
			case "during the copy":
				world.destination.before = func(request *http.Request) {
					if strings.HasSuffix(request.URL.Path, "/migrate") {
						reach()
					}
				}
			case "right before the cut":
				world.source.before = func(request *http.Request) {
					if strings.HasSuffix(request.URL.Path, "/move") {
						reach()
					}
				}
			}
			engine := world.engine(func(barrier sidecar.StorageMigrateBarrier, _ sidecar.Id, _ sidecar.Id) error {
				if point.barrier != "" && barrier == point.barrier {
					reach()
				}
				return nil
			})
			world.propose(engine)
			migration, err := engine.Start(world.ctx, world.migrationId, world.holderId, sidecar.SidecarActConfirmed)
			if err != nil || !ran {
				t.Fatalf("%s: the move, the prune ran %t: %v", what, ran, err)
			}
			world.checkMoved(migration, nil)
			removed := []sidecar.EvsLfsOid{sha256.Sum256(unneeded)}
			if point.cut {
				if pruneErr == nil || len(result.Removed) != 0 {
					t.Fatalf("%s: a prune of a store that was cut: %+v, %v", what, result, pruneErr)
				}
			} else if pruneErr != nil || !slices.Equal(result.Removed, removed) {
				t.Fatalf("%s: the prune: %+v, %v", what, result, pruneErr)
			}

			world.useStore(world.destination)
			keeper := world.format2Device("w")
			moved := sidecar.NewEvsLfsStore(keeper.repo)
			whole := func(content []byte) bool {
				out := &bytes.Buffer{}
				_, err := moved.Get(world.ctx, sha256.Sum256(content), out)
				return err == nil && bytes.Equal(out.Bytes(), content)
			}
			if !whole(needed) || whole(unneeded) != point.cut {
				t.Fatalf("%s: in the new store the needed object is whole %t, the other %t", what, whole(needed), whole(unneeded))
			}
			if !point.cut {
				removed = nil
			}
			if result, err := repository.prune(keeper, nil); err != nil || !slices.Equal(result.Removed, removed) || !whole(needed) {
				t.Fatalf("%s: the new store's prune: %+v, %v", what, result, err)
			}
			world.useStore(world.source)
		}
	}
}
