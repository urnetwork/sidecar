//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecartest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A repository of one commit whose tree needs the git-lfs object of content, as the pruning device's mount holds it.
type LfsPruneRepository struct {
	git *sidecar.EvsLfsGitRepo
	tip sidecar.EvsGitOid
}

func NewLfsPruneRepository(t testing.TB, content []byte, clock sidecar.Clock) *LfsPruneRepository {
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
	return &LfsPruneRepository{git: &sidecar.EvsLfsGitRepo{Git: runner, Dir: filepath.Join(dir, "store.git"), Settings: settings}, tip: sidecar.EvsGitOid(oid)}
}

// The daily prune by a device of repo, whose mount holds the repository's one tip. refuse is asked as the prune asks its
// host: at the start, and again once its reads are done, before each removing push.
func (self *LfsPruneRepository) Prune(ctx context.Context, repo *sidecar.EvsRepo, refuse func(ctx context.Context) error) (*sidecar.EvsLfsPruneResult, error) {
	return sidecar.EvsLfsPrune(ctx, &sidecar.EvsLfsPruneArgs{
		Store: sidecar.NewEvsLfsStore(repo),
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
