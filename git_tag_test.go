//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M14-01's tag tests on evsgit's world (DESIGN-COMPUTE §13.5's tag row; M14's exit): a lightweight and an annotated
// tag, the annotated one's object equal to stock git's for the same tagger, time and message, are pushed as tag refs
// that take no update past their creation and read back by a stock git device with a clean fsck.

package sidecar_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

func TestTagsReadByStockGit(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	porcelain := gitWorldPorcelain(t, bundled)
	porcelain.run("clone", gitWorldUrl(world))
	porcelain.run("tag", "v1")
	porcelain.run("tag", "-a", "v2", "-m", "the second release")
	if list := porcelain.run("tag"); list.Stdout != "v1\nv2\n" {
		t.Fatalf("tag lists %q", list.Stdout)
	}
	if again := porcelain.try("tag", "v1"); again.ExitCode != 128 || !strings.Contains(again.Stderr, "fatal: tag 'v1' already exists") {
		t.Fatalf("a second v1: %d %q", again.ExitCode, again.Stderr)
	}
	if noMessage := porcelain.try("tag", "-a", "v3"); noMessage.ExitCode == 0 {
		t.Fatal("an annotated tag with no message was made")
	}
	head := strings.TrimSpace(gitStock(t, porcelain.dir, "rev-parse", "HEAD"))
	if v1 := strings.TrimSpace(gitStock(t, porcelain.dir, "rev-parse", "v1")); v1 != head {
		t.Fatalf("v1 names %s, HEAD is %s", v1, head)
	}
	v2 := strings.TrimSpace(gitStock(t, porcelain.dir, "rev-parse", "v2"))
	// stock git makes the same tag object for the same tagger, time and message
	stockDir := filepath.Join(t.TempDir(), "stock")
	gitStock(t, filepath.Dir(stockDir), "clone", "-q", porcelain.dir, stockDir)
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	command := exec.Command(gitPath, "tag", "-a", "v2-stock", "-m", "the second release", head)
	command.Dir = stockDir
	command.Env = []string{
		"HOME=" + stockDir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH"),
		"GIT_COMMITTER_NAME=" + bundled.Label, "GIT_COMMITTER_EMAIL=" + bundled.Email(), "GIT_COMMITTER_DATE=@1767225600 +0000",
	}
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("stock git's tag: %v: %s", err, out)
	}
	stockObject := gitStock(t, stockDir, "cat-file", "-p", "v2-stock")
	bundledObject := gitStock(t, porcelain.dir, "cat-file", "-p", "v2")
	if strings.Replace(stockObject, "tag v2-stock\n", "tag v2\n", 1) != bundledObject {
		t.Fatalf("stock git's tag object:\n%s\nthe bundled git's:\n%s", stockObject, bundledObject)
	}
	// both pushed as tag refs, then refused past their creation
	for _, tag := range []string{"v1", "v2"} {
		pushed := porcelain.run("push", "origin", tag)
		if !strings.Contains(pushed.Stderr, " * [new tag]         "+tag+" -> "+tag) {
			t.Fatalf("the push of %s said %q", tag, pushed.Stderr)
		}
	}
	if refused := porcelain.try("push", "origin", "v1"); refused.ExitCode != 1 || !strings.Contains(refused.Stderr, " ! [rejected]        v1 -> v1 (already exists)") {
		t.Fatalf("a second push of v1: %d %q", refused.ExitCode, refused.Stderr)
	}
	// a stock git device reads both back
	for _, tag := range []string{"refs/tags/v1", "refs/tags/v2"} {
		if err := writer.Replay(tag); err != nil {
			t.Fatalf("the writer's replay of %s: %v", tag, err)
		}
	}
	writer.MustGit(dir, "fetch", "-q", "--tags", "origin")
	if got := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "v1")); got != head {
		t.Fatalf("stock git reads v1 as %s, want %s", got, head)
	}
	if got := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "v2")); got != v2 {
		t.Fatalf("stock git reads v2 as %s, want %s", got, v2)
	}
	if message := writer.MustGit(dir, "tag", "-l", "--format=%(contents)", "v2"); message != "the second release\n\n" {
		t.Fatalf("stock git reads v2's message as %q", message)
	}
	gitStock(t, dir, "fsck", "--strict", "--no-dangling")
}
