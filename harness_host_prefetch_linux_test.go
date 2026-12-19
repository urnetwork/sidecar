//go:build linux && !android && !ios_extension && !sidecar_http

// Exercise kernel cache hints with a temporary root and forged directory entries.
package sidecar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Synthetic cache with one real object and forged entries. A hint can
// neither read another tree nor open the FIFO, even under a valid name.
func TestHarnessHostsCacheObjects(t *testing.T) {
	root := testHarnessJobRoot(t.TempDir())
	shard := filepath.Join(string(root), "root", ".cache", "go-build", "aa")
	if err := os.MkdirAll(shard, 0700); err != nil {
		t.Fatal(err)
	}
	object := func(digit string) string {
		return filepath.Join(shard, "aa"+strings.Repeat(digit, 62)+"-d")
	}
	data := []byte("cached build")
	for _, path := range []string{object("0"), object("z"), filepath.Join(shard, "trim.txt")} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(object("0"), object("1")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(object("2"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := DefaultHarnessSettings().Hosts
	yes := func() bool { return true }
	if got := harnessWarmBuildCache(root, settings, 0xaa, yes); got != int64(len(data)) {
		t.Fatalf("expected exactly one regular object, advised %d bytes", got)
	}
	settings.PrefetchBytes = 3
	if got := harnessWarmBuildCache(root, settings, 0xaa, yes); got != 3 {
		t.Fatal(got)
	}
	if got := harnessWarmBuildCache(root, settings, 0xaa, func() bool { return false }); got != 0 {
		t.Fatal("revoked", got)
	}
	if err := os.Symlink(shard, filepath.Join(filepath.Dir(shard), "bb")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shard, strings.Repeat("b", 64)+"-d"), data, 0600); err != nil {
		t.Fatal(err)
	}
	if got := harnessWarmBuildCache(root, settings, 0xbb, yes); got != 0 {
		t.Fatal("linked directory", got)
	}
}
