//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A history of merges of two, three and four parents, several roots and a tag: this package's commit-graph is byte for
// byte the one stock git writes, stock git's verify passes it, every commit reads from it as its object reads, a walk
// over an admitted tip reads no commit but the tip, and a damaged file reads as none.
func TestCommitGraphMatchesStockGit(t *testing.T) {
	ctx := t.Context()
	directory := filepath.Join(t.TempDir(), "store.git")
	settings := DefaultGitSettings()
	store := gitStoreTestOpen(t, directory, settings)
	random := rand.New(rand.NewPCG(3, 4))
	stream := &strings.Builder{}
	const count = 600
	for at := 1; at <= count; at += 1 {
		// clocks that go back now and then, as people's do
		fmt.Fprintf(stream, "commit refs/heads/line-%d\nmark :%d\ncommitter a <a@example.com> %d +0100\ndata 0\n", at, at, 1700000000+at*50-random.IntN(200))
		if at%150 != 1 {
			parents := []int{}
			for range []int{1, 1, 1, 1, 2, 2, 3, 4}[random.IntN(8)] {
				if parent := max(1, at-1-random.IntN(12)); !slices.Contains(parents, parent) {
					parents = append(parents, parent)
				}
			}
			fmt.Fprintf(stream, "from :%d\n", parents[0])
			for _, parent := range parents[1:] {
				fmt.Fprintf(stream, "merge :%d\n", parent)
			}
		}
		fmt.Fprintf(stream, "M 100644 inline f%d\ndata 2\n%d\n\n", at%20, at%10)
	}
	fmt.Fprintf(stream, "tag signed\nfrom :%d\ntagger a <a@example.com> 1700000000 +0000\ndata 0\n", count)
	gitStockInput(t, directory, stream.String(), "fast-import", "--quiet", "--force")
	gitStock(t, directory, "gc", "-q")
	if err := os.Remove(filepath.Join(directory, "objects/info/commit-graph")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := store.writeCommitGraph(ctx); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(directory, "objects/info/commit-graph")
	written, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	gitStock(t, directory, "commit-graph", "verify")
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	gitStock(t, directory, "-c", "commitGraph.generationVersion=1", "commit-graph", "write", "--reachable")
	stock, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(written, stock) {
		t.Fatalf("the graph is %d bytes, stock git's %d, and they differ", len(written), len(stock))
	}

	graph, err := openGitCommitGraph(store.fileSystem)
	if err != nil || graph == nil {
		t.Fatalf("the graph opens as %v, %v", graph, err)
	}
	defer graph.Close()
	lines := strings.Split(strings.TrimSpace(gitStock(t, directory, "log", "--all", "--format=%H %T %ct %P")), "\n")
	if len(lines) != count {
		t.Fatalf("%d commits", len(lines))
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		oid, err := evsGitOidDecodeHex([]byte(fields[0]))
		if err != nil {
			t.Fatal(err)
		}
		commit, err := graph.commit(oid)
		if err != nil || commit == nil {
			t.Fatalf("%s reads as %v, %v", oid, commit, err)
		}
		parents := []string{}
		for _, parentOid := range commit.parentOids {
			parents = append(parents, parentOid.String())
		}
		if commit.treeOid.String() != fields[1] || strconv.FormatInt(commit.time, 10) != fields[2] || !slices.Equal(parents, fields[3:]) {
			t.Fatalf("%s reads as %+v, want %s", oid, commit, line)
		}
	}
	if commit, err := graph.commit(EvsGitOid{1}); err != nil || commit != nil {
		t.Fatalf("an oid the graph lacks reads as %v, %v", commit, err)
	}

	// a worktree's walk: what it may read is told by its refs alone, so an outsider is refused as before
	dir := t.TempDir()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	repository, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Settings: settings, Branch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	defer repository.Close()
	if err := repository.borrowFrom(directory, dir, true, nil); err != nil {
		t.Fatal(err)
	}
	_, release, err := repository.holdStore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	release()
	tip, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(gitStock(t, directory, "rev-parse", "line-150"))))
	if err != nil {
		t.Fatal(err)
	}
	outside, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(gitStock(t, directory, "rev-parse", "line-300"))))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := newGitPushSource(repository.objects).historyCommit(ctx, outside); err == nil {
		t.Fatal("a walk answered a commit this worktree's refs do not reach, with no run to taint")
	}
	repository.objects.admission.add(tip)
	walk := newGitPushSource(repository.objects)
	walked, queue := map[EvsGitOid]bool{}, []EvsGitOid{tip}
	for 0 < len(queue) {
		oid := queue[0]
		queue = queue[1:]
		if walked[oid] {
			continue
		}
		walked[oid] = true
		parentOids, seconds, err := walk.historyCommit(ctx, oid)
		if err != nil || seconds == 0 || seconds == gitHistoryNoTime {
			t.Fatalf("%s at %d, %v", oid, seconds, err)
		}
		queue = append(queue, parentOids...)
	}
	if want := strings.TrimSpace(gitStock(t, directory, "rev-list", "--count", tip.String())); strconv.Itoa(len(walked)) != want {
		t.Fatalf("the walk met %d commits, stock git %s", len(walked), want)
	}
	for oid := range walked {
		if oid != tip && repository.objects.admission.known(oid) {
			t.Fatal("the graph admitted a commit")
		}
	}

	for at, damaged := range [][]byte{written[:100], written[:len(written)/2], append([]byte("CGPH\x02"), written[5:]...), nil} {
		// stock git's own may not be written over
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		if graph, err := openGitCommitGraph(store.fileSystem); err != nil || graph != nil {
			t.Fatalf("damaged graph %d opens: %v", at, err)
		}
	}
	// a pack newer than the graph has it written again
	if err := os.Chtimes(name, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := store.writeCommitGraph(ctx); err != nil {
		t.Fatal(err)
	}
	if again, err := os.ReadFile(name); err != nil || !bytes.Equal(again, written) {
		t.Fatalf("written again, the graph is %d bytes, %v", len(again), err)
	}
	// a small one alone does not, two of them do, and the third waits for its next
	for at, due := range []bool{false, true, false} {
		if _, _, err := gitStoreTestChain(ctx, store, NewId(), t.TempDir(), fmt.Sprintf("fetch %d", at), 20); err != nil {
			t.Fatal(err)
		}
		if err := store.writeCommitGraph(ctx); err != nil {
			t.Fatal(err)
		}
		again, err := os.ReadFile(name)
		if err != nil || bytes.Equal(again, written) == due {
			t.Fatalf("after %d small fetches the graph is %d bytes, was %d, %v", at+1, len(again), len(written), err)
		}
		written = again
	}
	gitStock(t, directory, "commit-graph", "verify")
}
