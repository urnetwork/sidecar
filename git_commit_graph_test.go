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

// A graph as far behind its store as it may be, with branches off old commits and merges past it, changes no answer:
// merge bases, two of a criss-cross among them, and how far two commits are apart are what a walk with a full graph
// says, and one with none, and stock git without its own.
func TestCommitGraphBehindWalksAlike(t *testing.T) {
	ctx := t.Context()
	directory := filepath.Join(t.TempDir(), "store.git")
	settings := DefaultGitSettings()
	store := gitStoreTestOpen(t, directory, settings)
	name := filepath.Join(directory, "objects/info/commit-graph")
	random := rand.New(rand.NewPCG(5, 6))
	const graphedCount = 400
	behindCount := graphedCount/int(settings.StoreGraphCommitCount) - 1
	// the first of the two last commits, each a merge of the same two in turn
	crossed := graphedCount + behindCount - 2
	oids := []EvsGitOid{}
	// a commit an object, each on one or two before it, the latest or any
	fetch := func(count int) {
		stream := &strings.Builder{}
		held := len(oids)
		parent := func(at int) string {
			before := at - 1 - random.IntN(12)
			if random.IntN(6) == 0 {
				before = random.IntN(at)
			}
			if before = max(0, before); before < held {
				return oids[before].String()
			}
			return fmt.Sprintf(":%d", before+1)
		}
		for at := held; at < held+count; at += 1 {
			fmt.Fprintf(stream, "commit refs/heads/line-%d\nmark :%d\ncommitter a <a@example.com> %d +0000\ndata 0\n", at, at+1, 1700000000+at*50+random.IntN(40))
			if at == 0 {
				fmt.Fprintf(stream, "M 100644 inline file\ndata 2\n1\n\n")
				continue
			}
			first, second := parent(at), parent(at)
			merged := first != second && random.IntN(3) == 0
			switch at {
			case graphedCount - 2, graphedCount - 1:
				// two lines off the first commit, both in the graph
				first, merged = ":1", false
			case crossed:
				first, second, merged = oids[graphedCount-2].String(), oids[graphedCount-1].String(), true
			case crossed + 1:
				first, second, merged = oids[graphedCount-1].String(), oids[graphedCount-2].String(), true
			}
			fmt.Fprintf(stream, "from %s\n", first)
			if merged {
				fmt.Fprintf(stream, "merge %s\n", second)
			}
		}
		gitStockInput(t, directory, stream.String(), "-c", "fastimport.unpackLimit=1", "fast-import", "--quiet", "--force")
		for at := held; at < held+count; at += 1 {
			oid, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(gitStock(t, directory, "rev-parse", fmt.Sprintf("refs/heads/line-%d", at)))))
			if err != nil {
				t.Fatal(err)
			}
			oids = append(oids, oid)
		}
	}
	writeGraph := func() []byte {
		if err := store.writeCommitGraph(ctx); err != nil {
			t.Fatal(err)
		}
		written, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return written
	}
	fetch(graphedCount)
	behind := writeGraph()
	fetch(behindCount)
	if !bytes.Equal(writeGraph(), behind) {
		t.Fatalf("%d commits after %d have the graph written again", behindCount, graphedCount)
	}

	pairs := [][2]EvsGitOid{{oids[crossed], oids[crossed+1]}}
	for range 60 {
		pairs = append(pairs, [2]EvsGitOid{oids[graphedCount+random.IntN(behindCount)], oids[random.IntN(len(oids))]})
	}
	wants := []string{}
	for _, pair := range pairs {
		bases := strings.Fields(gitStock(t, directory, "-c", "core.commitGraph=false", "merge-base", "--all", pair[0].String(), pair[1].String()))
		slices.Sort(bases)
		apart := strings.Fields(gitStock(t, directory, "-c", "core.commitGraph=false", "rev-list", "--left-right", "--count", pair[0].String()+"..."+pair[1].String()))
		if len(wants) == 0 && len(bases) != 2 {
			t.Fatalf("a criss-cross of %d bases", len(bases))
		}
		wants = append(wants, fmt.Sprint(bases, apart))
	}
	check := func(when string, graphed bool) {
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
		for at, pair := range pairs {
			repository.objects.admission.add(pair[0])
			repository.objects.admission.add(pair[1])
			baseOids, err := gitMergeBase(ctx, newGitMergeGraph(repository.objects), pair[0], pair[1])
			if err != nil {
				t.Fatalf("%s: %v", when, err)
			}
			bases := []string{}
			for _, oid := range baseOids {
				bases = append(bases, oid.String())
			}
			slices.Sort(bases)
			first, second, err := gitHistoryApart(ctx, newGitPushSource(repository.objects), pair[:1], pair[1:], true, settings.HistorySlopCount)
			if err != nil {
				t.Fatalf("%s: %v", when, err)
			}
			if got := fmt.Sprint(bases, []int{len(first), len(second)}); got != wants[at] {
				t.Fatalf("%s: %s and %s are %s, want %s", when, pair[0], pair[1], got, wants[at])
			}
		}
		if read := 0 < len(repository.objects.graphNamed); read != graphed {
			t.Fatalf("%s: the graph led a walk: %v", when, read)
		}
	}
	check("a graph behind its store", true)
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	check("no graph", false)
	if full := writeGraph(); len(full) <= len(behind) {
		t.Fatalf("a full graph of %d bytes after one of %d", len(full), len(behind))
	}
	check("a full graph", true)
}

// `ur git merge` across a criss-cross whose bases the store's commit-graph holds, once clean and once in conflict:
// the file, the index and the merged tree are stock git's.
func TestMergeOverACommitGraph(t *testing.T) {
	ctx := t.Context()
	for _, conflicting := range []bool{false, true} {
		lines := func(changes ...string) string {
			held := strings.Split("1 2 3 4 5 6 7 8 9", " ")
			for _, change := range changes {
				at, _ := strconv.Atoi(change[1:])
				held[at-1] = change
			}
			return strings.Join(held, "\n") + "\n"
		}
		theirs := "R7"
		if conflicting {
			theirs = "R3"
		}
		stream := &strings.Builder{}
		for at, commit := range []struct {
			branch  string
			from    int
			merge   int
			content string
		}{
			{branch: "main", content: lines()},
			{branch: "main", from: 1, content: lines("L1")},
			{branch: "feature", from: 1, content: lines("R9")},
			{branch: "main", from: 2, merge: 3, content: lines("L1", "R9")},
			{branch: "feature", from: 3, merge: 2, content: lines("L1", "R9")},
			{branch: "main", from: 4, content: lines("L1", "R9", "L3")},
			{branch: "feature", from: 5, content: lines("L1", "R9", theirs)},
		} {
			fmt.Fprintf(stream, "commit refs/heads/%s\nmark :%d\ncommitter a <a@example.com> %d +0000\ndata 1\nc\n", commit.branch, at+1, 1700000000+at*50)
			if commit.from != 0 {
				fmt.Fprintf(stream, "from :%d\n", commit.from)
			}
			if commit.merge != 0 {
				fmt.Fprintf(stream, "merge :%d\n", commit.merge)
			}
			fmt.Fprintf(stream, "M 100644 inline notes.txt\ndata %d\n%s\n", len(commit.content), commit.content)
		}
		importInto := func(dir string) {
			gitStockInput(t, dir, stream.String(), "-c", "fastimport.unpackLimit=1", "fast-import", "--quiet", "--force")
		}

		stockDir := t.TempDir()
		gitStock(t, stockDir, "init", "-q", "-b", "main")
		importInto(stockDir)
		gitStock(t, stockDir, "reset", "-q", "--hard")
		if bases := strings.Fields(gitStock(t, stockDir, "merge-base", "--all", "main", "feature")); len(bases) != 2 {
			t.Fatalf("a criss-cross of %d bases", len(bases))
		}
		merge := gitStockCommand(t, stockDir, "-c", "user.name=a", "-c", "user.email=a@example.com", "-c", "merge.conflictStyle=diff3", "merge", "-q", "feature")
		if out, err := merge.CombinedOutput(); (err != nil) != conflicting {
			t.Fatalf("stock git's merge: %v: %s", err, out)
		}

		storeDir, dir := filepath.Join(t.TempDir(), "store.git"), t.TempDir()
		settings := DefaultGitSettings()
		store := gitStoreTestOpen(t, storeDir, settings)
		importInto(storeDir)
		if err := store.writeCommitGraph(ctx); err != nil {
			t.Fatal(err)
		}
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
		if err := repository.borrowFrom(storeDir, dir, true, nil); err != nil {
			t.Fatal(err)
		}
		_, release, err := repository.holdStore(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		for _, branch := range []string{"main", "feature"} {
			tip, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(gitStock(t, storeDir, "rev-parse", branch))))
			if err != nil {
				t.Fatal(err)
			}
			repository.objects.admission.add(tip)
			if err := repository.refs.Set(GitBranchPrefix+branch, tip); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := repository.Reset(ctx, GitResetHard, "HEAD"); err != nil {
			t.Fatal(err)
		}
		result, err := repository.Merge(ctx, &GitMergeArgs{Rev: "feature", Committer: &GitCommitter{ClientId: NewId(), Name: "a"}})
		if err != nil || (result.Commit == nil) != conflicting {
			t.Fatalf("conflicting %v: %+v, %v", conflicting, result, err)
		}
		if len(repository.objects.graphNamed) == 0 {
			t.Fatal("the graph led no walk")
		}
		want, err := os.ReadFile(filepath.Join(stockDir, "notes.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "notes.txt")); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("conflicting %v: the file reads\n%s, %v, stock git's\n%s", conflicting, got, err, want)
		}
		if got, want := gitStock(t, dir, "ls-files", "-s"), gitStock(t, stockDir, "ls-files", "-s"); got != want {
			t.Fatalf("conflicting %v: the index holds\n%s, stock git's\n%s", conflicting, got, want)
		}
		if got, want := gitStock(t, dir, "rev-parse", "HEAD^{tree}"), gitStock(t, stockDir, "rev-parse", "HEAD^{tree}"); got != want {
			t.Fatalf("conflicting %v: HEAD's tree is %s, stock git's %s", conflicting, got, want)
		}
	}
}
