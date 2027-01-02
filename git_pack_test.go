//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// A stock repository of versionCount commits over a few files that change a little each time, in a directory of its
// own, packed by stock git: its directory and its packed size.
func gitPackTestRepository(t *testing.T, versionCount int) (string, int64) {
	t.Helper()
	dir := t.TempDir()
	gitStock(t, dir, "init", "-q", "-b", "main")
	random := rand.New(rand.NewPCG(1, 2))
	lines := map[string][]string{}
	stream := &bytes.Buffer{}
	for _, name := range []string{"main.go", "docs/design.md", "docs/plan.md", "deep/er/table.txt"} {
		for range 400 {
			lines[name] = append(lines[name], fmt.Sprintf("%x %s", random.Uint64(), name))
		}
	}
	names := []string{"main.go", "docs/design.md", "docs/plan.md", "deep/er/table.txt"}
	for version := range versionCount {
		fmt.Fprintf(stream, "commit refs/heads/main\nmark :%d\ncommitter a <a@example.com> %d +0000\ndata 4\nv%02d\n", version+1, 1700000000+version, version%100)
		if 0 < version {
			fmt.Fprintf(stream, "from :%d\n", version)
		}
		for at, name := range names {
			if 0 < version && version%len(names) != at {
				continue
			}
			if 0 < version {
				lines[name][random.IntN(len(lines[name]))] = fmt.Sprintf("%x changed at %d", random.Uint64(), version)
			}
			content := strings.Join(lines[name], "\n") + "\n"
			fmt.Fprintf(stream, "M 100644 inline %s\ndata %d\n%s\n", name, len(content), content)
		}
	}
	fmt.Fprintf(stream, "tag v1\nfrom :%d\ntagger a <a@example.com> 1700000000 +0000\ndata 3\none\n", versionCount)
	gitStockInput(t, dir, stream.String(), "fast-import", "--quiet")
	gitStock(t, dir, "repack", "-adfq")
	return dir, gitPackTestSize(t, dir)
}

// Runs stock git in dir with no system or global config.
func gitStock(t *testing.T, dir string, args ...string) string {
	t.Helper()
	return gitStockInput(t, dir, "", args...)
}

// Runs stock git in dir, input on its stdin.
func gitStockInput(t *testing.T, dir string, input string, args ...string) string {
	t.Helper()
	command := gitStockCommand(t, dir, args...)
	command.Stdin = strings.NewReader(input)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// Stock git over dir, with no system or global config.
func gitStockCommand(t *testing.T, dir string, args ...string) *exec.Cmd {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this host")
	}
	command := exec.Command(gitPath, args...)
	command.Dir = dir
	command.Env = []string{"HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	return command
}

// The bytes of a stock repository's packs.
func gitPackTestSize(t *testing.T, dir string) int64 {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, ".git/objects/pack/*.pack"))
	if err != nil {
		t.Fatal(err)
	}
	total := int64(0)
	for _, name := range names {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
	}
	return total
}

// The limits a test's sets read within.
func gitPackTestLimits() gitPackLimits {
	settings := DefaultGitSettings()
	return gitPackLimits{chainCount: settings.PackReadChainCount, cacheByteCount: settings.PackCacheByteCount,
		indexCacheByteCount: settings.PackIndexCacheByteCount, objectByteCount: settings.FileByteCount}
}

// The packs of a directory of packs as a set, closed with the test.
func gitPackTestSet(t *testing.T, dir string) *gitPackSet {
	t.Helper()
	set := newGitPackSet(gitPackTestLimits())
	names, err := filepath.Glob(filepath.Join(dir, "*.idx"))
	if err != nil {
		t.Fatal(err)
	}
	packs := []*gitPack{}
	for _, name := range names {
		index, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		pack, err := os.Open(strings.TrimSuffix(name, ".idx") + ".pack")
		if err != nil {
			t.Fatal(err)
		}
		opened, err := newGitPack(strings.TrimSuffix(filepath.Base(name), ".idx"), index, pack)
		if err != nil {
			t.Fatal(err)
		}
		packs = append(packs, opened)
	}
	set.replace(packs)
	t.Cleanup(func() { set.Close() })
	return set
}

// Every object of a set as a builder's input, its names' hashes off its trees; reuse keeps standing deltas.
func gitPackTestInputs(t *testing.T, set *gitPackSet, reuse bool) []*gitPackInput {
	t.Helper()
	ctx := context.Background()
	oidInputs := map[EvsGitOid]*gitPackInput{}
	places := map[gitPackPlace]*gitPackInput{}
	inputs := []*gitPackInput{}
	for _, pack := range set.list() {
		index := pack.indexReader(1 << 30)
		for at := range pack.count {
			oid, err := pack.oidAt(index, at)
			if err != nil {
				t.Fatal(err)
			}
			offset, err := pack.offsetAt(index, at)
			if err != nil {
				t.Fatal(err)
			}
			if oidInputs[oid] != nil {
				continue
			}
			kind, size, err := set.info(ctx, gitPackPlace{pack: pack, offset: offset})
			if err != nil {
				t.Fatal(err)
			}
			packType, err := evsGitPackType(kind)
			if err != nil {
				t.Fatal(err)
			}
			input := &gitPackInput{oid: oid, packType: packType, size: size}
			oidInputs[oid], places[gitPackPlace{pack: pack, offset: offset}] = input, input
			inputs = append(inputs, input)
		}
	}
	for place, input := range places {
		if input.packType == evsGitPackTree {
			object, err := set.object(ctx, place, 0)
			if err != nil {
				t.Fatal(err)
			}
			entries, err := EvsGitTreeRead(object.content)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if named := oidInputs[entry.Oid]; named != nil {
					named.nameHash = gitPackNameHash(entry.Name)
				}
			}
		}
		if !reuse {
			continue
		}
		entry, err := place.pack.entry(place.offset)
		if err != nil {
			t.Fatal(err)
		}
		if entry.packType == gitPackOfsDelta {
			input.standing, input.base = place, places[gitPackPlace{pack: place.pack, offset: entry.baseOffset}]
		}
	}
	return inputs
}

// Packs inputs read from set into dir under a pack's own name: the pack's size.
func gitPackTestBuild(t *testing.T, set *gitPackSet, inputs []*gitPackInput, settings *GitSettings, dir string) int64 {
	t.Helper()
	ctx := context.Background()
	read := func(ctx context.Context, oid EvsGitOid) (*gitPackedObject, error) {
		place, found, err := set.find(oid)
		if err != nil || !found {
			return nil, errors.Join(err, ErrEvsGitObjectMissing)
		}
		return set.object(ctx, place, 0)
	}
	builder := &gitPackBuilder{settings: settings, read: read, open: func(ctx context.Context, oid EvsGitOid) (*gitPackStream, error) {
		object, err := read(ctx, oid)
		if err != nil {
			return nil, err
		}
		return &gitPackStream{Reader: bytes.NewReader(object.content)}, nil
	}}
	packed := &bytes.Buffer{}
	rows, sum, err := builder.build(ctx, inputs, packed)
	if err != nil {
		t.Fatal(err)
	}
	index := &bytes.Buffer{}
	if err := gitWritePackIndex(index, rows, sum); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "pack-"+hex.EncodeToString(sum[:]))
	if err := os.WriteFile(name+".pack", packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name+".idx", index.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return int64(packed.Len())
}

// Every object of a stock repository's packs reads as stock git reads it.
func TestPackReadMatchesStockGit(t *testing.T) {
	dir, _ := gitPackTestRepository(t, 60)
	set := gitPackTestSet(t, filepath.Join(dir, ".git/objects/pack"))
	ctx := context.Background()
	rows := strings.Split(strings.TrimSpace(gitStock(t, dir, "cat-file", "--batch-check", "--batch-all-objects")), "\n")
	if len(rows) < 200 {
		t.Fatalf("%d objects, too few to say anything", len(rows))
	}
	for _, row := range rows {
		fields := strings.Fields(row)
		decoded, _ := hex.DecodeString(fields[0])
		oid := EvsGitOid(decoded)
		place, found, err := set.find(oid)
		if err != nil || !found {
			t.Fatalf("%s: found %v, %v", oid, found, err)
		}
		kind, size, err := set.info(ctx, place)
		if err != nil || kind != fields[1] || fmt.Sprint(size) != fields[2] {
			t.Errorf("%s: info %s %d, %v, want %s", oid, kind, size, err, row)
		}
		object, err := set.object(ctx, place, 0)
		if err != nil {
			t.Fatal(err)
		}
		if object.kind != kind || evsGitObjectOid(object.kind, object.content) != oid {
			t.Errorf("%s reads as another object", oid)
		}
		prefixed, err := set.prefixed(oid, 7, 10)
		if err != nil || !slices.Contains(prefixed, oid) {
			t.Errorf("%s: its prefix lists %d, %v", oid, len(prefixed), err)
		}
	}
	absent := EvsGitOid(sha1.Sum([]byte("absent")))
	if _, found, err := set.find(absent); found || err != nil {
		t.Errorf("an absent oid: %v, %v", found, err)
	}
}

// JJ-10: what our writer packs, stock git takes with index-pack --strict and fsck, at most 1.5 times git's own packing;
// packing it again reuses its deltas and stays so; the read back passes.
func TestPackWrittenPassesStockGit(t *testing.T) {
	dir, stockByteCount := gitPackTestRepository(t, 200)
	set := gitPackTestSet(t, filepath.Join(dir, ".git/objects/pack"))
	settings := DefaultGitSettings()
	for _, reuse := range []bool{false, true} {
		inputs := gitPackTestInputs(t, set, reuse)
		held := t.TempDir()
		gitStock(t, held, "init", "-q")
		packs := filepath.Join(held, ".git/objects/pack")
		byteCount := gitPackTestBuild(t, set, inputs, settings, packs)
		if stockByteCount*3/2 < byteCount {
			t.Errorf("reuse %v: %d bytes, past 1.5 times stock git's %d", reuse, byteCount, stockByteCount)
		}
		names, _ := filepath.Glob(filepath.Join(packs, "*.pack"))
		gitStock(t, held, "index-pack", "--strict", "--fsck-objects", "-o", filepath.Join(t.TempDir(), "strict.idx"), names[0])
		gitStock(t, held, "verify-pack", strings.TrimSuffix(names[0], ".pack")+".idx")
		tip := strings.TrimSpace(gitStock(t, dir, "rev-parse", "main"))
		gitStock(t, held, "update-ref", "refs/heads/main", tip)
		gitStock(t, held, "fsck", "--full", "--strict")
		written := gitPackTestSet(t, packs)
		if err := gitCheckPack(context.Background(), written.list()[0], len(inputs), gitPackTestLimits(), nil); err != nil {
			t.Errorf("reuse %v: the read back: %v", reuse, err)
		}
	}
}

// An index's rows past 2 GiB go through its table of 64-bit offsets, which our reader and stock git's show-index read.
func TestPackIndexLargeOffsets(t *testing.T) {
	rows := []gitPackIndexRow{}
	want := map[EvsGitOid]int64{}
	for at, offset := range []int64{12, 1 << 31, 1<<31 - 1, 5 << 32} {
		oid := EvsGitOid(sha1.Sum([]byte{byte(at)}))
		rows, want[oid] = append(rows, gitPackIndexRow{oid: oid, offset: offset, crc: uint32(at)}), offset
	}
	index := &bytes.Buffer{}
	if err := gitWritePackIndex(index, rows, [sha1.Size]byte{}); err != nil {
		t.Fatal(err)
	}
	shown := ""
	if runtime.GOOS != "windows" {
		// git for Windows crashes (0xc0000005) as it shows an index of such offsets
		shown = gitStockInput(t, t.TempDir(), index.String(), "show-index")
	}
	header := append([]byte("PACK"), 0, 0, 0, 2, 0, 0, 0, byte(len(rows)))
	pack, err := newGitPack("pack-large", &gitPackTestFile{Reader: bytes.NewReader(index.Bytes())},
		&gitPackTestFile{Reader: bytes.NewReader(header), size: 6 << 32})
	if err != nil {
		t.Fatal(err)
	}
	reader := pack.indexReader(0)
	for oid, offset := range want {
		at, found, err := pack.search(reader, oid[:])
		if err != nil || !found {
			t.Fatalf("%s: %v, %v", oid, found, err)
		}
		if read, err := pack.offsetAt(reader, at); err != nil || read != offset {
			t.Errorf("%s: offset %d, %v, want %d", oid, read, err, offset)
		}
		if runtime.GOOS != "windows" && !strings.Contains(shown, fmt.Sprintf("%d %s", offset, oid)) {
			t.Errorf("stock git reads no %d %s in\n%s", offset, oid, shown)
		}
	}
}

// A file of a pack in memory, which may say it is longer than it is.
type gitPackTestFile struct {
	*bytes.Reader
	size int64
}

func (self *gitPackTestFile) Close() error { return nil }

func (self *gitPackTestFile) Stat() (os.FileInfo, error) {
	return &gitPackTestInfo{size: max(self.size, self.Reader.Size())}, nil
}

type gitPackTestInfo struct {
	os.FileInfo
	size int64
}

func (self *gitPackTestInfo) Size() int64 { return self.size }

// A byte of a pack or its index changed at random is refused or read as before, never read as another object and
// never a panic.
func TestPackDamageIsRefused(t *testing.T) {
	dir, _ := gitPackTestRepository(t, 3)
	set := gitPackTestSet(t, filepath.Join(dir, ".git/objects/pack"))
	out := t.TempDir()
	gitPackTestBuild(t, set, gitPackTestInputs(t, set, false), DefaultGitSettings(), out)
	names, _ := filepath.Glob(filepath.Join(out, "*.pack"))
	pack, err := os.ReadFile(names[0])
	if err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(strings.TrimSuffix(names[0], ".pack") + ".idx")
	if err != nil {
		t.Fatal(err)
	}
	count := len(gitPackTestInputs(t, set, false))
	check := func(pack []byte, index []byte) error {
		opened, err := newGitPack("pack-damaged", &gitPackTestFile{Reader: bytes.NewReader(index)}, &gitPackTestFile{Reader: bytes.NewReader(pack)})
		if err != nil {
			return err
		}
		err = gitCheckPack(context.Background(), opened, count, gitPackTestLimits(), nil)
		third := int64(len(pack) / 3)
		if inParts := gitCheckPack(context.Background(), opened, count, gitPackTestLimits(), []int64{third, 2 * third}); (inParts == nil) != (err == nil) {
			t.Fatalf("read back in parts: %v, in one %v", inParts, err)
		}
		return err
	}
	if err := check(pack, index); err != nil {
		t.Fatal(err)
	}
	random := rand.New(rand.NewPCG(3, 4))
	for range 400 {
		damaged := slices.Clone(pack)
		damaged[random.IntN(len(damaged))] ^= byte(1 + random.IntN(255))
		if err := check(damaged, index); err == nil {
			t.Fatal("a damaged pack passes")
		}
	}
	// the index's own table of oids and offsets; its CRC-32s and trailer are stock git's to check
	tables := gitPackIndexHeaderByteCount + count*20
	for range 400 {
		damaged := slices.Clone(index)
		damaged[random.IntN(tables)] ^= byte(1 + random.IntN(255))
		if err := check(pack, damaged); err == nil {
			t.Fatal("a damaged index passes")
		}
	}
	for range 50 {
		if err := check(pack[:random.IntN(len(pack))], index); err == nil {
			t.Fatal("a pack cut short passes")
		}
		if err := check(pack, index[:random.IntN(len(index))]); err == nil {
			t.Fatal("an index cut short passes")
		}
	}
}

// The indexes a set reads whole share one limit together, and a pack past it is searched where it lies, so many packs
// cost no more memory than one: every object is found all the same, and a pack that leaves the set gives its room back.
func TestPackIndexesShareOneMemoryLimit(t *testing.T) {
	const packCount, rowCount = 6, 200
	limits := gitPackTestLimits()
	set := newGitPackSet(limits)
	packs := []*gitPack{}
	want := map[EvsGitOid]int64{}
	for at := range packCount {
		rows := []gitPackIndexRow{}
		for row := range rowCount {
			oid := EvsGitOid(sha1.Sum([]byte{byte(at), byte(row)}))
			rows, want[oid] = append(rows, gitPackIndexRow{oid: oid, offset: int64(12 + row)}), int64(12+row)
		}
		index := &bytes.Buffer{}
		if err := gitWritePackIndex(index, rows, [sha1.Size]byte{}); err != nil {
			t.Fatal(err)
		}
		header := append([]byte("PACK"), 0, 0, 0, 2, 0, 0, 0, rowCount)
		pack, err := newGitPack(fmt.Sprintf("pack-%d", at), &gitPackTestFile{Reader: bytes.NewReader(index.Bytes())},
			&gitPackTestFile{Reader: bytes.NewReader(header), size: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		packs = append(packs, pack)
	}
	// room for two whole indexes and a half
	set.limits.indexCacheByteCount = packs[0].indexByteCount * 5 / 2
	set.replace(packs)
	held := func() (int64, int) {
		byteCount, whole := int64(0), 0
		for _, pack := range packs {
			if pack.indexBytes != nil {
				byteCount += int64(len(pack.indexBytes))
				whole += 1
			}
		}
		return byteCount, whole
	}
	findAll := func(in []*gitPack) {
		t.Helper()
		found := 0
		for oid, offset := range want {
			place, holds, err := set.find(oid)
			if err != nil {
				t.Fatal(err)
			}
			if !holds {
				continue
			}
			found += 1
			if place.offset != offset || !slices.Contains(in, place.pack) {
				t.Fatalf("%s is found at %d of %s, want %d", oid, place.offset, place.pack.name, offset)
			}
		}
		if found != len(in)*rowCount {
			t.Fatalf("%d of %d objects are found", found, len(in)*rowCount)
		}
	}
	findAll(packs)
	if byteCount, whole := held(); set.limits.indexCacheByteCount < byteCount || whole != 2 {
		t.Fatalf("%d indexes are whole in memory, %d bytes of %d allowed", whole, byteCount, set.limits.indexCacheByteCount)
	}
	left := []*gitPack{}
	for _, pack := range packs {
		if pack.indexBytes == nil {
			left = append(left, pack)
		}
	}
	set.replace(left)
	findAll(left)
	if byteCount, whole := held(); set.limits.indexCacheByteCount < byteCount || whole != 2 {
		t.Fatalf("once the packs changed %d indexes are whole in memory, %d bytes of %d allowed", whole, byteCount, set.limits.indexCacheByteCount)
	}
}

// An index is as long as its objects make it, as git holds it: its rows, at most one 64-bit offset for each object but
// the first, and its two checksums.
func TestPackIndexOfAnotherLengthIsRefused(t *testing.T) {
	rows := []gitPackIndexRow{}
	for at := range 3 {
		rows = append(rows, gitPackIndexRow{oid: EvsGitOid(sha1.Sum([]byte{byte(at)})), offset: int64(12 + at)})
	}
	index := &bytes.Buffer{}
	if err := gitWritePackIndex(index, rows, [sha1.Size]byte{}); err != nil {
		t.Fatal(err)
	}
	header := append([]byte("PACK"), 0, 0, 0, 2, 0, 0, 0, byte(len(rows)))
	for _, test := range []struct {
		more  int64
		reads bool
	}{{more: 0, reads: true}, {more: 8, reads: true}, {more: 16, reads: true}, {more: 1, reads: false}, {more: 12, reads: false}, {more: 24, reads: false}, {more: 1 << 30, reads: false}} {
		_, err := newGitPack("pack-long", &gitPackTestFile{Reader: bytes.NewReader(index.Bytes()), size: int64(index.Len()) + test.more},
			&gitPackTestFile{Reader: bytes.NewReader(header), size: 1 << 20})
		if test.reads && err != nil || !test.reads && !errors.Is(err, ErrGitPackCorrupt) {
			t.Errorf("an index %d bytes longer than its rows: %v", test.more, err)
		}
	}
}

// A file of a pack that calls at before each read that starts where an entry's data does.
type gitPackWatchedFile struct {
	gitPackTestFile
	starts map[int64]bool
	at     func(offset int64)
}

func (self *gitPackWatchedFile) ReadAt(p []byte, offset int64) (int, error) {
	if self.starts[offset] {
		self.at(offset)
	}
	return self.gitPackTestFile.ReadAt(p, offset)
}

// An object behind a long chain of large deltas is resolved with one base and one delta in memory at a time, not the
// chain's.
func TestPackChainHoldsOneDeltaAtATime(t *testing.T) {
	const deltaCount, byteCount = 24, 2 << 20
	oidOf := func(at int) EvsGitOid { return EvsGitOid(sha1.Sum([]byte{byte(at)})) }
	pack := append([]byte("PACK"), 0, 0, 0, 2, 0, 0, 0, deltaCount+1)
	rows := []gitPackIndexRow{}
	starts := map[int64]bool{}
	add := func(at int, packType byte, base []byte, content []byte) {
		rows = append(rows, gitPackIndexRow{oid: oidOf(at), offset: int64(len(pack))})
		starts[int64(len(pack)+len(evsGitPackEntryHeader(packType, int64(len(content))))+len(base))] = true
		pack = append(pack, testGitPackEntry(packType, int64(len(content)), base, content)...)
	}
	add(0, evsGitPackBlob, nil, make([]byte, byteCount))
	for at := range deltaCount {
		// nothing of the base is copied: the delta holds its whole result
		delta := binary.AppendUvarint(binary.AppendUvarint(nil, byteCount), byteCount)
		for left := byteCount; 0 < left; left -= min(left, 127) {
			delta = append(append(delta, byte(min(left, 127))), bytes.Repeat([]byte{byte(at + 1)}, min(left, 127))...)
		}
		base := oidOf(at)
		add(at+1, gitPackRefDelta, base[:], delta)
	}
	pack = append(pack, make([]byte, sha1.Size)...)
	index := &bytes.Buffer{}
	if err := gitWritePackIndex(index, rows, [sha1.Size]byte{}); err != nil {
		t.Fatal(err)
	}

	live := func() int64 {
		runtime.GC()
		stats := runtime.MemStats{}
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	before, most, reads := live(), int64(0), 0
	file := &gitPackWatchedFile{gitPackTestFile: gitPackTestFile{Reader: bytes.NewReader(pack)}, starts: starts}
	file.at = func(offset int64) {
		most = max(most, live()-before)
		reads += 1
	}
	opened, err := newGitPack("pack-chain", &gitPackTestFile{Reader: bytes.NewReader(index.Bytes())}, file)
	if err != nil {
		t.Fatal(err)
	}
	limits := gitPackTestLimits()
	limits.cacheByteCount = 0
	set := newGitPackSet(limits)
	set.replace([]*gitPack{opened})
	place, found, err := set.find(oidOf(deltaCount))
	if err != nil || !found {
		t.Fatalf("the chain's end: %v, %v", found, err)
	}
	object, err := set.object(context.Background(), place, 0)
	if err != nil {
		t.Fatal(err)
	}
	if object.kind != evsGitBlobKind || !bytes.Equal(object.content, bytes.Repeat([]byte{deltaCount}, byteCount)) {
		t.Fatalf("the chain resolves to a %s of %d bytes", object.kind, len(object.content))
	}
	if reads != deltaCount+1 {
		t.Fatalf("%d entries were read, not %d", reads, deltaCount+1)
	}
	if 8*byteCount < most {
		t.Errorf("the chain holds %d bytes at once, its largest entry %d", most, byteCount)
	}

	// a command that ends stops part way through a chain
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reads = 0
	file.at = func(offset int64) {
		if reads += 1; reads == 3 {
			cancel()
		}
	}
	if _, err := set.object(ctx, place, 0); !errors.Is(err, context.Canceled) || deltaCount/2 < reads {
		t.Errorf("a chain whose command ended read on through %d entries: %v", reads, err)
	}
}
