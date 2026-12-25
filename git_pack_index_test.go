//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Limits past what any test's pack needs.
func testGitPackIndexLimits() gitPackIndexLimits {
	return gitPackIndexLimits{
		objectCount: 10_000, kindLimit: func(string) int64 { return 1 << 20 }, chainCount: 100, workByteCount: 1 << 30, cacheByteCount: 1 << 20,
	}
}

// A repository of many versions of two files, a folder and a tag.
func newTestGitPackSource(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	run := func(arguments ...string) {
		t.Helper()
		command := exec.Command("git", arguments...)
		command.Dir = dir
		command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull,
			"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@people.example", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@people.example")
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", arguments, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	if err := os.Mkdir(filepath.Join(dir, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for at := range 400 {
		lines = append(lines, fmt.Sprintf("line %d of a file that changes a little each time", at))
	}
	for version := range 30 {
		lines[version*7%len(lines)] = fmt.Sprintf("changed in version %d", version)
		for _, name := range []string{"notes.txt", "docs/guide.txt"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(name+"\n"+strings.Join(lines, "\n")), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		run("add", "-A")
		run("commit", "-q", "-m", fmt.Sprintf("Version %d", version))
	}
	run("tag", "-a", "-m", "The first", "v1", "HEAD~20")
	return dir
}

// A pack of everything in dir by stock git.
func testGitPackOf(t testing.TB, dir string, arguments ...string) []byte {
	t.Helper()
	command := exec.Command("git", append([]string{"pack-objects", "--all", "--stdout", "-q", "--window=20", "--depth=40"}, arguments...)...)
	command.Dir, command.Stdin = dir, strings.NewReader("")
	pack, err := command.Output()
	if err != nil {
		t.Fatal(err)
	}
	return pack
}

// Indexes pack from a file of its own.
func testGitIndexPack(t testing.TB, pack []byte, limits gitPackIndexLimits, each func(oid EvsGitOid, kind string, content []byte) error) ([]gitPackIndexRow, [sha1.Size]byte, error) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "fetched.pack")
	if err := os.WriteFile(name, pack, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	return gitIndexPack(context.Background(), file, limits, each)
}

// A pack of entries, each its header and its deflated data already, under a trailer that holds.
func testGitPack(count uint32, entries ...[]byte) []byte {
	pack := binary.BigEndian.AppendUint32([]byte("PACK\x00\x00\x00\x02"), count)
	pack = append(pack, bytes.Join(entries, nil)...)
	sum := sha1.Sum(pack)
	return append(pack, sum[:]...)
}

// An entry of a type whose header says size, base standing between the header and the data.
func testGitPackEntry(packType byte, size int64, base []byte, content []byte) []byte {
	entry := &bytes.Buffer{}
	entry.Write(evsGitPackEntryHeader(packType, size))
	entry.Write(base)
	deflater := zlib.NewWriter(entry)
	deflater.Write(content)
	deflater.Close()
	return entry.Bytes()
}

// The index of a real pack is stock git's to the byte: with deltas by offset and by oid, and with no room to keep a
// base. Every commit, tree and tag is told of once, under the oid its content has.
func TestGitIndexPack(t *testing.T) {
	dir := newTestGitPackSource(t)
	for _, arguments := range [][]string{{"--delta-base-offset"}, {}, {"--window=0"}} {
		pack := testGitPackOf(t, dir, arguments...)
		name := filepath.Join(t.TempDir(), "stock.pack")
		if err := os.WriteFile(name, pack, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("git", "index-pack", name).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		want, err := os.ReadFile(strings.TrimSuffix(name, ".pack") + ".idx")
		if err != nil {
			t.Fatal(err)
		}
		for _, cacheByteCount := range []int64{1 << 20, 40_000, 0} {
			limits := testGitPackIndexLimits()
			limits.cacheByteCount = cacheByteCount
			told := map[EvsGitOid]string{}
			rows, sum, err := testGitIndexPack(t, pack, limits, func(oid EvsGitOid, kind string, content []byte) error {
				if _, twice := told[oid]; twice || evsGitObjectOid(kind, content) != oid {
					t.Errorf("%v: %s %s told again or under another's oid", arguments, kind, oid)
				}
				told[oid] = kind
				return nil
			})
			if err != nil {
				t.Fatalf("%v, %d kept: %v", arguments, cacheByteCount, err)
			}
			index := &bytes.Buffer{}
			if err := gitWritePackIndex(index, rows, sum); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(index.Bytes(), want) {
				t.Errorf("%v, %d kept: another index than git's", arguments, cacheByteCount)
			}
			kinds := map[string]int{}
			for _, kind := range told {
				kinds[kind] += 1
			}
			if kinds[evsGitCommitKind] != 30 || kinds[evsGitTagKind] != 1 || kinds[evsGitTreeKind] != 60 || len(kinds) != 3 {
				t.Errorf("%v: told of %v", arguments, kinds)
			}
		}
	}
}

// What a pack may not be, each with a trailer that holds unless that is what is wrong.
func TestGitIndexPackRefusals(t *testing.T) {
	whole := testGitPackEntry(evsGitPackBlob, 5, nil, []byte("hello"))
	other := testGitPackEntry(evsGitPackBlob, 5, nil, []byte("there"))
	oid := evsGitObjectOid(evsGitBlobKind, []byte("hello"))
	// copies "hello", then adds "!"
	delta := []byte{5, 6, 0x90, 5, 1, '!'}
	missing := make([]byte, len(oid))
	good := testGitPack(1, whole)
	flipped := bytes.Clone(good)
	flipped[len(flipped)-1] ^= 1
	for _, vector := range []struct {
		name string
		pack []byte
		err  error
	}{
		{name: "one object", pack: good, err: nil},
		{name: "a delta by oid", pack: testGitPack(2, whole, testGitPackEntry(gitPackRefDelta, 6, oid[:], delta)), err: nil},
		{name: "a delta by oid before its base", pack: testGitPack(2, testGitPackEntry(gitPackRefDelta, 6, oid[:], delta), whole), err: nil},
		{name: "a delta by offset", pack: testGitPack(2, whole, testGitPackEntry(gitPackOfsDelta, 6, []byte{byte(len(whole))}, delta)), err: nil},
		{name: "no object", pack: testGitPack(0), err: nil},
		{name: "nothing", pack: nil, err: ErrGitPackCorrupt},
		{name: "another's trailer", pack: flipped, err: ErrGitPackCorrupt},
		{name: "another format", pack: append([]byte("KCAP"), good[4:]...), err: ErrGitPackCorrupt},
		{name: "fewer objects than it says", pack: testGitPack(2, whole), err: ErrGitPackCorrupt},
		{name: "many more than it says", pack: testGitPack(1<<31, whole), err: ErrGitPackCorrupt},
		{name: "more objects than it says", pack: testGitPack(1, whole, other), err: ErrGitPackCorrupt},
		{name: "bytes behind the last", pack: testGitPack(1, whole, []byte{0}), err: ErrGitPackCorrupt},
		{name: "an object twice", pack: testGitPack(2, whole, whole), err: ErrGitPackCorrupt},
		{name: "a delta that makes an object that stands", pack: testGitPack(2, whole, testGitPackEntry(gitPackRefDelta, 4, oid[:], []byte{5, 5, 0x90, 5})), err: ErrGitPackCorrupt},
		{name: "longer than its header says", pack: testGitPack(1, testGitPackEntry(evsGitPackBlob, 4, nil, []byte("hello"))), err: ErrGitPackCorrupt},
		{name: "shorter than its header says", pack: testGitPack(1, testGitPackEntry(evsGitPackBlob, 6, nil, []byte("hello"))), err: ErrGitPackCorrupt},
		{name: "a base that isn't there", pack: testGitPack(2, whole, testGitPackEntry(gitPackRefDelta, 6, missing, delta)), err: ErrGitPackCorrupt},
		{name: "a delta on the middle of an entry", pack: testGitPack(2, whole, testGitPackEntry(gitPackOfsDelta, 6, []byte{byte(len(whole) - 1)}, delta)), err: ErrGitPackCorrupt},
		{name: "a delta of another base's size", pack: testGitPack(2, whole, testGitPackEntry(gitPackRefDelta, 6, oid[:], []byte{9, 6, 0x90, 5, 1, '!'})), err: ErrGitPackCorrupt},
		{name: "an entry of no type", pack: testGitPack(1, testGitPackEntry(5, 5, nil, []byte("hello"))), err: ErrGitPackCorrupt},
	} {
		if _, _, err := testGitIndexPack(t, vector.pack, testGitPackIndexLimits(), nil); !errors.Is(err, vector.err) || vector.err == nil && err != nil {
			t.Errorf("%s: %v", vector.name, err)
		}
	}
	pack := testGitPack(2, whole, testGitPackEntry(gitPackRefDelta, 6, oid[:], delta))
	for _, vector := range []struct {
		name string
		set  func(limits *gitPackIndexLimits)
	}{
		{name: "objects", set: func(limits *gitPackIndexLimits) { limits.objectCount = 1 }},
		{name: "an object", set: func(limits *gitPackIndexLimits) { limits.kindLimit = func(string) int64 { return 4 } }},
		{name: "a delta's result", set: func(limits *gitPackIndexLimits) {
			limits.kindLimit = func(kind string) int64 {
				if kind == evsGitBlobKind {
					return 5
				}
				return 1 << 20
			}
		}},
		{name: "work", set: func(limits *gitPackIndexLimits) { limits.workByteCount = 14 }},
	} {
		limits := testGitPackIndexLimits()
		vector.set(&limits)
		if _, _, err := testGitIndexPack(t, pack, limits, nil); !errors.Is(err, ErrGitPackTooBig) {
			t.Errorf("past the limit of %s: %v", vector.name, err)
		}
	}
	limits := testGitPackIndexLimits()
	limits.chainCount = 0
	if _, _, err := testGitIndexPack(t, pack, limits, nil); !errors.Is(err, ErrGitPackCorrupt) {
		t.Errorf("past the longest chain: %v", err)
	}
	stop := errors.New("the caller's own")
	tree := testGitPackEntry(evsGitPackTree, 0, nil, nil)
	if _, _, err := testGitIndexPack(t, testGitPack(1, tree), testGitPackIndexLimits(), func(EvsGitOid, string, []byte) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("a caller's error: %v", err)
	}
}

// An empty object is the base of two deltas, and what is indexed after it needs the room of all that was kept before.
func TestGitIndexPackEmptyBase(t *testing.T) {
	oidOf := func(content string) []byte {
		oid := evsGitObjectOid(evsGitBlobKind, []byte(content))
		return oid[:]
	}
	long := strings.Repeat("b", 40)
	limits := testGitPackIndexLimits()
	limits.cacheByteCount = 64
	pack := testGitPack(7,
		testGitPackEntry(evsGitPackBlob, 1, nil, []byte("a")),
		testGitPackEntry(gitPackRefDelta, 2, oidOf("a"), []byte{1, 0}),
		testGitPackEntry(gitPackRefDelta, 4, oidOf(""), []byte{0, 1, 1, 'x'}),
		testGitPackEntry(gitPackRefDelta, 4, oidOf(""), []byte{0, 1, 1, 'y'}),
		testGitPackEntry(evsGitPackBlob, 40, nil, []byte(long)),
		testGitPackEntry(gitPackRefDelta, 6, oidOf(long), []byte{40, 41, 0x90, 40, 1, '!'}),
		testGitPackEntry(gitPackRefDelta, 6, oidOf(long+"!"), []byte{41, 42, 0x90, 41, 1, '?'}))
	rows, _, err := testGitIndexPack(t, pack, limits, nil)
	if err != nil {
		t.Fatal(err)
	}
	indexed := map[EvsGitOid]bool{}
	for _, row := range rows {
		indexed[row.oid] = true
	}
	for _, content := range []string{"a", "", "x", "y", long, long + "!", long + "!?"} {
		if !indexed[EvsGitOid(oidOf(content))] {
			t.Fatalf("%q is not among the %d indexed", content, len(rows))
		}
	}
	if len(rows) != 7 {
		t.Fatalf("%d rows", len(rows))
	}
}

// A pack of any bytes is refused or indexed, in bounded work; one indexed reads back object by object.
func FuzzGitIndexPack(f *testing.F) {
	blob := testGitPackEntry(evsGitPackBlob, 5, nil, []byte("hello"))
	oid := evsGitObjectOid(evsGitBlobKind, []byte("hello"))
	f.Add(uint32(1), blob)
	f.Add(uint32(2), append(bytes.Clone(blob), testGitPackEntry(gitPackRefDelta, 6, oid[:], []byte{5, 6, 0x90, 5, 1, '!'})...))
	f.Add(uint32(2), append(bytes.Clone(blob), testGitPackEntry(gitPackOfsDelta, 6, []byte{byte(len(blob))}, []byte{5, 6, 0x90, 5, 1, '!'})...))
	f.Fuzz(func(t *testing.T, count uint32, entries []byte) {
		limits := testGitPackIndexLimits()
		limits.workByteCount, limits.cacheByteCount = 1<<20, 64
		pack := testGitPack(count, entries)
		rows, sum, err := testGitIndexPack(t, pack, limits, nil)
		if err != nil {
			if !errors.Is(err, ErrGitPackCorrupt) && !errors.Is(err, ErrGitPackTooBig) {
				t.Fatal(err)
			}
			return
		}
		dir := t.TempDir()
		index := &bytes.Buffer{}
		if err := gitWritePackIndex(index, rows, sum); err != nil {
			t.Fatal(err)
		}
		files := []gitPackFile{}
		for name, content := range map[string][]byte{"a.idx": index.Bytes(), "b.pack": pack} {
			if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"a.idx", "b.pack"} {
			file, err := os.Open(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			files = append(files, file)
		}
		held, err := newGitPack("fuzzed", files[0], files[1])
		if err != nil {
			t.Fatal(err)
		}
		if err := gitCheckPack(context.Background(), held, len(rows), gitPackLimits{chainCount: 100, cacheByteCount: 1 << 20, indexCacheByteCount: 1 << 20, objectByteCount: 1 << 20}, nil); err != nil {
			t.Fatal(err)
		}
	})
}
