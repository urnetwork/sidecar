//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// A locator of a blob some push of a few carries.
func gitPromisedTestLocator(at int) *EvsGitBlobLocator {
	version := uint64(1 + at%7)
	return &EvsGitBlobLocator{
		Oid: EvsGitOid(sha1.Sum(fmt.Append(nil, "blob ", at))), Size: uint64(at) * 1000, RefId: Id{byte(1 + at%3)}, Version: version,
		ChainBefore: sha256.Sum256(fmt.Append(nil, "before ", version)), Chain: sha256.Sum256(fmt.Append(nil, "at ", version)), History: at%2 == 1,
	}
}

// A table over a fresh .git, and its directory.
func gitPromisedTestTable(t *testing.T) (*gitPromisorTable, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git/ur"), 0o755); err != nil {
		t.Fatal(err)
	}
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	table := newGitPromisorTable(fileSystem, DefaultGitSettings())
	t.Cleanup(func() { errors.Join(table.Close(), closeFileSystem()) })
	return table, dir
}

// What a table keeps is one sorted file a fetch, read back exactly by a fresh table, and joined past the setting's
// count, the newest promise of a blob kept and one whose blob stands dropped.
func TestPromisedTableReadsBackAndJoins(t *testing.T) {
	table, dir := gitPromisedTestTable(t)
	table.own.settings.PromisedFileCount = 3
	here := map[EvsGitOid]bool{}
	const count = 5000
	for start := 0; start < count; start += count / 3 {
		for at := start; at < min(count, start+count/3); at += 1 {
			if err := table.record(gitPromisedTestLocator(at)); err != nil {
				t.Fatal(err)
			}
		}
		if err := table.finish(func(oid EvsGitOid) bool { return here[oid] }); err != nil {
			t.Fatal(err)
		}
	}
	files := func() []string {
		t.Helper()
		names, err := filepath.Glob(filepath.Join(dir, ".git/ur/promised/*"))
		if err != nil {
			t.Fatal(err)
		}
		return names
	}
	reads := func(table *gitPromisorTable, spent int, moved int) {
		t.Helper()
		for at := range count {
			want := gitPromisedTestLocator(at)
			if at == moved {
				want.Version, want.Size = 99, 5
			}
			held, err := table.read(want.Oid)
			if err != nil {
				t.Fatal(err)
			}
			if at == spent {
				if held != nil {
					t.Fatal("a promise whose blob stands was kept")
				}
				continue
			}
			if held == nil || *held != *want {
				t.Fatalf("locator %d reads %+v, want %+v", at, held, want)
			}
		}
		if held, err := table.read(EvsGitOid{}); err != nil || held != nil {
			t.Fatalf("an oid nothing promises reads %+v, %v", held, err)
		}
	}
	// a third of 5,000 rounds down, so the rest is a file of its own, and that is joined
	if names := files(); len(names) != 1 {
		t.Fatalf("%d files", len(names))
	}
	fresh := newGitPromisorTable(table.own.fileSystem, table.own.settings)
	reads(fresh, -1, -1)
	info, err := os.Stat(files()[0])
	if err != nil || count*40 < info.Size() {
		t.Fatalf("%d bytes for %d blobs, %v", info.Size(), count, err)
	}
	here[gitPromisedTestLocator(7).Oid] = true
	for range 3 {
		moved := gitPromisedTestLocator(11)
		moved.Version, moved.Size = 99, 5
		if err := table.record(moved); err != nil {
			t.Fatal(err)
		}
		if err := table.finish(func(oid EvsGitOid) bool { return here[oid] }); err != nil {
			t.Fatal(err)
		}
	}
	if names := files(); len(names) != 1 {
		t.Fatalf("%d files after the join", len(names))
	}
	// one opened before the join reads on from the file it holds
	reads(fresh, -1, -1)
	reads(newGitPromisorTable(table.own.fileSystem, table.own.settings), 7, 11)
	if err := fresh.Close(); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(files()[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, damaged := range [][]byte{content[:len(content)-1], append([]byte("other"), content...), content[:100], nil} {
		if err := os.WriteFile(files()[0], damaged, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := newGitPromisorTable(table.own.fileSystem, table.own.settings).read(gitPromisedTestLocator(1).Oid); !errors.Is(err, ErrGitObjectCorrupt) {
			t.Fatalf("a table of %d bytes reads: %v", len(damaged), err)
		}
	}
}

// A worktree of an earlier build keeps one file a blob; those read as they are, and settling moves them and its own
// files into the store's table as one, dropping them here.
func TestPromisedTableSettlesOldFiles(t *testing.T) {
	table, dir := gitPromisedTestTable(t)
	store, storeDir := gitPromisedTestTable(t)
	const count = 300
	for at := range count {
		locator := gitPromisedTestLocator(at)
		if at%2 == 0 {
			if err := table.record(locator); err != nil {
				t.Fatal(err)
			}
			continue
		}
		content, err := json.Marshal(&gitLocatorFile{
			Size: locator.Size, RefId: locator.RefId.String(), Version: locator.Version,
			ChainBefore: hex.EncodeToString(locator.ChainBefore[:]), Chain: hex.EncodeToString(locator.Chain[:]), History: locator.History,
		})
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(dir, gitLocatorName(locator.Oid))
		if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o755), os.WriteFile(name, content, 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	none := func(oid EvsGitOid) bool { return false }
	if err := table.finish(none); err != nil {
		t.Fatal(err)
	}
	check := func(table *gitPromisorTable) {
		t.Helper()
		for at := range count {
			want := gitPromisedTestLocator(at)
			if held, err := table.read(want.Oid); err != nil || held == nil || *held != *want {
				t.Fatalf("locator %d reads %+v, %v", at, held, err)
			}
		}
	}
	check(table)
	table.lent = store.own
	if err := table.settle(none); err != nil {
		t.Fatal(err)
	}
	check(table)
	if _, err := os.Stat(filepath.Join(dir, gitPromisedDirectory)); !os.IsNotExist(err) {
		t.Fatalf("the worktree keeps its own table: %v", err)
	}
	if names, _ := filepath.Glob(filepath.Join(storeDir, ".git/ur/promised/*")); len(names) != 1 {
		t.Fatalf("the store holds %v", names)
	}
}
