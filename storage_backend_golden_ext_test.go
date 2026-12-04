//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Store format 1's golden store (§22.9's "a store written by each release opens on the next", §22.10, D-PHASE-7; owner
// decision 816): testdata/store/format1/network is a store as this format writes it, one file a key. Every later
// release opens it and reads each object as it was stored, and this release writes the same objects to the same bytes.
// A change that fails here is a change of the format, which freezes with evs's format 1 at M2.

package sidecar_test

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

const storageGoldenDirectory = "testdata/store/format1/network"

// One object of the golden store.
type storageGoldenObject struct {
	key      string
	body     string
	metadata map[string]string
	// after the clock's start, so every object's time differs
	age time.Duration
}

// The golden store's objects: one a family, with bodies, metadata and times that show every part of a header.
func storageGoldenObjects() []*storageGoldenObject {
	objects := []*storageGoldenObject{}
	for index, key := range storageTestFamilyKeys() {
		object := &storageGoldenObject{
			key:  key,
			body: "the body of " + key,
			// to the millisecond, which is what a header keeps
			age: time.Duration(index)*time.Hour + time.Duration(index*7)*time.Millisecond,
		}
		switch {
		case strings.HasPrefix(key, "idx/"):
			object.metadata = map[string]string{"entry-state": "carried:7"}
		case strings.HasPrefix(key, "slot/"):
			object.metadata = map[string]string{"origin": "1.p." + storageTestRef, "entry-state": "fresh"}
		case strings.HasPrefix(key, "drops/"):
			object.body = ""
		case strings.HasPrefix(key, "seg/"):
			object.body = strings.Repeat("a segment's bytes, which a stream wrote ", 32)
		}
		objects = append(objects, object)
	}
	return objects
}

// Writes the golden store's objects and control files on disk.
func writeStorageGolden(t *testing.T, disk *sidecartest.FakeFs) {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	cluster := storageTestCluster(t, backend)
	for _, object := range storageGoldenObjects() {
		clock.Advance(sidecartest.DefaultClockStart().Add(object.age).Sub(clock.Now()))
		options := &sidecar.BlobPutOptions{Metadata: object.metadata}
		if _, err := cluster.PutIfNoneMatch(t.Context(), object.key, []byte(object.body), options); err != nil {
			t.Fatal(err)
		}
	}
	if err := backend.WriteSequenceCeiling(1793836800123456001); err != nil {
		t.Fatal(err)
	}
	if err := backend.WriteControl(t.Context(), "migrate/"+storageTestRepo, []byte("a migration's record")); err != nil {
		t.Fatal(err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
}

// Every file of a store but the lock, by its path in the store.
func storageGoldenFiles(t *testing.T, directory string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(directory, path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(name)] = string(content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// This release writes the golden store's bytes, whatever the system. SIDECAR_REGENERATE_STORE_GOLDEN=1 writes the
// golden store instead, which is right only before the format freezes.
func TestStorageBackendWritesTheGoldenStore(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	writeStorageGolden(t, disk)
	written := map[string]string{}
	for _, file := range disk.Files(storageTestDirectory) {
		content, _ := disk.Content(file)
		name := strings.TrimPrefix(file, storageTestDirectory+"/")
		if name == "lock" || name == storageTestIntentLayout {
			continue
		}
		written[name] = string(content)
	}
	if os.Getenv("SIDECAR_REGENERATE_STORE_GOLDEN") != "" {
		if err := os.RemoveAll(storageGoldenDirectory); err != nil {
			t.Fatal(err)
		}
		for name, content := range written {
			path := filepath.Join(storageGoldenDirectory, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	golden := storageGoldenFiles(t, storageGoldenDirectory)
	if !slices.Equal(slices.Sorted(maps.Keys(golden)), slices.Sorted(maps.Keys(written))) {
		t.Fatalf("wrote %q, the golden store has %q", slices.Sorted(maps.Keys(written)), slices.Sorted(maps.Keys(golden)))
	}
	for name, content := range golden {
		if written[name] != content {
			t.Errorf("%s: wrote other bytes than the golden store's", name)
		}
	}
}

// The golden store opens on this system's disk and reads back, object by object, as it was stored.
func TestStorageBackendOpensTheGoldenStore(t *testing.T) {
	directory := t.TempDir()
	if err := os.CopyFS(filepath.Join(directory, storageTestDirectory), os.DirFS(storageGoldenDirectory)); err != nil {
		t.Fatal(err)
	}
	storageFs, err := sidecar.NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	backend := openTestStorage(t, storageFs, nil)
	cluster := storageTestCluster(t, backend)
	keys := []string{}
	for _, object := range storageGoldenObjects() {
		keys = append(keys, object.key)
		wantStorageTestObject(t, cluster, object.key, object.body)
		info, err := cluster.Head(t.Context(), object.key)
		if err != nil {
			t.Fatal(err)
		}
		if !info.LastModified.Equal(sidecartest.DefaultClockStart().Add(object.age)) || !maps.Equal(info.Metadata, object.metadata) {
			t.Fatalf("%s: %+v, want %v after the start and %q", object.key, info, object.age, object.metadata)
		}
	}
	slices.Sort(keys)
	if got := storageTestKeys(t, cluster, ""); !slices.Equal(got, keys) {
		t.Fatalf("listed %q, want %q", got, keys)
	}
	if ceiling, err := backend.ReadSequenceCeiling(); ceiling != 1793836800123456001 || err != nil {
		t.Fatalf("the ceiling %d, %v", ceiling, err)
	}
	if record, err := backend.ReadControl(t.Context(), "migrate/"+storageTestRepo); string(record) != "a migration's record" || err != nil {
		t.Fatalf("the record %q, %v", record, err)
	}
	// and it is a store like any other: it takes a write, and the rest stays as it was
	head := "head/" + storageTestRepo + "/" + storageTestRef
	info, err := cluster.Head(t.Context(), head)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfMatch(t.Context(), head, info.Etag, []byte("the next version"), nil); err != nil {
		t.Fatal(err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	golden := storageGoldenFiles(t, storageGoldenDirectory)
	after := storageGoldenFiles(t, filepath.Join(directory, storageTestDirectory))
	delete(after, "lock")
	delete(after, storageTestIntentLayout)
	delete(golden, head)
	delete(after, head)
	if !maps.Equal(golden, after) {
		t.Fatal(fmt.Sprintf("opening the store changed it: %d files, then %d", len(golden), len(after)))
	}
}
