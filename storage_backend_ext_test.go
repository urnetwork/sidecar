//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The local backend (§11.13.1's backend and layout rows, D-EVS-72; owner decision 816), past what blobsuite holds it to:
// one opener at a time, the format file, the names of keys and the files a walk passes by, damage never served, a sync
// that fails and a disk that is full, the store failing for good at a directory sync, deadlines at the step that lands,
// a key held past a request's time, lists waiting writes out, readers keeping the object they began, directories made
// and removed, the store's bytes, its objects and its control files, streams and Close. Crashes and power cuts are
// storage_backend_crash_ext_test.go's.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The store's directory in these tests.
const (
	storageTestDirectory    = "network"
	storageTestIntentLayout = ".tmp/intent-layout"
)

func openTestStorage(t *testing.T, storageFs sidecar.StorageFs, clock sidecar.Clock) *sidecar.StorageBackend {
	t.Helper()
	backend, err := sidecar.OpenStorageBackend(storageFs, storageTestDirectory, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })
	return backend
}

// The metadata cluster of a store.
func storageTestCluster(t *testing.T, backend *sidecar.StorageBackend) sidecar.BlobCluster {
	t.Helper()
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	return cluster
}

func putStorageTestObject(t *testing.T, cluster sidecar.BlobCluster, key string, body string) string {
	t.Helper()
	etag, err := cluster.PutIfNoneMatch(t.Context(), key, []byte(body), nil)
	if err != nil {
		t.Fatalf("put %s: %v", key, err)
	}
	return etag
}

// The whole body at key.
func readStorageTestObject(ctx context.Context, cluster sidecar.BlobCluster, key string) (string, error) {
	object, err := cluster.Get(ctx, key)
	if err != nil {
		return "", err
	}
	defer object.Body.Close()
	body, err := io.ReadAll(object.Body)
	return string(body), err
}

func wantStorageTestObject(t *testing.T, cluster sidecar.BlobCluster, key string, want string) {
	t.Helper()
	body, err := readStorageTestObject(t.Context(), cluster, key)
	if err != nil || body != want {
		t.Fatalf("%s holds %q, %v, want %q", key, body, err, want)
	}
}

func wantStorageTestUnknown(t *testing.T, what string, err error, cause error) {
	t.Helper()
	var unknown *sidecar.BlobUnknownError
	if !errors.As(err, &unknown) || cause != nil && !errors.Is(err, cause) {
		t.Fatalf("%s: %v, want an unknown outcome of %v", what, err, cause)
	}
}

func storageTestKeys(t *testing.T, cluster sidecar.BlobCluster, prefix string) []string {
	t.Helper()
	objects, more, err := cluster.List(t.Context(), prefix, "", 1000)
	if err != nil || more {
		t.Fatalf("list %q: more %t, %v", prefix, more, err)
	}
	keys := []string{}
	for _, object := range objects {
		keys = append(keys, object.Key)
	}
	return keys
}

// The files of the store that are not its own, as the disk names them.
func storageTestFiles(disk *sidecartest.FakeFs) []string {
	files := []string{}
	for _, file := range disk.Files(storageTestDirectory) {
		file = strings.TrimPrefix(file, storageTestDirectory+"/")
		switch {
		case file == "format", file == "lock", file == ".tmp/commits", file == storageTestIntentLayout:
		default:
			files = append(files, file)
		}
	}
	return files
}

const (
	storageTestRepo = "0198c2d4e5f60718293a4b5c6d7e8f90"
	storageTestRef  = "0198c2d4e5f60718293a4b5c6d7e8f91"
)

// One key of each family §11.8 and §10.6 list for a store, the wraps' colon among them.
func storageTestFamilyKeys() []string {
	digits := strings.Repeat("0", 19) + "7"
	token := strings.Repeat("a2", 13)
	hash := strings.Repeat("5e", 32)
	return []string{
		"place/" + storageTestRepo,
		"repo/" + storageTestRepo,
		"head/" + storageTestRepo + "/" + storageTestRef,
		"log/" + storageTestRepo + "/" + storageTestRef + "/" + digits,
		"pb/2026120318/07/0000002a-00000001",
		"idx/" + storageTestRepo + "/" + storageTestRef + "/" + digits + "/" + token + "/" + token + ".e",
		"slot/" + storageTestRepo + "/" + storageTestRef,
		"hp/" + storageTestRepo + "/" + storageTestRef,
		"pmap/" + storageTestRepo + "/" + storageTestRef + "/" + digits + "/" + hash + "/" + digits + "/_",
		"pidx/" + storageTestRepo + "/" + storageTestRef + "/" + digits + "-" + storageTestRef,
		"spidx/" + storageTestRepo + "/" + digits + "/_",
		"drops/" + storageTestRepo + "/_",
		"reseed/" + storageTestRepo + "/" + storageTestRef,
		"seg/" + storageTestRepo + "/" + hash,
		"pack/" + storageTestRepo + "/" + hash,
		"dropscan/" + storageTestRepo + "/" + storageTestRef + "/snap-0",
		"proj/" + storageTestRepo + "/" + digits + "/_",
		"projrows/" + storageTestRepo + "/" + hash + "/_",
		"gkm/kp/" + storageTestRepo + "/" + storageTestRef,
		"gkm/kp/" + storageTestRepo + "/" + storageTestRef + ".claim",
		"gkm/" + storageTestRepo + "/wrap/" + digits + "/0123456789abcdef/s:" + storageTestRef + "/fedcba9876543210",
		"gkm/" + storageTestRepo + "/wrap/" + digits + "/0123456789abcdef/d:" + hash + "/fedcba9876543210",
	}
}

// The layout row: a store closed and opened again holds each family's object as it was written, its ETag, LastModified
// and metadata too, and every key but the wraps is its own file's name.
func TestStorageBackendKeepsEveryFamilyAcrossAReopen(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend := openTestStorage(t, disk, clock)
	cluster := storageTestCluster(t, backend)
	keys := storageTestFamilyKeys()
	infos := map[string]*sidecar.BlobInfo{}
	for index, key := range keys {
		options := &sidecar.BlobPutOptions{Metadata: map[string]string{"origin": fmt.Sprint("1.p.", index), "entry-state": "fresh"}}
		if _, err := cluster.PutIfNoneMatch(t.Context(), key, []byte("body of "+key), options); err != nil {
			t.Fatal(err)
		}
		info, err := cluster.Head(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		infos[key] = info
		clock.Advance(1500 * time.Millisecond)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}

	files := []string{}
	for _, key := range keys {
		files = append(files, strings.ReplaceAll(key, ":", "%3a"))
	}
	slices.Sort(files)
	if got := storageTestFiles(disk); !slices.Equal(got, files) {
		t.Fatalf("files %q, want %q", got, files)
	}

	backend = openTestStorage(t, disk, clock)
	cluster = storageTestCluster(t, backend)
	for _, key := range keys {
		wantStorageTestObject(t, cluster, key, "body of "+key)
		info, err := cluster.Head(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		if info.Etag != infos[key].Etag || !info.LastModified.Equal(infos[key].LastModified) || info.ByteCount != infos[key].ByteCount ||
			info.Metadata["origin"] != infos[key].Metadata["origin"] || info.Metadata["entry-state"] != "fresh" || len(info.Metadata) != 2 {
			t.Fatalf("%s after the reopen: %+v, want %+v", key, info, infos[key])
		}
	}
	slices.Sort(keys)
	if got := storageTestKeys(t, cluster, ""); !slices.Equal(got, keys) {
		t.Fatalf("listed %q, want %q", got, keys)
	}
}

// FS-127: one process holds a store. A second opener is refused and touches nothing, on both disks, until the first
// closes; a process that died holds nothing.
func TestStorageBackendRefusesASecondOpener(t *testing.T) {
	osFs, err := sidecar.NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, storageFs := range map[string]sidecar.StorageFs{"fake": sidecartest.NewFakeFs(nil, nil), "system": osFs} {
		backend := openTestStorage(t, storageFs, nil)
		putStorageTestObject(t, storageTestCluster(t, backend), "repo/a", "held")
		if _, err := sidecar.OpenStorageBackend(storageFs, storageTestDirectory, nil, nil); !errors.Is(err, sidecar.ErrStorageHeld) {
			t.Fatalf("%s: a second opener: %v", name, err)
		}
		// a store of another network beside it is another store
		other, err := sidecar.OpenStorageBackend(storageFs, "other", nil, nil)
		if err != nil {
			t.Fatalf("%s: another store: %v", name, err)
		}
		if err := errors.Join(other.Close(), backend.Close()); err != nil {
			t.Fatalf("%s: close: %v", name, err)
		}
		wantStorageTestObject(t, storageTestCluster(t, openTestStorage(t, storageFs, nil)), "repo/a", "held")
	}

	disk := sidecartest.NewFakeFs(nil, nil)
	process := disk.Process(t.Context())
	openTestStorage(t, process, nil)
	if _, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, nil, nil); !errors.Is(err, sidecar.ErrStorageHeld) {
		t.Fatalf("beside a live process: %v", err)
	}
	process.Kill()
	openTestStorage(t, disk, nil)
}

// Whether the store has its .tmp/.
func hasStorageTestTemp(t *testing.T, disk *sidecartest.FakeFs) bool {
	t.Helper()
	root, err := disk.OpenStorageRoot(storageTestDirectory)
	if err != nil {
		t.Fatal(err)
	}
	_, err = root.Lstat(".tmp")
	return err == nil
}

// Settings no store can run by are refused before the store is touched, its lock not taken.
func TestStorageBackendRefusesSettingsItCannotRunBy(t *testing.T) {
	for name, change := range map[string]func(settings *sidecar.StorageBackendSettings){
		"format":    func(settings *sidecar.StorageBackendSettings) { settings.Format = nil },
		"timeout":   func(settings *sidecar.StorageBackendSettings) { settings.RequestTimeout = 0 },
		"stream":    func(settings *sidecar.StorageBackendSettings) { settings.StreamTimeout = -1 },
		"copy":      func(settings *sidecar.StorageBackendSettings) { settings.CopyByteCount = 0 },
		"chunk":     func(settings *sidecar.StorageBackendSettings) { settings.ListChunkCount = 0 },
		"read":      func(settings *sidecar.StorageBackendSettings) { settings.ListReadCount = 0 },
		"count":     func(settings *sidecar.StorageBackendSettings) { settings.CountPageCount = 0 },
		"control":   func(settings *sidecar.StorageBackendSettings) { settings.ControlMaxByteCount = 0 },
		"directory": func(settings *sidecar.StorageBackendSettings) { settings.DurableDirectoryCount = 0 },
		"recovery":  func(settings *sidecar.StorageBackendSettings) { settings.RecoveryOpenDirectoryCount = -1 },
		"slot":      func(settings *sidecar.StorageBackendSettings) { settings.IntentSlotByteCount = 3000 },
		"key":       func(settings *sidecar.StorageBackendSettings) { settings.Format.KeyMaxByteCount = 2048 },
		"key length overflow": func(settings *sidecar.StorageBackendSettings) {
			settings.Format.KeyMaxByteCount = math.MaxUint16/3 + 1
			settings.IntentSlotByteCount = 1 << 17
		},
		"key multiplication overflow": func(settings *sidecar.StorageBackendSettings) {
			settings.Format.KeyMaxByteCount = math.MaxInt
			settings.IntentSlotByteCount = -1
		},
		"slot negative": func(settings *sidecar.StorageBackendSettings) { settings.IntentSlotByteCount = -1 },
		"metadata overflow": func(settings *sidecar.StorageBackendSettings) {
			settings.Format.MetadataMaxByteCount = 65536
		},
		"metadata negative": func(settings *sidecar.StorageBackendSettings) { settings.Format.MetadataMaxByteCount = -1 },
	} {
		disk := sidecartest.NewFakeFs(nil, nil)
		settings := sidecar.DefaultStorageBackendSettings()
		change(settings)
		if _, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, nil, settings); err == nil {
			t.Errorf("%s: opened", name)
		}
		if got := disk.Files(""); len(got) != 0 {
			t.Errorf("%s: files %q", name, got)
		}
	}
}

// Each small setting, at its least, changes nothing that a store does but how it goes about it.
func TestStorageBackendRunsByItsLeastSettings(t *testing.T) {
	settings := sidecar.DefaultStorageBackendSettings()
	settings.CopyByteCount = 1
	settings.ListChunkCount = 1
	settings.ListReadCount = 1
	settings.CountPageCount = 1
	settings.DurableDirectoryCount = 1
	disk := sidecartest.NewFakeFs(nil, nil)
	backend, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	cluster := storageTestCluster(t, backend)
	keys := storageTestFamilyKeys()
	for _, key := range keys {
		sum := sha256.Sum256([]byte(key))
		if _, err := cluster.PutStream(t.Context(), key, strings.NewReader(key), int64(len(key)), sum[:]); err != nil {
			t.Fatal(err)
		}
		wantStorageTestObject(t, cluster, key, key)
	}
	slices.Sort(keys)
	if got := storageTestKeys(t, cluster, ""); !slices.Equal(got, keys) {
		t.Fatalf("listed %q, want %q", got, keys)
	}
	paged := []string{}
	for after := ""; ; {
		objects, more, err := cluster.List(t.Context(), "g", after, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, object := range objects {
			paged = append(paged, object.Key)
			after = object.Key
		}
		if !more {
			break
		}
	}
	want := slices.DeleteFunc(slices.Clone(keys), func(key string) bool { return !strings.HasPrefix(key, "g") })
	if !slices.Equal(paged, want) {
		t.Fatalf("paged %q, want %q", paged, want)
	}
	keptByteCount, _ := backend.ByteCount()
	if byteCount, err := backend.CountBytes(t.Context()); err != nil || byteCount != keptByteCount {
		t.Fatalf("counted %d bytes, %v, want %d", byteCount, err, keptByteCount)
	}
	for _, key := range keys {
		if err := cluster.Delete(t.Context(), key); err != nil {
			t.Fatal(err)
		}
	}
	if got := storageTestFiles(disk); len(got) != 0 {
		t.Fatalf("files %q", got)
	}
}

// A store a later release wrote, one whose format file says nothing, and files with no format at all are refused, and
// the refusal changes none of them.
func TestStorageBackendRefusesAFormatItDoesNotKnow(t *testing.T) {
	for name, plant := range map[string]func(disk *sidecartest.FakeFs){
		"later": func(disk *sidecartest.FakeFs) {
			disk.Plant("network/format", []byte("ur store format 2\n"))
		},
		"older": func(disk *sidecartest.FakeFs) {
			disk.Plant("network/format", []byte("ur store format 0\n"))
		},
		"padded": func(disk *sidecartest.FakeFs) {
			disk.Plant("network/format", []byte("ur store format 01\n"))
		},
		"cut": func(disk *sidecartest.FakeFs) {
			disk.Plant("network/format", []byte("ur store format 1"))
		},
		"empty": func(disk *sidecartest.FakeFs) {
			disk.Plant("network/format", nil)
		},
		"long": func(disk *sidecartest.FakeFs) {
			disk.Plant("network/format", bytes.Repeat([]byte("x"), 4096))
		},
		"none": func(disk *sidecartest.FakeFs) {
			disk.Plant("network/head/a/b", []byte("an object"))
		},
		"control": func(disk *sidecartest.FakeFs) {
			disk.Plant("network/sequence", []byte("a control file"))
		},
	} {
		disk := sidecartest.NewFakeFs(nil, nil)
		plant(disk)
		before := disk.Files("network")
		tempBefore := hasStorageTestTemp(t, disk)
		if _, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, nil, nil); !errors.Is(err, sidecar.ErrStorageFormat) {
			t.Errorf("%s: %v", name, err)
		}
		after := slices.DeleteFunc(disk.Files("network"), func(file string) bool { return file == "network/lock" })
		if !slices.Equal(before, after) || hasStorageTestTemp(t, disk) != tempBefore {
			t.Errorf("%s: files %q became %q", name, before, after)
		}
		// and the refused opener holds nothing
		if _, err := sidecar.OpenStorageBackend(disk, storageTestDirectory, nil, nil); errors.Is(err, sidecar.ErrStorageHeld) {
			t.Errorf("%s: still held", name)
		}
	}
	// what another program leaves in a directory makes it no store
	disk := sidecartest.NewFakeFs(nil, nil)
	disk.Plant("network/.DS_Store", []byte("finder"))
	openTestStorage(t, disk, nil)
}

// §11.6: the deepest idx/ key, 32 tokens, is 956 bytes, and works under a directory whose full path to it is past
// darwin's PATH_MAX of 1,024.
func TestStorageBackendTakesTheDeepestKey(t *testing.T) {
	directory := t.TempDir()
	storageFs, err := sidecar.NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	backend := openTestStorage(t, storageFs, nil)
	cluster := storageTestCluster(t, backend)
	tokens := []string{}
	for index := range 32 {
		tokens = append(tokens, fmt.Sprintf("%026d", index))
	}
	prefix := "idx/" + storageTestRepo + "/" + storageTestRef + "/" + strings.Repeat("0", 20) + "/"
	key := prefix + strings.Join(tokens, "/") + ".e"
	if len(key) != 956 {
		t.Fatalf("the deepest key is %d bytes", len(key))
	}
	if fullPath := filepath.Join(directory, storageTestDirectory, key); runtime.GOOS == "darwin" && len(fullPath) <= 1024 {
		t.Fatalf("a full path of %d bytes meets no limit", len(fullPath))
	}
	etag := putStorageTestObject(t, cluster, key, "deep")
	wantStorageTestObject(t, cluster, key, "deep")
	if _, err := cluster.PutIfMatch(t.Context(), key, etag, []byte("deeper"), nil); err != nil {
		t.Fatal(err)
	}
	wantStorageTestObject(t, cluster, key, "deeper")
	if got := storageTestKeys(t, cluster, prefix); !slices.Equal(got, []string{key}) {
		t.Fatalf("listed %q", got)
	}
	if err := cluster.Delete(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	if got := storageTestKeys(t, cluster, ""); len(got) != 0 {
		t.Fatalf("after the delete: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(directory, storageTestDirectory, "idx")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the empty directories stay: %v", err)
	}
}

// Keys that a disk folds, reserves or cannot spell are files of their own all the same, and read back as they were.
func TestStorageBackendNamesKeysADiskCannotSpell(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	cluster := storageTestCluster(t, openTestStorage(t, disk, nil))
	keyFiles := map[string]string{
		"gkm/g/wrap/s:abc/k": "gkm/g/wrap/s%3aabc/k",
		"a/A":                "a/%41",
		"a/a":                "a/a",
		"a/.hidden":          "a/%2ehidden",
		"a/end.":             "a/end%2e",
		"a/end.e":            "a/end.e",
		"a/50%":              "a/50%25",
		"a/%41":              "a/%2541",
		"a/con":              "a/%63on",
		"a/con.e":            "a/%63on.e",
		"a/lpt9.x.y":         "a/%6cpt9.x.y",
		"a/com10":            "a/com10",
		"a/cone":             "a/cone",
		"a/name with space ": "a/name%20with%20space%20",
		"a/tab\tnul\x00":     "a/tab%09nul%00",
		"a/café":             "a/caf%c3%a9",
		"a/b\\c":             "a/b%5cc",
		"a/q?*<>|\"":         "a/q%3f%2a%3c%3e%7c%22",
		"a/~1":               "a/%7e1",
	}
	for key, file := range keyFiles {
		putStorageTestObject(t, cluster, key, key)
		if _, ok := disk.Content("network/" + file); !ok {
			t.Errorf("%q is not at %q", key, file)
		}
	}
	keys := []string{}
	for key := range keyFiles {
		keys = append(keys, key)
		wantStorageTestObject(t, cluster, key, key)
	}
	slices.Sort(keys)
	if got := storageTestKeys(t, cluster, ""); !slices.Equal(got, keys) {
		t.Errorf("listed %q, want %q", got, keys)
	}
	// and a page that begins inside them
	objects, _, err := cluster.List(t.Context(), "a/", "a/con", 3)
	if err != nil {
		t.Fatal(err)
	}
	after := slices.DeleteFunc(slices.Clone(keys), func(key string) bool { return key <= "a/con" || !strings.HasPrefix(key, "a/") })
	if len(objects) != 3 || objects[0].Key != after[0] || objects[2].Key != after[2] {
		t.Errorf("after a/con: %v, want %q", objects, after[:3])
	}
}

// What no store holds is refused before anything is written, as bad arguments, and read as absent.
func TestStorageBackendRefusesWhatIsNoKey(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	cluster := storageTestCluster(t, openTestStorage(t, disk, nil))
	putStorageTestObject(t, cluster, "repo/a", "an object")
	for _, key := range []string{
		"", "/", "repo", "/repo/a", "repo/", "repo//a", "repo/./a", "repo/../a", "../a/b", "repo/a/..",
		"format/a", "lock/a", ".tmp/a", "sequence/a", "migrate/a",
		"repo/" + strings.Repeat("a", 256), "repo/" + strings.Repeat("A", 100), strings.Repeat("ab/", 342) + "a",
		// another key is a path prefix of these, and one of them is a path prefix of another key
		"repo/a/b",
	} {
		sum := sha256.Sum256([]byte("x"))
		_, createErr := cluster.PutIfNoneMatch(t.Context(), key, []byte("x"), nil)
		_, streamErr := cluster.PutStream(t.Context(), key, strings.NewReader("x"), 1, sum[:])
		for what, err := range map[string]error{"create": createErr, "stream": streamErr} {
			if !errors.Is(err, sidecar.ErrBlobPutOptions) || !errors.Is(err, sidecar.ErrStorageKey) {
				t.Errorf("%s of %q: %v", what, key, err)
			}
		}
		if _, err := cluster.Get(t.Context(), key); !errors.Is(err, sidecar.ErrBlobNotFound) {
			t.Errorf("get of %q: %v", key, err)
		}
		if _, err := cluster.Head(t.Context(), key); !errors.Is(err, sidecar.ErrBlobNotFound) {
			t.Errorf("head of %q: %v", key, err)
		}
	}
	putStorageTestObject(t, cluster, "head/a/b", "an object")
	if _, err := cluster.PutIfNoneMatch(t.Context(), "head/a", []byte("x"), nil); !errors.Is(err, sidecar.ErrBlobPutOptions) {
		t.Errorf("a create of a path prefix: %v", err)
	}
	if err := cluster.Delete(t.Context(), "head/a"); err != nil {
		t.Errorf("a delete of a path prefix: %v", err)
	}
	if err := cluster.Delete(t.Context(), "repo/../a"); !errors.Is(err, sidecar.ErrBlobPutOptions) {
		t.Errorf("a delete of no key: %v", err)
	}
	for _, prefix := range []string{"format", "lock", ".tmp/", "repo//", "../", "repo/../", "sequence", "migrate/"} {
		if got := storageTestKeys(t, cluster, prefix); len(got) != 0 {
			t.Errorf("prefix %q lists %q", prefix, got)
		}
	}
	// a refusal's cleanup takes away no object that is in its way
	wantStorageTestObject(t, cluster, "repo/a", "an object")
	wantStorageTestObject(t, cluster, "head/a/b", "an object")
	if got := storageTestFiles(disk); !slices.Equal(got, []string{"head/a/b", "repo/a"}) {
		t.Errorf("files %q", got)
	}
}

// The same on this system's disk, whose remove calls are its own.
func TestStorageBackendRefusesAPathPrefixOnThisSystemsDisk(t *testing.T) {
	storageFs, err := sidecar.NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cluster := storageTestCluster(t, openTestStorage(t, storageFs, nil))
	putStorageTestObject(t, cluster, "repo/a", "an object")
	if _, err := cluster.PutIfNoneMatch(t.Context(), "repo/a/b", []byte("x"), nil); !errors.Is(err, sidecar.ErrBlobPutOptions) {
		t.Fatalf("a key under an object's: %v", err)
	}
	if _, err := cluster.Get(t.Context(), "repo/a/b"); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("a get under an object's key: %v", err)
	}
	if err := cluster.Delete(t.Context(), "repo/a/b"); err != nil {
		t.Fatalf("a delete under an object's key: %v", err)
	}
	if _, err := cluster.PutIfNoneMatch(t.Context(), "repo", []byte("x"), nil); !errors.Is(err, sidecar.ErrBlobPutOptions) {
		t.Fatalf("a directory's key: %v", err)
	}
	wantStorageTestObject(t, cluster, "repo/a", "an object")
	if got := storageTestKeys(t, cluster, ""); !slices.Equal(got, []string{"repo/a"}) {
		t.Fatalf("keys %q", got)
	}
}

// Files other programs leave are no objects, and a list passes them by.
func TestStorageBackendPassesByWhatItNeverWrote(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	cluster := storageTestCluster(t, openTestStorage(t, disk, nil))
	putStorageTestObject(t, cluster, "repo/a", "an object")
	for _, name := range []string{
		".DS_Store", "Thumbs.db", "repo/.DS_Store", "repo/.nfs0000000000000001", "repo/.fuse_hidden0001", "@eaDir/repo/a",
		"repo/@eaDir/x", "repo/Desktop.ini", "lost+found/x", "repo/a~", "repo/b%zz", "repo/b%4", "repo/b%41x%", "repo/b%61",
		"stray",
	} {
		disk.Plant("network/"+name, []byte("not an object"))
	}
	if got := storageTestKeys(t, cluster, ""); !slices.Equal(got, []string{"repo/a"}) {
		t.Fatalf("listed %q", got)
	}
}

// A list is whole or it fails: a file with a key's name that is not that key's object fails every list over it, reads
// as damaged and never as absent, and can still be deleted.
func TestStorageBackendFailsAListOverADamagedFile(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	cluster := storageTestCluster(t, openTestStorage(t, disk, nil))
	putStorageTestObject(t, cluster, "repo/a", "an object")
	putStorageTestObject(t, cluster, "head/a", "another")
	disk.Plant("network/repo/b", []byte("not an object"))
	if _, _, err := cluster.List(t.Context(), "repo/", "", 10); !errors.Is(err, sidecar.ErrStorageDamaged) {
		t.Fatalf("a list over it: %v", err)
	}
	if got := storageTestKeys(t, cluster, "head/"); !slices.Equal(got, []string{"head/a"}) {
		t.Fatalf("a list beside it: %q", got)
	}
	if _, err := cluster.Get(t.Context(), "repo/b"); !errors.Is(err, sidecar.ErrStorageDamaged) {
		t.Fatalf("a get of it: %v", err)
	}
	if _, err := cluster.PutIfNoneMatch(t.Context(), "repo/b", []byte("x"), nil); !errors.Is(err, sidecar.ErrBlobPrecondition) {
		t.Fatalf("a create over it: %v", err)
	}
	named := sidecar.WithBlobUnmodified(t.Context(), sidecartest.DefaultClockStart())
	wantStorageTestUnknown(t, "a delete naming its time", cluster.Delete(named, "repo/b"), sidecar.ErrStorageDamaged)
	if err := cluster.Delete(t.Context(), "repo/b"); err != nil {
		t.Fatal(err)
	}
	if got := storageTestKeys(t, cluster, "repo/"); !slices.Equal(got, []string{"repo/a"}) {
		t.Fatalf("after its delete: %q", got)
	}
}

// Whatever byte of an object's file changes, however it is cut or lengthened, and whatever key it is moved to, no read
// answers other bytes, another ETag, time or metadata than were stored.
func TestStorageBackendServesNoDamagedObject(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	cluster := storageTestCluster(t, openTestStorage(t, disk, sidecartest.NewFakeClock(sidecartest.DefaultClockStart())))
	const key = "idx/a/b.e"
	options := &sidecar.BlobPutOptions{Metadata: map[string]string{"entry-state": "fresh"}}
	if _, err := cluster.PutIfNoneMatch(t.Context(), key, []byte("the stored bytes"), options); err != nil {
		t.Fatal(err)
	}
	stored, ok := disk.Content("network/" + key)
	if !ok {
		t.Fatal("no file")
	}
	headerByteCount := len(stored) - len("the stored bytes")
	// whether every read of the file now says damaged, the body's reads at its end
	damaged := func(what string, isHeader bool) {
		t.Helper()
		_, headErr := cluster.Head(t.Context(), key)
		_, _, listErr := cluster.List(t.Context(), "idx/", "", 10)
		_, rangeErr := cluster.GetRange(t.Context(), key, 0, 4)
		body, getErr := readStorageTestObject(t.Context(), cluster, key)
		if isHeader {
			for _, err := range []error{headErr, listErr, rangeErr} {
				if !errors.Is(err, sidecar.ErrStorageDamaged) {
					t.Fatalf("%s: %v", what, err)
				}
			}
		}
		if !errors.Is(getErr, sidecar.ErrStorageDamaged) {
			t.Fatalf("%s: a get answered %q, %v", what, body, getErr)
		}
	}
	for index := range stored {
		changed := slices.Clone(stored)
		changed[index] ^= 0x20
		disk.Plant("network/"+key, changed)
		damaged(fmt.Sprintf("byte %d", index), index < headerByteCount)
	}
	for _, byteCount := range []int{0, 1, 56, headerByteCount - 1, headerByteCount, len(stored) - 1} {
		disk.Plant("network/"+key, stored[:byteCount])
		damaged(fmt.Sprintf("cut to %d bytes", byteCount), true)
	}
	disk.Plant("network/"+key, append(slices.Clone(stored), 0))
	damaged("a byte more", true)
	// another key's whole object
	disk.Plant("network/"+key, stored)
	wantStorageTestObject(t, cluster, key, "the stored bytes")
	disk.Plant("network/idx/a/c.e", stored)
	if _, err := cluster.Get(t.Context(), "idx/a/c.e"); !errors.Is(err, sidecar.ErrStorageDamaged) {
		t.Fatalf("an object under another key: %v", err)
	}
}

// A write whose file will not sync, or whose file cannot be written, changes nothing and answers unknown; the store
// goes on, and nothing of the write stays.
func TestStorageBackendCommitsNothingAtAFailedSync(t *testing.T) {
	for _, step := range []string{
		sidecartest.FakeFsCreate + "/.tmp/head-", sidecartest.FakeFsWrite + "/.tmp/head-", sidecartest.FakeFsSync + "/.tmp/head-",
		sidecartest.FakeFsRename + "/head/", sidecartest.FakeFsWrite + "/.tmp/commits",
	} {
		disk := sidecartest.NewFakeFs(nil, nil)
		backend := openTestStorage(t, disk, nil)
		cluster := storageTestCluster(t, backend)
		etag := putStorageTestObject(t, cluster, "head/a/b", "v1")
		for _, put := range []func() error{
			func() error {
				_, err := cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil)
				return err
			},
			func() error {
				_, err := cluster.PutIfNoneMatch(t.Context(), "head/c/d", []byte("v1"), nil)
				return err
			},
			func() error {
				sum := sha256.Sum256([]byte("v1"))
				_, err := cluster.PutStream(t.Context(), "head/c/d", strings.NewReader("v1"), 2, sum[:])
				return err
			},
		} {
			if _, err := disk.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpFs, KeyPrefix: step, Result: sidecartest.FailBeforeApply}); err != nil {
				t.Fatal(err)
			}
			wantStorageTestUnknown(t, step, put(), sidecartest.ErrFakeFsIo)
			if len(disk.Faults().Unfired()) != 0 {
				t.Fatalf("%s: never reached", step)
			}
			disk.Faults().Clear()
			wantStorageTestObject(t, cluster, "head/a/b", "v1")
			if got := storageTestFiles(disk); !slices.Equal(got, []string{"head/a/b"}) {
				t.Fatalf("%s: files %q", step, got)
			}
		}
		// the same writes land on a disk that takes them
		if _, err := cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil); err != nil {
			t.Fatal(err)
		}
		putStorageTestObject(t, cluster, "head/c/d", "v1")
		if err := backend.Failure(); err != nil {
			t.Fatalf("%s: the store failed: %v", step, err)
		}
	}
}

// A rename or a remove whose answer is lost, and that landed, is the write it was: durable, and answered.
func TestStorageBackendAnswersAStepWhoseAnswerWasLost(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	cluster := storageTestCluster(t, backend)
	lose := func(step string) {
		t.Helper()
		if _, err := disk.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpFs, KeyPrefix: step, Result: sidecartest.ApplyThenDrop}); err != nil {
			t.Fatal(err)
		}
	}
	lose(sidecartest.FakeFsRename + "/head/")
	etag := putStorageTestObject(t, cluster, "head/a/b", "v1")
	lose(sidecartest.FakeFsRename + "/head/")
	if _, err := cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("version 2"), nil); err != nil {
		t.Fatal(err)
	}
	wantStorageTestObject(t, storageTestCluster(t, openTestStorage(t, disk.Durable(), nil)), "head/a/b", "version 2")
	content, _ := disk.Content("network/head/a/b")
	if byteCount, _ := backend.ByteCount(); byteCount != int64(len(content)) {
		t.Fatalf("counted %d bytes of %d", byteCount, len(content))
	}
	lose(sidecartest.FakeFsRemove + "/head/a/b")
	if err := cluster.Delete(t.Context(), "head/a/b"); err != nil {
		t.Fatal(err)
	}
	if got := storageTestFiles(disk); len(got) != 0 {
		t.Fatalf("files %q", got)
	}
	if byteCount, _ := backend.ByteCount(); byteCount != 0 || len(disk.Faults().Unfired()) != 0 {
		t.Fatalf("counted %d bytes, plans unfired %v", byteCount, disk.Faults().Unfired())
	}
}

// FS-131's clause at the backend: a disk with no room refuses the write it cannot hold, changes nothing, still lets go
// of what it holds, and opens again whole.
func TestStorageBackendOnAFullDisk(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	cluster := storageTestCluster(t, backend)
	etag := putStorageTestObject(t, cluster, "head/a/b", "v1")
	putStorageTestObject(t, cluster, "seg/a/b", strings.Repeat("s", 64*1024))
	disk.SetDiskByteCount(disk.ByteCount())
	space, err := backend.DiskSpace()
	if err != nil || space.FreeByteCount != 0 || space.ByteCount != disk.ByteCount() {
		t.Fatalf("a full disk reads %+v, %v", space, err)
	}
	_, err = cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil)
	wantStorageTestUnknown(t, "a replace on a full disk", err, sidecar.ErrStorageDiskFull)
	_, err = cluster.PutIfNoneMatch(t.Context(), "head/c/d", []byte("v1"), nil)
	wantStorageTestUnknown(t, "a create on a full disk", err, sidecar.ErrStorageDiskFull)
	sum := sha256.Sum256([]byte("v1"))
	_, err = cluster.PutStream(t.Context(), "seg/c/d", strings.NewReader("v1"), 2, sum[:])
	wantStorageTestUnknown(t, "a stream on a full disk", err, sidecar.ErrStorageDiskFull)
	if got := storageTestFiles(disk); !slices.Equal(got, []string{"head/a/b", "seg/a/b"}) {
		t.Fatalf("files %q", got)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}

	// opened full, with no room for so much as a note, it serves and it frees
	disk.SetDiskByteCount(disk.ByteCount())
	backend = openTestStorage(t, disk, nil)
	cluster = storageTestCluster(t, backend)
	wantStorageTestObject(t, cluster, "head/a/b", "v1")
	if err := cluster.Delete(t.Context(), "seg/a/b"); err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil); err != nil {
		t.Fatalf("once there is room: %v", err)
	}
	wantStorageTestObject(t, storageTestCluster(t, openTestStorage(t, disk.Durable(), nil)), "head/a/b", "v2")
}

// storage-plan-store-layout-files: a directory sync that fails after its rename, or after a remove, or while a key's
// directories are made, fails the store. Every call after it fails, and the store opened again serves what stands.
func TestStorageBackendFailsForGoodAtADirectorySync(t *testing.T) {
	for what, write := range map[string]func(cluster sidecar.BlobCluster, etag string) error{
		"replace": func(cluster sidecar.BlobCluster, etag string) error {
			_, err := cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil)
			return err
		},
		"create": func(cluster sidecar.BlobCluster, etag string) error {
			_, err := cluster.PutIfNoneMatch(t.Context(), "head/a/c", []byte("v1"), nil)
			return err
		},
		"new directory": func(cluster sidecar.BlobCluster, etag string) error {
			_, err := cluster.PutIfNoneMatch(t.Context(), "head/c/d", []byte("v1"), nil)
			return err
		},
		"delete": func(cluster sidecar.BlobCluster, etag string) error {
			return cluster.Delete(t.Context(), "head/a/b")
		},
	} {
		disk := sidecartest.NewFakeFs(nil, nil)
		backend := openTestStorage(t, disk, nil)
		cluster := storageTestCluster(t, backend)
		etag := putStorageTestObject(t, cluster, "head/a/b", "v1")
		putStorageTestObject(t, cluster, "repo/a", "r1")
		if _, err := disk.Faults().Add(&sidecartest.FaultPlan{
			Op: sidecartest.FaultOpFs, KeyPrefix: sidecartest.FakeFsSyncDirectory + "/head", Result: sidecartest.FailBeforeApply,
		}); err != nil {
			t.Fatal(err)
		}
		wantStorageTestUnknown(t, what, write(cluster, etag), sidecartest.ErrFakeFsIo)
		if backend.Failure() == nil {
			t.Fatalf("%s: the store goes on", what)
		}
		_, getErr := cluster.Get(t.Context(), "repo/a")
		_, headErr := cluster.Head(t.Context(), "repo/a")
		_, _, listErr := cluster.List(t.Context(), "repo/", "", 1)
		_, _, objectsErr := backend.ListObjects(t.Context(), "", 1)
		_, countErr := backend.CountBytes(t.Context())
		_, spaceErr := backend.DiskSpace()
		_, controlErr := backend.ReadSequenceCeiling()
		for call, err := range map[string]error{
			"get": getErr, "head": headErr, "list": listErr, "objects": objectsErr, "count": countErr, "space": spaceErr,
			"control": controlErr, "write control": backend.WriteSequenceCeiling(1),
		} {
			if !errors.Is(err, sidecar.ErrStorageFailed) {
				t.Errorf("%s: %s after it: %v", what, call, err)
			}
		}
		_, putErr := cluster.PutIfNoneMatch(t.Context(), "repo/b", []byte("x"), nil)
		wantStorageTestUnknown(t, "a put after it", putErr, sidecar.ErrStorageFailed)
		sum := sha256.Sum256([]byte("x"))
		_, streamErr := cluster.PutStream(t.Context(), "seg/a", strings.NewReader("x"), 1, sum[:])
		wantStorageTestUnknown(t, "a stream after it", streamErr, sidecar.ErrStorageFailed)
		wantStorageTestUnknown(t, "a delete after it", cluster.Delete(t.Context(), "repo/a"), sidecar.ErrStorageFailed)
		if err := backend.Close(); err != nil {
			t.Fatal(err)
		}

		// opened again, what it serves is durable: a power cut now takes none of it back
		backend = openTestStorage(t, disk, nil)
		cluster = storageTestCluster(t, backend)
		keys := storageTestKeys(t, cluster, "")
		for _, key := range keys {
			body, err := readStorageTestObject(t.Context(), cluster, key)
			if err != nil {
				t.Fatalf("%s: %s after the reopen: %v", what, key, err)
			}
			wantStorageTestObject(t, storageTestCluster(t, openTestStorage(t, disk.Durable(), nil)), key, body)
		}
		if got := storageTestKeys(t, storageTestCluster(t, openTestStorage(t, disk.Durable(), nil)), ""); !slices.Equal(got, keys) {
			t.Fatalf("%s: durable %q, served %q", what, got, keys)
		}
	}
}

// A reader goes on with the object it began, replaced or deleted under it.
func TestStorageBackendReaderKeepsItsObject(t *testing.T) {
	osFs, err := sidecar.NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, storageFs := range map[string]sidecar.StorageFs{"fake": sidecartest.NewFakeFs(nil, nil), "system": osFs} {
		backend := openTestStorage(t, storageFs, nil)
		cluster := storageTestCluster(t, backend)
		etag := putStorageTestObject(t, cluster, "head/a/b", "the first version")
		object, err := cluster.Get(t.Context(), "head/a/b")
		if err != nil {
			t.Fatal(err)
		}
		start := make([]byte, 4)
		if _, err := io.ReadFull(object.Body, start); err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("v2"), nil); err != nil {
			t.Fatal(err)
		}
		part, err := cluster.GetRange(t.Context(), "head/a/b", 0, 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := cluster.Delete(t.Context(), "head/a/b"); err != nil {
			t.Fatal(err)
		}
		rest, err := io.ReadAll(object.Body)
		if err != nil || string(start)+string(rest) != "the first version" {
			t.Errorf("%s: read %q, %v", name, string(start)+string(rest), err)
		}
		partBody, err := io.ReadAll(part.Body)
		if err != nil || string(partBody) != "v2" {
			t.Errorf("%s: read a part %q, %v", name, partBody, err)
		}
		if err := errors.Join(object.Body.Close(), part.Body.Close()); err != nil {
			t.Errorf("%s: close: %v", name, err)
		}
	}
}

// Writers and deleters of the same directories never take one out from under each other, nor leave one behind.
func TestStorageBackendSharesDirectories(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	cluster := storageTestCluster(t, backend)
	var wait sync.WaitGroup
	failures := make(chan error, 64)
	for worker := range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for round := range 100 {
				key := fmt.Sprintf("pb/%d/%d/%d", round%3, round%2, worker)
				body := fmt.Sprint(worker, "-", round)
				if _, err := cluster.PutIfNoneMatch(context.Background(), key, []byte(body), nil); err != nil {
					failures <- fmt.Errorf("create %s: %w", key, err)
					return
				}
				if held, err := readStorageTestObject(context.Background(), cluster, key); err != nil || held != body {
					failures <- fmt.Errorf("read %s: %q, %w", key, held, err)
					return
				}
				if err := cluster.Delete(context.Background(), key); err != nil {
					failures <- fmt.Errorf("delete %s: %w", key, err)
					return
				}
			}
		}()
	}
	wait.Wait()
	close(failures)
	for err := range failures {
		t.Fatal(err)
	}
	if got := storageTestFiles(disk); len(got) != 0 {
		t.Fatalf("files %q", got)
	}
	if got := storageTestKeys(t, cluster, ""); len(got) != 0 {
		t.Fatalf("keys %q", got)
	}
	if byteCount, _ := backend.ByteCount(); byteCount != 0 {
		t.Fatalf("counted %d bytes", byteCount)
	}
	// nothing is left to prune: the store's own directory holds its own names alone
	for _, name := range []string{"pb"} {
		root, err := disk.Process(t.Context()).OpenStorageRoot(storageTestDirectory)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s stays: %v", name, err)
		}
	}
}

// §11.13.1's cap row: the store's bytes are its files' sizes, unknown until they are first counted after an open, kept
// as it writes and deletes, and counted whole again while writes go on.
func TestStorageBackendCountsItsBytes(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	cluster := storageTestCluster(t, backend)
	wantBytes := func(what string, backend *sidecar.StorageBackend, wantCounted bool) {
		t.Helper()
		want := int64(0)
		for _, file := range storageTestFiles(disk) {
			if file == "sequence" || strings.HasPrefix(file, "migrate/") {
				continue
			}
			content, _ := disk.Content(storageTestDirectory + "/" + file)
			want += int64(len(content))
		}
		if byteCount, isCounted := backend.ByteCount(); byteCount != want || isCounted != wantCounted {
			t.Fatalf("%s: %d bytes, counted %t, want %d, %t", what, byteCount, isCounted, want, wantCounted)
		}
	}
	etag := putStorageTestObject(t, cluster, "head/a/b", "v1")
	wantBytes("a create", backend, false)
	if _, err := cluster.PutIfMatch(t.Context(), "head/a/b", etag, []byte("a longer version 2"), nil); err != nil {
		t.Fatal(err)
	}
	wantBytes("a replace", backend, false)
	for index := range 1000 {
		putStorageTestObject(t, cluster, fmt.Sprintf("slot/a/%04d", index), strings.Repeat("s", index%7))
	}
	sum := sha256.Sum256([]byte("a segment"))
	if _, err := cluster.PutStream(t.Context(), "seg/a/b", strings.NewReader("a segment"), 9, sum[:]); err != nil {
		t.Fatal(err)
	}
	if err := backend.WriteSequenceCeiling(1 << 40); err != nil {
		t.Fatal(err)
	}
	wantBytes("a stream", backend, false)
	if err := cluster.Delete(t.Context(), "slot/a/0500"); err != nil {
		t.Fatal(err)
	}
	wantBytes("a delete", backend, false)
	if _, err := backend.CountBytes(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantBytes("a count", backend, true)
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}

	backend = openTestStorage(t, disk, nil)
	cluster = storageTestCluster(t, backend)
	if byteCount, isCounted := backend.ByteCount(); byteCount != 0 || isCounted {
		t.Fatalf("after an open: %d bytes, counted %t", byteCount, isCounted)
	}
	// writes race the count: whichever side of its cursor each lands, the sum is exact
	var wait sync.WaitGroup
	stop := make(chan struct{})
	for worker := range 4 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for round := 0; ; round += 1 {
				select {
				case <-stop:
					return
				default:
				}
				key := fmt.Sprintf("slot/a/%04d-%d", (round*37)%1000, worker)
				cluster.PutIfNoneMatch(context.Background(), key, []byte(strings.Repeat("r", round%11)), nil)
				cluster.Delete(context.Background(), fmt.Sprintf("slot/a/%04d", (round*53+worker)%1000))
			}
		}()
	}
	for range 5 {
		if _, err := backend.CountBytes(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wait.Wait()
	wantBytes("counts among writes", backend, true)
}

// Every object, its size and its hash, in key order and in pages, the control files not among them.
func TestStorageBackendListsEveryObject(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	cluster := storageTestCluster(t, backend)
	keys := storageTestFamilyKeys()
	for _, key := range keys {
		putStorageTestObject(t, cluster, key, "body of "+key)
	}
	if err := backend.WriteControl(t.Context(), "migrate/"+storageTestRepo, []byte("a record")); err != nil {
		t.Fatal(err)
	}
	if err := backend.WriteSequenceCeiling(7); err != nil {
		t.Fatal(err)
	}
	slices.Sort(keys)
	got := []string{}
	after := ""
	for {
		objects, more, err := backend.ListObjects(t.Context(), after, 5)
		if err != nil || 5 < len(objects) {
			t.Fatalf("a page of %d, %v", len(objects), err)
		}
		for _, object := range objects {
			body := "body of " + object.Key
			sum := sha256.Sum256([]byte(body))
			if object.ByteCount != int64(len(body)) || !bytes.Equal(object.Sha256, sum[:]) {
				t.Fatalf("%+v", object)
			}
			got = append(got, object.Key)
			after = object.Key
		}
		if !more {
			break
		}
	}
	if !slices.Equal(got, keys) {
		t.Fatalf("objects %q, want %q", got, keys)
	}
	if _, _, err := backend.ListObjects(t.Context(), "", 0); err == nil {
		t.Fatal("a limit of 0 passed")
	}
}

// The control files: replaced whole, durable, read back across a reopen, listed, removed, and none but the store's own.
func TestStorageBackendKeepsControlFiles(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	if _, err := backend.ReadControl(t.Context(), "sequence"); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("none yet: %v", err)
	}
	if ceiling, err := backend.ReadSequenceCeiling(); ceiling != 0 || err != nil {
		t.Fatalf("no ceiling yet: %d, %v", ceiling, err)
	}
	if records, more, err := backend.MigrateControls(t.Context(), "", 10); len(records) != 0 || more || err != nil {
		t.Fatalf("no record yet: %q, more %t, %v", records, more, err)
	}
	for ceiling := uint64(1); ceiling < 4; ceiling += 1 {
		if err := backend.WriteSequenceCeiling(ceiling << 60); err != nil {
			t.Fatal(err)
		}
		durable, err := openTestStorage(t, disk.Durable(), nil).ReadSequenceCeiling()
		if durable != ceiling<<60 || err != nil {
			t.Fatalf("a power cut reads %d, %v", durable, err)
		}
	}
	for _, name := range []string{"migrate/one", "migrate/two"} {
		if err := backend.WriteControl(t.Context(), name, []byte("the record "+name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	backend = openTestStorage(t, disk, nil)
	records, more, err := backend.MigrateControls(t.Context(), "", 1)
	if err != nil || !more || !slices.Equal(records, []string{"migrate/one"}) {
		t.Fatalf("first page %q, more %t, %v", records, more, err)
	}
	records, more, err = backend.MigrateControls(t.Context(), records[0], 1)
	if err != nil || more || !slices.Equal(records, []string{"migrate/two"}) {
		t.Fatalf("second page %q, more %t, %v", records, more, err)
	}
	if record, err := backend.ReadControl(t.Context(), "migrate/two"); string(record) != "the record migrate/two" || err != nil {
		t.Fatalf("read %q, %v", record, err)
	}
	if err := backend.DeleteControl(t.Context(), "migrate/one"); err != nil {
		t.Fatal(err)
	}
	if err := backend.DeleteControl(t.Context(), "migrate/one"); err != nil {
		t.Fatalf("deleted again: %v", err)
	}
	if records, more, err := backend.MigrateControls(t.Context(), "", 10); !slices.Equal(records, []string{"migrate/two"}) || more || err != nil {
		t.Fatalf("records %q, more %t, %v", records, more, err)
	}
	for _, name := range []string{"", "format", "lock", ".tmp/a", "repo/a", "migrate", "migrate/", "migrate/a/b", "migrate/..", "../a"} {
		_, readErr := backend.ReadControl(t.Context(), name)
		writeErr := backend.WriteControl(t.Context(), name, []byte("x"))
		deleteErr := backend.DeleteControl(t.Context(), name)
		for what, err := range map[string]error{"read": readErr, "write": writeErr, "delete": deleteErr} {
			if !errors.Is(err, sidecar.ErrStorageKey) {
				t.Errorf("%s of %q: %v", what, name, err)
			}
		}
	}
	if err := backend.WriteControl(t.Context(), "migrate/two", make([]byte, 1024*1024+1)); err == nil {
		t.Error("a record past the bound passed")
	}
	// damage reads as damage, never as an older ceiling or none
	content, _ := disk.Content("network/sequence")
	content[len(content)-1] ^= 1
	disk.Plant("network/sequence", content)
	if _, err := backend.ReadSequenceCeiling(); !errors.Is(err, sidecar.ErrStorageDamaged) {
		t.Errorf("a damaged ceiling: %v", err)
	}
}

// FS-127: "the next hint version exceeds every earlier one". The in-memory push sequence over this store's ceiling,
// its power cut and its clock set back an hour, hands out nothing it handed out before.
func TestStorageBackendKeepsThePushSequenceAcrossAPowerCut(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	highest := uint64(0)
	for restart := range 3 {
		process := disk.Process(t.Context())
		backend, err := sidecar.OpenStorageBackend(process, storageTestDirectory, clock, nil)
		if err != nil {
			t.Fatal(err)
		}
		memory := newTestStorageMemory(t, clock.WithOffset(-time.Duration(restart)*time.Hour), backend, nil)
		for range 5 {
			value := raiseStorageMemorySequence(t, memory, "{evsq_a}")
			if value <= highest {
				t.Fatalf("restart %d handed out %d, not above %d", restart, value, highest)
			}
			highest = value
		}
		disk.PowerLoss()
	}
}

// A body streams at its uploader's pace while the store goes on: it holds no key and no Close, and one cut short, too
// long, cancelled or overtaken by Close leaves nothing.
func TestStorageBackendStreams(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	cluster := storageTestCluster(t, backend)
	sum := sha256.Sum256([]byte("a segment"))

	// a slow upload, its key and the rest of the store free meanwhile
	reader, writer := io.Pipe()
	streamed := make(chan error, 1)
	go func() {
		_, err := cluster.PutStream(context.Background(), "seg/a/b", reader, 9, sum[:])
		streamed <- err
	}()
	if _, err := writer.Write([]byte("a seg")); err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.Head(t.Context(), "seg/a/b"); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("mid-stream: %v", err)
	}
	putStorageTestObject(t, cluster, "seg/a/c", "beside it")
	if got := storageTestKeys(t, cluster, "seg/"); !slices.Equal(got, []string{"seg/a/c"}) {
		t.Fatalf("mid-stream: %q", got)
	}
	writer.Write([]byte("ment"))
	writer.Close()
	if err := <-streamed; err != nil {
		t.Fatal(err)
	}
	wantStorageTestObject(t, cluster, "seg/a/b", "a segment")

	// an upload of what stands is read through and refused, its bytes written nowhere
	again := &storageTestCountingReader{reader: strings.NewReader("a segment")}
	if _, err := cluster.PutStream(t.Context(), "seg/a/b", again, 9, sum[:]); !errors.Is(err, sidecar.ErrBlobPrecondition) || again.byteCount != 9 {
		t.Fatalf("an upload of what stands: %v after %d bytes", err, again.byteCount)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancelling := io.MultiReader(strings.NewReader("a seg"), storageTestReaderFunc(func(p []byte) (int, error) {
		cancel()
		return copy(p, "m"), nil
	}))
	settings := sidecar.DefaultStorageBackendSettings()
	settings.CopyByteCount = 5
	small, err := sidecar.OpenStorageBackend(disk, "small", nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	_, err = storageTestCluster(t, small).PutStream(ctx, "seg/a/d", cancelling, 100, sum[:])
	wantStorageTestUnknown(t, "a cancelled stream", err, context.Canceled)

	// Close does not wait for an uploader, whose stream then lands nothing
	reader, writer = io.Pipe()
	go func() {
		_, err := cluster.PutStream(context.Background(), "seg/a/e", reader, 9, sum[:])
		streamed <- err
	}()
	if _, err := writer.Write([]byte("a seg")); err != nil {
		t.Fatal(err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	writer.Write([]byte("ment"))
	writer.Close()
	wantStorageTestUnknown(t, "a stream past Close", <-streamed, sidecar.ErrStorageClosed)
	cluster = storageTestCluster(t, openTestStorage(t, disk, nil))
	if got := storageTestKeys(t, cluster, ""); !slices.Equal(got, []string{"seg/a/b", "seg/a/c"}) {
		t.Fatalf("after Close: %q", got)
	}
	for _, file := range disk.Files("network/.tmp") {
		if file != "network/.tmp/commits" && file != storageTestDirectory+"/"+storageTestIntentLayout {
			t.Errorf("left behind: %s", file)
		}
	}
}

// A reader that counts what is read of it.
type storageTestCountingReader struct {
	reader    io.Reader
	byteCount int
}

func (self *storageTestCountingReader) Read(p []byte) (int, error) {
	count, err := self.reader.Read(p)
	self.byteCount += count
	return count, err
}

type storageTestReaderFunc func(p []byte) (int, error)

func (self storageTestReaderFunc) Read(p []byte) (int, error) {
	return self(p)
}

// A closed store refuses everything, its clusters named before among it, and closes again as nothing.
func TestStorageBackendClosed(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	cluster := storageTestCluster(t, backend)
	putStorageTestObject(t, cluster, "repo/a", "an object")
	if err := errors.Join(backend.Close(), backend.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.Get(t.Context(), "repo/a"); !errors.Is(err, sidecar.ErrStorageClosed) {
		t.Fatalf("a get: %v", err)
	}
	_, err := cluster.PutIfNoneMatch(t.Context(), "repo/b", []byte("x"), nil)
	wantStorageTestUnknown(t, "a put", err, sidecar.ErrStorageClosed)
	wantStorageTestUnknown(t, "a delete", cluster.Delete(t.Context(), "repo/a"), sidecar.ErrStorageClosed)
	if _, _, err := cluster.List(t.Context(), "", "", 1); !errors.Is(err, sidecar.ErrStorageClosed) {
		t.Fatalf("a list: %v", err)
	}
	// a clean close leaves no note of a commit for the next open
	if _, ok := disk.Content("network/.tmp/commits"); ok {
		t.Fatal("notes left behind")
	}
}

// A call whose context has ended takes no effect.
func TestStorageBackendEndedContext(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	cluster := storageTestCluster(t, openTestStorage(t, disk, nil))
	etag := putStorageTestObject(t, cluster, "head/a/b", "v1")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := cluster.PutIfMatch(ctx, "head/a/b", etag, []byte("v2"), nil)
	wantStorageTestUnknown(t, "a replace", err, context.Canceled)
	_, err = cluster.PutIfNoneMatch(ctx, "head/a/c", []byte("v1"), nil)
	wantStorageTestUnknown(t, "a create", err, context.Canceled)
	wantStorageTestUnknown(t, "a delete", cluster.Delete(ctx, "head/a/b"), context.Canceled)
	if _, err := cluster.Get(ctx, "head/a/b"); !errors.Is(err, context.Canceled) {
		t.Fatalf("a get: %v", err)
	}
	if _, _, err := cluster.List(ctx, "", "", 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("a list: %v", err)
	}
	wantStorageTestObject(t, cluster, "head/a/b", "v1")
}

func TestStorageBackendCancelsOpenBodies(t *testing.T) {
	cluster := storageTestCluster(t, openTestStorage(t, sidecartest.NewFakeFs(nil, nil), nil))
	const key = "seg/a/b"
	putStorageTestObject(t, cluster, key, "object bytes")
	for name, get := range map[string]func(context.Context) (*sidecar.BlobObject, error){
		"whole object": func(ctx context.Context) (*sidecar.BlobObject, error) {
			return cluster.Get(ctx, key)
		},
		"range": func(ctx context.Context) (*sidecar.BlobObject, error) {
			return cluster.GetRange(ctx, key, 1, 4)
		},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		object, err := get(ctx)
		if err != nil {
			cancel()
			t.Fatalf("%s: %v", name, err)
		}
		buffer := make([]byte, 1)
		count, err := object.Body.Read(buffer)
		cancel()
		if count != 1 || err != nil {
			object.Body.Close()
			t.Fatalf("%s: first read returned %d, %v", name, count, err)
		}
		count, err = object.Body.Read(buffer)
		object.Body.Close()
		if count != 0 || !errors.Is(err, context.Canceled) {
			t.Errorf("%s: read after cancel returned %d, %v", name, count, err)
		}
	}
}
