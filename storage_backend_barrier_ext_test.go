//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension && !js

// The local backend's barriers (§22.8: each write, sync and rename of a local store's objects and head; R-TEST-1): every
// kind of write passes each site around its steps in the order they happen, under the object's key as a barrier takes
// it, and one held at any of them has done no step after it.

package sidecar_test

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The sites passed while write runs, each as name@key.
func passedStorageBarriers(t *testing.T, write func()) []string {
	t.Helper()
	var stateLock sync.Mutex
	sites := []string{}
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		stateLock.Lock()
		defer stateLock.Unlock()
		sites = append(sites, sidecartest.BarrierSite(name, key))
	}})
	defer sidecar.SetTestHooks(nil)
	write()
	stateLock.Lock()
	defer stateLock.Unlock()
	return sites
}

func TestStorageBackendPassesItsBarriersInOrder(t *testing.T) {
	disk := sidecartest.NewFakeFs(nil, nil)
	backend := openTestStorage(t, disk, nil)
	cluster := storageTestCluster(t, backend)
	sites := func(key string, steps ...string) []string {
		sites := []string{}
		for _, step := range steps {
			for _, side := range []string{"before", "after"} {
				sites = append(sites, fmt.Sprintf("storage.backend.%s.%s@%s", step, side, key))
			}
		}
		return sites
	}
	head := "head/" + storageTestRepo + "/" + storageTestRef
	headKey := "head:" + storageTestRepo + ":" + storageTestRef
	etag := ""
	for _, c := range []struct {
		what  string
		write func() error
		want  []string
	}{
		{what: "create", want: sites(headKey, "write", "sync", "rename", "dirsync"), write: func() error {
			var err error
			etag, err = cluster.PutIfNoneMatch(t.Context(), head, []byte("v1"), nil)
			return err
		}},
		{what: "replace", want: sites(headKey, "write", "sync", "rename", "dirsync"), write: func() error {
			_, err := cluster.PutIfMatch(t.Context(), head, etag, []byte("v2"), nil)
			return err
		}},
		{what: "stream", want: sites("seg:a:b", "write", "sync", "rename", "dirsync"), write: func() error {
			sum := sha256.Sum256([]byte("a segment"))
			_, err := cluster.PutStream(t.Context(), "seg/a/b", strings.NewReader("a segment"), 9, sum[:])
			return err
		}},
		{what: "control", want: sites("sequence", "write", "sync", "rename", "dirsync"), write: func() error {
			return backend.WriteSequenceCeiling(1)
		}},
		{what: "delete", want: sites(headKey, "delete", "dirsync"), write: func() error {
			return cluster.Delete(t.Context(), head)
		}},
		{what: "delete of none", write: func() error { return cluster.Delete(t.Context(), head) }},
		{what: "reads", write: func() error {
			_, _, err := cluster.List(t.Context(), "", "", 10)
			return err
		}},
	} {
		got := passedStorageBarriers(t, func() {
			if err := c.write(); err != nil {
				t.Fatalf("%s: %v", c.what, err)
			}
		})
		if !slices.Equal(got, c.want) {
			t.Errorf("%s passed %q, want %q", c.what, got, c.want)
		}
	}
	for _, violation := range barrierViolationsOf(t, disk) {
		t.Error(violation)
	}
}

// The driver's own rule on a barrier's key, for the longest and the oddest keys a store takes.
func barrierViolationsOf(t *testing.T, disk *sidecartest.FakeFs) []string {
	t.Helper()
	driver := sidecartest.NewBarrierDriver(nil)
	defer driver.Close()
	tokens := []string{}
	for index := range 32 {
		tokens = append(tokens, fmt.Sprintf("%026d", index))
	}
	deep := "idx/" + storageTestRepo + "/" + storageTestRef + "/" + strings.Repeat("0", 20) + "/" + strings.Join(tokens, "/") + ".e"
	keys := append(storageTestFamilyKeys(), deep, "odd family!/a b", strings.Repeat("f", 200)+"/a", "a/b%c")
	seen := map[string]string{}
	for _, key := range keys {
		barrierKey := sidecar.StorageBarrierKey(key, nil)
		if other, ok := seen[barrierKey]; ok {
			t.Errorf("%q and %q share the barrier key %q", key, other, barrierKey)
		}
		seen[barrierKey] = key
		driver.Hit("storage.backend.rename.before", barrierKey)
	}
	return driver.Violations()
}

// A write held at a site has done no step past it: what a kill there would leave.
func TestStorageBackendHeldAtABarrierHasDoneNoLaterStep(t *testing.T) {
	const key = "head/a/b"
	for site, c := range map[string]struct {
		// what the key reads as, to this process and to one that came after a power cut
		seen    string
		durable string
	}{
		"storage.backend.write.before":   {seen: "v1", durable: "v1"},
		"storage.backend.sync.after":     {seen: "v1", durable: "v1"},
		"storage.backend.rename.before":  {seen: "v1", durable: "v1"},
		"storage.backend.rename.after":   {seen: "v2", durable: "v1"},
		"storage.backend.dirsync.before": {seen: "v2", durable: "v1"},
		"storage.backend.dirsync.after":  {seen: "v2", durable: "v2"},
	} {
		disk := sidecartest.NewFakeFs(nil, nil)
		backend := openTestStorage(t, disk, nil)
		cluster := storageTestCluster(t, backend)
		etag := putStorageTestObject(t, cluster, key, "v1")
		held := make(chan struct{})
		release := make(chan struct{})
		sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, barrierKey string) {
			if name == site && barrierKey == "head:a:b" {
				close(held)
				<-release
			}
		}})
		landed := make(chan error, 1)
		go func() {
			_, err := cluster.PutIfMatch(t.Context(), key, etag, []byte("v2"), nil)
			landed <- err
		}()
		<-held
		content, _ := disk.Content(storageTestDirectory + "/" + key)
		if !strings.HasSuffix(string(content), c.seen) {
			t.Errorf("%s: the key holds %q, want %q", site, content[max(0, len(content)-2):], c.seen)
		}
		durable, _ := disk.Durable().Content(storageTestDirectory + "/" + key)
		if !strings.HasSuffix(string(durable), c.durable) {
			t.Errorf("%s: a power cut leaves %q, want %q", site, durable[max(0, len(durable)-2):], c.durable)
		}
		close(release)
		if err := <-landed; err != nil {
			t.Errorf("%s: %v", site, err)
		}
		sidecar.SetTestHooks(nil)
	}
}
