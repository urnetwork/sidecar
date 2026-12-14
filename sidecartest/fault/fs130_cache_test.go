//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// FS-130's cache cases on T2 (§11.11's cache, evict and offline rows; D-EVS-76, D-SDK-37; STORAGE-814 T45), over the
// evs world's real engine and devices (evs_world.go): the world's reader is a Community device whose store the holder
// I serves, its client's endpoint a peer-authenticated stand-in for the held store's evs/store transport (fs130Holder):
// its hints name I, each request carries the token the world's evs asks of every device in place of the held store's
// own admission (FS-129's), and I goes away and comes back as a step says, every request while I is away answering
// EVS_HOLDER_OFFLINE naming I, as the device's link does (storage_current_remote.go).
//
//	served     what the reader read while I answered, an inline file and one in a segment, it reads with I away, from
//	           its cache, as verified when fetched, named "on I" and when it was fetched, a caller that will not wait
//	           served alike
//	no wait    a file it never read answers EVS_HOLDER_OFFLINE naming I at once to a caller that will not wait, and so
//	           does a read that asks for I's head
//	waits      a read of that file that may wait is counted waiting on I ("on I, offline") until I answers it, and is
//	           then I's answer
//	pinned     the repo kept offline, a cap of one byte evicts nothing of it and the reads go on from the cache; let go,
//	           its content goes at once, inline record and segment range alike, the statement and entry each path's
//	           read record names staying, and the reads answer EVS_HOLDER_OFFLINE
//
// The twin, TestFs130CacheHostedTwin: the same reads on the hosted store, Pro's and Team's, cache nothing and are never
// the cache's. After every step, FS-130/cache-cap: the cache holds no more than its cap but what is pinned.
//
// Readings and gaps: FS-130's and FI-32's registration (fs130.go, fi32.go, gate_m5.go) is storage-queue's (T46), so
// these run as tests of their own, each schedule fixed, the explorer's orders being the review phase's. The world's
// devices answer every wait at once, so the read that waits for I is answered by I coming back after a count of
// refusals rather than at a step of its own, its waits seen through SetOfflineWaitsChanged. Eviction past 2 GiB, a
// queued write's pin and a sync's segments are evs_mirror_cache_test.go's, whose index reaches 2 GiB with no 2 GiB on
// disk.

package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The held store's transport as a device's link gives it, in front of the world's model of the lb.
type fs130Holder struct {
	lb       http.RoundTripper
	holderId sidecar.Id
	token    func() (string, error)
	now      func() time.Time

	stateLock sync.Mutex
	away      bool
	since     time.Time
	// the refusals after which I comes back on its own, 0 for none
	backAfter int
}

func (self *fs130Holder) HintHolderId() sidecar.Id {
	return self.holderId
}

// This holder serves a single authenticated test store.
func (self *fs130Holder) HintStoreGenesis() [sha256.Size]byte {
	return sha256.Sum256([]byte("fs130 network store genesis"))
}

// No hints stream: the reader's reads alone are this row's.
func (self *fs130Holder) FeedHints(ctx context.Context, lane *sidecar.PushHolderLane, opened func()) (func(), error) {
	return func() {}, nil
}

func (self *fs130Holder) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	away, since := self.away, self.since
	if away && 0 < self.backAfter {
		self.backAfter -= 1
		self.away = 0 < self.backAfter
	}
	self.stateLock.Unlock()
	if away {
		if request.Body != nil {
			request.Body.Close()
		}
		return nil, &sidecar.EvsHolderOfflineError{HolderId: self.holderId, Holder: "I", Since: since, Err: sidecar.ErrStorageHolderOffline}
	}
	token, err := self.token()
	if err != nil {
		return nil, err
	}
	request = request.Clone(request.Context())
	request.Header.Set("Authorization", "Bearer "+token)
	return self.lb.RoundTrip(request)
}

func (self *fs130Holder) goAway() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.away {
		self.away, self.since = true, self.now()
	}
}

// Comes back after count more refusals.
func (self *fs130Holder) comeBackAfter(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.backAfter = count
}

// I's sidecar_id, the same on every run.
func fs130HolderId() sidecar.Id {
	sum := sha256.Sum256([]byte("fs130 holder I"))
	return sidecar.Id(sum[:16])
}

// The world, its reader and the holder of the reader's store.
type fs130CacheWorld struct {
	world  *EvsWorld
	holder *fs130Holder
}

// FS-130's contents, by path.
var fs130CacheContents = map[string][]byte{
	"a.txt": EvsWorldContent("fs130 inline", 300),
	// past what rides inline, so it goes in a segment
	"big.bin": EvsWorldContent("fs130 segment", 96*1024),
	"c.txt":   EvsWorldContent("fs130 never read", 500),
}

func newFs130CacheWorld(net *Net) *fs130CacheWorld {
	return &fs130CacheWorld{world: NewEvsWorld(net, nil)}
}

func (self *fs130CacheWorld) reader() *EvsWorldDevice {
	return self.world.Device("reader")
}

// The reader's store is I's from here on.
func (self *fs130CacheWorld) holdAtI(ctx context.Context, net *Net) error {
	device := self.reader()
	scopes := []string{"repo:" + self.world.RepoId.String() + ":r"}
	self.holder = &fs130Holder{
		lb:       device.transport,
		holderId: fs130HolderId(),
		token:    func() (string, error) { return self.world.issueToken(device, scopes) },
		now:      net.Clock().Now,
	}
	return device.Client.SetStoreEndpoint(sidecar.StorageEndpoint{Url: "https://evs.example", Transport: self.holder, PeerAuthenticated: true})
}

// A read of path by the reader, its content and info.
func (self *fs130CacheWorld) read(ctx context.Context, path string, args sidecar.EvsReadArgs) ([]byte, *sidecar.EvsFileInfo, error) {
	args.Path = path
	out := &bytes.Buffer{}
	info, err := self.reader().Repo.ReadHead(ctx, &args, out)
	return out.Bytes(), info, err
}

// paths read as written, answered by I or by the cache as cached says, whether or not the caller waits.
func (self *fs130CacheWorld) reads(cached bool, paths ...string) func(ctx context.Context, net *Net) error {
	return func(ctx context.Context, net *Net) error {
		for _, path := range paths {
			for _, noWait := range []bool{true, false} {
				if !cached && noWait {
					continue
				}
				content, info, err := self.read(ctx, path, sidecar.EvsReadArgs{NoWait: noWait})
				if err != nil {
					return fmt.Errorf("%s, no wait %t: %w", path, noWait, err)
				}
				if !bytes.Equal(content, fs130CacheContents[path]) {
					return fmt.Errorf("%s, no wait %t: %d bytes that are not its content", path, noWait, len(content))
				}
				switch {
				case !cached && info.Offline != nil:
					return fmt.Errorf("%s: read from the cache with I answering", path)
				case cached && info.Offline == nil:
					return fmt.Errorf("%s, no wait %t: not the cache's", path, noWait)
				case cached && (info.Offline.HolderId != self.holder.holderId || info.Offline.Holder != "I" || info.Offline.CachedAt.IsZero()):
					return fmt.Errorf("%s, no wait %t: the cache's read names %+v", path, noWait, info.Offline)
				}
			}
		}
		return nil
	}
}

// err is EVS_HOLDER_OFFLINE naming I.
func (self *fs130CacheWorld) offline(what string, err error) error {
	offline, ok := sidecar.EvsHolderOfflineOf(err)
	if !ok || !errors.Is(err, sidecar.ErrEvsHolderOffline) || offline.Code() != sidecar.EvsHolderOfflineCode {
		return fmt.Errorf("%s: %v, not EVS_HOLDER_OFFLINE", what, err)
	}
	if offline.HolderId != self.holder.holderId || offline.Holder != "I" {
		return fmt.Errorf("%s: offline names %s %q", what, offline.HolderId, offline.Holder)
	}
	return nil
}

// What the cache lacks, and I's head, answer EVS_HOLDER_OFFLINE naming I at once to a caller that will not wait.
func (self *fs130CacheWorld) noWait(ctx context.Context, net *Net) error {
	_, _, err := self.read(ctx, "c.txt", sidecar.EvsReadArgs{NoWait: true})
	if err := self.offline("c.txt, never read", err); err != nil {
		return err
	}
	_, _, err = self.read(ctx, "a.txt", sidecar.EvsReadArgs{NoWait: true, Fresh: true})
	return self.offline("a.txt, fresh", err)
}

// A read of what the cache lacks that may wait is counted waiting on I until I answers it: I comes back after three
// more refusals, two of them the read's waits.
func (self *fs130CacheWorld) waits(ctx context.Context, net *Net) error {
	client := self.reader().Client
	stateLock := sync.Mutex{}
	shown := []string{}
	client.SetOfflineWaitsChanged(func() {
		waiting, count := client.OfflineWaits()
		stateLock.Lock()
		defer stateLock.Unlock()
		if waiting == nil {
			shown = append(shown, "none")
			return
		}
		shown = append(shown, fmt.Sprintf("%d on %s, offline", count, waiting.Holder))
	})
	defer client.SetOfflineWaitsChanged(nil)
	self.holder.comeBackAfter(3)
	content, info, err := self.read(ctx, "c.txt", sidecar.EvsReadArgs{})
	if err != nil {
		return fmt.Errorf("the read that waits: %w", err)
	}
	if !bytes.Equal(content, fs130CacheContents["c.txt"]) || info.Offline != nil {
		return fmt.Errorf("the read that waits: %d bytes, offline %+v", len(content), info.Offline)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	if !slices.Contains(shown, "1 on I, offline") || shown[len(shown)-1] != "none" {
		return fmt.Errorf("the waits shown %q", shown)
	}
	if waiting, count := client.OfflineWaits(); waiting != nil || count != 0 {
		return fmt.Errorf("%d waits on %+v once answered", count, waiting)
	}
	return nil
}

// Kept offline, the repo's cached files outlive a cap of one byte, and the reads go on from the cache; let go, its
// content goes at once, the statements and entries the read records name staying.
func (self *fs130CacheWorld) pinned(ctx context.Context, net *Net) error {
	client := self.reader().Client
	if err := client.SetCacheKeepOffline(self.world.RepoId, true); err != nil {
		return err
	}
	if err := client.SetCacheCap(1); err != nil {
		return err
	}
	usage, err := client.CacheUsage()
	if err != nil {
		return err
	}
	if usage.FileCount == 0 || usage.PinnedByteCount != usage.ByteCount {
		return fmt.Errorf("kept offline under a cap of one byte: %+v", usage)
	}
	if err := self.reads(true, "a.txt", "big.bin", "c.txt")(ctx, net); err != nil {
		return fmt.Errorf("kept offline: %w", err)
	}
	if err := client.SetCacheKeepOffline(self.world.RepoId, false); err != nil {
		return err
	}
	usage, err = client.CacheUsage()
	if err != nil || usage.FileCount != len(fs130CacheContents) || usage.PinnedByteCount != usage.ByteCount ||
		int64(len(fs130CacheContents["big.bin"])) <= usage.ByteCount {
		return fmt.Errorf("let go under a cap of one byte: %+v, %v", usage, err)
	}
	for _, path := range []string{"a.txt", "big.bin"} {
		_, _, err := self.read(ctx, path, sidecar.EvsReadArgs{NoWait: true})
		if err := self.offline(path+" evicted", err); err != nil {
			return err
		}
	}
	return client.SetCacheCap(0)
}

// FS-130/cache-cap: the reader's cache holds no more than its cap but what is pinned.
func (self *fs130CacheWorld) withinCap() Invariant {
	return NewInvariant("FS-130/cache-cap", func(ctx context.Context, oracle *Oracle) error {
		device := self.reader()
		if device == nil || device.Client == nil {
			return nil
		}
		usage, err := device.Client.CacheUsage()
		if err != nil {
			return err
		}
		if 0 < usage.CapByteCount && usage.CapByteCount < usage.ByteCount && usage.PinnedByteCount != usage.ByteCount {
			return fmt.Errorf("the cache holds %d bytes past its cap of %d, %d of them pinned", usage.ByteCount, usage.CapByteCount, usage.PinnedByteCount)
		}
		return nil
	})
}

func (self *fs130CacheWorld) writes() []*Step {
	steps := []*Step{{Actor: "writerA", Action: self.world.Setup}}
	for _, path := range []string{"a.txt", "big.bin", "c.txt"} {
		steps = append(steps, &Step{Actor: "writerA", Action: self.world.Write("writerA", path, fs130CacheContents[path])})
	}
	return steps
}

// FS-130's cache cases: see the file header.
func TestFs130CacheServesReadsWithTheHolderAway(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	world := newFs130CacheWorld(net)
	steps := append(world.writes(),
		&Step{Actor: "reader", Action: world.holdAtI},
		&Step{Actor: "reader", Action: world.reads(false, "a.txt", "big.bin")},
		&Step{Actor: "reader", Action: world.world.Expect("the reads cached", func(ctx context.Context) error {
			usage, err := world.reader().Client.CacheUsage()
			if err != nil || !usage.Active || usage.FileCount < 2 || usage.ByteCount < int64(len(fs130CacheContents["big.bin"])) {
				return fmt.Errorf("the cache %+v, %v", usage, err)
			}
			return nil
		})},
		&Step{Actor: "check", Action: world.world.Expect("I goes away", func(ctx context.Context) error {
			world.holder.goAway()
			return nil
		})},
		&Step{Actor: "reader", Action: world.reads(true, "a.txt", "big.bin")},
		&Step{Actor: "reader", Action: world.noWait},
		&Step{Actor: "reader", Action: world.waits},
		&Step{Actor: "check", Action: world.world.Expect("I goes away again", func(ctx context.Context) error {
			world.holder.goAway()
			return nil
		})},
		// what the read that waited fetched is cached
		&Step{Actor: "reader", Action: world.reads(true, "c.txt")},
		&Step{Actor: "reader", Action: world.pinned},
	)
	result := Run(t.Context(), &Schedule{Id: "fs130 cache", Steps: steps, Check: world.world.Checks(world.withinCap())}, net)
	if result.Err != nil {
		t.Fatalf("%s", result)
	}
}

// The twin: on the hosted store the same reads cache nothing and are never the cache's.
func TestFs130CacheHostedTwin(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	world := newFs130CacheWorld(net)
	steps := append(world.writes(),
		&Step{Actor: "reader", Action: world.world.Expect("hosted reads", func(ctx context.Context) error {
			for path, want := range fs130CacheContents {
				content, info, err := world.read(ctx, path, sidecar.EvsReadArgs{})
				if err != nil || !bytes.Equal(content, want) || info.Offline != nil {
					return fmt.Errorf("%s: %d bytes, %+v, %v", path, len(content), info, err)
				}
			}
			usage, err := world.reader().Client.CacheUsage()
			if err != nil || usage.Active || usage.FileCount != 0 || usage.ByteCount != 0 {
				return fmt.Errorf("a hosted reader's cache %+v, %v", usage, err)
			}
			return nil
		})},
	)
	result := Run(t.Context(), &Schedule{Id: "fs130 cache hosted", Steps: steps, Check: world.world.Checks(world.withinCap())}, net)
	if result.Err != nil {
		t.Fatalf("%s", result)
	}
}
