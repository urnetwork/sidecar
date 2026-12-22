//go:build darwin && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Callback, replay and lifetime checks independent of host activity.
package fileevents

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// A discarded stream cannot turn an absolute or escaped path into a
// narrower rescan than the root.
func TestFileEventScope(t *testing.T) {
	var changed []string
	root := t.TempDir()
	watch := &Watch{root: root, changed: func(name string) { changed = append(changed, name) }}
	watch.receive(filepath.Join(root, "a", "note"), 11, false)
	watch.receive(filepath.Join(root, "a"), 12, true)
	watch.receive(filepath.Join(root, "..", "private"), 13, false)
	watch.receive(root, 0, true)
	if !slices.Equal(changed, []string{"a/note", "", "", ""}) || watch.Cursor().Event != 13 {
		t.Fatal(changed, watch.Cursor())
	}
}

// History completion alone changes nothing, but cannot mask a gap. Only
// the named stream receives the batch, and a late callback has no owner.
func TestFileEventDelivery(t *testing.T) {
	root := t.TempDir()
	var changed []string
	watch := &Watch{root: root, changed: func(name string) { changed = append(changed, name) }}
	other := register(&Watch{root: root, changed: func(string) { t.Error("wrong stream") }})
	defer unregister(other)
	context := register(watch)
	name := append([]byte(filepath.Join(root, "child")), 0)
	paths := []*byte{&name[0], nil, &name[0]}
	flags := []uint32{0, historyDone, historyDone | userDropped}
	ids := []uint64{18, 19, 20}
	deliver(0, context, 3, &paths[0], &flags[0], &ids[0])
	for _, flag := range []uint32{mustScanSubDirs, kernelDropped, idsWrapped, rootChanged, mounted, unmounted} {
		deliver(0, context, 1, &paths[0], &flag, &ids[2])
	}
	deliver(0, context, 1, &paths[0], &flags[1], &ids[1])
	unregister(context)
	deliver(0, context, 1, &paths[0], &flags[0], &ids[0])
	if !slices.Equal(changed, []string{"child", "", "", "", "", "", "", ""}) || watch.Cursor().Event != 20 {
		t.Fatal(changed, watch.Cursor())
	}
}

// Verify the by-value return and byte order against a known UUID, without
// reading any host identifier or depending on an active event stream.
func TestFileEventVolumeBytes(t *testing.T) {
	api, err := loadEventApi()
	if err != nil {
		t.Fatal(err)
	}
	library, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		t.Fatal(err)
	}
	defer purego.Dlclose(library)
	var create func(uintptr, uintptr) uintptr
	purego.RegisterLibFunc(&create, library, "CFUUIDCreateFromString")
	text := api.makeString(0, "00112233-4455-6677-8899-AABBCCDDEEFF")
	if text == 0 {
		t.Fatal("could not create UUID string")
	}
	defer api.release(text)
	uuid := create(0, text)
	if uuid == 0 {
		t.Fatal("could not create UUID")
	}
	defer api.release(uuid)
	want := [16]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	if got := api.volume(uuid); got != want {
		t.Fatalf("received %x, want %x", got, want)
	}
}

// Before replay catches up, even an immediate checkpoint must preserve
// the old event. A replacement or rolled-back device starts fresh.
func TestFileEventReplayBoundary(t *testing.T) {
	volume := [16]byte{1}
	previous := Cursor{Volume: volume, Event: 12}
	for _, head := range []uint64{12, 14} {
		since, checkpoint := previous.baseline(volume, head)
		watch := &Watch{volume: volume, changed: func(string) {}}
		watch.latest.Store(checkpoint)
		if since != 12 || watch.Cursor() != previous {
			t.Fatal("lost the saved cursor", since, watch.Cursor())
		}
		watch.receive("", head, true)
		if watch.Cursor().Event != head {
			t.Fatal("cursor did not advance on delivery")
		}
	}
	fresh := func(cursor Cursor, current [16]byte, head uint64) {
		t.Helper()
		if since, checkpoint := cursor.baseline(current, head); since != ^uint64(0) || checkpoint != head {
			t.Fatal("replayed a stale or missing cursor", since, checkpoint)
		}
	}
	fresh(previous, [16]byte{2}, 14)
	fresh(previous, volume, 11)
	fresh(Cursor{Volume: volume}, volume, 14)
}

// The barrier sees the last queued event. Neither a repeated stop nor a
// late callback may cause further delivery or a second release.
func TestFileEventDrain(t *testing.T) {
	var steps []string
	watch := &Watch{root: t.TempDir(), changed: func(string) { steps = append(steps, "event") }}
	watch.id = register(watch)
	watch.api = &eventApi{
		stop:          func(uintptr) { steps = append(steps, "stop") },
		invalidate:    func(uintptr) { steps = append(steps, "invalidate") },
		drain:         func(uintptr, uintptr, uintptr) { deliver(0, watch.id, 1, nil, nil, nil) },
		releaseStream: func(uintptr) { steps = append(steps, "stream") },
		releaseQueue:  func(uintptr) { steps = append(steps, "queue") },
	}
	watch.Stop()
	watch.Stop()
	deliver(0, watch.id, 1, nil, nil, nil)
	if !slices.Equal(steps, []string{"stop", "invalidate", "event", "stream", "queue"}) {
		t.Fatal(steps)
	}
}

// Reject invalid input before a stream or callback context can escape.
func TestFileEventInvalidRequest(t *testing.T) {
	root := t.TempDir()
	changed := func(string) {}
	for _, request := range []struct {
		path     string
		delay    time.Duration
		callback func(string)
	}{
		{path: "relative", callback: changed},
		{path: root + "\x00", callback: changed},
		{path: root, delay: -time.Second, callback: changed},
		{path: root},
		{path: filepath.Join(root, "absent"), callback: changed},
	} {
		watch, err := Start(request.path, Cursor{}, request.delay, request.callback)
		if watch != nil || err != ErrUnavailable {
			t.Fatal("accepted invalid request", err)
		}
	}
}

// A refused start drains the scheduled queue and frees every acquired
// reference. Stopping a stream that never started would violate the API.
func TestFileEventStartRefused(t *testing.T) {
	var steps []string
	watch := &Watch{id: 17, root: t.TempDir()}
	var wantSince uint64
	var wantFlags uint32
	watch.api = &eventApi{
		makeString: func(_ uintptr, root string) uintptr {
			if root != watch.root {
				t.Error("wrong watch directory")
			}
			return 1
		},
		makeArray: func(_ uintptr, name *uintptr, count int, _ uintptr) uintptr {
			if *name != 1 || count != 1 {
				t.Error("wrong path array")
			}
			return 2
		},
		release: func(value uintptr) {
			switch value {
			case 1:
				steps = append(steps, "name")
			case 2:
				steps = append(steps, "paths")
			default:
				t.Error("unknown CF reference")
			}
		},
		createStream: func(_, _ uintptr, context *streamContext, paths uintptr, since uint64, latency float64, flags uint32) uintptr {
			if *context != (streamContext{info: watch.id}) || paths != 2 || since != wantSince || latency != 0.5 || flags != wantFlags {
				t.Error("wrong context, cursor, latency or flags")
			}
			return 3
		},
		createQueue: func(_ string, attr uintptr) uintptr {
			if attr != 0 {
				t.Error("expected a serial queue")
			}
			return 4
		},
		setQueue: func(stream, queue uintptr) {
			if stream != 3 || queue != 4 {
				t.Error("wrong stream or queue")
			}
			steps = append(steps, "scheduled")
		},
		start:         func(uintptr) uint8 { return 0 },
		stop:          func(uintptr) { t.Error("stopped a refused stream") },
		invalidate:    func(uintptr) { steps = append(steps, "invalidate") },
		drain:         func(uintptr, uintptr, uintptr) { steps = append(steps, "drain") },
		releaseStream: func(uintptr) { steps = append(steps, "stream") },
		releaseQueue:  func(uintptr) { steps = append(steps, "queue") },
	}
	watch.api.createRelative = func(allocator, callback uintptr, context *streamContext, device int32, paths uintptr, since uint64, delay float64, flags uint32) uintptr {
		if device != 42 || since != 13 {
			t.Fatal("unexpected device or cursor")
		}
		return watch.api.createStream(allocator, callback, context, paths, since, delay, flags)
	}
	for _, start := range []struct {
		since uint64
		flags uint32
	}{
		{since: ^uint64(0), flags: 0x16},
		{since: 13, flags: 0x96},
	} {
		if start.since != sinceNow {
			watch.root, watch.device = "notes", 42
		}
		wantSince, wantFlags = start.since, start.flags
		steps = nil
		if watch.start(start.since, 500*time.Millisecond) || !slices.Equal(steps, []string{"name", "paths", "scheduled", "invalidate", "drain", "stream", "queue"}) {
			t.Fatalf("start from %d: %v", start.since, steps)
		}
	}
}

// Overlapping history can deliver older changes even after a newer ID.
// Every path matters. Checkpoints must never move backwards or advance
// before the callback has reported the change.
func TestFileEventOverlappingHistory(t *testing.T) {
	watch := &Watch{root: t.TempDir()}
	watch.latest.Store(20)
	var changed []string
	var checkpoints []uint64
	watch.changed = func(path string) {
		changed = append(changed, path)
		checkpoints = append(checkpoints, watch.Cursor().Event)
	}
	context := register(watch)
	defer unregister(context)
	var paths []*byte
	for _, name := range []string{"earlier", "equal", "newer", "overlap", "done", "live"} {
		path := append([]byte(filepath.Join(watch.root, name)), 0)
		paths = append(paths, &path[0])
	}
	ids := []uint64{12, 20, 23, 16, 31, 24}
	flags := []uint32{0, 0, 0, 0, historyDone, 0}
	deliver(0, context, uintptr(len(paths)), &paths[0], &flags[0], &ids[0])
	if !slices.Equal(changed, []string{"earlier", "equal", "newer", "overlap", "live"}) ||
		!slices.Equal(checkpoints, []uint64{20, 20, 20, 23, 23}) || watch.Cursor().Event != 24 {
		t.Fatal(changed, checkpoints, watch.Cursor())
	}
}

// A wrapped counter invalidates the old checkpoint and requires a full
// scan even when the notification also marks the end of history.
func TestFileEventHistoryWrap(t *testing.T) {
	watch := &Watch{root: t.TempDir()}
	watch.latest.Store(^uint64(0) - 1)
	var changed []string
	watch.changed = func(path string) {
		changed = append(changed, path)
		if watch.Cursor().Event != 0 {
			t.Fatal("retained an invalid checkpoint", watch.Cursor())
		}
	}
	context := register(watch)
	defer unregister(context)
	name := append([]byte(filepath.Join(watch.root, "new")), 0)
	path := &name[0]
	id, flag := uint64(0), uint32(idsWrapped|historyDone)
	deliver(0, context, 1, &path, &flag, &id)
	if !slices.Equal(changed, []string{""}) || watch.Cursor().Event != 0 {
		t.Fatal(changed, watch.Cursor())
	}
	id, flag = 1, 0
	deliver(0, context, 1, &path, &flag, &id)
	if !slices.Equal(changed, []string{"", "new"}) || watch.Cursor().Event != 1 {
		t.Fatal(changed, watch.Cursor())
	}
}

// Only the exact volume root uses the empty directory spelling.
// A firmlink candidate still needs an identity check before registration.
func TestFileEventVolumePath(t *testing.T) {
	for _, tc := range []struct {
		root, mount, relative string
		ok                    bool
	}{
		{root: "/Volumes/Local/notes", mount: "/Volumes/Local", relative: "notes", ok: true},
		{root: "/Volumes/Local", mount: "/Volumes/Local", ok: true},
		{root: "/", mount: "/", ok: true},
		{root: "/System/Volumes/Data/Users/test", mount: "/System/Volumes/Data", relative: "Users/test", ok: true},
		{root: "/Users/test", mount: "/System/Volumes/Data", relative: "Users/test", ok: true},
		{root: "/", mount: "/System/Volumes/Data"},
		{root: "/Volumes/Other", mount: "/Volumes/Local"},
		{root: "/Volumes/Locality", mount: "/Volumes/Local"},
		{root: "/Volumes/Local/../Other", mount: "/Volumes/Local"},
		{root: "../outside", mount: "/Volumes/Local"},
		{root: "/test", mount: ""},
	} {
		if got, ok := volumePath(tc.root, tc.mount); ok != tc.ok || got != tc.relative {
			t.Fatalf("volume path for %q under %q = %q, %v", tc.root, tc.mount, got, ok)
		}
	}
}

// Resolve the actual temporary volume. A stale directory or volume identity
// must not turn a relative spelling into authority over a different path.
func TestFileEventDeviceIdentity(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var info unix.Stat_t
	if err := unix.Stat(root, &info); err != nil {
		t.Fatal(err)
	}
	path, ok := deviceDirectory(root, &info)
	if !ok || !filepath.IsLocal(path) || filepath.Base(path) != filepath.Base(root) {
		t.Fatal(path, ok)
	}
	stale := info
	stale.Ino++
	if _, ok := deviceDirectory(root, &stale); ok {
		t.Fatal("accepted a different directory")
	}
	stale = info
	stale.Dev = 0
	if _, ok := deviceDirectory(root, &stale); ok {
		t.Fatal("accepted an unknown device")
	}
}

// Only the volume stream can supply this stored history. The last
// buffered event must reach the caller before the first checkpoint.
func TestFileEventDeviceReplay(t *testing.T) {
	var delivered []string
	watch := &Watch{root: "notes", device: 42, changed: func(name string) { delivered = append(delivered, name) }}
	watch.latest.Store(12)
	watch.id = register(watch)
	defer unregister(watch.id)
	var ready bool
	watch.api = &eventApi{
		makeString: func(_ uintptr, name string) uintptr {
			if name != "notes" {
				t.Fatal("wrong relative directory")
			}
			return 1
		},
		makeArray: func(uintptr, *uintptr, int, uintptr) uintptr { return 2 },
		release:   func(uintptr) {},
		createStream: func(uintptr, uintptr, *streamContext, uintptr, uint64, float64, uint32) uintptr {
			t.Fatal("used the host stream to replay a device cursor")
			return 0
		},
		createRelative: func(_, _ uintptr, context *streamContext, device int32, paths uintptr, since uint64, delay float64, flags uint32) uintptr {
			if context.info != watch.id || device != 42 || paths != 2 || since != 12 || delay != 0.25 || flags != 0x96 {
				t.Fatal("wrong device registration")
			}
			return 3
		},
		createQueue: func(string, uintptr) uintptr { return 4 },
		setQueue: func(stream, queue uintptr) {
			if stream != 3 || queue != 4 {
				t.Fatal("wrong stream queue")
			}
		},
		start: func(stream uintptr) uint8 {
			ready = stream == 3
			return 1
		},
		flush: func(stream uintptr) {
			if !ready || stream != 3 {
				t.Fatal("flush before registration")
			}
			name := append([]byte("notes/changed"), 0)
			paths := []*byte{&name[0], nil}
			flags := []uint32{0, historyDone}
			ids := []uint64{14, 19}
			deliver(stream, watch.id, 2, &paths[0], &flags[0], &ids[0])
		},
	}
	if !watch.start(12, 250*time.Millisecond) || !slices.Equal(delivered, []string{"changed"}) || watch.Cursor().Event != 14 {
		t.Fatal(delivered, watch.Cursor())
	}
	watch.receive("other/escaped", 15, false)
	watch.receive("/outside", 16, false)
	watch.receive("notes/../notes/changed", 17, false)
	if !slices.Equal(delivered, []string{"changed", "", "", ""}) {
		t.Fatal("escaped device path", delivered)
	}
}

// A saved cursor requires a device. Neither zero nor the live sentinel may
// start a device replay, and a rejected stream must release its arguments.
func TestFileEventDeviceRefusal(t *testing.T) {
	var released []uintptr
	watch := &Watch{root: "folder", api: &eventApi{}}
	if watch.start(0, 0) || watch.start(13, 0) {
		t.Fatal("accepted history without a device")
	}
	watch.device = 42
	if watch.start(0, 0) || watch.start(sinceNow, 0) {
		t.Fatal("accepted an invalid device cursor")
	}
	watch.api = &eventApi{
		makeString:     func(uintptr, string) uintptr { return 1 },
		makeArray:      func(uintptr, *uintptr, int, uintptr) uintptr { return 2 },
		release:        func(value uintptr) { released = append(released, value) },
		createRelative: func(uintptr, uintptr, *streamContext, int32, uintptr, uint64, float64, uint32) uintptr { return 0 },
	}
	if watch.start(13, 0) || !slices.Equal(released, []uintptr{1, 2}) {
		t.Fatal("retained a refused stream", released)
	}
}
