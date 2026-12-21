//go:build darwin && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Package fileevents reads Apple's file-level stream on one serial
// dispatch queue. No file names are kept outside the watcher's callback.
package fileevents

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// If unavailable the caller can still install another watcher or rescan.
var ErrUnavailable = errors.New("file events unavailable for folder")

// A cursor is valid only for the associated volume's event history.
type Cursor struct {
	Volume [16]byte
	Event  uint64
}

// The Darwin API is loaded once, from the system frameworks alone. FSEvents
// copies the context on creation and retains only the integer in info.
type streamContext struct {
	version                   int
	info                      uintptr
	retain, release, describe uintptr
}

// CFUUIDBytes returns sixteen bytes by value. Both Darwin ABIs return
// these two groups of eight in integer registers, in memory order.
type uuidBytes struct {
	first, last [8]byte
}

// FSEvents.h, CoreFoundation and libdispatch on desktop macOS.
type eventApi struct {
	copyUuid                       func(int32) uintptr
	uuidBytes                      func(uintptr) uuidBytes
	currentId                      func() uint64
	makeString                     func(uintptr, string) uintptr
	makeArray                      func(uintptr, *uintptr, int, uintptr) uintptr
	arrayCallbacks                 uintptr
	release                        func(uintptr)
	createStream                   func(uintptr, uintptr, *streamContext, uintptr, uint64, float64, uint32) uintptr
	createRelative                 func(uintptr, uintptr, *streamContext, int32, uintptr, uint64, float64, uint32) uintptr
	flush                          func(uintptr)
	setQueue                       func(uintptr, uintptr)
	start                          func(uintptr) uint8
	stop                           func(uintptr)
	invalidate                     func(uintptr)
	releaseStream                  func(uintptr)
	createQueue                    func(string, uintptr) uintptr
	drain                          func(uintptr, uintptr, uintptr)
	releaseQueue                   func(uintptr)
	deliverCallback, drainCallback uintptr
}

// A missing library or symbol leaves the caller free to install a fallback.
// purego callbacks live for the process, so all watches share the same two.
var loadEventApi = sync.OnceValues(func() (*eventApi, error) {
	events, err := purego.Dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		return nil, err
	}
	foundation, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		return nil, err
	}
	system, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		return nil, err
	}
	api := &eventApi{}
	api.arrayCallbacks, err = purego.Dlsym(foundation, "kCFTypeArrayCallBacks")
	if err != nil {
		return nil, err
	}
	functions := []struct {
		library uintptr
		name    string
		target  any
	}{
		{library: events, name: "FSEventsCopyUUIDForDevice", target: &api.copyUuid},
		{library: events, name: "FSEventsGetCurrentEventId", target: &api.currentId},
		{library: events, name: "FSEventStreamCreate", target: &api.createStream},
		{library: events, name: "FSEventStreamCreateRelativeToDevice", target: &api.createRelative},
		{library: events, name: "FSEventStreamFlushSync", target: &api.flush},
		{library: events, name: "FSEventStreamSetDispatchQueue", target: &api.setQueue},
		{library: events, name: "FSEventStreamStart", target: &api.start},
		{library: events, name: "FSEventStreamStop", target: &api.stop},
		{library: events, name: "FSEventStreamInvalidate", target: &api.invalidate},
		{library: events, name: "FSEventStreamRelease", target: &api.releaseStream},
		{library: foundation, name: "CFStringCreateWithFileSystemRepresentation", target: &api.makeString},
		{library: foundation, name: "CFArrayCreate", target: &api.makeArray},
		{library: foundation, name: "CFUUIDGetUUIDBytes", target: &api.uuidBytes},
		{library: foundation, name: "CFRelease", target: &api.release},
		{library: system, name: "dispatch_queue_create", target: &api.createQueue},
		{library: system, name: "dispatch_sync_f", target: &api.drain},
		{library: system, name: "dispatch_release", target: &api.releaseQueue},
	}
	for _, function := range functions {
		symbol, err := purego.Dlsym(function.library, function.name)
		if err != nil {
			return nil, err
		}
		purego.RegisterFunc(function.target, symbol)
	}
	api.deliverCallback = purego.NewCallback(deliver)
	api.drainCallback = purego.NewCallback(func(_ uintptr) {})
	return api, nil
})

// A live watch owns one serial dispatch queue and one callback context.
type Watch struct {
	root              string
	volume            [16]byte
	device            int32
	changed           func(string)
	latest            atomic.Uint64
	once              sync.Once
	api               *eventApi
	id, stream, queue uintptr
}

// Keep the two returned registers in the same byte order as the sealed cursor.
func (self *eventApi) volume(uuid uintptr) [16]byte {
	bytes := self.uuidBytes(uuid)
	var volume [16]byte
	copy(volume[:8], bytes.first[:])
	copy(volume[8:], bytes.last[:])
	return volume
}

// A fresh or stale cursor starts now, before the first full scan. During
// replay an early checkpoint must not skip events still in the queue.
func (self Cursor) baseline(volume [16]byte, now uint64) (since, checkpoint uint64) {
	if self.Event == 0 || self.Volume != volume || self.Event > now {
		return sinceNow, now
	}
	return self.Event, self.Event
}

// A device stream takes a name relative to its own mount. On the Data
// volume a firmlink can expose the directory under the startup volume.
func volumePath(root, mount string) (string, bool) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(mount) || strings.ContainsRune(root, 0) ||
		filepath.Clean(root) != root || filepath.Clean(mount) != mount {
		return "", false
	}
	if root == mount {
		return "", true
	}
	path, err := filepath.Rel(mount, root)
	if err != nil || !filepath.IsLocal(path) {
		if mount != "/System/Volumes/Data" || root == "/" {
			return "", false
		}
		path = strings.TrimPrefix(root, "/")
	}
	return path, path != "" && path != "." && filepath.IsLocal(path)
}

// A firmlink spelling alone cannot authorize a different directory. Check
// the mounted path against the original identity before trusting its UUID.
func deviceDirectory(root string, info *unix.Stat_t) (string, bool) {
	var fs unix.Statfs_t
	if info.Dev == 0 || unix.Statfs(root, &fs) != nil {
		return "", false
	}
	mount := unix.ByteSliceToString(fs.Mntonname[:])
	relative, ok := volumePath(root, mount)
	if !ok {
		return "", false
	}
	var target unix.Stat_t
	if unix.Lstat(filepath.Join(mount, relative), &target) != nil || target.Dev != info.Dev || target.Ino != info.Ino {
		return "", false
	}
	return relative, true
}

// Start before the initial scan. The UUID identifies the device's event
// history, which may change even when the folder's path stays the same.
func Start(root string, previous Cursor, delay time.Duration, changed func(string)) (*Watch, error) {
	if !filepath.IsAbs(root) || strings.ContainsRune(root, 0) || delay < 0 || changed == nil {
		return nil, ErrUnavailable
	}
	var info unix.Stat_t
	if unix.Stat(root, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil, ErrUnavailable
	}
	api, err := loadEventApi()
	if err != nil {
		return nil, ErrUnavailable
	}
	uuid := api.copyUuid(info.Dev)
	if uuid == 0 {
		return nil, ErrUnavailable
	}
	watch := &Watch{root: root, changed: changed, api: api, volume: api.volume(uuid)}
	api.release(uuid)
	if watch.volume == ([16]byte{}) {
		return nil, ErrUnavailable
	}
	since, checkpoint := previous.baseline(watch.volume, api.currentId())
	if since != sinceNow {
		path, ok := deviceDirectory(root, &info)
		if !ok {
			return nil, ErrUnavailable
		}
		watch.root, watch.device = path, info.Dev
	}
	watch.latest.Store(checkpoint)
	watch.id = register(watch)
	if !watch.start(since, delay) {
		unregister(watch.id)
		return nil, ErrUnavailable
	}
	return watch, nil
}

// kFSEventStreamEventIdSinceNow and FSEventStreamCreateFlags from FSEvents.h.
const (
	sinceNow    = ^uint64(0)
	noDefer     = 0x02
	watchRoot   = 0x04
	fileEvents  = 0x10
	fullHistory = 0x80
)

// The array retains the name. The stream takes its own copy of the paths.
func (self *Watch) start(since uint64, delay time.Duration) bool {
	if since == 0 || (since == sinceNow) != (self.device == 0) {
		return false
	}
	api := self.api
	name := api.makeString(0, self.root)
	if name == 0 {
		return false
	}
	paths := api.makeArray(0, &name, 1, api.arrayCallbacks)
	api.release(name)
	if paths == 0 {
		return false
	}
	context := streamContext{info: self.id}
	flags := uint32(fileEvents | watchRoot | noDefer)
	if since != sinceNow {
		// FSEvents can skip changes in the first history chunk when a
		// saved ID falls inside it. Request the whole overlapping chunk.
		flags |= fullHistory
	}
	if self.device != 0 {
		self.stream = api.createRelative(0, api.deliverCallback, &context, self.device, paths, since, delay.Seconds(), flags)
	} else {
		self.stream = api.createStream(0, api.deliverCallback, &context, paths, since, delay.Seconds(), flags)
	}
	api.release(paths)
	if self.stream == 0 {
		return false
	}
	self.queue = api.createQueue("network.ur.fileevents", 0)
	if self.queue == 0 {
		api.releaseStream(self.stream)
		return false
	}
	api.setQueue(self.stream, self.queue)
	if api.start(self.stream) == 0 {
		self.invalidate()
		return false
	}
	if since != sinceNow {
		// Deliver history already buffered by the daemon before the first scan
		// can capture a checkpoint. Later changes stay on the same live stream.
		api.flush(self.stream)
	}
	return true
}

// Stop future deliveries and wait for any enqueued callback to return
// before releasing its stream and queue. Also used if start failed.
func (self *Watch) invalidate() {
	self.api.invalidate(self.stream)
	self.api.drain(self.queue, 0, self.api.drainCallback)
	self.api.releaseStream(self.stream)
	self.api.releaseQueue(self.queue)
}

// Gaps always mean a full rescan. The caller accepts only relative paths.
func (self *Watch) receive(path string, id uint64, gap bool) {
	if self.device != 0 && (!filepath.IsLocal(path) || filepath.Clean(path) != path) {
		gap = true
	}
	relative, err := filepath.Rel(self.root, path)
	if gap || err != nil || !filepath.IsLocal(relative) || relative == "." {
		self.changed("")
	} else {
		self.changed(filepath.ToSlash(relative))
	}
	// The serial queue can replay older IDs. Deliver their paths too,
	// but advance the checkpoint only after reporting a newer change.
	if id > self.latest.Load() {
		self.latest.Store(id)
	}
}

// The snapshot contains no path. Persist only after a successful scan.
func (self *Watch) Cursor() Cursor {
	return Cursor{Volume: self.volume, Event: self.latest.Load()}
}

// Stop is idempotent. It must be called outside the callback.
func (self *Watch) Stop() {
	self.once.Do(func() {
		self.api.stop(self.stream)
		self.invalidate()
		unregister(self.id)
	})
}
