//go:build darwin && cgo && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Package fileevents reads Apple's file-level stream on one serial
// dispatch queue. No file names are kept outside the watcher's callback.
package fileevents

/*
#cgo LDFLAGS: -framework CoreServices -framework CoreFoundation
#include <CoreServices/CoreServices.h>
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

extern void urFolderEvent(uintptr_t handle, char *path, uint64_t eventId, int gap);

typedef struct {
    FSEventStreamRef stream;
    dispatch_queue_t queue;
} UrFolderEvents;

// A volume's event history can be replaced without a change of mount path.
static int urFolderVolume(const char *path, unsigned char *volume) {
    struct stat info;
    if (stat(path, &info) != 0 || !S_ISDIR(info.st_mode)) return 0;
    CFUUIDRef identifier = FSEventsCopyUUIDForDevice(info.st_dev);
    if (identifier == NULL) return 0;
    CFUUIDBytes bytes = CFUUIDGetUUIDBytes(identifier);
    memcpy(volume, &bytes, sizeof(bytes));
    CFRelease(identifier);
    return 1;
}

// A gap or a changed root invalidates the directory-level optimization.
static void urFolderDeliver(ConstFSEventStreamRef stream, void *context, size_t count,
        void *paths, const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]) {
    const FSEventStreamEventFlags gaps = kFSEventStreamEventFlagMustScanSubDirs |
        kFSEventStreamEventFlagUserDropped | kFSEventStreamEventFlagKernelDropped |
        kFSEventStreamEventFlagEventIdsWrapped | kFSEventStreamEventFlagRootChanged |
        kFSEventStreamEventFlagMount | kFSEventStreamEventFlagUnmount;
    for (size_t i = 0; i < count; i++) {
        if ((flags[i] & kFSEventStreamEventFlagHistoryDone) && !(flags[i] & gaps)) continue;
        urFolderEvent((uintptr_t)context, ((char **)paths)[i], ids[i], (flags[i] & gaps) != 0);
    }
}

// A serial queue barrier ensures the last callback returned before the
// runtime handle is released.
static void urFolderDrain(void *ignored) {}

static void urFolderStop(UrFolderEvents *watch, int started) {
    if (started) FSEventStreamStop(watch->stream);
    FSEventStreamInvalidate(watch->stream);
    dispatch_sync_f(watch->queue, NULL, urFolderDrain);
    FSEventStreamRelease(watch->stream);
    dispatch_release(watch->queue);
    free(watch);
}

// The device UUID must have been verified before supplying a nonzero
// cursor. A first watch starts now, before the caller's initial rescan.
static UrFolderEvents *urFolderStart(char *path, uintptr_t handle, uint64_t since, double delay) {
    CFStringRef name = CFStringCreateWithFileSystemRepresentation(NULL, path);
    if (name == NULL) return NULL;
    const void *items[] = {name};
    CFArrayRef paths = CFArrayCreate(NULL, items, 1, &kCFTypeArrayCallBacks);
    CFRelease(name);
    if (paths == NULL) return NULL;
    FSEventStreamContext context = {0, (void *)handle, NULL, NULL, NULL};
    FSEventStreamRef stream = FSEventStreamCreate(NULL, urFolderDeliver, &context, paths,
        since ? since : kFSEventStreamEventIdSinceNow, delay, kFSEventStreamCreateFlagFileEvents |
        kFSEventStreamCreateFlagWatchRoot | kFSEventStreamCreateFlagNoDefer);
    CFRelease(paths);
    if (stream == NULL) return NULL;
    UrFolderEvents *watch = calloc(1, sizeof(UrFolderEvents));
    if (watch == NULL) {
        FSEventStreamRelease(stream);
        return NULL;
    }
    watch->stream = stream;
    watch->queue = dispatch_queue_create("network.ur.fileevents", DISPATCH_QUEUE_SERIAL);
    if (!watch->queue) {
        FSEventStreamRelease(stream);
        free(watch);
        return NULL;
    }
    FSEventStreamSetDispatchQueue(stream, watch->queue);
    if (!FSEventStreamStart(stream)) {
        urFolderStop(watch, 0);
        return NULL;
    }
    return watch;
}
*/
import "C"

import (
	"errors"
	"path/filepath"
	"runtime/cgo"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// If unavailable the caller can still install another watcher or rescan.
var ErrUnavailable = errors.New("file events unavailable for folder")

// A cursor is valid only for the associated volume's event history.
type Cursor struct {
	Volume [16]byte
	Event  uint64
}

// A live watch owns exactly one dispatch queue and one cgo handle.
type Watch struct {
	root    string
	volume  [16]byte
	changed func(string)
	latest  atomic.Uint64
	once    sync.Once
	stream  *C.UrFolderEvents
	handle  cgo.Handle
}

// Start before the initial scan. A replaced volume or rolled-back event
// sequence requires a new baseline instead of replaying a stale cursor.
func Start(root string, previous Cursor, delay time.Duration, changed func(string)) (*Watch, error) {
	if !filepath.IsAbs(root) || strings.ContainsRune(root, 0) || delay < 0 || changed == nil {
		return nil, ErrUnavailable
	}
	name := C.CString(root)
	defer C.free(unsafe.Pointer(name))
	watch := &Watch{root: root, changed: changed}
	var volume [16]byte
	if C.urFolderVolume(name, (*C.uchar)(unsafe.Pointer(&volume[0]))) == 0 || volume == ([16]byte{}) {
		return nil, ErrUnavailable
	}
	watch.volume = volume
	now := uint64(C.FSEventsGetCurrentEventId())
	since := previous.Event
	if volume != previous.Volume || since > now {
		since = 0
	}
	watch.latest.Store(now)
	watch.handle = cgo.NewHandle(watch)
	watch.stream = C.urFolderStart(name, C.uintptr_t(watch.handle), C.uint64_t(since), C.double(delay.Seconds()))
	if watch.stream == nil {
		watch.handle.Delete()
		return nil, ErrUnavailable
	}
	return watch, nil
}

// Gaps always mean a full rescan. The caller accepts only relative paths.
func (self *Watch) receive(path string, id uint64, gap bool) {
	relative, err := filepath.Rel(self.root, path)
	if gap || err != nil || !filepath.IsLocal(relative) || relative == "." {
		self.changed("")
	} else {
		self.changed(filepath.ToSlash(relative))
	}
	if id != 0 {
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
		C.urFolderStop(self.stream, 1)
		self.handle.Delete()
	})
}
