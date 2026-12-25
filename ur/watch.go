// Following a folder of EVS (§58.5.1, CO-199): what changed in it, whoever changed it, the person, an agent, a member or
// the same Go app on another device.
//
//	watcher, err := ur.Watch("notes/", ur.Since(last))
//	if err != nil {
//		log.Fatal(err)
//	}
//	for event := range watcher.Events {
//		switch event.Op {
//		case ur.Created, ur.Written:
//			load(event.Path)
//		case ur.Removed:
//			forget(event.Path)
//		case ur.Rescan:
//			reload()
//		}
//	}
//	log.Print(watcher.Err())
//
// Changes wait in the app, the newest for each path, until the program takes them. So one that is slow, or whose phone
// slept, misses no file, and nothing piles up in it. A program may see a change again after a restart, and two running
// copies both see it, so what must be done once is noted in a file first: the second copy's write is ErrConflict.

package ur

import (
	"context"
	"path"
	"sync"

	"github.com/urnetwork/sidecar/ur/wire"
)

type Op string

const (
	Created Op = wire.WatchCreated
	Written Op = wire.WatchWritten
	Removed Op = wire.WatchRemoved
	// Too much changed to name it, or it is too long ago: list the folder again. The event has no path.
	Rescan Op = wire.WatchRescan
)

// One changed file. A file that was renamed is a Removed and a Created.
type Event struct {
	// as ReadFile takes it, or of Folder.Watch as Folder.ReadFile does
	Path string
	Op   Op
	// where Since goes on after this event. It isn't the file's own version, which ReadFile gives
	Version Version
}

type watchOptions struct {
	since Version
	own   bool
}

type WatchOption func(options *watchOptions)

// Begins after the event that had this version, the last one that the program handled. Without it a watch begins now.
func Since(version Version) WatchOption {
	return func(options *watchOptions) { options.since = version }
}

// Tells also what this process writes itself. Without it a handler that writes doesn't set itself off.
func Own(options *watchOptions) {
	options.own = true
}

// A folder that is followed.
type Watcher struct {
	// closed at the end, for which Err has the reason
	Events <-chan *Event

	call *call
	// before each path
	prefix string
	events chan *Event

	closeOnce sync.Once
	closed    chan struct{}

	stateLock sync.Mutex
	err       error
}

// Follows a folder and everything under it, in the Go app's own source folder, or from its storage's root with a leading
// slash. It asks for reading as the first use of the folder does, and waits for the answer. A Go app has at most 16.
func Watch(name string, options ...WatchOption) (*Watcher, error) {
	return OpenFolder(name).watch(context.Background(), name, options)
}

// See Watch. ctx ends the wait for the person's answer, and the watch after it.
func (self *Folder) Watch(ctx context.Context, options ...WatchOption) (*Watcher, error) {
	return self.watch(ctx, "", options)
}

func (self *Folder) watch(ctx context.Context, prefix string, options []WatchOption) (*Watcher, error) {
	chosen := &watchOptions{}
	for _, option := range options {
		option(chosen)
	}
	request := &wire.WatchRequest{Repo: self.repo, Folder: self.path, Since: string(chosen.since), Own: chosen.own}
	call, err := openHost(ctx, wire.AreaEvs, openEvs, wire.CallWatch, self.path, request, nil)
	if err != nil {
		return nil, err
	}
	watcher := &Watcher{call: call, prefix: prefix, events: make(chan *Event), closed: make(chan struct{})}
	watcher.Events = watcher.events
	go watcher.run(ctx)
	return watcher, nil
}

func (self *Watcher) run(ctx context.Context) {
	defer close(self.events)
	defer self.call.stream.Close()
	err := self.call.within(ctx, func() error { return self.follow(ctx) })
	select {
	case <-self.closed:
		// its own Close is no error
		return
	default:
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

// Asks for what changed once the program took what came before, so the app merges what it doesn't get to.
func (self *Watcher) follow(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if err := wire.WriteMessage(self.call.stream, &wire.WatchNext{}, nil); err != nil {
			return self.call.failed(err)
		}
		changed := &wire.WatchEvents{}
		if err := wire.ReadHead(self.call.stream, changed); err != nil {
			return self.call.failed(err)
		}
		for _, event := range changed.Events {
			told := &Event{Path: event.Path, Op: Op(event.Op), Version: Version(event.Version)}
			if self.prefix != "" && event.Path != "" {
				told.Path = path.Join(self.prefix, event.Path)
			}
			select {
			case self.events <- told:
			case <-self.closed:
				return nil
			case <-ctx.Done():
				return context.Cause(ctx)
			}
		}
	}
}

// Why Events was closed: ErrRefused where the permission was taken back, a context's cause, nil after Close and while the
// watch goes on.
func (self *Watcher) Err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.err
}

// Ends the watch, and Events with it.
func (self *Watcher) Close() error {
	self.closeOnce.Do(func() {
		close(self.closed)
		self.call.stream.Close()
	})
	return nil
}
