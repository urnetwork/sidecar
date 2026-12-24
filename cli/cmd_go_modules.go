// The downloads of a Go app's modules (DESIGN-COMPUTE.md §58.3, Q-WASM-7; CO-193). ur go build runs outside the daemon,
// which has the network's way out, so it asks the daemon for each file:
//
//	goapps.module  {network, url} to {content} or {notFound}. The address has to be one of Go's module proxy. The
//	               daemon fetches it by a session of the network's egress, as a web fetch leaves (§22.4), and refuses as
//	               a fetch does where the network's policy turns fetch off. A build asks many times, so the session stays
//	               open between calls until none has come for a while
//
// A module is somebody else's text, so the daemon taints each run whose harness process is ur's ancestor before it
// answers, as for ur fetch (Q-FETCH-5). What comes back is held to go.sum and the checksum database in ur (goapp).

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

const urDaemonMethodGoModule = "goapps.module"

type urGoModuleParams struct {
	Network string `json:"network,omitempty"`
	Url     string `json:"url"`
}

type urGoModuleReply struct {
	Content []byte `json:"content,omitempty"`
	// the proxy has no such file
	NotFound bool `json:"notFound,omitempty"`
}

var (
	errUrGoModuleUrl    = errors.New("goapps.module fetches from Go's module proxy alone")
	errUrGoModuleCaller = errors.New("goapps.module can't name the process that asks")
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		if _, ok := target.(*urDaemonNetwork); !ok {
			return nil
		}
		return newUrGoModuleDownloads(&urGoModuleDownloadsArgs{}).methods()
	})
}

type urGoModuleDownloadsArgs struct {
	// nil for goapp's defaults with ur's limit of a module
	Settings *goapp.BuildSettings
	// how long a session stays open after its last download; zero for 30 seconds
	IdleTimeout time.Duration
	// nil for the network's Sidecar's own; a test's stand in
	Open  func(ctx context.Context, running *sidecar.Sidecar) (goapp.ModuleSession, error)
	Taint func(ctx context.Context, running *sidecar.Sidecar, pid int) error
	// a test's changes to each fetcher's arguments
	fetcherArgs func(args *goapp.SessionModuleFetcherArgs)
}

// The daemon's side. Safe for concurrent use.
type urGoModuleDownloads struct {
	args     *urGoModuleDownloadsArgs
	settings *goapp.BuildSettings

	stateLock sync.Mutex
	open      map[*sidecar.Sidecar]*urGoModuleSession
}

// One network's open session, and how many downloads it has now.
type urGoModuleSession struct {
	fetcher  *goapp.SessionModuleFetcher
	useCount int
	// ends the wait before it closes; nil while it is in use
	stopIdle func() bool
}

func newUrGoModuleDownloads(args *urGoModuleDownloadsArgs) *urGoModuleDownloads {
	settings := args.Settings
	if settings == nil {
		settings = defaultUrGoSettings().buildSettings()
	}
	return &urGoModuleDownloads{args: args, settings: settings, open: map[*sidecar.Sidecar]*urGoModuleSession{}}
}

func (self *urGoModuleDownloads) methods() []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{{Name: urDaemonMethodGoModule, Network: true, Handler: self.handle}}
}

func (self *urGoModuleDownloads) handle(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
	params := &urGoModuleParams{}
	if err := jsonUnmarshalStrict(call.Params, params); err != nil {
		return nil, fmt.Errorf("goapps.module: %w", err)
	}
	if !strings.HasPrefix(params.Url, self.settings.ModuleProxyUrl+"/") {
		return nil, errUrGoModuleUrl
	}
	pid := urCallPid(call)
	if pid <= 0 {
		return nil, errUrGoModuleCaller
	}
	fetcher, release := self.fetcher(call.Sidecar)
	defer release()
	content, err := fetcher.FetchModuleUrl(ctx, params.Url, self.settings.ModuleMaxByteCount)
	reply := &urGoModuleReply{Content: content}
	if errors.Is(err, goapp.ErrModuleNotFound) {
		reply.NotFound = true
	} else if err != nil {
		return nil, err
	}
	taint := self.args.Taint
	if taint == nil {
		taint = func(ctx context.Context, running *sidecar.Sidecar, pid int) error {
			return running.TaintAncestorRuns(ctx, pid)
		}
	}
	if err := taint(ctx, call.Sidecar, pid); err != nil {
		return nil, fmt.Errorf("goapps.module: withheld, since a run could not be tainted: %w", err)
	}
	return reply, nil
}

// The network's fetcher, opened where there is none, and what the caller does when its download is over.
func (self *urGoModuleDownloads) fetcher(running *sidecar.Sidecar) (*goapp.SessionModuleFetcher, func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	session, ok := self.open[running]
	if !ok {
		open := self.args.Open
		if open == nil {
			open = func(ctx context.Context, running *sidecar.Sidecar) (goapp.ModuleSession, error) {
				return running.OpenGoModuleSession(ctx)
			}
		}
		args := &goapp.SessionModuleFetcherArgs{Settings: self.settings, Open: func(ctx context.Context) (goapp.ModuleSession, error) { return open(ctx, running) }}
		if self.args.fetcherArgs != nil {
			self.args.fetcherArgs(args)
		}
		session = &urGoModuleSession{fetcher: goapp.NewSessionModuleFetcher(args)}
		self.open[running] = session
	}
	session.useCount += 1
	if session.stopIdle != nil {
		session.stopIdle()
		session.stopIdle = nil
	}
	return session.fetcher, func() { self.release(running, session) }
}

func (self *urGoModuleDownloads) release(running *sidecar.Sidecar, session *urGoModuleSession) {
	idleTimeout := self.args.IdleTimeout
	if idleTimeout == 0 {
		idleTimeout = 30 * time.Second
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	session.useCount -= 1
	if session.useCount != 0 {
		return
	}
	session.stopIdle = time.AfterFunc(idleTimeout, func() {
		idle := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			// a download may have begun as the time ran out
			if session.useCount != 0 || self.open[running] != session {
				return false
			}
			delete(self.open, running)
			return true
		}()
		if idle {
			session.fetcher.Close()
		}
	}).Stop
}

// ur's side: a goapp.ModuleFetcher over the daemon.
type urGoModuleFetcher struct {
	cli     *urCli
	network string
}

func (self *urGoModuleFetcher) FetchModuleUrl(ctx context.Context, url string, maxByteCount int64) ([]byte, error) {
	// longer than callDaemon's own limit: the daemon gives a large module the time to come over a slow connection
	callCtx, cancel := context.WithTimeout(ctx, goapp.DefaultBuildSettings().ModuleFetchTimeout+self.cli.settings.CallTimeout)
	defer cancel()
	client, err := self.cli.connectDaemon(callCtx, self.cli.hello(sidecar.DaemonModeControl), nil)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	reply := &urGoModuleReply{}
	if err := client.Call(callCtx, urDaemonMethodGoModule, &urGoModuleParams{Network: self.network, Url: url}, false, reply); err != nil {
		return nil, err
	}
	if reply.NotFound {
		return nil, fmt.Errorf("%s: %w", url, goapp.ErrModuleNotFound)
	}
	if maxByteCount < int64(len(reply.Content)) {
		return nil, fmt.Errorf("%s is over %d bytes", url, maxByteCount)
	}
	return reply.Content, nil
}
