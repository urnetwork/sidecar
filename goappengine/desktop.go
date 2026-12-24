//go:build ((darwin && (!ios || macos)) || (linux && !android) || windows) && !ios_extension && !sidecar_http && !sidecar_page

// The engine of a desktop's sidecar (GoAppsHost.Engine), beside goappbuilder's builder, for ur's daemon and for an app
// that runs the sidecar in its own process. What it compiled of a network's Go apps lies in the sidecar's own state
// folder, at
//
//	<state>/goapps/<network_id>/engine
//
// since it is code that runs in this process, and goes with the network's folder when an account is erased (the core's
// networkEraseTreeNames).

package goappengine

import (
	"context"
	"path/filepath"
	"sync"

	"github.com/urnetwork/sidecar"
)

const stateTreeName = "goapps"

type DesktopArgs struct {
	// nil for the defaults
	Settings *Settings
	// the network that the Sidecar is in, nil before it is in one (Sidecar.NetworkId)
	NetworkId func() *sidecar.Id
	// the sidecar's own state folder
	StateDirectory string
}

// Runs the files of the network that the Sidecar is in. Safe for concurrent use.
type DesktopEngine struct {
	args *DesktopArgs

	stateLock sync.Mutex
	openedId  sidecar.Id
	engine    *Engine
	// the runs that are out, over every engine that was opened
	runCount int
	// engines to close once no run is out
	ended   []*Engine
	isEnded bool
}

var _ sidecar.GoAppEngine = (*DesktopEngine)(nil)

// An engine that opens its folder at the first run, and lets go of what it compiled once ctx has ended and with it
// every run.
func NewDesktopEngine(ctx context.Context, args *DesktopArgs) *DesktopEngine {
	engine := &DesktopEngine{args: args}
	context.AfterFunc(ctx, engine.end)
	return engine
}

func (self *DesktopEngine) RunGoApp(ctx context.Context, run *sidecar.GoAppEngineRun) (*sidecar.GoAppEnd, error) {
	engine, err := self.begin()
	if err != nil {
		return nil, err
	}
	defer self.finish()
	return engine.RunGoApp(ctx, run)
}

func (self *DesktopEngine) begin() (*Engine, error) {
	networkId := self.args.NetworkId()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if networkId == nil || self.isEnded {
		return nil, sidecar.ErrGoAppUnavailable
	}
	if self.engine == nil || self.openedId != *networkId {
		engine, err := New(filepath.Join(self.args.StateDirectory, stateTreeName, networkId.String(), "engine"), self.args.Settings)
		if err != nil {
			return nil, err
		}
		if self.engine != nil {
			self.ended = append(self.ended, self.engine)
		}
		self.engine, self.openedId = engine, *networkId
	}
	self.runCount += 1
	return self.engine, nil
}

func (self *DesktopEngine) finish() {
	self.stateLock.Lock()
	self.runCount -= 1
	self.stateLock.Unlock()
	self.closeEnded()
}

func (self *DesktopEngine) end() {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.isEnded = true
		if self.engine != nil {
			self.ended = append(self.ended, self.engine)
			self.engine = nil
		}
	}()
	self.closeEnded()
}

func (self *DesktopEngine) closeEnded() {
	ended := func() []*Engine {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if 0 < self.runCount {
			return nil
		}
		ended := self.ended
		self.ended = nil
		return ended
	}()
	if len(ended) == 0 {
		return
	}
	// a file that is still being compiled holds this up, and no run waits for it
	go func() {
		for _, engine := range ended {
			// it holds memory alone, so there is nothing to tell anybody
			_ = engine.Close(context.Background())
		}
	}()
}
