//go:build !ios_extension && !sidecar_http

// The compiler's own preparation (DESIGN-COMPUTE.md §58.3; the lead's decision of 2026-12-24): in an app that brings Go's
// compiler as a wasm file, the compiler becomes this device's own machine code, once after an update of the app, which
// takes a minute or more of the processor and a place on the disk. A Go app's page that is opened starts it, so that it is
// over by the first build; a build that comes sooner waits for it, an agent's too. The app's start never does.

package sidecar

import (
	"context"
	"slices"
)

// A GoAppBuilder whose compiler is made ready on the device once, after an update of the app. Safe for concurrent use.
type GoAppBuilderPreparer interface {
	// Makes it ready, with GoAppPhasePrepare as the progress. Ending ctx ends it, and the next one starts over. One that is
	// ready answers soon and reports no progress. BuildGoApp does the same first, where nobody did.
	PrepareGoApps(ctx context.Context, progress func(progress *GoAppBuildProgress)) error
	// How many bytes of the disk the ready compiler takes: 0 for none.
	GoAppsKeptByteCount() int64
	// Frees them. The next page or build makes it ready again.
	RemoveGoAppsKept() error
}

// A preparation that is out, under the manager's state lock.
type goAppPreparing struct {
	cancel context.CancelFunc
	// whose pages show it
	keys map[string]bool
	// its phase is empty until the builder says that there is something to do
	shown GoAppBuildProgress
}

// Makes the compiler ready in the background, since the person opened a Go app's page. The page's Build shows it with
// GoAppPhasePrepare while the Go app's Building is false, CancelBuild ends it, and Build may be asked meanwhile. Nothing
// happens where there is nothing to prepare, where the compiler has to be downloaded first, which is asked at the first
// build, and in a process that did it already. A failure is said by the build that meets it.
func (self *GoApps) PrepareBuild(ctx context.Context, key string) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	if _, _, err := parseGoAppKey(key); err != nil {
		return err
	}
	builder := self.theHost().Builder
	preparer, ok := builder.(GoAppBuilderPreparer)
	if !ok {
		return nil
	}
	if _, toolsByteCount := builder.GoAppToolchain(); toolsByteCount != 0 {
		return nil
	}
	if limit, ok := builder.(GoAppBuilderLimit); ok && limit.GoAppCannotBuild() != "" {
		return nil
	}
	prepareCtx, cancel := context.WithCancel(self.ctx)
	preparing := &goAppPreparing{cancel: cancel, keys: map[string]bool{key: true}}
	joined, isShown := func() (bool, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.preparing != nil {
			self.preparing.keys[key] = true
			return true, self.preparing.shown.Phase != ""
		}
		if self.isPrepared {
			return true, false
		}
		self.preparing = preparing
		return false, false
	}()
	if joined {
		cancel()
		if isShown {
			self.notify(key, false)
		}
		return nil
	}
	go func() {
		defer cancel()
		err := preparer.PrepareGoApps(prepareCtx, func(progress *GoAppBuildProgress) {
			self.stateLock.Lock()
			preparing.shown = *progress
			self.stateLock.Unlock()
			self.notifyPreparing(preparing)
		})
		self.stateLock.Lock()
		self.preparing, self.isPrepared = nil, err == nil
		self.stateLock.Unlock()
		if err != nil && prepareCtx.Err() == nil {
			self.parts.log.Infof("[go-app]the compiler isn't ready for a build: %s", err)
		}
		self.notifyPreparing(preparing)
	}()
	return nil
}

// Tells who shows a Go app that waits for the compiler how far that is.
func (self *GoApps) notifyPreparing(preparing *goAppPreparing) {
	self.stateLock.Lock()
	keys := []string{}
	if preparing.shown.Phase != "" {
		for key := range preparing.keys {
			keys = append(keys, key)
		}
	}
	self.stateLock.Unlock()
	slices.Sort(keys)
	for _, key := range keys {
		self.notify(key, false)
	}
}

// Ends the preparation where key's page shows it.
func (self *GoApps) cancelPreparing(key string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.preparing != nil && self.preparing.keys[key] {
		self.preparing.cancel()
	}
}

// How many bytes of the disk the ready compiler takes, for the list of what takes space: 0 for none. It is one for all
// networks of this app.
func (self *GoApps) CompilerKeptByteCount(ctx context.Context) (int64, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return 0, err
	}
	if preparer, ok := self.theHost().Builder.(GoAppBuilderPreparer); ok {
		return preparer.GoAppsKeptByteCount(), nil
	}
	return 0, nil
}

// Frees them. While a build or a preparation is out here it is refused.
func (self *GoApps) RemoveCompilerKept(ctx context.Context) error {
	if err := goAppPersonCalls(ctx); err != nil {
		return err
	}
	preparer, ok := self.theHost().Builder.(GoAppBuilderPreparer)
	if !ok {
		return nil
	}
	isUsed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.preparing != nil {
			return true
		}
		for _, building := range self.keyBuilds {
			if building.shown.Phase != "" {
				return true
			}
		}
		self.isPrepared = false
		return false
	}()
	if isUsed {
		return goAppRefusal(GoAppRefusedNotAllowed, "a Go app is being built now", nil)
	}
	return preparer.RemoveGoAppsKept()
}
