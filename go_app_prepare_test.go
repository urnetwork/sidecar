//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// A builder whose compiler gets ready as a test says.
type goAppTestPreparer struct {
	*goAppTestBuilder
	prepareCount atomic.Int64
	prepare      func(ctx context.Context, progress func(progress *GoAppBuildProgress)) error
	keptCount    atomic.Int64
}

func (self *goAppTestPreparer) PrepareGoApps(ctx context.Context, progress func(progress *GoAppBuildProgress)) error {
	self.prepareCount.Add(1)
	return self.prepare(ctx, progress)
}

func (self *goAppTestPreparer) GoAppsKeptByteCount() int64 { return self.keptCount.Load() }

func (self *goAppTestPreparer) RemoveGoAppsKept() error {
	self.keptCount.Store(0)
	return nil
}

// A page that is opened makes the compiler ready, shows how far that is, and can end it. It is done once, the person may
// build meanwhile, and nothing but a page or a build begins it.
func TestGoAppPageMakesTheCompilerReady(t *testing.T) {
	world := newGoAppTestWorld(t)
	step := make(chan int64)
	builder := &goAppTestPreparer{goAppTestBuilder: &goAppTestBuilder{}}
	builder.prepare = func(ctx context.Context, progress func(progress *GoAppBuildProgress)) error {
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case thousandths := <-step:
				if thousandths == 0 {
					return errors.New("too little memory")
				}
				progress(&GoAppBuildProgress{Phase: GoAppPhasePrepare, DoneCount: thousandths, TotalCount: 1000})
				if thousandths == 1000 {
					builder.keptCount.Store(179_000_000)
					return nil
				}
			}
		}
	}
	host := world.host()
	host.Builder = builder
	device := world.addDevice("laptop", host)
	world.storage.put("notes-api/go.mod", "module notes.example\n", device.id, &EvsPushProvenance{})
	world.storage.put("notes-api/main.go", goAppTestSource, device.id, &EvsPushProvenance{})
	daemon := newGoAppTestDaemon(device)
	params := &DaemonGoAppsParams{Key: world.key}
	shows := func(phase string, doneCount int64) func() bool {
		return func() bool {
			page, err := device.apps.Page(t.Context(), world.key)
			return err == nil && page.Build.Phase == phase && page.Build.DoneCount == doneCount && !page.App.Building
		}
	}
	isIdle := func() bool {
		device.apps.stateLock.Lock()
		defer device.apps.stateLock.Unlock()
		return device.apps.preparing == nil
	}
	if !shows("", 0)() || builder.prepareCount.Load() != 0 {
		t.Error("something is made ready before a page asks for it")
	}

	// two pages see one preparation, and the one that stops it ends it for both
	daemon.want(DaemonMethodGoAppsPrepare, params)
	if !shows("", 0)() {
		t.Error("the page shows a preparation that has nothing to say yet")
	}
	step <- 10
	world.await("the page to say how far it is", shows(GoAppPhasePrepare, 10))
	daemon.want(DaemonMethodGoAppsPrepare, params)
	if _, err := daemon.call(DaemonMethodGoAppsKeptRemove, &DaemonGoAppsParams{}); !isGoAppRefusal(err, GoAppRefusedNotAllowed) {
		t.Errorf("removing it while it is made: %v", err)
	}
	daemon.want(DaemonMethodGoAppsBuildCancel, params)
	world.await("the end", isIdle)
	if !shows("", 0)() || builder.prepareCount.Load() != 1 {
		t.Errorf("after the end it was made ready %d times", builder.prepareCount.Load())
	}

	// one that fails says nothing on the page, and the next page begins again
	daemon.want(DaemonMethodGoAppsPrepare, params)
	step <- 0
	world.await("the failure", isIdle)
	if page, err := device.apps.Page(t.Context(), world.key); err != nil || page.Build.ErrorText != "" {
		t.Errorf("the page has %+v, %v", page, err)
	}
	daemon.want(DaemonMethodGoAppsPrepare, params)
	step <- 500
	world.await("the third", shows(GoAppPhasePrepare, 500))
	if err := device.apps.Build(t.Context(), world.key, false, nil); err != nil {
		t.Errorf("a build meanwhile: %v", err)
	}
	world.await("the build", func() bool { return !device.apps.isBuilding(world.key) })
	step <- 1000
	world.await("the compiler", isIdle)
	daemon.want(DaemonMethodGoAppsPrepare, params)
	if count := builder.prepareCount.Load(); count != 3 {
		t.Errorf("made ready %d times, not 3", count)
	}

	// what it takes on the disk, until it is removed
	if byteCount := daemon.want(DaemonMethodGoAppsKept, &DaemonGoAppsParams{}).KeptByteCount; byteCount != 179_000_000 {
		t.Errorf("it takes %d bytes", byteCount)
	}
	daemon.want(DaemonMethodGoAppsKeptRemove, &DaemonGoAppsParams{})
	if byteCount := daemon.want(DaemonMethodGoAppsKept, &DaemonGoAppsParams{}).KeptByteCount; byteCount != 0 {
		t.Errorf("it takes %d bytes after its removal", byteCount)
	}
	daemon.want(DaemonMethodGoAppsPrepare, params)
	step <- 1000
	world.await("the compiler again", isIdle)
}

// Nothing gets ready where the compiler isn't here yet or can't be used, nor where the builder has nothing to prepare.
func TestGoAppPagePreparesNothingItCannot(t *testing.T) {
	for name, change := range map[string]func(builder *goAppTestBuilder){
		"a download first": func(builder *goAppTestBuilder) { builder.toolsByteCount = 60_000_000 },
		"an old engine":    func(builder *goAppTestBuilder) { builder.cannotBuild = GoAppCannotBuildEngine },
	} {
		world := newGoAppTestWorld(t)
		builder := &goAppTestPreparer{goAppTestBuilder: &goAppTestBuilder{}}
		change(builder.goAppTestBuilder)
		host := world.host()
		host.Builder = builder
		device := world.addDevice("browser", host)
		if err := device.apps.PrepareBuild(t.Context(), world.key); err != nil || builder.prepareCount.Load() != 0 {
			t.Errorf("%s: %v, made ready %d times", name, err, builder.prepareCount.Load())
		}
	}
	world := newGoAppTestWorld(t)
	device := world.addDevice("phone", world.host())
	if err := device.apps.PrepareBuild(t.Context(), world.key); err != nil {
		t.Error(err)
	}
	if byteCount, err := device.apps.CompilerKeptByteCount(t.Context()); err != nil || byteCount != 0 {
		t.Errorf("a phone keeps %d bytes, %v", byteCount, err)
	}
	if err := device.apps.RemoveCompilerKept(t.Context()); err != nil {
		t.Error(err)
	}
}
