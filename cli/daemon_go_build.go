// The daemon's builder of Go apps (DESIGN-COMPUTE.md §58.3, Q-WASM-9; CO-193): the compiler beside ur, as for ur go build,
// for the source that a network keeps in EVS. What the builds of one network keep lies in the daemon's own state folder,
//
//	<state>/goapps/<network_id>/compiled, modules
//
// and not in the person's cache, where a program that may write there could plant a compiled package for the person's
// next build. An erased account's folder goes with it (networkEraseTreeNames).

package main

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
	"github.com/urnetwork/sidecar/goappbuilder"
)

const urGoAppsTreeName = "goapps"

// The builder for host's Go apps until ctx ends, nil where this ur came without the compiler. It reads the library's
// list of files and nothing else before the first build.
func newUrGoAppBuilder(ctx context.Context, host *sidecar.Sidecar, stateDirectory string) (sidecar.GoAppBuilder, error) {
	toolchain, err := openUrGoToolchain()
	if errors.Is(err, errUrGoNoToolchain) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	kept := &urGoNetworkFiles{networkId: host.NetworkId, directory: filepath.Join(stateDirectory, urGoAppsTreeName), settings: defaultUrGoSettings()}
	return newUrGoAppBuilderOf(ctx, toolchain, kept, host.OpenGoModuleSession), nil
}

func newUrGoAppBuilderOf(ctx context.Context, toolchain *urGoToolchain, kept *urGoNetworkFiles,
	openModuleSession func(ctx context.Context) (sidecar.FetchSession, error)) *goappbuilder.GoAppBuilder {
	context.AfterFunc(ctx, func() { toolchain.close() })
	return goappbuilder.NewGoAppBuilder(&goappbuilder.GoAppBuilderArgs{
		Settings:          kept.settings.buildSettings(),
		ReadManifest:      func(ctx context.Context) ([]byte, error) { return toolchain.manifest, nil },
		Runner:            toolchain.runner,
		OpenModuleSession: openModuleSession,
		Store:             kept,
		Cache:             kept,
	})
}

// A network's compiled packages and modules, by the network that the Sidecar is in as a build asks: none before it is in
// one. Safe for concurrent use.
type urGoNetworkFiles struct {
	networkId func() *sidecar.Id
	directory string
	settings  *urGoSettings

	stateLock sync.Mutex
	openedId  sidecar.Id
	cache     *goapp.DirectoryCompileCache
	store     *goapp.DirectoryModuleStore
}

var _ goapp.CompileCache = (*urGoNetworkFiles)(nil)
var _ goapp.ModuleStore = (*urGoNetworkFiles)(nil)

func (self *urGoNetworkFiles) open() (*goapp.DirectoryCompileCache, *goapp.DirectoryModuleStore) {
	networkId := self.networkId()
	if networkId == nil {
		return nil, nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.cache == nil || self.openedId != *networkId {
		directory := filepath.Join(self.directory, networkId.String())
		self.openedId = *networkId
		self.cache = goapp.NewDirectoryCompileCache(filepath.Join(directory, "compiled"), self.settings.CompiledMaxByteCount)
		self.store = goapp.NewDirectoryModuleStore(filepath.Join(directory, "modules"))
	}
	return self.cache, self.store
}

func (self *urGoNetworkFiles) GetCompiled(key string) ([]byte, bool) {
	if cache, _ := self.open(); cache != nil {
		return cache.GetCompiled(key)
	}
	return nil, false
}

func (self *urGoNetworkFiles) PutCompiled(key string, archive []byte) {
	if cache, _ := self.open(); cache != nil {
		cache.PutCompiled(key, archive)
	}
}

func (self *urGoNetworkFiles) ReadModuleFile(ctx context.Context, name string) ([]byte, error) {
	if _, store := self.open(); store != nil {
		return store.ReadModuleFile(ctx, name)
	}
	return nil, fs.ErrNotExist
}

func (self *urGoNetworkFiles) WriteModuleFile(ctx context.Context, name string, content []byte) error {
	if _, store := self.open(); store != nil {
		return store.WriteModuleFile(ctx, name, content)
	}
	return nil
}
